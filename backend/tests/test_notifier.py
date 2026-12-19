import pytest

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.modules.alerts import worker
from notifier import main as notifier


def _client(monkeypatch, tmp_path):
    settings = get_settings().model_copy(update={
        "notifier_token": "test-notifier-token", "smtp_host": "",
        "smtp_from": "Aegis <alerts@example.org>", "outbox_dir": str(tmp_path),
        "telegram_bot_username": "AegisAlertsBot",
    })
    monkeypatch.setattr(notifier, "get_settings", lambda: settings)
    monkeypatch.setattr(notifier.gate, "take", lambda: True)
    return TestClient(notifier.app)


def test_verification_email_is_delivered_to_development_outbox(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)

    response = client.post("/v1/deliver", headers={"X-Notifier-Token": "test-notifier-token"}, json={
        "channel": "email", "template": "verification_code", "email": "person@example.org",
        "code": "0123456789",
    })

    assert response.status_code == 200
    [email] = tmp_path.glob("*.eml")
    assert "person@example.org" in email.read_text(encoding="utf-8")
    assert "0123456789" in email.read_text(encoding="utf-8")


def test_verification_email_rejects_invalid_address_without_reflection(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)
    bad_address = "victim@example.org\r\nBcc: attacker@example.org"

    response = client.post("/v1/deliver", headers={"X-Notifier-Token": "test-notifier-token"}, json={
        "channel": "email", "template": "verification_code", "email": bad_address,
        "code": "0123456789",
    })

    assert response.status_code == 400
    assert bad_address not in response.text
    assert list(tmp_path.glob("*.eml")) == []


def test_telegram_filter_advances_offset_over_junk_and_keeps_start(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)
    calls = []
    token = "a" * 32

    def telegram(method, payload):
        calls.append((method, payload))
        return {"result": [
            {"update_id": 10, "message": {"chat": {"id": 1, "type": "private"}, "text": "hello"}},
            {"update_id": 11, "message": {"chat": {"id": 2, "type": "private"}, "text": f"/start {token}"}},
            {"update_id": 12, "message": {"chat": {"id": 3, "type": "group"}, "text": f"/start {token}"}},
        ]}

    monkeypatch.setattr(notifier, "_telegram_call", telegram)
    response = client.post("/v1/telegram/updates", headers={"X-Notifier-Token": "test-notifier-token"},
                           json={"offset": 10})

    assert response.status_code == 200
    assert response.json() == {
        "updates": [{"update_id": 11, "chat_id": 2, "text": f"/start {token}"}],
        "next_offset": 13,
    }
    assert calls == [("getUpdates", {"offset": 10, "timeout": 0, "limit": 50,
                                      "allowed_updates": ["message"]})]


def test_worker_persists_filtered_telegram_cursor(monkeypatch):
    settings = get_settings().model_copy(update={
        "alerts_telegram_enabled": True, "telegram_bot_username": "AegisAlertsBot",
    })
    monkeypatch.setattr(worker, "get_settings", lambda: settings)
    monkeypatch.setattr("app.modules.alerts.notifier_client.telegram_updates",
                        lambda _offset: ([{"update_id": 11, "chat_id": 2, "text": "/start " + "a" * 32}], 13))
    handled = []
    monkeypatch.setattr(worker, "handle_telegram_update", lambda _db, update: handled.append(update))
    state = {"telegram_offset": "10"}
    monkeypatch.setattr(worker, "_state", lambda _db, key, default="": state.get(key, default))
    monkeypatch.setattr(worker, "_set_state", lambda _db, key, value: state.__setitem__(key, value))

    worker.poll_telegram(object())

    assert handled[0]["update_id"] == 11
    assert state["telegram_offset"] == "13"


def test_failed_telegram_transition_does_not_pin_cursor(monkeypatch):
    from unittest.mock import Mock

    db = Mock()
    settings = get_settings().model_copy(update={
        "alerts_telegram_enabled": True, "telegram_bot_username": "AegisAlertsBot",
    })
    monkeypatch.setattr(worker, "get_settings", lambda: settings)
    monkeypatch.setattr("app.modules.alerts.notifier_client.telegram_updates",
                        lambda offset: ([{"update_id": 8}, {"update_id": 9}], 12))
    handler = Mock(side_effect=[RuntimeError(), None])
    monkeypatch.setattr(worker, "handle_telegram_update", handler)
    offsets = ["8"]
    monkeypatch.setattr(worker, "_state", lambda *args: offsets[-1])
    monkeypatch.setattr(worker, "_set_state", lambda db, key, value: offsets.append(value))
    worker.poll_telegram(db)
    db.rollback.assert_called_once()
    assert offsets == ["8", "9", "10", "12"]


def test_telegram_confirmation_template(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(notifier, "_telegram_call", lambda method, body: calls.append(body))
    headers = {"X-Notifier-Token": "test-notifier-token"}
    payload = {"channel": "telegram", "chat_id": 42, "template": "telegram_confirm", "code": "01234567"}
    assert client.post("/v1/deliver", headers=headers, json=payload).status_code == 200
    assert "01234567" in calls[0]["text"]
    for changed in ({"code": "0123456789"}, {"template": "telegram_expired"}, {"code": None}):
        assert client.post("/v1/deliver", headers=headers, json=payload | changed).status_code == 400
    assert len(calls) == 1


def test_notifier_caps_its_worker_threads():
    from anyio import to_thread
    from fastapi.testclient import TestClient

    from notifier import main as notifier_main

    with TestClient(notifier_main.app) as client:
        tokens = client.portal.call(lambda: to_thread.current_default_thread_limiter().total_tokens)
    assert tokens == notifier_main.THREAD_TOKENS == 8


def test_notifier_never_generates_a_vapid_key(monkeypatch, tmp_path):
    from app.core.config import get_settings
    from notifier import main as notifier_main

    settings = get_settings()
    monkeypatch.setattr(settings, "vapid_private_key", "")
    monkeypatch.setattr(settings, "storage_dir", str(tmp_path))
    notifier_main._vapid.cache_clear()
    try:
        assert notifier_main._vapid() is None
        assert list(tmp_path.iterdir()) == []
    finally:
        notifier_main._vapid.cache_clear()


def test_make_vapid_pairs_keys_and_refuses_overwrite(tmp_path):
    from app.modules.alerts.webpush import Vapid
    from tools import make_vapid

    public = make_vapid.main(str(tmp_path))
    pem = (tmp_path / "vapid_private_key").read_text()
    assert Vapid.load(pem, "mailto:x", str(tmp_path)).public_b64 == public
    with pytest.raises(SystemExit):
        make_vapid.main(str(tmp_path))


def test_make_vapid_leaves_an_existing_empty_file_untouched(tmp_path):
    from tools import make_vapid

    target = tmp_path / "vapid_private_key"
    target.write_bytes(b"")
    with pytest.raises(SystemExit):
        make_vapid.main(str(tmp_path))
    assert target.read_bytes() == b""


def test_make_vapid_does_not_follow_a_symlink(tmp_path):
    import os

    from tools import make_vapid

    victim = tmp_path / "victim"
    victim.write_bytes(b"keep me")
    out = tmp_path / "out"
    out.mkdir()
    try:
        os.symlink(victim, out / "vapid_private_key")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available here")
    with pytest.raises(SystemExit):
        make_vapid.main(str(out))
    assert victim.read_bytes() == b"keep me"
