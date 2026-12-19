"""Alerts: rules, delivery/outbox, channels (email, Telegram, push), privacy and access control."""
import re
import secrets
from pathlib import Path

import pytest
from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.core.tenant import bind_identity
from app.core.db import AuditEvent, SessionLocal
from app.modules.alerts import notifier_client, senders, service, worker
from app.modules.alerts.models import AlertChannel, AlertCode, AlertDelivery, Notification
from app.modules.alerts.templates import template_for
from app.modules.audit.service import record
from app.modules.sitescan import routes as site_routes
from notifier import main as notifier
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, make_user
from tests.test_vault_emergency import backdate, em  # noqa: F401  (fixture)

CHROME_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
SAFARI_IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"


class FakeReq:
    def __init__(self, ua):
        self.headers = {"user-agent": ua}
        self.client = type("C", (), {"host": "203.0.113.5"})()


@pytest.fixture
def quota_key(tmp_path, monkeypatch):
    key = tmp_path / "quota"
    key.write_text(secrets.token_hex(32), encoding="ascii")
    monkeypatch.setattr(get_settings(), "email_quota_key_file", str(key))
    return key


@pytest.fixture
def outbox(quota_key):
    d = Path(get_settings().outbox_dir)
    for f in d.glob("*.eml"):
        f.unlink()
    return d


@pytest.fixture
def sent(monkeypatch):
    """Capture notifier deliveries instead of making provider calls."""
    calls = []
    settings = get_settings().model_copy(update={"smtp_host": "", "outbox_dir": get_settings().outbox_dir})
    monkeypatch.setattr(notifier, "get_settings", lambda: settings)

    def deliver(payload):
        if payload["channel"] == "email":
            notifier._deliver(notifier.Delivery.model_validate(payload))
        elif payload["channel"] == "telegram":
            template = payload["template"]
            if template == "telegram_confirm":
                text = payload["code"]
            elif template == "telegram_expired":
                text = "This link has expired or was already used. Create a new one in Aegis under Alerts."
            else:
                title, body, link = template_for(template)
                text = f"{title}\n\n{body}\n\nOpen Aegis: {get_settings().app_url.rstrip('/')}{link}"
            calls.append(("telegram", payload["chat_id"], text))
        else:
            title, body, link = template_for(payload["template"])
            calls.append(("push", payload["endpoint"], {
                "title": title, "body": body, "url": link, "tag": payload["template"],
            }))

    monkeypatch.setattr(service, "notify_external", deliver)
    monkeypatch.setattr(notifier_client, "deliver", deliver)
    return calls


def drain():
    with SessionLocal() as db:
        return service.process_pending(db)


def latest_code(outbox: Path) -> str:
    mails = sorted(outbox.glob("*.eml"))
    return re.search(r"Your code is (\d{10})", mails[-1].read_text(encoding="utf-8"))[1]


def issue_email_codes():
    with SessionLocal() as db:
        worker.dispatch_email_issues(db, {})


def alerts(client):
    return client.get("/api/alerts").json()


# ------------------------------------------------------------------ rules
def test_device_names():
    assert service.device_of(CHROME_WIN) == "Chrome on Windows"
    assert service.device_of(SAFARI_IPHONE) == "Safari on iPhone"
    assert service.device_of(None) == "a browser on an unknown device"


def test_new_device_sign_in(client):
    uid, tok = make_user("alice")
    as_user(client, tok)
    with SessionLocal() as db:
        bind_identity(db, uid)
        record(db, "auth.login", "success", FakeReq(CHROME_WIN), user_id=uid)   # first ever: no alert
        record(db, "auth.login", "success", FakeReq(CHROME_WIN), user_id=uid)   # same device: no alert
        record(db, "auth.login", "success", FakeReq(SAFARI_IPHONE), user_id=uid)  # new device: alert
        record(db, "auth.login", "success", FakeReq(SAFARI_IPHONE), user_id=uid)  # known now
    [a] = alerts(client)
    assert a["kind"] == "auth.new_device" and a["severity"] == "high" and "Safari on iPhone" in a["title"]
    assert client.get("/api/alerts/unread").json() == {"count": 1, "high": 1}
    client.post("/api/alerts/read", json={}, headers=ORIGIN)
    assert client.get("/api/alerts/unread").json()["count"] == 0


def test_new_emergency_request_after_denial_always_alerts(em):
    c, gid = em["c"], em["gid"]
    for count in (1, 2):
        as_user(c, em["b"])
        assert c.post(f"/api/vault/emergency/{gid}/request", headers=ORIGIN).is_success
        as_user(c, em["a"])
        assert [a["kind"] for a in alerts(c)].count("vault.emergency_requested") == count
        assert c.post(f"/api/vault/emergency/{gid}/deny", headers=ORIGIN).is_success


def test_emergency_alerts_reach_the_right_people(em, sent):  # noqa: F811
    c, gid = em["c"], em["gid"]
    as_user(c, em["b"])
    c.post(f"/api/vault/emergency/{gid}/request", headers=ORIGIN)
    as_user(c, em["a"])
    kinds = [a["kind"] for a in alerts(c)]
    assert "vault.emergency_requested" in kinds
    as_user(c, em["b"])
    assert "vault.emergency_requested" not in [a["kind"] for a in alerts(c)]  # not to the requester

    backdate(gid, 49)
    with SessionLocal() as db:
        worker.announce_released(db)
        worker.announce_released(db)  # once only
    as_user(c, em["a"])
    assert [a["kind"] for a in alerts(c)].count("vault.emergency_released") == 1
    as_user(c, em["b"])
    assert [a["kind"] for a in alerts(c)].count("vault.emergency_available") == 1
    c.get(f"/api/vault/emergency/{gid}/items")
    c.get(f"/api/vault/emergency/{gid}/items")
    as_user(c, em["a"])
    assert [a["kind"] for a in alerts(c)].count("vault.emergency_opened") == 1  # deduplicated


def test_alert_failure_never_breaks_the_action(client, monkeypatch):
    uid, tok = make_user("alice")

    def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(service, "notify", boom)
    with SessionLocal() as db:
        bind_identity(db, uid)
        record(db, "vault.passkey_unlock_enabled", "success", None, user_id=uid)  # must not raise
        assert db.scalar(select(AuditEvent).where(AuditEvent.user_id == uid))


# ------------------------------------------------------------------ email channel
def test_global_budget_and_missing_key(client, quota_key, monkeypatch):
    from sqlalchemy import func
    from app.modules.alerts.models import AlertCodeRequest
    from app.modules.alerts.routes import _address_keys

    url = "/api/alerts/channels/email"
    with SessionLocal() as db:
        used = db.scalar(select(func.count()).select_from(AlertCodeRequest))
    monkeypatch.setattr(get_settings(), "email_issues_per_hour", used + 1)
    uid, token = make_user("budget")
    as_user(client, token)
    address = "Budget@example.org"
    key = quota_key.read_bytes()
    quota_key.unlink()
    assert client.post(url, json={"email": address}, headers=ORIGIN).status_code == 503
    quota_key.write_bytes(key)
    assert client.post(url, json={"email": address}, headers=ORIGIN).status_code == 202
    [channel] = client.get("/api/alerts/channels").json()
    assert client.post(f"/api/alerts/channels/{channel['id']}/resend", headers=ORIGIN).status_code == 429
    with SessionLocal() as db:
        row = db.scalars(select(AlertCodeRequest).where(AlertCodeRequest.user_id == uid)).one()
        assert row.address_key == _address_keys(address.lower())[0] and "@" not in row.address_key
        row.status = "failed"
        db.commit()
    _, other = make_user("other")
    as_user(client, other)
    assert client.post(url, json={"email": "other@example.org"}, headers=ORIGIN).status_code == 429
    assert client.get("/api/alerts/channels").json() == []


def test_quota_key_validation(quota_key, monkeypatch):
    from app.modules.alerts.routes import validate_quota_keys

    monkeypatch.setattr(get_settings(), "email_quota_previous_key_file", str(quota_key))
    with pytest.raises(RuntimeError, match="duplicate"):
        validate_quota_keys()
    monkeypatch.setattr(get_settings(), "email_quota_previous_key_file", "")
    quota_key.write_text(secrets.token_hex(31), encoding="ascii")
    with pytest.raises(RuntimeError, match="Invalid"):
        validate_quota_keys()


def test_destination_budget_counts_legacy_and_keyed_rows(client, quota_key, monkeypatch):
    from app.modules.alerts.models import AlertCodeRequest

    uid, token = make_user("legacy")
    as_user(client, token)
    with SessionLocal() as db:
        for _ in range(2):
            db.add(AlertCodeRequest(user_id=uid, channel_id=secrets.token_hex(16),
                                    address_key="legacy@example.org", status="sent"))
        db.commit()
    url = "/api/alerts/channels/email"
    assert client.post(url, json={"email": "Legacy@example.org"}, headers=ORIGIN).status_code == 202
    previous = quota_key.with_name("previous")
    monkeypatch.setattr(get_settings(), "email_quota_previous_key_file", str(previous))
    _, other = make_user("another")
    as_user(client, other)
    assert client.post(url, json={"email": "legacy@example.org"}, headers=ORIGIN).status_code == 503
    previous.write_bytes(quota_key.read_bytes())
    quota_key.write_text(secrets.token_hex(32), encoding="ascii")
    assert client.post(url, json={"email": "legacy@example.org"}, headers=ORIGIN).status_code == 429
    with SessionLocal() as db:
        row = db.scalars(select(AlertCodeRequest).where(AlertCodeRequest.user_id == uid,
                                                       AlertCodeRequest.status == "pending")).one()
        row.status = "failed"
        db.commit()


def test_email_verify_and_delivery(client, outbox, sent):
    uid, tok = make_user("alice")
    as_user(client, tok)
    assert client.post("/api/alerts/channels/email", json={"email": "not-an-email"}, headers=ORIGIN).status_code == 422
    response = client.post("/api/alerts/channels/email", json={"email": "alice@example.org"}, headers=ORIGIN)
    assert response.status_code == 202 and response.json() == {"status": "sending"}
    [ch] = client.get("/api/alerts/channels").json()
    assert ch["verified"] is False and ch["address"] == "alice@example.org"
    assert client.post("/api/alerts/channels/email", json={"email": "ALICE@example.org"}, headers=ORIGIN).status_code == 409
    issue_email_codes()
    code = latest_code(outbox)
    with SessionLocal() as db:
        assert code not in str([c.code_hash for c in db.scalars(select(AlertCode))])  # only a hash is stored

    # unverified channels get nothing
    client.post("/api/alerts/test", headers=ORIGIN)
    assert drain() == 0

    wrong = "0000000000" if code != "0000000000" else "1111111111"
    assert client.post(f"/api/alerts/channels/{ch['id']}/verify", json={"code": wrong}, headers=ORIGIN).status_code == 400
    assert client.post(f"/api/alerts/channels/{ch['id']}/verify", json={"code": code}, headers=ORIGIN).json()["verified"]

    before = len(list(outbox.glob("*.eml")))
    with SessionLocal() as db:
        service.notify(db, uid, "x", "high", "Hello", "Body text", "/vault")
        service.notify(db, uid, "y", "low", "Quiet", "Low alerts stay in the app", "/vault")  # below 'medium'
    delivered = drain()
    with SessionLocal() as db:
        statuses = [(d.status, d.error) for d in db.scalars(
            select(AlertDelivery).join(Notification).where(Notification.user_id == uid))]
    assert delivered == 1, statuses
    mails = sorted(outbox.glob("*.eml"))
    assert len(mails) == before + 1
    text = mails[-1].read_text(encoding="utf-8")
    assert "Subject: Aegis: Security alert" in text and "http://localhost:3000/alerts" in text
    assert "Hello" not in text and "Body text" not in text


def test_code_attempts_are_limited(client, outbox, sent):
    _, tok = make_user("alice")
    as_user(client, tok)
    assert client.post("/api/alerts/channels/email", json={"email": "a@example.org"}, headers=ORIGIN).status_code == 202
    [ch] = client.get("/api/alerts/channels").json()
    issue_email_codes()
    code = latest_code(outbox)
    wrong = "0000000000" if code != "0000000000" else "1111111111"
    for _ in range(5):
        client.post(f"/api/alerts/channels/{ch['id']}/verify", json={"code": wrong}, headers=ORIGIN)
    r = client.post(f"/api/alerts/channels/{ch['id']}/verify", json={"code": code}, headers=ORIGIN)
    assert r.status_code == 400 and "expired" in r.json()["detail"]  # locked; must request a new code


# ------------------------------------------------------------------ push + telegram
PUSH = {"endpoint": "https://fcm.googleapis.com/fcm/send/abc123",
        "keys": {"p256dh": "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
                 "auth": "BTBZMqHH6r4Tts7J_aSIgg"}}


def test_push_channel(client, sent):
    uid, tok = make_user("alice")
    as_user(client, tok)
    bad = {**PUSH, "endpoint": "https://internal.example.org/hook"}
    assert client.post("/api/alerts/channels/push", json=bad, headers=ORIGIN).status_code == 422  # SSRF guard
    ch = client.post("/api/alerts/channels/push", json=PUSH, headers=ORIGIN).json()
    again = client.post("/api/alerts/channels/push", json=PUSH, headers=ORIGIN).json()
    assert again["id"] == ch["id"]  # same browser: no duplicate
    client.post("/api/alerts/test", headers=ORIGIN)
    assert drain() == 1 and sent[-1][0] == "push" and sent[-1][2]["url"] == "/alerts"
    assert client.get("/api/alerts/config").json()["push_key"] is None


def test_public_vapid_key_is_reported_without_loading_private_key(monkeypatch):
    settings = get_settings().model_copy(update={
        "vapid_private_key": "",
        "vapid_public_key": "public-key-only",
    })
    monkeypatch.setattr(senders, "get_settings", lambda: settings)
    from app.modules.alerts.routes import config as alerts_config
    assert alerts_config()["push_key"] == "public-key-only"


def test_api_alert_capabilities_need_no_delivery_credentials(monkeypatch):
    settings = get_settings().model_copy(update={
        "alerts_worker": False,
        "alerts_email_enabled": True,
        "alerts_telegram_enabled": True,
        "telegram_bot_username": "aegis_alerts_bot",
        "smtp_password": "",
        "telegram_bot_token": "",
    })
    monkeypatch.setattr(senders, "get_settings", lambda: settings)
    assert senders.email_configured()
    assert senders.telegram_configured()


def test_external_cap_survives_channel_deletion_and_exempts_only_recovery(client, sent):
    uid, token = make_user("fanout")
    as_user(client, token)
    with SessionLocal() as db:
        bind_identity(db, uid)
        db.add(AlertChannel(user_id=uid, type="telegram", label="first", target={"chat_id": 11}, verified=True))
        db.commit()
        for index in range(60):
            service.notify(db, uid, "test", "high", "Event", "Test", dedupe_key=str(index))
        assert service.notify(db, uid, "test", "high", "Event", "Test", dedupe_key="0") is None
        db.delete(db.scalar(select(AlertChannel).where(AlertChannel.user_id == uid)))
        db.commit()
        db.add(AlertChannel(user_id=uid, type="telegram", label="second", target={"chat_id": 12}, verified=True))
        db.commit()
        title, body, _ = template_for("account.recovered")
        normal = service.notify(db, uid, "test", "high", title, body)
        recovery = service.notify(db, uid, "account.recovered", "high", title, body)
        db.refresh(normal)
        db.refresh(recovery)
        assert normal.external_suppressed == 1 and not normal.external_charged
        assert recovery.external_suppressed == recovery.external_charged == 0
        delivery = db.scalars(select(AlertDelivery).where(AlertDelivery.notification_id == recovery.id)).one()
        assert delivery.status == "pending"
    drain()
    assert any(channel == "telegram" and chat == 12 and "Account recovered" in text
               for channel, chat, text in sent)
    assert any(n["external_suppressed"] == 1 for n in alerts(client))


def test_gone_subscription_is_turned_off(client, monkeypatch):
    uid, tok = make_user("alice")
    as_user(client, tok)
    ch = client.post("/api/alerts/channels/push", json=PUSH, headers=ORIGIN).json()

    def gone(*a, **k):
        raise senders.GoneError("subscription expired")

    monkeypatch.setattr(service, "notify_external", gone)
    client.post("/api/alerts/test", headers=ORIGIN)
    drain()
    [c] = client.get("/api/alerts/channels").json()
    assert c["id"] == ch["id"] and c["verified"] is False and c["last_error"] == "Delivery disabled"
    with SessionLocal() as db:
        delivery = db.scalars(select(AlertDelivery).where(AlertDelivery.channel_id == ch["id"])).one()
        assert delivery.error == "invalid_destination" and delivery.failed_at
        assert db.get(AlertChannel, ch["id"]).last_error == "invalid_destination"


def test_transient_failure_retries_with_backoff(client, monkeypatch):
    uid, tok = make_user("alice")
    as_user(client, tok)
    client.post("/api/alerts/channels/push", json=PUSH, headers=ORIGIN)

    def flaky(*a, **k):
        raise senders.SendError("push: http_503")

    monkeypatch.setattr(service, "notify_external", flaky)
    client.post("/api/alerts/test", headers=ORIGIN)
    assert drain() == 0
    with SessionLocal() as db:
        d = db.scalar(select(AlertDelivery).join(Notification).where(Notification.user_id == uid))
        assert d.status == "pending" and d.attempts == 1 and d.error == "provider_unavailable"
    assert drain() == 0  # not due yet


def test_email_issue_dispatcher_retries_startup_recovery(monkeypatch):
    class StopAfterTwoWaits:
        waits = 0

        def is_set(self):
            return self.waits >= 2

        def wait(self, _seconds):
            self.waits += 1

    class Session:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    attempts = []

    def reap(_db, force_inflight=False):
        attempts.append(force_inflight)
        if len(attempts) == 1:
            raise OSError("temporary database outage")

    monkeypatch.setattr(worker, "SessionLocal", Session)
    monkeypatch.setattr(worker, "_reap_email_code_requests", reap)
    monkeypatch.setattr(worker, "dispatch_email_issues", lambda *_args: pytest.fail("dispatched before recovery"))
    monkeypatch.setattr(worker.log, "warning", lambda *_args: None)

    worker._email_issue_loop(StopAfterTwoWaits())

    assert attempts == [True, True]


def test_telegram_link(client, sent, monkeypatch, quota_key):
    monkeypatch.setattr(get_settings(), "telegram_binding_key_file", str(quota_key))
    uid, tok = make_user("alice")
    as_user(client, tok)
    assert client.post("/api/alerts/channels/telegram", headers=ORIGIN).status_code == 503  # bot not configured
    monkeypatch.setattr(senders, "telegram_configured", lambda: True)
    monkeypatch.setattr(get_settings(), "telegram_bot_username", "AegisTestBot")
    link = client.post("/api/alerts/channels/telegram", headers=ORIGIN).json()["link"]
    token = link.split("?start=")[1]
    assert link.startswith("https://t.me/AegisTestBot?start=")
    with SessionLocal() as db:
        worker.handle_telegram_update(db, {"message": {"chat": {"id": 42, "type": "group"}, "text": f"/start {token}"}})
        assert client.get("/api/alerts/channels").json() == []  # group chats are ignored
        worker.handle_telegram_update(db, {"message": {"chat": {"id": 42, "type": "private", "first_name": "A"}, "text": f"/start {token}"}})
        worker.handle_telegram_update(db, {"message": {"chat": {"id": 99, "type": "private"}, "text": f"/start {token}"}})  # reused
    assert client.get("/api/alerts/channels").json() == []
    code = sent[0][2]
    assert re.fullmatch("[0-9]{8}", code)
    url = "/api/alerts/channels/telegram/confirm"
    _, other = make_user("other")
    as_user(client, other)
    assert client.post(url, json={"code": code}, headers=ORIGIN).status_code == 400
    as_user(client, tok)
    assert client.post(url, json={"code": code}, headers=ORIGIN).status_code == 200
    assert client.post(url, json={"code": code}, headers=ORIGIN).status_code == 400
    with SessionLocal() as db:
        event = db.scalars(select(AuditEvent).where(AuditEvent.user_id == uid,
                                                   AuditEvent.action == "alerts.telegram_added")).one()
        assert event.details is None and event.ip is None and event.user_agent is None
    [ch] = client.get("/api/alerts/channels").json()
    assert ch["type"] == "telegram" and ch["verified"] and ch["address"] is None
    assert "expired" in sent[-1][2]  # the second chat was refused
    client.post("/api/alerts/test", headers=ORIGIN)
    drain()
    assert sent[-1][:2] == ("telegram", 42)
    assert "This is a test from Aegis." in sent[-1][2]
    assert "If you can read this" not in sent[-1][2]  # in-app copy only


def test_telegram_attempts_expiry_and_prior_notice(client, sent, monkeypatch, quota_key):
    from datetime import timedelta
    from app.core.db import utcnow
    from app.modules.alerts.models import TelegramBinding

    uid, token = make_user("binding")
    as_user(client, token)
    monkeypatch.setattr(senders, "telegram_configured", lambda: True)
    monkeypatch.setattr(get_settings(), "telegram_binding_key_file", str(quota_key))
    url = "/api/alerts/channels/telegram"

    def challenge():
        link = client.post(url, headers=ORIGIN).json()["link"]
        with SessionLocal() as db:
            worker.handle_telegram_update(db, {"chat_id": 77, "text": "/start " + link.split("?start=")[1]})
        return sent[-1][2]

    def submit(value):
        return client.post(url + "/confirm", json={"code": value}, headers=ORIGIN).status_code

    code = challenge()
    wrong = "00000000" if code != "00000000" else "11111111"
    for _ in range(5):
        assert submit(wrong) == 400
    assert submit(code) == 400
    code = challenge()
    with SessionLocal() as db:
        db.get(TelegramBinding, uid).expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert submit(code) == 400
    with SessionLocal() as db:
        db.add(AlertChannel(user_id=uid, type="telegram", target={"chat_id": 88},
                            label="Telegram", verified=True))
        db.commit()
    assert submit(challenge()) == 200
    sent.clear()
    drain()
    notices = [item for item in sent if "A Telegram alert channel was added" in item[2]]
    assert len(notices) == 1 and notices[0][1] == 88 and "77" not in notices[0][2]


# ------------------------------------------------------------------ privacy + access
def test_external_messages_are_generic(em, sent):  # noqa: F811
    c, gid = em["c"], em["gid"]
    as_user(c, em["a"])
    c.post("/api/alerts/channels/push", json=PUSH, headers=ORIGIN)
    as_user(c, em["b"])
    c.post(f"/api/vault/emergency/{gid}/request", headers=ORIGIN)
    drain()
    payload = sent[-1][2]
    assert "Emergency access" in payload["title"]
    assert "bob" not in str(payload).lower()  # no names leave Aegis


def test_optional_alert_secret_files_strip_whitespace(tmp_path):
    secret = tmp_path / "smtp_password"
    secret.write_text(" \t\r\n", encoding="utf-8")
    settings = Settings(alerts_worker=True, smtp_password_file=str(secret))
    assert settings.smtp_password == ""


def test_api_rejects_private_alert_secret_file(tmp_path):
    secret = tmp_path / "smtp_password"
    secret.write_text("private-value\n", encoding="utf-8")
    with pytest.raises(ValueError, match="smtp_password_file"):
        Settings(alerts_worker=False, smtp_password_file=str(secret))


@pytest.mark.parametrize("field", ["smtp_password", "telegram_bot_token", "vapid_private_key"])
def test_api_rejects_inline_private_alert_credentials(field):
    value = "sensitive-test-value"
    with pytest.raises(ValueError) as exc:
        Settings(alerts_worker=False, **{field: value})
    assert field in str(exc.value)
    assert value not in str(exc.value)


@pytest.mark.parametrize("field", ["smtp_password", "telegram_bot_token", "vapid_private_key"])
def test_production_worker_rejects_inline_private_alert_credentials(field):
    value = "sensitive-test-value"
    with pytest.raises(ValueError) as exc:
        Settings(env="production", alerts_worker=True, **{field: value})
    assert field in str(exc.value)
    assert value not in str(exc.value)


def test_production_worker_loads_explicit_secret_file_with_secrets_dir(tmp_path):
    secret = tmp_path / "smtp_password"
    secret.write_text("file-backed-value\n", encoding="utf-8")
    settings = Settings(
        _secrets_dir=str(tmp_path), env="production", alerts_worker=True,
        smtp_password_file=str(secret),
    )
    assert settings.smtp_password == "file-backed-value"


def test_production_without_vapid_key_disables_push_without_creating_key(monkeypatch, tmp_path):
    settings = get_settings().model_copy(update={
        "env": "production",
        "vapid_private_key": "",
        "storage_dir": str(tmp_path),
    })
    monkeypatch.setattr(notifier, "get_settings", lambda: settings)
    notifier._vapid.cache_clear()
    try:
        assert notifier._vapid() is None
        assert not (tmp_path / "vapid_private.pem").exists()
    finally:
        notifier._vapid.cache_clear()


def test_channels_and_alerts_are_private(client):
    _, a = make_user("alice")
    as_user(client, a)
    ch = client.post("/api/alerts/channels/push", json=PUSH, headers=ORIGIN).json()
    client.post("/api/alerts/test", headers=ORIGIN)
    _, b = make_user("bob")
    as_user(client, b)
    assert client.get("/api/alerts").json() == [] and client.get("/api/alerts/channels").json() == []
    assert client.delete(f"/api/alerts/channels/{ch['id']}", headers=ORIGIN).status_code == 404
    assert client.put(f"/api/alerts/channels/{ch['id']}", json={"min_severity": "low"}, headers=ORIGIN).status_code == 404
    assert client.post("/api/alerts/read", json={}, headers=ORIGIN).json()["marked"] == 0
    as_user(client, a)
    assert client.get("/api/alerts/unread").json()["count"] == 1
    assert client.put(f"/api/alerts/channels/{ch['id']}", json={"min_severity": "loud"}, headers=ORIGIN).status_code == 422


def test_requires_login(client):
    assert client.get("/api/alerts").status_code == 401
    assert client.post("/api/alerts/channels/push", json=PUSH, headers=ORIGIN).status_code == 401


# ------------------------------------------------------------------ site + health hooks
def test_site_regression_alerts(client, monkeypatch):
    from tests.test_sitescan import fake_result
    _, tok = make_user("alice")
    as_user(client, tok)
    results = iter([
        dict(fails=()),                                        # all pass: A
        dict(fails=(), warns=("spf", "dmarc")),                # warnings only: grade drops, no new failure
        dict(fails=(), warns=("spf", "dmarc"), exposed=("/.env",)),  # new exposed file
    ])
    def fake(path, body, t):
        if path == "/site-verify":
            return {"method": "dns"}  # verified owner: deep scans, so exposure findings are allowed
        assert body["deep"] is True
        return fake_result(body["host"], True, **next(results))

    monkeypatch.setattr(site_routes, "_scanner", fake)
    sid = client.post("/api/sites", json={"host": "example.org"}, headers=ORIGIN).json()["id"]
    assert client.post(f"/api/sites/{sid}/verify", headers=ORIGIN).json()["verified"]
    with SessionLocal() as db:
        from app.modules.sitescan.models import Site
        for _ in range(3):
            site_routes.perform_scan(db, db.get(Site, sid))
    kinds = [a["kind"] for a in alerts(client)]
    assert kinds == ["site.exposed", "site.grade_drop"]


def test_new_breach_alert(client):
    _, tok = make_user("alice")
    as_user(client, tok)
    body = {"score": 80, "total": 10, "weak": 0, "reused": 0, "breached": 0, "expiring": 0, "breach_checked": True}
    client.put("/api/vault/health", json=body, headers=ORIGIN)
    client.put("/api/vault/health", json={**body, "breached": 1}, headers=ORIGIN)
    client.put("/api/vault/health", json={**body, "breached": 1}, headers=ORIGIN)  # unchanged: no repeat
    assert [a["kind"] for a in alerts(client)] == ["vault.breached"]


SECRET_FIELDS = ("smtp_password", "telegram_bot_token", "vapid_private_key")
SENTINEL = "inline-secret-value-must-not-be-echoed"


@pytest.mark.parametrize("field", SECRET_FIELDS)
def test_api_rejects_inline_private_alert_secret(field):
    with pytest.raises(ValueError) as e:
        Settings(alerts_worker=False, **{field: SENTINEL})
    assert field in str(e.value) and SENTINEL not in str(e.value)


@pytest.mark.parametrize("field", SECRET_FIELDS)
def test_production_worker_rejects_inline_private_alert_secret(field):
    with pytest.raises(ValueError) as e:
        Settings(env="production", alerts_worker=True, **{field: SENTINEL})
    assert field in str(e.value) and SENTINEL not in str(e.value)


@pytest.mark.parametrize("field", SECRET_FIELDS)
def test_production_worker_accepts_file_backed_secret(field, tmp_path):
    secret = tmp_path / field
    secret.write_text("from-file\n", encoding="utf-8")
    s = Settings(env="production", alerts_worker=True, **{f"{field}_file": str(secret)})
    assert getattr(s, field) == "from-file"
