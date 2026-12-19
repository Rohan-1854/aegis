"""External delivery must never serialize fields from the in-app report."""
import ast
from pathlib import Path

import pytest

from app.modules.alerts import senders, service
from app.modules.alerts.models import AlertChannel, Notification


@pytest.mark.parametrize("kind", [*service.EXTERNAL, "private.unknown"])
def test_external_copy_is_fixed(kind, monkeypatch):
    calls = []

    def capture(*args, **kwargs):
        calls.append((args, kwargs))

    for name in ("send_email", "send_telegram", "send_push"):
        monkeypatch.setattr(senders, name, capture)
    n = Notification(kind=kind, title="private title", body="private body", link="/private", severity="high")
    for channel, target in (("email", {"email": "a@example.org"}), ("telegram", {"chat_id": 1}), ("push", {})):
        service.send(AlertChannel(type=channel, target=target), n)

    assert len(calls) == 3
    assert "private" not in repr(calls)
    payload = calls[2][0][1]
    assert payload["url"] in {"/sites", "/alerts", "/dashboard", "/vault"}
    assert payload["tag"] == (kind if kind in service.EXTERNAL else "security")
    assert calls[0][0][1] == "Aegis: " + payload["title"]
    assert calls[0][0][2] == calls[1][0][1]
    assert payload["body"] in calls[1][0][1]
    assert senders.full_link(payload["url"]) in calls[1][0][1]
    assert calls[2][1]["urgent"] is True


def test_every_notification_has_external_copy():
    assert service.RULES.keys() <= service.EXTERNAL.keys()
    for path in Path(service.__file__).parents[1].rglob("*.py"):
        tree = ast.parse(path.read_bytes())
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call):
                continue
            fn = call.func
            if getattr(fn, "attr", None) != "notify" and getattr(fn, "id", None) != "notify":
                continue
            kind = call.args[2] if len(call.args) > 2 else next(k.value for k in call.keywords if k.arg == "kind")
            if path == Path(service.__file__) and ast.unparse(kind) == "event.action":
                continue  # dispatched through RULES above
            assert isinstance(kind, ast.Constant) and kind.value in service.EXTERNAL, (path, call.lineno)
