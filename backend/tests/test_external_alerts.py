"""External delivery must never serialize fields from the in-app report."""
import ast
from pathlib import Path

import pytest

from app.modules.alerts import service
from app.modules.alerts.models import AlertChannel, Notification


@pytest.mark.parametrize("kind", [*service.EXTERNAL, "private.unknown"])
def test_external_copy_is_fixed(kind, monkeypatch):
    calls = []

    monkeypatch.setattr(service, "notify_external", calls.append)
    n = Notification(kind=kind, title="private title", body="private body", link="/private", severity="high")
    for channel, target in (("email", {"email": "a@example.org"}), ("telegram", {"chat_id": 1}), ("push", {})):
        service.send(AlertChannel(type=channel, target=target), n)

    assert len(calls) == 3
    assert "private" not in repr(calls)
    template = kind if kind in service.EXTERNAL else "security"
    assert [payload["channel"] for payload in calls] == ["email", "telegram", "push"]
    assert all(payload["template"] == template for payload in calls)
    assert calls[0]["email"] == "a@example.org"
    assert calls[1]["chat_id"] == 1
    assert calls[2]["urgent"] is True
    assert all(set(payload) <= {"channel", "template", "email", "chat_id", "endpoint", "p256dh", "auth", "urgent"}
               for payload in calls)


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
