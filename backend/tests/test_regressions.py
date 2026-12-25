"""Bugs found by the December 2026 audit that don't belong to another file."""
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.text import clean_name
from app.modules.alerts.webpush import valid_endpoint
from app.modules.audit.routes import FRIENDLY
from notifier import main as notifier

APP = Path(__file__).parents[1] / "app"


@pytest.mark.parametrize("url", ["https://fcm.googleapis.com:99999/x", "https://fcm.googleapis.com:abc/x", "https://[/x", "https://[::1", "",
                                 "https://fcm.googleapis.com/\u00e9", "https://fcm.googleapis.com/a b", "https://fcm.googleapis.com/\n"])
def test_broken_push_addresses_are_refused(url):
    assert not valid_endpoint(url)


def test_every_recorded_action_has_plain_words():
    actions = set()
    for path in APP.rglob("*.py"):
        actions |= set(re.findall(r"""record\(\s*db,\s*["']([a-z_.]+)["']""", path.read_text(encoding="utf-8")))
    assert len(actions) > 20
    assert actions <= set(FRIENDLY)


@pytest.mark.parametrize("raw,clean", [("  A   B ", "A B"), ("क्\u200dष", "क्\u200dष"), ("Zoë", "Zoë")])
def test_names_keep_real_letters(raw, clean):
    assert clean_name(raw) == clean


@pytest.mark.parametrize("raw", ["a\u202eb", "a\x00b", "a\x1bb", "a\u2066b"])
def test_names_cannot_disguise_themselves(raw):
    with pytest.raises(ValueError):
        clean_name(raw)


@pytest.mark.parametrize("path", ["/v1/deliver", "/v1/telegram/updates"])
def test_notifier_refuses_odd_passwords(path):
    c = TestClient(notifier.app, raise_server_exceptions=False)
    for token in ("", "x", "é".encode("latin-1"), b"\xff"):
        assert c.post(path, json={}, headers={"X-Notifier-Token": token}).status_code == 401
