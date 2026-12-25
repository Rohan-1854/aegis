"""Guard: when CI asks for Postgres, the suite must really be talking to Postgres."""
import os

import pytest

from app.core.db import engine


@pytest.mark.skipif(not os.getenv("AEGIS_TEST_DATABASE_URL"), reason="SQLite run")
def test_suite_runs_on_requested_database():
    assert engine.dialect.name == "postgresql"
    with engine.connect() as c:
        assert c.exec_driver_sql("select version()").scalar().startswith("PostgreSQL 17")

def test_times_say_which_zone_they_are_in(client):
    """Without a zone the browser reads UTC as local time, so an alert looked hours old."""
    import secrets
    from datetime import datetime, timedelta

    from app.core.db import Credential, SessionLocal, utcnow
    from app.modules.alerts.service import notify
    from tests.test_vault_api import as_user, make_user

    uid, token = make_user("clock")
    with SessionLocal() as db:
        db.add(Credential(user_id=uid, credential_id=secrets.token_bytes(16), public_key=b"k"))
        db.commit()
        notify(db, uid, "test", "low", "t", "b")
    as_user(client, token)
    alert = client.get("/api/alerts").json()
    alert = (alert if isinstance(alert, list) else alert["items"])[0]["at"]
    for text in (alert, client.get("/api/auth/me").json()["passkeys"][0]["created_at"]):
        at = datetime.fromisoformat(text)
        assert at.tzinfo is not None and abs(at - utcnow()) < timedelta(minutes=1)
