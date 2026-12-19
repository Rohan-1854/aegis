import os
import tempfile

import pytest

_tmp = tempfile.mkdtemp()
os.environ["AEGIS_ENV"] = "development"
os.environ["AEGIS_REDIS_HOST"] = ""  # never use deployed state for API tests
# CI also runs the suite against a real Postgres (job backend-tests-postgres) via AEGIS_TEST_DATABASE_URL.
os.environ["AEGIS_DATABASE_URL"] = os.getenv("AEGIS_TEST_DATABASE_URL") or f"sqlite:///{_tmp}/test.db"
os.environ["AEGIS_ALLOWED_ORIGINS"] = '["http://localhost:3000"]'
os.environ["AEGIS_SCANNER_URL"] = ""  # API tests never touch the network
os.environ["AEGIS_STORAGE_DIR"] = f"{_tmp}/storage"
os.environ["AEGIS_OUTBOX_DIR"] = f"{_tmp}/outbox"
os.environ["AEGIS_ALERTS_WORKER"] = "false"  # tests drive the worker directly

from fastapi.testclient import TestClient  # noqa: E402

from app.core.security import limiter  # noqa: E402
from app.main import app  # noqa: E402

ORIGIN = {"Origin": "http://localhost:3000"}


@pytest.fixture(autouse=True)
def fresh_scan_budget(monkeypatch):
    """Each test gets its own scanner connection budget, so no test sees another's spent counts."""
    from scanner import netguard

    monkeypatch.setattr(netguard, "BUDGET", netguard.ConnectionBudget())


@pytest.fixture
def last_email_slot():
    from datetime import timedelta
    from sqlalchemy import func, select
    from app.core.db import SessionLocal, utcnow
    from app.modules.alerts.models import AlertCodeRequest, EmailBudgetPolicy

    with SessionLocal() as db:
        existing = db.get(EmailBudgetPolicy, 1)
        previous = existing.hourly_limit if existing else None
        used = db.scalar(select(func.count()).select_from(AlertCodeRequest).where(
            AlertCodeRequest.created_at > utcnow() - timedelta(hours=1)))
        db.merge(EmailBudgetPolicy(id=1, hourly_limit=used + 1))
        db.commit()
    try:
        yield
    finally:
        with SessionLocal() as db:
            if previous is None:
                db.delete(db.get(EmailBudgetPolicy, 1))
            else:
                db.get(EmailBudgetPolicy, 1).hourly_limit = previous
            db.commit()


@pytest.fixture
def worker_login():
    from app.core.db import engine
    if engine.dialect.name == "postgresql":
        from tests.test_runtime_roles import _login
        yield from _login("aegis_worker")
    else:
        yield engine


@pytest.fixture
def client():
    limiter.reset()
    with TestClient(app) as c:
        yield c
