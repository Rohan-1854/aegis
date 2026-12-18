"""Real, unprivileged database principals. The API test fixture separately seeds data."""
import os
import secrets
from concurrent.futures import ThreadPoolExecutor

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import Session
from starlette.requests import Request

from app.core.config import get_settings
from app.core.db import AuditEvent, Credential, SessionLocal, WebSession, engine
from app.core.security import _load_session
from app.core.tenant import bind_identity, lookup
from app.modules.audit.service import record
from app.modules.sitescan.models import Site, SiteScan
from app.modules.vault.models import UserKeys, VaultHealth
from tests.test_vault_api import make_user

pytestmark = pytest.mark.skipif(not os.getenv("AEGIS_TEST_DATABASE_URL"), reason="requires disposable Postgres")


@pytest.fixture
def runtime():
    # Use a unique login with no administrator memberships. SET
    # ROLE from a superuser connection would not test escalation restrictions.
    from psycopg import sql
    name = "api_test_" + secrets.token_hex(8)
    password = secrets.token_urlsafe(32)
    with engine.begin() as admin:
        admin.connection.driver_connection.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} IN ROLE aegis_api").format(
                sql.Identifier(name), sql.Literal(password)))
    db = sa.create_engine(engine.url.set(username=name, password=password), pool_size=1, max_overflow=0)
    try:
        yield db
    finally:
        db.dispose()
        with engine.begin() as admin:
            admin.connection.driver_connection.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))


def test_grants_and_no_escalation(runtime):
    with runtime.connect() as conn:
        assert conn.exec_driver_sql("SELECT NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole "
                                    "FROM pg_roles WHERE rolname = current_user").scalar_one()
        assert not conn.exec_driver_sql("SELECT has_schema_privilege(current_user,'public','CREATE')").scalar()
        assert not conn.exec_driver_sql("SELECT count(*) FROM pg_views WHERE schemaname='public'").scalar()
        assert conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar()
        assert conn.exec_driver_sql("SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace "
                                    "AND relrowsecurity AND relforcerowsecurity").scalar() >= 8
        assert conn.exec_driver_sql("SELECT count(*) FROM pg_proc WHERE pronamespace='public'::regnamespace "
                                    "AND prosecdef AND (proowner <> 'aegis_gate'::regrole OR "
                                    "NOT coalesce('search_path=pg_catalog, pg_temp' = ANY(proconfig), false) "
                                    "OR has_function_privilege('aegis_worker', oid, 'EXECUTE') "
                                    "AND proname IN ('aegis_session','aegis_credential','aegis_peer_key'))").scalar() == 0
        for statement in (
            "SET ROLE aegis_owner", "SET ROLE aegis_gate", "SET ROLE aegis_worker",
            "UPDATE alembic_version SET version_num='x' WHERE false",
            "UPDATE audit_events SET outcome='x' WHERE false", "DELETE FROM audit_events WHERE false",
            "INSERT INTO audit_events DEFAULT VALUES", "SELECT nextval('audit_events_id_seq')",
        ):
            with pytest.raises(sa.exc.ProgrammingError) as denied:
                conn.exec_driver_sql(statement)
            assert denied.value.orig.sqlstate == "42501"
            conn.rollback()


def test_pool_reuse_read_write_and_cross_tenant_checks(runtime):
    a, _ = make_user("tenantA")
    b, _ = make_user("tenantB")
    with SessionLocal() as seed:
        sites = [Site(user_id=uid, host="example.org", verify_token=secrets.token_hex(16)) for uid in (a, b)]
        seed.add_all(sites)
        seed.flush()
        for site in sites:
            seed.add(SiteScan(site_id=site.id, score=0, grade="F", result={}))
            seed.add(VaultHealth(user_id=site.user_id))
            seed.add(UserKeys(user_id=site.user_id, public_key=secrets.token_bytes(32), enc_private_key={}))
        seed.commit()
    with Session(runtime) as db:
        pid = db.scalar(sa.select(sa.func.pg_backend_pid()))
        assert not db.scalars(sa.select(Site)).all()
        bind_identity(db, a)
        assert db.scalars(sa.select(Site.user_id)).all() == [a]
        assert db.scalars(sa.select(SiteScan.site_id)).all() == [sites[0].id]
        assert db.scalars(sa.select(UserKeys.user_id)).all() == [a]
        assert db.scalar(sa.select(sa.func.aegis_peer_key(b))) is None
        assert db.execute(sa.update(VaultHealth).where(VaultHealth.user_id == b).values(total=3)).rowcount == 0
        db.commit()
        assert db.scalars(sa.select(WebSession.user_id)).all() == [a]
        with pytest.raises(RuntimeError):
            bind_identity(db, b)
        for obj in (Site(user_id=b, host="denied.test", verify_token="test"),
                    SiteScan(site_id=sites[1].id, score=0, grade="F", result={})):
            db.add(obj)
            with pytest.raises(sa.exc.ProgrammingError) as denied:
                db.flush()
            assert denied.value.orig.sqlstate == "42501"
            db.rollback()
        assert db.scalars(sa.select(Site.user_id)).all() == [a]
    with Session(runtime) as other:
        assert other.scalar(sa.select(sa.func.pg_backend_pid())) == pid
        assert not other.scalars(sa.select(Site)).all()
        assert not other.scalars(sa.select(WebSession)).all()
        bind_identity(other, b)
        assert other.scalars(sa.select(Site.user_id)).all() == [b]


def test_pre_auth_and_session_binding(runtime):
    uid, cookie = make_user("principal")
    raw = secrets.token_bytes(16)
    with SessionLocal() as admin:
        admin.add(Credential(user_id=uid, credential_id=raw, public_key=b"test"))
        admin.commit()
    with Session(runtime, expire_on_commit=False) as db:
        assert db.scalar(sa.select(Credential.id)) is None
        cred = lookup(db, Credential, sa.func.aegis_credential(raw), "id", "user_id", "public_key", "sign_count")
        assert cred.user_id == uid and cred.public_key == b"test"
        assert db.scalar(sa.select(sa.func.aegis_identity())) is None
        header = f"{get_settings().cookie_name}={cookie}".encode()
        req = Request({"type": "http", "headers": [(b"cookie", header)]})
        assert _load_session(db, req).user_id == uid
        assert db.scalar(sa.select(sa.func.aegis_identity())) == uid


def test_audit_events_are_private_and_link_across_accounts(runtime):
    a, _ = make_user("auditA")
    b, _ = make_user("auditB")
    with Session(runtime, expire_on_commit=False) as db:
        bind_identity(db, a)
        first = record(db, "test.a", "success", user_id=a)
    with Session(runtime, expire_on_commit=False) as db:
        bind_identity(db, b)
        second = record(db, "test.b", "success", user_id=b)
        assert second.prev_hash == first.row_hash
        assert db.scalars(sa.select(AuditEvent.user_id)).all() == [b]
        with pytest.raises(sa.exc.DBAPIError, match="Invalid audit chain"):
            db.execute(sa.select(sa.func.aegis_audit_append(
                b, "test", "success", None, None, None, sa.func.now(), first.prev_hash, first.row_hash)))


def test_independent_writers_cannot_read_same_uncommitted_tip(runtime):
    def contender():
        with engine.begin() as conn:
            return conn.scalar(sa.select(sa.func.pg_try_advisory_xact_lock(1095063369, 2)))

    with runtime.begin() as holder, ThreadPoolExecutor(max_workers=1) as pool:
        holder.scalar(sa.select(sa.func.aegis_audit_tip()))
        assert not pool.submit(contender).result(timeout=5)
    assert contender()
