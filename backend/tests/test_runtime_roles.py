"""Real, unprivileged database principals. The API test fixture separately seeds data."""
import os
import secrets
from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import Session
from starlette.requests import Request

from app.core.config import get_settings
from app.core.db import AuditEvent, Credential, SessionLocal, WebSession, engine, new_id, utcnow
from app.core.security import _load_session
from app.core.tenant import bind_identity, lookup
from app.modules.audit.service import record
from app.modules.sitescan.models import Site, SiteScan
from app.modules.codeguard.models import CodeGuardRepo, CodeGuardReport
from app.modules.vault.models import (EmergencyGrant, UserKeys, Vault, VaultFile, VaultHealth,
                                     VaultItem, VaultMember)
from tests.test_vault_api import make_user

pytestmark = pytest.mark.skipif(not os.getenv("AEGIS_TEST_DATABASE_URL"), reason="requires disposable Postgres")


@pytest.fixture
def runtime():
    yield from _login("aegis_api")


def test_email_global_last_slot(runtime, last_email_slot):
    from threading import Barrier
    from app.modules.alerts.models import AlertChannel, AlertCodeRequest

    contenders = []
    for _ in range(2):
        uid, _ = make_user("quota")
        with SessionLocal() as db:
            address = f"{uid}@example.org"
            channel = AlertChannel(user_id=uid, type="email", label=address, target={"email": address})
            db.add(channel)
            db.flush()
            contenders.append((uid, channel.id))
            db.commit()
    with runtime.connect() as conn:
        assert not conn.scalar(sa.text(
            "SELECT has_table_privilege(current_user,'email_budget_policy','UPDATE')"))
    barrier = Barrier(2)

    def reserve(item):
        connection, (uid, cid) = item
        with Session(connection) as db:
            bind_identity(db, uid)
            db.connection()
            barrier.wait(timeout=10)
            issued = db.scalar(sa.select(sa.func.aegis_request_email_code(cid, secrets.token_hex(32), None)))
            db.commit()
            return issued

    # The runtime fixture has a one-connection pool. Use a separate pool for the second writer.
    second = sa.create_engine(runtime.url)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(reserve, zip((runtime, second), contenders)))
    finally:
        second.dispose()
    assert sum(bool(result) for result in results) == 1
    with SessionLocal() as db:
        db.execute(sa.update(AlertCodeRequest).where(
            AlertCodeRequest.id.in_([r for r in results if r])).values(status="failed"))
        db.commit()


def _login(role):
    # Use a unique login with no administrator memberships. SET
    # ROLE from a superuser connection would not test escalation restrictions.
    from psycopg import sql
    name = "api_test_" + secrets.token_hex(8)
    password = secrets.token_urlsafe(32)
    with engine.begin() as admin:
        admin.connection.driver_connection.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} IN ROLE {}").format(
                sql.Identifier(name), sql.Literal(password), sql.Identifier(role)))
    db = sa.create_engine(engine.url.set(username=name, password=password), pool_size=1, max_overflow=0)
    try:
        with db.connect() as conn:
            assert conn.exec_driver_sql("""
                SELECT NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb
                    AND NOT pg_has_role(current_user,'aegis_owner','MEMBER')
                    AND NOT pg_has_role(current_user,'aegis_gate','MEMBER')
                    AND NOT pg_has_role(current_user,'aegis_recovery_owner','MEMBER')
                FROM pg_roles WHERE rolname = current_user
            """).scalar_one()
        yield db
    finally:
        db.dispose()
        with engine.begin() as admin:
            admin.connection.driver_connection.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))


def test_telegram_stage_and_activation_are_separate(runtime, worker_login):
    uid, _ = make_user("telegram")
    link, digest = secrets.token_hex(32), secrets.token_hex(32)
    with Session(runtime) as api:
        bind_identity(api, uid)
        api.scalar(sa.select(sa.func.aegis_begin_telegram(link)))
        api.commit()
    with Session(worker_login) as worker:
        assert worker.scalar(sa.select(sa.func.aegis_stage_telegram(link, 42, digest)))
        assert not worker.scalar(sa.select(sa.func.aegis_stage_telegram(link, 43, digest)))
        worker.commit()
        assert not worker.scalar(sa.text(
            "SELECT has_function_privilege(current_user,'aegis_confirm_telegram(text)','EXECUTE')"))
        assert not worker.scalar(sa.text(
            "SELECT has_table_privilege(current_user,'telegram_bindings','SELECT')"))
    with Session(runtime) as api:
        bind_identity(api, uid)
        assert not api.scalar(sa.text(
            "SELECT has_function_privilege(current_user,'aegis_stage_telegram(text,bigint,text)','EXECUTE')"))
        assert not api.scalar(sa.text("SELECT count(*) FROM alert_channels WHERE type='telegram'"))
        assert api.scalar(sa.select(sa.func.aegis_confirm_telegram(digest)))
        api.rollback()
        assert api.scalar(sa.select(sa.func.aegis_confirm_telegram(digest)))
        api.commit()
        assert not api.scalar(sa.select(sa.func.aegis_confirm_telegram(digest)))
        assert api.scalar(sa.text("SELECT count(*) FROM alert_channels WHERE type='telegram' AND verified")) == 1


def test_concurrent_fanout_and_operator_isolation(runtime):
    from threading import Barrier
    from app.modules.alerts.models import AlertChannel, Notification
    from app.modules.alerts.service import notify

    uid, _ = make_user("fanout")
    with SessionLocal() as db:
        seed = notify(db, uid, "test", "high", "seed", "seed")
        seed.external_charged = 59
        seed.charged_at = utcnow()
        db.add(AlertChannel(user_id=uid, type="telegram", label="test", target={"chat_id": 25}, verified=True))
        db.commit()
    barrier = Barrier(2)

    def fanout(connection):
        with Session(connection) as db:
            bind_identity(db, uid)
            db.connection()
            barrier.wait(timeout=10)
            notify(db, uid, "test", "high", "race", "test")

    second = sa.create_engine(runtime.url)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(fanout, (runtime, second)))
    finally:
        second.dispose()
    with Session(runtime) as db:
        bind_identity(db, uid)
        rows = db.scalars(sa.select(Notification).where(Notification.title == "race")).all()
        assert sorted((n.external_charged, n.external_suppressed) for n in rows) == [(0, 1), (1, 0)]
        assert not db.scalar(sa.text(
            "SELECT has_function_privilege(current_user,'aegis_deadletters()','EXECUTE')"))
        with pytest.raises(sa.exc.DBAPIError):
            notify(db, uid, "account.recovered", "high", "forged", "test")


def test_deadletters_expose_only_category_counts(worker_login):
    from app.modules.alerts.models import AlertChannel, AlertDelivery
    from app.modules.alerts.service import notify

    uid, _ = make_user("operator")
    with SessionLocal() as db:
        db.add(AlertChannel(user_id=uid, type="telegram", label="hidden", target={"chat_id": 17}, verified=True))
        db.commit()
        notice = notify(db, uid, "test", "high", "private title", "private body")
        row = db.scalars(sa.select(AlertDelivery).where(AlertDelivery.notification_id == notice.id)).one()
        row.status, row.error, row.failed_at = "failed", "timeout", utcnow()
        db.commit()
        db.execute(sa.text("SET LOCAL ROLE aegis_owner"))
        result = db.execute(sa.text("SELECT * FROM public.aegis_deadletters()"))
        assert list(result.keys()) == ["day", "channel", "category", "total"]
        assert any(channel == "telegram" and category == "timeout" and total >= 1
                   for _, channel, category, total in result)
    with Session(worker_login) as worker:
        assert not worker.scalar(sa.text(
            "SELECT has_function_privilege(current_user,'aegis_deadletters()','EXECUTE')"))


def test_recovery_gate_and_session_retirement(runtime, worker_login):
    from app.core.security import _hash_token

    uid, token = make_user("lost")
    digest, ceremony, replacement = (secrets.token_hex(32) for _ in range(3))
    with SessionLocal() as admin:
        assert not admin.scalar(sa.text(
            "SELECT rolcanlogin OR rolsuper OR rolbypassrls FROM pg_roles WHERE rolname='aegis_recovery_owner'"))
        assert not admin.scalar(sa.text(
            "SELECT has_table_privilege('aegis_gate','credentials','DELETE') OR "
            "has_table_privilege('aegis_gate','account_recovery','SELECT') OR "
            "has_column_privilege('aegis_gate','sessions','revoked','UPDATE') OR "
            "has_table_privilege('aegis_recovery_owner','telegram_bindings','SELECT')"))
        sid = admin.scalar(sa.select(WebSession.id).where(WebSession.token_hash == _hash_token(token)))
        admin.add(Credential(user_id=uid, credential_id=secrets.token_bytes(32), public_key=b"old"))
        admin.commit()
    with Session(runtime) as api:
        bind_identity(api, uid)
        assert not api.scalar(sa.text("SELECT has_table_privilege(current_user,'account_recovery','SELECT')"))
        api.scalar(sa.select(sa.func.aegis_issue_recovery(digest, sid)))
        api.commit()
    with Session(runtime) as public:
        assert public.scalar(sa.select(sa.func.aegis_reserve_recovery(digest, ceremony))) == uid
        public.commit()
        assert public.scalar(sa.select(sa.func.aegis_consume_recovery(
            digest, ceremony, replacement, secrets.token_bytes(32)))) == uid
        public.rollback()
        assert public.scalar(sa.select(sa.func.aegis_consume_recovery(
            digest, ceremony, replacement, secrets.token_bytes(32)))) == uid
        public.commit()
    with SessionLocal() as admin:
        assert admin.get(WebSession, sid).revoked
        assert not admin.scalar(sa.select(Credential.id).where(Credential.user_id == uid))
    with Session(worker_login) as worker:
        assert not worker.scalar(sa.text(
            "SELECT has_function_privilege(current_user,'aegis_reserve_recovery(text,text)','EXECUTE')"))


def test_passkey_removal_gate(runtime, worker_login):
    from app.core.db import Challenge
    from app.core.security import _hash_token

    def account(name):
        uid, token = make_user(name)
        with SessionLocal() as admin:
            sid = admin.scalar(sa.select(WebSession.id).where(WebSession.token_hash == _hash_token(token)))
            admin.add(WebSession(token_hash=secrets.token_hex(32), user_id=uid,
                                 expires_at=utcnow() + timedelta(hours=1)))
            keys = [Credential(user_id=uid, credential_id=secrets.token_bytes(32), public_key=b"k") for _ in range(2)]
            admin.add_all(keys)
            admin.commit()
            return uid, sid, [k.id for k in keys]

    uid, sid, (lost, kept) = account("retire")
    other, other_sid, (theirs, _) = account("bystander")

    def retire(target, keep, session_id, as_uid=uid):
        with Session(runtime) as api:
            bind_identity(api, as_uid)
            done = api.scalar(sa.select(sa.func.aegis_retire_passkey(target, keep, session_id)))
            api.commit()
            return done

    # The API still cannot delete a passkey by itself, only through the checked function.
    with Session(runtime) as api:
        bind_identity(api, uid)
        with pytest.raises(sa.exc.ProgrammingError):
            api.execute(sa.delete(Credential).where(Credential.id == lost))
    assert not retire(lost, lost, sid)            # not with itself
    assert not retire(lost, theirs, sid)          # not with someone else's
    assert not retire(theirs, kept, sid)          # not someone else's
    assert not retire(lost, kept, other_sid)      # not from someone else's session
    with Session(runtime) as nobody:
        assert not nobody.scalar(sa.select(sa.func.aegis_retire_passkey(lost, kept, sid)))
    assert retire(lost, kept, sid)
    assert not retire(kept, lost, sid)            # the last one stays
    with SessionLocal() as admin:
        assert admin.scalars(sa.select(Credential.id).where(Credential.user_id == uid)).all() == [kept]
        assert admin.scalars(sa.select(WebSession.id).where(
            WebSession.user_id == uid, WebSession.revoked.is_(False))).all() == [sid]
        assert len(admin.scalars(sa.select(WebSession.id).where(
            WebSession.user_id == other, WebSession.revoked.is_(False))).all()) == 2
        admin.execute(sa.update(WebSession).where(WebSession.id == sid).values(revoked=True))
        extra = Credential(user_id=uid, credential_id=secrets.token_bytes(32), public_key=b"k")
        admin.add(extra)
        admin.commit()
        extra_id = extra.id
    assert not retire(extra_id, kept, sid)        # an ended session can do nothing

    # Challenges are stored for the current account only.
    with Session(runtime) as api:
        bind_identity(api, uid)
        api.add(Challenge(challenge=b"c", purpose="passkey_add", user_id=other, expires_at=utcnow()))
        with pytest.raises(sa.exc.ProgrammingError):
            api.flush()
    with Session(worker_login) as worker:
        assert not worker.scalar(sa.text(
            "SELECT has_function_privilege(current_user,'aegis_retire_passkey(text,text,text)','EXECUTE')"))


def test_two_passkeys_cannot_remove_each_other(runtime):
    from threading import Barrier

    from app.core.security import _hash_token

    uid, token = make_user("mutual")
    with SessionLocal() as admin:
        sid = admin.scalar(sa.select(WebSession.id).where(WebSession.token_hash == _hash_token(token)))
        keys = [Credential(user_id=uid, credential_id=secrets.token_bytes(32), public_key=b"k") for _ in range(2)]
        admin.add_all(keys)
        admin.commit()
        a, b = (k.id for k in keys)
    barrier = Barrier(2)

    def attempt(item):
        engine_, target, keep = item
        with Session(engine_) as api:
            bind_identity(api, uid)
            api.connection()
            barrier.wait(timeout=10)
            done = api.scalar(sa.select(sa.func.aegis_retire_passkey(target, keep, sid)))
            api.commit()
            return done

    second = sa.create_engine(runtime.url)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, [(runtime, a, b), (second, b, a)]))
    finally:
        second.dispose()
    assert sorted(results) == [False, True]
    with SessionLocal() as admin:
        assert len(admin.scalars(sa.select(Credential.id).where(Credential.user_id == uid)).all()) == 1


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
                                    "AND prosecdef AND (proowner <> CASE WHEN proname IN "
                                    "('aegis_issue_recovery','aegis_reserve_recovery','aegis_consume_recovery',"
                                    "'aegis_retire_passkey') "
                                    "THEN 'aegis_recovery_owner'::regrole ELSE 'aegis_gate'::regrole END OR "
                                    "NOT coalesce('search_path=pg_catalog, pg_temp' = ANY(proconfig), false) "
                                    "OR has_function_privilege('aegis_worker', oid, 'EXECUTE') "
                                    "AND proname IN ('aegis_session','aegis_credential','aegis_peer_key'))").scalar() == 0
        for statement in (
            "SET ROLE aegis_owner", "SET ROLE aegis_gate", "SET ROLE aegis_worker", "SET ROLE aegis_recovery_owner",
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


def test_codeguard_rls_hides_and_protects_other_tenant_rows(runtime):
    a, _ = make_user("codeguardA")
    b, _ = make_user("codeguardB")
    now = utcnow()
    repos = [CodeGuardRepo(user_id=uid, full_name=f"owner{n}/repo", challenge_digest="a" * 64,
                           challenge_expires_at=now + timedelta(days=1), state="pending",
                           created_at=now, updated_at=now) for n, uid in enumerate((a, b))]
    with SessionLocal() as seed:
        seed.add_all(repos)
        seed.flush()
        reports = [CodeGuardReport(integration_id=repo.id, user_id=repo.user_id, commit_sha="0" * 40,
                                   complete=True, result={"repo": repo.full_name}, created_at=now)
                   for repo in repos]
        seed.add_all(reports)
        seed.commit()

    with Session(runtime) as db:
        bind_identity(db, a)
        assert db.scalars(sa.select(CodeGuardRepo.id)).all() == [repos[0].id]
        assert db.scalars(sa.select(CodeGuardReport.id)).all() == [reports[0].id]
        assert db.execute(sa.update(CodeGuardRepo).where(CodeGuardRepo.id == repos[1].id)
                          .values(full_name="attacker/claimed")).rowcount == 0
        assert db.execute(sa.delete(CodeGuardRepo).where(CodeGuardRepo.id == repos[1].id)).rowcount == 0
        with pytest.raises(sa.exc.ProgrammingError) as denied:
            with db.begin_nested():
                db.execute(sa.update(CodeGuardReport).where(CodeGuardReport.id == reports[1].id)
                           .values(result={"tampered": True}))
        assert denied.value.orig.sqlstate == "42501"
        assert db.execute(sa.delete(CodeGuardReport).where(CodeGuardReport.id == reports[1].id)).rowcount == 0
        db.commit()

    with SessionLocal() as seed:
        assert seed.get(CodeGuardRepo, repos[1].id).full_name == "owner1/repo"
        assert seed.get(CodeGuardReport, reports[1].id).result == {"repo": "owner1/repo"}


def test_private_account_and_single_use_challenges(runtime):
    from fastapi import HTTPException

    from app.core.db import Challenge, User
    from app.modules.auth.routes import _take_challenge, _username_taken

    uid, _ = make_user("alice")
    other, _ = make_user("bob")
    with SessionLocal() as seed:
        username = seed.get(User, uid).username
    with Session(runtime, expire_on_commit=False) as db:
        assert not db.scalars(sa.select(User)).all()
        assert _username_taken(db, username)
        for purpose, minutes in (("login", 5), ("register", 5), ("login", -1)):
            cid = new_id()
            db.add(Challenge(id=cid, purpose=purpose, challenge=os.urandom(32),
                             expires_at=utcnow() + timedelta(minutes=minutes)))
            db.commit()
            if purpose == "login" and minutes > 0:
                assert _take_challenge(db, cid, "login").id == cid
            else:
                with pytest.raises(HTTPException) as error:
                    _take_challenge(db, cid, "login")
                assert error.value.status_code == 400
            with pytest.raises(HTTPException):
                _take_challenge(db, cid, purpose)
            with SessionLocal() as seed:
                assert seed.get(Challenge, cid) is None
        bind_identity(db, uid)
        assert db.get(User, uid).username == username
        assert db.get(User, other) is None
        assert not db.scalar(sa.select(sa.func.aegis_peer_key(other)))


def test_stale_verified_counter_cannot_win_twice(runtime):
    from app.modules.auth.routes import _advance_counter

    uid, _ = make_user("counter")
    cid = new_id()
    with SessionLocal() as seed:
        seed.add(Credential(id=cid, user_id=uid, credential_id=os.urandom(32),
                            public_key=os.urandom(32), sign_count=2))
        seed.commit()
    with Session(runtime, expire_on_commit=False) as first, Session(runtime) as second:
        bind_identity(first, uid)
        stale = first.get(Credential, cid)
        first.commit()
        bind_identity(second, uid)
        assert _advance_counter(second, second.get(Credential, cid), 3)
        second.commit()
        assert not _advance_counter(first, stale, 4)
        first.refresh(stale)
        assert stale.sign_count == 3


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
        req = Request({"type": "http", "method": "GET", "headers": [(b"cookie", header)]})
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


def test_forged_audit_subject_denied(runtime):
    a, _ = make_user("actor")
    b, _ = make_user("other")
    with Session(runtime) as db:
        bind_identity(db, a)
        with pytest.raises(sa.exc.ProgrammingError, match="Audit subject denied"):
            record(db, "test.forged", "success", user_id=b)


@pytest.fixture
def shared_data():
    owner, _ = make_user("owner")
    member, _ = make_user("member")
    personal, family, secret, shared, grant = [new_id() for _ in range(5)]
    with SessionLocal() as seed:
        seed.add_all([Vault(id=family, owner_id=owner, kind="family"),
                      Vault(id=personal, owner_id=owner, kind="personal")])
        seed.flush()
        for vid, iid in ((personal, secret), (family, shared)):
            seed.add(VaultMember(vault_id=vid, user_id=owner, role="owner", wrapped_vk={}))
            seed.add(VaultItem(id=iid, vault_id=vid, data={}, enc_key={}))
        seed.add(VaultMember(vault_id=family, user_id=member, role="member", wrapped_vk={}))
        seed.add(EmergencyGrant(id=grant, vault_id=personal, owner_id=owner, status="active",
                                contact_user_id=member, enc_secret={}, wrapped_vk={"v": 1}, wait_hours=24,
                                expires_at=utcnow() + timedelta(days=1)))
        seed.flush()
        for state in ("uploading", "complete"):
            seed.add(VaultFile(id=new_id(), vault_id=personal, item_id=secret, status=state,
                               enc_key={}, enc_meta={}, total_bytes=42, chunk_count=1))
        seed.commit()
    return owner, member, personal, family, secret, shared, grant


def test_family_write_boundaries_and_cascades(runtime, shared_data):
    from types import SimpleNamespace

    from app.modules.vault.routes import list_vaults

    owner, member, personal, family, secret, shared, _ = shared_data
    with Session(runtime) as db:
        bind_identity(db, member)
        assert db.scalars(sa.select(VaultItem.id)).all() == [shared]
        listing = list_vaults(SimpleNamespace(id=member), db)
        assert len(listing) == 1
        assert listing[0]["member_count"] == 2
        assert listing[0]["owner_name"]
        assert db.scalar(sa.select(sa.func.aegis_usage(owner))) == 84
        assert db.scalar(sa.select(VaultFile.id)) is None
        assert db.execute(sa.update(VaultItem).where(VaultItem.id == shared).values(version=2)).rowcount == 1
        db.commit()
        for obj in (VaultItem(id=new_id(), vault_id=personal, data={}, enc_key={}),
                    VaultFile(id=new_id(), vault_id=family, item_id=secret, enc_key={}, enc_meta={},
                              total_bytes=42, chunk_count=1)):
            db.add(obj)
            with pytest.raises(sa.exc.ProgrammingError) as denied:
                db.flush()
            assert denied.value.orig.sqlstate == "42501"
            db.rollback()
        assert db.execute(sa.delete(Vault).where(Vault.id == family)).rowcount == 0
        assert db.scalar(sa.select(sa.func.aegis_leave(family)))
        db.commit()
        assert db.scalar(sa.select(VaultItem.id)) is None
    with Session(runtime) as db:
        bind_identity(db, owner)
        assert db.get(Vault, family).needs_rotation
        assert db.execute(sa.delete(Vault).where(Vault.id == family)).rowcount == 1
        db.commit()
        assert db.scalars(sa.select(VaultItem.id)).all() == [secret]


@pytest.mark.parametrize("action,expected", [
    ("delete", "vault.family_deleted"), ("remove", "vault.member_removed"), ("leave", "vault.member_left")
])
def test_transition_notifies_one_recipient(runtime, worker_login, shared_data, action, expected):
    from app.modules.alerts.models import AlertChannel, AlertDelivery, Notification

    owner, member, _, family, *_ = shared_data
    actor, recipient = (member, owner) if action == "leave" else (owner, member)
    channel_id = new_id()
    with SessionLocal() as seed:
        seed.add(AlertChannel(id=channel_id, user_id=recipient, type="email", target={}, label="test", verified=True))
        seed.add(AlertChannel(user_id=recipient, type="email", target={}, label="unverified", verified=False))
        seed.add(AlertChannel(user_id=recipient, type="email", target={}, label="high", verified=True, min_severity="high"))
        seed.commit()
    with Session(runtime) as db:
        bind_identity(db, actor)
        assert not db.scalars(sa.select(AlertChannel)).all()
        if action == "delete":
            assert db.execute(sa.delete(Vault).where(Vault.id == family)).rowcount == 1
        elif action == "remove":
            assert db.execute(sa.delete(VaultMember).where(
                VaultMember.vault_id == family, VaultMember.user_id == member)).rowcount == 1
        else:
            assert db.scalar(sa.select(sa.func.aegis_leave(family)))
        db.commit()
        assert not db.scalars(sa.select(Notification)).all()
        with pytest.raises(sa.exc.ProgrammingError):
            db.execute(sa.select(AlertDelivery))
    with Session(runtime) as db:
        bind_identity(db, recipient)
        notice = db.scalars(sa.select(Notification)).one()
        assert notice.kind == expected
        nid = notice.id
    with Session(worker_login) as db:
        assert db.scalars(sa.select(AlertDelivery.channel_id).where(
            AlertDelivery.notification_id == nid)).all() == [channel_id]
        with pytest.raises(sa.exc.ProgrammingError):
            db.execute(sa.select(EmergencyGrant.wrapped_vk))


def test_worker_proof_and_retention(worker_login):
    from app.modules.sitescan.models import Site, SiteScan
    from app.modules.sitescan.routes import KEEP_SCANS, MAX_VERIFY_FAILURES

    uid, _ = make_user("site")
    sid = new_id()
    with SessionLocal() as seed:
        seed.add(Site(id=sid, user_id=uid, host="owned.example.org", verify_token=secrets.token_hex(16),
                      verified=True, verified_method="file"))
        seed.commit()
    with Session(worker_login) as db:
        assert db.scalar(sa.select(sa.func.aegis_proof_failed(sid))) == 1
        assert not db.scalar(sa.select(sa.func.aegis_unverify(sid)))
        assert db.scalar(sa.select(sa.func.aegis_proof_ok(sid, "dns")))
        for i in range(MAX_VERIFY_FAILURES):
            assert db.scalar(sa.select(sa.func.aegis_proof_failed(sid))) == i + 1
        assert db.scalar(sa.select(sa.func.aegis_unverify(sid)))
        assert not db.scalar(sa.select(sa.func.aegis_proof_ok(sid, "file")))
        db.commit()
        for stmt in (sa.update(Site).where(Site.id == sid).values(verified=True),
                     sa.delete(SiteScan).where(SiteScan.site_id == sid),
                     sa.insert(SiteScan).values(site_id=sid, deep=True, score=100, grade="A", result={})):
            with pytest.raises(sa.exc.ProgrammingError) as denied:
                db.execute(stmt)
            assert denied.value.orig.sqlstate == "42501"
            db.rollback()
        ids = sorted(new_id() for _ in range(KEEP_SCANS + 2))
        now = utcnow()
        db.add_all(SiteScan(id=i, site_id=sid, score=100, grade="A", deep=False, result={}, created_at=now)
                   for i in ids)
        db.commit()
        db.execute(sa.select(sa.func.aegis_prune_reports(sid)))
        assert db.scalars(sa.select(SiteScan.id).where(SiteScan.site_id == sid)
                          .order_by(SiteScan.id)).all() == ids[-KEEP_SCANS:]


def test_alert_code_cannot_reference_another_account(runtime, shared_data):
    from app.modules.alerts.models import AlertChannel, AlertCode

    owner, member, *_ = shared_data
    cid = new_id()
    with SessionLocal() as seed:
        seed.add(AlertChannel(id=cid, user_id=owner, type="email", label="test", target={}))
        seed.commit()
    with Session(runtime) as db:
        bind_identity(db, member)
        db.add(AlertCode(user_id=member, channel_id=cid, purpose="email", code_hash=secrets.token_hex(32),
                         expires_at=utcnow() + timedelta(minutes=5)))
        with pytest.raises(sa.exc.ProgrammingError) as denied:
            db.flush()
        assert denied.value.orig.sqlstate == "42501"


@pytest.mark.parametrize("owner_first", [True, False])
def test_family_mutation_lock_serializes_revocation(runtime, shared_data, owner_first):
    from types import SimpleNamespace

    from fastapi import HTTPException
    from app.modules.vault.routes import _write_member

    owner, member, _, family, *_ = shared_data
    first, second = (owner, member) if owner_first else (member, owner)
    independent = sa.create_engine(runtime.url, poolclass=sa.pool.NullPool)
    try:
        with Session(runtime) as holder, Session(independent) as waiter:
            bind_identity(holder, first)
            bind_identity(waiter, second)
            _write_member(holder, family, SimpleNamespace(id=first))
            waiter.execute(sa.text("SET LOCAL lock_timeout = '250ms'"))
            with pytest.raises(sa.exc.OperationalError) as blocked:
                _write_member(waiter, family, SimpleNamespace(id=second))
            assert blocked.value.orig.sqlstate == "55P03"
            waiter.rollback()
            if owner_first:
                holder.execute(sa.delete(VaultMember).where(VaultMember.vault_id == family, VaultMember.user_id == member))
                holder.get(Vault, family).needs_rotation = True
            else:
                assert holder.scalar(sa.select(sa.func.aegis_leave(family)))
            holder.commit()
            with pytest.raises(HTTPException) as denied:
                _write_member(waiter, family, SimpleNamespace(id=second))
            assert denied.value.status_code == (404 if owner_first else 409)
    finally:
        independent.dispose()


def test_rotation_serializes_confirmation(runtime, shared_data):
    from app.modules.vault.family import _lock_rotation
    from app.modules.vault.models import VaultInvite

    owner, _, _, family, *_ = shared_data
    recipient, _ = make_user("recipient")
    iid = new_id()
    with SessionLocal() as seed:
        seed.add(VaultInvite(id=iid, vault_id=family, created_by=owner, enc_secret={},
                             status="accepted", accepted_user_id=recipient,
                             expires_at=utcnow() + timedelta(days=1)))
        seed.commit()
    attempt = sa.select(sa.func.aegis_confirm_member(
        family, iid, recipient, 1, sa.literal({}, type_=sa.JSON), sa.literal({}, type_=sa.JSON)))
    independent = sa.create_engine(runtime.url, poolclass=sa.pool.NullPool)
    try:
        with Session(runtime) as rotating, Session(independent) as confirming:
            bind_identity(rotating, owner)
            bind_identity(confirming, owner)
            vault = _lock_rotation(rotating, family)
            confirming.execute(sa.text("SET LOCAL lock_timeout = '250ms'"))
            with pytest.raises(sa.exc.OperationalError) as blocked:
                confirming.scalar(attempt)
            assert blocked.value.orig.sqlstate == "55P03"
            confirming.rollback()
            vault.key_epoch += 1
            rotating.commit()
            assert confirming.scalar(attempt) is False
            assert confirming.scalar(sa.select(VaultMember.id).where(
                VaultMember.vault_id == family, VaultMember.user_id == recipient)) is None
    finally:
        independent.dispose()


def test_single_family_confirmation(runtime, shared_data):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from app.modules.vault.models import VaultInvite

    owner, _, _, family, *_ = shared_data
    recipient, _ = make_user("recipient")
    iid = new_id()
    with SessionLocal() as seed:
        seed.add(VaultInvite(id=iid, vault_id=family, created_by=owner, enc_secret={},
                             status="accepted", accepted_user_id=recipient,
                             expires_at=utcnow() + timedelta(days=1)))
        seed.commit()
    with Session(runtime) as db:
        bind_identity(db, owner)
        db.add(VaultMember(vault_id=family, user_id=recipient, role="member", wrapped_vk={}))
        with pytest.raises(sa.exc.ProgrammingError) as denied:
            db.flush()
        assert denied.value.orig.sqlstate == "42501"
        db.rollback()

    barrier = Barrier(2, timeout=10)
    independent = sa.create_engine(runtime.url, poolclass=sa.pool.NullPool)

    def confirm(sync):
        with Session(independent) as db:
            bind_identity(db, owner)
            db.connection()
            if sync:
                barrier.wait()
            ok = db.scalar(sa.select(sa.func.aegis_confirm_member(
                family, iid, recipient, 1, sa.literal({}, type_=sa.JSON), sa.literal({}, type_=sa.JSON))))
            db.commit()
            return ok

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(confirm, (True, True))) == [False, True]
        with Session(runtime) as db:
            bind_identity(db, recipient)
            assert db.scalar(sa.select(sa.func.aegis_leave(family)))
            db.commit()
        assert confirm(False) is False
    finally:
        independent.dispose()


@pytest.mark.parametrize("action", ["deny", "revoke"])
def test_contact_read_only_after_wait_and_revocation(runtime, shared_data, action):
    owner, member, personal, _, secret, _, grant = shared_data
    with Session(runtime) as db:
        bind_identity(db, member)
        assert not db.scalar(sa.select(sa.func.aegis_released(personal)))
        assert db.scalar(sa.select(sa.func.aegis_request_access(grant)))
        db.commit()
        projection = sa.func.aegis_contact(grant).table_valued("wrapped_vk")
        assert db.scalar(sa.select(projection.c.wrapped_vk)) is None
        assert not db.scalar(sa.select(sa.func.aegis_deny_contact(grant)))
        for change in (dict(requested_at=utcnow() - timedelta(days=2)), dict(status="requested"),
                       dict(wait_hours=1)):
            with pytest.raises(sa.exc.ProgrammingError) as denied:
                db.execute(sa.update(EmergencyGrant).where(EmergencyGrant.id == grant).values(**change))
            assert denied.value.orig.sqlstate == "42501"
            db.rollback()
        assert db.get(VaultItem, secret) is None
        db.commit()
        with SessionLocal() as seed:
            seed.get(EmergencyGrant, grant).requested_at = utcnow() - timedelta(days=2)
            seed.commit()
        assert db.scalar(sa.select(projection.c.wrapped_vk)) == {"v": 1}
        assert db.get(VaultItem, secret)
        assert db.scalars(sa.select(VaultFile.status)).all() == ["complete"]
        assert db.execute(sa.delete(VaultItem).where(VaultItem.id == secret)).rowcount == 0
        assert db.execute(sa.update(VaultItem).where(VaultItem.id == secret).values(version=2)).rowcount == 0
        db.commit()
    with Session(runtime) as db:
        bind_identity(db, owner)
        if action == "deny":
            assert db.scalar(sa.select(sa.func.aegis_deny_contact(grant)))
            assert not db.scalar(sa.select(sa.func.aegis_deny_contact(grant)))
        else:
            assert db.execute(sa.delete(EmergencyGrant).where(EmergencyGrant.id == grant)).rowcount == 1
        db.commit()
    with Session(runtime) as db:
        bind_identity(db, member)
        assert db.scalar(sa.select(VaultItem.id).where(VaultItem.id == secret)) is None
        assert db.scalars(sa.select(VaultFile.status)).all() == []
        assert db.scalar(sa.select(projection.c.wrapped_vk)) is None
