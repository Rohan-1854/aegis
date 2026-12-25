"""Adding and removing passkeys while signed in (app/modules/auth/passkeys.py).

The signature checks are stubbed here; infra/e2e/browser.mjs runs the same flows with real
WebAuthn signatures from Chrome's virtual authenticator.
"""
import secrets
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from app.core.db import AuditEvent, Challenge, Credential, SessionLocal, WebSession, utcnow
from app.modules.alerts.models import Notification
from app.modules.auth import passkeys, recovery
from app.modules.vault.models import UnlockMethod
from tests.conftest import ORIGIN
from tests.test_vault_api import as_user, b64, env, make_user, setup_body

BASE = "/api/auth/passkeys"


@pytest.fixture(autouse=True)
def webauthn(monkeypatch):
    """Accept any signature, but insist on the arguments that make the real check safe."""
    state = SimpleNamespace(counter=0, fresh=secrets.token_bytes(32))

    def check(p):
        assert p["require_user_verification"] is True
        assert p["expected_rp_id"] == passkeys.settings.rp_id
        assert p["expected_origin"] == passkeys.settings.allowed_origins
        assert len(p["expected_challenge"]) >= 16

    def assertion(**p):
        check(p)
        return SimpleNamespace(new_sign_count=state.counter)

    def attestation(**p):
        check(p)
        return SimpleNamespace(credential_id=state.fresh, credential_public_key=b"new", sign_count=0)

    monkeypatch.setattr(recovery, "verify_authentication_response", assertion)
    monkeypatch.setattr(passkeys, "verify_registration_response", attestation)
    return state


@pytest.fixture
def account(client):
    return new_account(client, 2)


def new_account(client, count):
    uid, token = make_user("keys")
    with SessionLocal() as db:
        rows = [Credential(user_id=uid, credential_id=secrets.token_bytes(32), public_key=b"k", nickname=f"k{i}")
                for i in range(count)]
        db.add_all(rows)
        db.commit()
        keys = [SimpleNamespace(id=r.id, raw=passkeys.bytes_to_base64url(r.credential_id)) for r in rows]
    as_user(client, token)
    return SimpleNamespace(uid=uid, token=token, keys=keys)


def post(client, path, **body):
    return client.post(f"{BASE}/{path}", headers=ORIGIN, json=body)


def signed(raw):
    return {"rawId": raw, "response": {}}


def confirm(client, raw):
    opts = post(client, "add/options").json()
    return post(client, "add/confirm", challenge_id=opts["challenge_id"], credential=signed(raw))


def count(uid):
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(Credential).where(Credential.user_id == uid))


def kinds(uid):
    with SessionLocal() as db:
        return list(db.scalars(select(Notification.kind).where(Notification.user_id == uid)))


def test_add_needs_an_existing_passkey_first(client, account, webauthn):
    step = confirm(client, account.keys[0].raw)
    assert step.status_code == 200
    options = step.json()["options"]
    assert {c["id"] for c in options["excludeCredentials"]} == {k.raw for k in account.keys}
    assert options["authenticatorSelection"]["userVerification"] == "required"
    done = post(client, "add/finish", challenge_id=step.json()["challenge_id"], credential={}, nickname="  My   phone ")
    assert done.status_code == 201 and done.json()["nickname"] == "My phone"
    assert [p["nickname"] for p in client.get("/api/auth/me").json()["passkeys"]].count("My phone") == 1
    assert kinds(account.uid) == ["auth.passkey_added"]
    # The same registration cannot be used twice.
    assert post(client, "add/finish", challenge_id=step.json()["challenge_id"], credential={},
                nickname="x").status_code == 400
    assert count(account.uid) == 3


def test_the_first_step_cannot_be_skipped(client, account):
    opts = post(client, "add/options").json()
    assert post(client, "add/finish", challenge_id=opts["challenge_id"], credential={}, nickname="x").status_code == 400
    # A sign-in challenge, which anyone can get, is not a confirmation either.
    login = client.post("/api/auth/login/options", headers=ORIGIN).json()
    assert post(client, "add/confirm", challenge_id=login["challenge_id"],
                credential=signed(account.keys[0].raw)).status_code == 400
    assert count(account.uid) == 2


def test_another_accounts_passkey_cannot_confirm(client, account):
    stranger = new_account(client, 1)
    as_user(client, account.token)
    assert confirm(client, stranger.keys[0].raw).status_code == 400


def test_challenges_stay_with_the_session_that_asked(client, account):
    step = confirm(client, account.keys[0].raw).json()
    removal = post(client, f"{account.keys[0].id}/remove/options").json()
    with SessionLocal() as db:
        token = secrets.token_urlsafe(32)
        from app.core.security import _hash_token
        db.add(WebSession(token_hash=_hash_token(token), user_id=account.uid, expires_at=utcnow() + timedelta(hours=1)))
        db.commit()
    as_user(client, token)
    assert post(client, "add/finish", challenge_id=step["challenge_id"], credential={}, nickname="x").status_code == 400
    assert post(client, f"{account.keys[0].id}/remove", challenge_id=removal["challenge_id"],
                credential=signed(account.keys[1].raw)).status_code == 400
    assert count(account.uid) == 2


def test_names_duplicates_and_the_limit(client, account, webauthn, monkeypatch):
    for bad in ("", "   ", "x" * 65, "a\u202eb"):
        assert post(client, "add/finish", challenge_id="x", credential={}, nickname=bad).status_code == 422
    with SessionLocal() as db:
        webauthn.fresh = db.scalar(select(Credential.credential_id).where(Credential.id == account.keys[0].id))
    step = confirm(client, account.keys[0].raw).json()
    assert post(client, "add/finish", challenge_id=step["challenge_id"], credential={}, nickname="x").status_code == 400
    monkeypatch.setattr(passkeys, "MAX_PASSKEYS", 2)
    assert post(client, "add/options").status_code == 409
    assert count(account.uid) == 2 and kinds(account.uid) == []


def test_limit_holds_when_the_last_place_is_taken_meanwhile(client, account, monkeypatch):
    step = confirm(client, account.keys[0].raw).json()
    monkeypatch.setattr(passkeys, "MAX_PASSKEYS", 2)
    assert post(client, "add/finish", challenge_id=step["challenge_id"], credential={}, nickname="x").status_code == 400
    assert count(account.uid) == 2


def test_remove_ends_other_sessions_and_vault_unlock(client, account):
    lost, kept = account.keys
    assert client.post("/api/vault/setup", headers=ORIGIN, json=setup_body()).status_code == 201
    for key in (lost, kept):
        assert client.post("/api/vault/unlock-methods/prf", headers=ORIGIN, json={
            "credential_id": key.raw, "salt": b64(16), "wrapped_uk": env(48)}).status_code == 201
    with SessionLocal() as db:
        db.add(WebSession(token_hash=secrets.token_hex(32), user_id=account.uid, expires_at=utcnow() + timedelta(hours=1)))
        db.commit()
    opts = post(client, f"{lost.id}/remove/options")
    assert [c["id"] for c in opts.json()["options"]["allowCredentials"]] == [kept.raw]
    done = post(client, f"{lost.id}/remove", challenge_id=opts.json()["challenge_id"], credential=signed(kept.raw))
    assert done.status_code == 200
    assert [p["id"] for p in client.get("/api/auth/me").json()["passkeys"]] == [kept.id]  # still signed in here
    with SessionLocal() as db:
        assert len(db.scalars(select(WebSession).where(WebSession.user_id == account.uid,
                                                       WebSession.revoked.is_(False))).all()) == 1
        methods = db.execute(select(UnlockMethod.type, UnlockMethod.credential_id)
                             .where(UnlockMethod.user_id == account.uid)).all()
        assert sorted((t, c) for t, c in methods if t == "prf") == [("prf", kept.raw)]
        assert "recovery" in [t for t, _ in methods]
    assert "auth.passkey_removed" in kinds(account.uid)


def test_a_passkey_cannot_approve_its_own_removal(client, account):
    target = account.keys[0]
    opts = post(client, f"{target.id}/remove/options").json()
    assert post(client, f"{target.id}/remove", challenge_id=opts["challenge_id"],
                credential=signed(target.raw)).status_code == 400
    assert count(account.uid) == 2


def test_approval_is_for_one_passkey_only(client):
    account = new_account(client, 3)
    a, b, c = account.keys
    opts = post(client, f"{a.id}/remove/options").json()
    assert post(client, f"{b.id}/remove", challenge_id=opts["challenge_id"], credential=signed(c.raw)).status_code == 400
    assert count(account.uid) == 3


def test_the_only_passkey_stays_and_strangers_see_nothing(client, account):
    single = new_account(client, 1)
    assert post(client, f"{single.keys[0].id}/remove/options").status_code == 409
    assert post(client, f"{account.keys[0].id}/remove/options").status_code == 404
    client.cookies.clear()
    assert post(client, "add/options").status_code == 401


def test_a_copied_passkey_is_refused_and_nothing_changes(client, account, webauthn):
    lost, kept = account.keys
    with SessionLocal() as db:
        db.get(Credential, kept.id).sign_count = 9
        db.commit()
    webauthn.counter = 9  # not higher than the stored counter
    assert confirm(client, kept.raw).status_code == 400
    opts = post(client, f"{lost.id}/remove/options").json()
    assert post(client, f"{lost.id}/remove", challenge_id=opts["challenge_id"], credential=signed(kept.raw)).status_code == 400
    assert count(account.uid) == 2 and kinds(account.uid) == []
    with SessionLocal() as db:
        assert not db.scalar(select(AuditEvent.id).where(AuditEvent.user_id == account.uid,
                                                         AuditEvent.action == "auth.passkey_removed"))


def test_every_addition_is_announced(client, account, webauthn):
    for _ in range(2):
        webauthn.fresh = secrets.token_bytes(32)
        step = confirm(client, account.keys[0].raw).json()
        assert post(client, "add/finish", challenge_id=step["challenge_id"], credential={}, nickname="x").status_code == 201
    assert kinds(account.uid) == ["auth.passkey_added"] * 2


def test_expired_confirmation(client, account):
    step = confirm(client, account.keys[0].raw).json()
    with SessionLocal() as db:
        db.get(Challenge, step["challenge_id"]).expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert post(client, "add/finish", challenge_id=step["challenge_id"], credential={}, nickname="x").status_code == 400
