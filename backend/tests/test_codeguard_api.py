import copy
from datetime import timedelta

from app.core.db import SessionLocal, utcnow
from app.modules.alerts.models import Notification
from app.modules.codeguard import routes as code_routes
from app.modules.codeguard.models import CodeGuardRepo, CodeGuardReport
from tests.test_vault_api import as_user, make_user
from tests.conftest import ORIGIN

SHA = "0123456789abcdef0123456789abcdef01234567"
VERIFIED = {"verified": True, "sha": SHA, "full_name": "octo/demo", "repo_id": 4242, "owner_id": 77}
HIGH_FAIL = {"id": "secret-token", "category": "secrets", "status": "fail", "severity": "high",
             "title": "Possible leaked token", "detail": "A token-like value was found.", "fix": "Revoke it."}
COMPLETE = {"repo": "octo/demo", "repo_id": 4242, "commit": SHA, "complete": True, "score": 70,
            "grade": "C", "checks": [HIGH_FAIL], "scanned_at": "2026-12-19T00:00:00+00:00",
            "categories": {"secrets": "Leaked secrets"}, "files": 3, "skipped": 0, "packages": 1}
PARTIAL = {"repo": "octo/demo", "repo_id": 4242, "commit": SHA, "complete": False, "reason": "time limit",
           "score": None, "grade": None, "checks": [], "scanned_at": "2026-12-19T00:00:00+00:00",
           "categories": {"secrets": "Leaked secrets"}}


def add_verified(client, monkeypatch):
    monkeypatch.setattr(code_routes.scanner_client, "verify", lambda repo, digest, repo_id=None: dict(VERIFIED))
    created = client.post("/api/code", json={"repo": "octo/demo"}, headers=ORIGIN)
    assert created.status_code == 201
    repo_id = created.json()["id"]
    checked = client.post(f"/api/code/{repo_id}/verify", headers=ORIGIN)
    assert checked.status_code == 200
    return repo_id


def scan_with(client, monkeypatch, repo_id, result=None, error=None):
    def scan(*args, **kwargs):
        if error:
            raise error
        return copy.deepcopy(result if result is not None else COMPLETE)
    monkeypatch.setattr(code_routes.scanner_client, "scan", scan)
    return client.post(f"/api/code/{repo_id}/scan", json={"osv_opt_in": False}, headers=ORIGIN)


def row_snapshot(repo_id):
    with SessionLocal() as db:
        row = db.get(CodeGuardRepo, repo_id)
        return row.state, row.last_proved_at, row.verification_expires_at, row.repo_id, row.owner_id


def test_expired_pending_challenge_persists_expired_state(client, monkeypatch):
    _, token = make_user("expired-pending")
    as_user(client, token)
    created = client.post("/api/code", json={"repo": "octo/demo"}, headers=ORIGIN)
    rid = created.json()["id"]
    with SessionLocal() as db:
        row = db.get(CodeGuardRepo, rid)
        row.challenge_expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    response = client.post(f"/api/code/{rid}/verify", headers=ORIGIN)
    assert response.status_code == 409
    assert row_snapshot(rid)[0] == "expired"


def test_busy_preserves_state_and_last_proved_at(client, monkeypatch):
    _, token = make_user("busy")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    before = row_snapshot(rid)
    response = scan_with(client, monkeypatch, rid, error=code_routes.scanner_client.Busy())
    assert response.status_code == 429
    after = row_snapshot(rid)
    assert after[0] == before[0] == "verified" and after[1] == before[1]


def test_unavailable_hides_report_and_success_restores_fixed_expiry(client, monkeypatch):
    _, token = make_user("unavailable")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    stored = scan_with(client, monkeypatch, rid)
    assert stored.status_code == 200 and stored.json()["stored"] is True
    expires = row_snapshot(rid)[2]
    failed = scan_with(client, monkeypatch, rid, error=code_routes.scanner_client.Unavailable())
    assert failed.status_code == 503
    assert row_snapshot(rid)[0] == "unavailable"
    assert client.get(f"/api/code/{rid}/report").status_code == 404
    restored = client.post(f"/api/code/{rid}/verify", headers=ORIGIN)
    assert restored.status_code == 200
    assert row_snapshot(rid)[0] == "verified"
    assert row_snapshot(rid)[2] == expires


def test_proof_loss_marks_lost_and_emits_one_generic_alert(client, monkeypatch):
    uid, token = make_user("proof-lost")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    assert scan_with(client, monkeypatch, rid, error=code_routes.scanner_client.ProofLost()).status_code == 403
    assert row_snapshot(rid)[0] == "lost"
    assert client.get(f"/api/code/{rid}/report").status_code == 404
    assert client.post(f"/api/code/{rid}/scan", json={}, headers=ORIGIN).status_code == 409
    with SessionLocal() as db:
        alerts = db.query(Notification).filter(Notification.user_id == uid,
                                               Notification.kind == "codeguard.proof_lost").all()
        assert len(alerts) == 1
        assert "token" not in alerts[0].body.lower()


def test_stale_report_is_hidden(client, monkeypatch):
    _, token = make_user("stale")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    response = scan_with(client, monkeypatch, rid)
    assert response.status_code == 200
    with SessionLocal() as db:
        report = db.query(CodeGuardReport).filter_by(integration_id=rid).one()
        report.created_at = utcnow() - timedelta(days=9)
        db.commit()
    assert client.get(f"/api/code/{rid}/report").status_code == 404


def test_reissue_clears_identity_and_all_reports(client, monkeypatch):
    _, token = make_user("reissue")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    assert scan_with(client, monkeypatch, rid).status_code == 200
    response = client.post(f"/api/code/{rid}/challenge", headers=ORIGIN)
    assert response.status_code == 200
    state, _, expiry, repo_id, owner_id = row_snapshot(rid)
    assert state == "pending" and expiry is None and repo_id is None and owner_id is None
    with SessionLocal() as db:
        assert db.query(CodeGuardReport).filter_by(integration_id=rid).count() == 0


def test_first_identity_mismatch_never_pins_ids(client, monkeypatch):
    _, token = make_user("identity")
    as_user(client, token)
    created = client.post("/api/code", json={"repo": "octo/demo"}, headers=ORIGIN)
    rid = created.json()["id"]
    monkeypatch.setattr(code_routes.scanner_client, "verify",
                        lambda *args, **kwargs: {**VERIFIED, "full_name": "other/demo"})
    response = client.post(f"/api/code/{rid}/verify", headers=ORIGIN)
    assert response.status_code == 503
    state, _, _, repo_id, owner_id = row_snapshot(rid)
    assert state == "pending" and repo_id is None and owner_id is None


def test_oversized_result_is_returned_once_and_clears_stored_reports(client, monkeypatch):
    _, token = make_user("oversized")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    assert scan_with(client, monkeypatch, rid).status_code == 200
    oversized = {**COMPLETE, "extra": "x" * code_routes.MAX_REPORT_JSON_BYTES}
    response = scan_with(client, monkeypatch, rid, result=oversized)
    assert response.status_code == 200
    assert response.json()["id"] is None and response.json()["stored"] is False
    assert response.json()["extra"] == oversized["extra"]
    with SessionLocal() as db:
        assert db.query(CodeGuardReport).filter_by(integration_id=rid).count() == 0
    assert client.get(f"/api/code/{rid}/report").status_code == 404


def test_serialized_report_byte_limit_is_inclusive_and_exact():
    limit = 1024 * 1024
    base = {"payload": ""}
    value = {"payload": "x" * (limit - code_routes._serialized_report_size(base))}
    assert code_routes._serialized_report_size(value) == limit
    assert code_routes._report_fits_storage_limit(value) is True
    over = {"payload": value["payload"] + "x"}
    assert code_routes._serialized_report_size(over) == limit + 1
    assert code_routes._report_fits_storage_limit(over) is False


def test_partial_scan_does_not_reset_complete_alert_baseline(client, monkeypatch):
    uid, token = make_user("partial-baseline")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    assert scan_with(client, monkeypatch, rid).status_code == 200
    assert scan_with(client, monkeypatch, rid, result=PARTIAL).status_code == 200
    assert scan_with(client, monkeypatch, rid).status_code == 200
    with SessionLocal() as db:
        alerts = db.query(Notification).filter(Notification.user_id == uid,
                                               Notification.kind == "codeguard.new_finding").all()
        assert len(alerts) == 1


def test_pruned_complete_baseline_is_snapshotted_before_report_retention(client, monkeypatch):
    uid, token = make_user("pruned-baseline")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    assert scan_with(client, monkeypatch, rid).status_code == 200
    for _ in range(4):
        assert scan_with(client, monkeypatch, rid, result=PARTIAL).status_code == 200
    # This sixth insert prunes the initial complete report, which is still the alert baseline.
    assert scan_with(client, monkeypatch, rid).status_code == 200
    with SessionLocal() as db:
        alerts = db.query(Notification).filter(Notification.user_id == uid,
                                               Notification.kind == "codeguard.new_finding").all()
        assert len(alerts) == 1


def test_fifth_partial_report_prunes_old_complete_and_returns_success(client, monkeypatch):
    uid, token = make_user("partial-retention")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    assert scan_with(client, monkeypatch, rid).status_code == 200
    for _ in range(5):
        # The fifth partial result prunes the earlier complete report at the storage cap.
        assert scan_with(client, monkeypatch, rid, result=PARTIAL).status_code == 200
    with SessionLocal() as db:
        reports = db.query(CodeGuardReport).filter_by(integration_id=rid).all()
        assert len(reports) == 5 and all(not report.complete for report in reports)
    # There is no complete baseline now; the repeated finding is subject to the 24-hour alert dedupe.
    assert scan_with(client, monkeypatch, rid).status_code == 200
    with SessionLocal() as db:
        alerts = db.query(Notification).filter(Notification.user_id == uid,
                                               Notification.kind == "codeguard.new_finding").all()
        assert len(alerts) == 1


def test_report_retention_is_five(client, monkeypatch):
    _, token = make_user("retention")
    as_user(client, token)
    rid = add_verified(client, monkeypatch)
    for _ in range(7):
        assert scan_with(client, monkeypatch, rid).status_code == 200
    with SessionLocal() as db:
        assert db.query(CodeGuardReport).filter_by(integration_id=rid).count() == 5
