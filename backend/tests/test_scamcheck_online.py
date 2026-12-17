from app.modules.scamcheck import routes
from app.modules.scamcheck.engine import analyse, collect, finalize, online_targets
from tests.conftest import ORIGIN


def ids(r):
    return {s.id for s in r.signals}


def test_upi_pay_qr_scan_to_receive():
    r = analyse("Congrats! Scan to receive your refund of Rs 5000: upi://pay?pa=refund.desk@okaxis&pn=Refund%20Team&am=5000",
                source="qr")
    assert {"upi_pay_request", "upi_receive_trick"} <= ids(r)
    assert r.verdict == "likely_scam"
    assert r.input_kind == "qr"
    assert any("never scan a QR" in a for a in r.advice)


def test_plain_upi_qr_is_informational():
    r = analyse("upi://pay?pa=chaiwala@ybl&pn=Chai%20Stall", source="qr")
    assert ids(r) == {"upi_pay_request"}
    assert r.verdict == "no_red_flags"  # a shop QR is normal; we just explain it


def test_online_targets_skip_official_domains():
    c = collect("Track at https://www.amazon.in/x and https://bit.ly/abc and http://new-shop-deals.xyz/p")
    t = online_targets(c)
    assert t["domains"] == ["new-shop-deals.xyz"]
    assert t["short_links"] == ["https://bit.ly/abc"]


def test_online_results_raise_verdict():
    c = collect("Great offer at https://bit.ly/abc and http://new-shop-deals.com/p")
    offline = finalize(collect("Great offer at https://bit.ly/abc and http://new-shop-deals.com/p"))
    online = {
        "domains": {"new-shop-deals.com": {"created": "2026-12-10", "age_days": 8}},
        "short_links": [{"url": "https://bit.ly/abc", "destination": "https://paypa1-secure.xyz/login", "error": None}],
        "safe_browsing": {"https://paypa1-secure.xyz/login": ["SOCIAL_ENGINEERING"]},
    }
    r = finalize(c, online, {"checked": True})
    assert {"online_new_domain", "url_impersonation", "online_blocklisted"} <= ids(r)
    assert r.verdict == "likely_scam"
    assert r.score > offline.score
    assert any("reached via short link" in u.flags for u in r.urls)


def test_api_falls_back_when_worker_down(client, monkeypatch):
    monkeypatch.setattr(routes.settings, "scanner_url", "http://127.0.0.1:9")  # nothing listens here
    r = client.post("/api/scamcheck", json={"content": "visit http://some-new-site.xyz"}, headers=ORIGIN)
    assert r.status_code == 200
    assert r.json()["online"] == {"checked": False, "reason": "unavailable"}


def test_api_respects_opt_out(client):
    r = client.post("/api/scamcheck", json={"content": "visit http://x-site.xyz", "online": False}, headers=ORIGIN)
    assert r.json()["online"]["reason"] == "opted_out"
