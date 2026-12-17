import pytest

from app.modules.scamcheck.engine import analyse, extract_urls, impersonated_brand, refang


def ids(result):
    return {s.id for s in result.signals}


@pytest.mark.parametrize(
    "host,brand",
    [
        ("paypa1.com", "paypal"),
        ("paypal-secure-login.xyz", "paypal"),
        ("paypal.com.account-verify.top", "paypal"),
        ("arnazon.in", "amazon"),
        ("hdfcbank-kyc.com", "hdfcbank"),
        ("netfllx.com", "netflix"),
        ("sbi-kyc-update.top", "sbi"),
        ("chase-secure.com", "chase"),
    ],
)
def test_lookalikes_detected(host, brand):
    assert impersonated_brand(host) == brand


@pytest.mark.parametrize(
    "host",
    ["paypal.com", "www.paypal.com", "accounts.google.com", "amazon.in", "purchase.example.com",
     "steampowered.com", "s3.amazonaws.com", "example.org"],
)
def test_official_or_unrelated_not_flagged(host):
    assert impersonated_brand(host) is None


def test_refang_and_extract():
    text = refang("go to hxxps://evil[.]com/login now, or visit paypa1.com/verify. Mail me at bob@example.com")
    urls = extract_urls(text)
    assert "https://evil.com/login" in urls
    assert "paypa1.com/verify" in urls
    assert not any("example.com" in u for u in urls)  # email domains aren't links


def test_classic_kyc_sms_is_scam():
    r = analyse("Dear Customer, your SBI account will be blocked today. Update KYC immediately: "
                "http://sbi-kyc-update.top/login and share the OTP with our executive.")
    assert r.verdict == "likely_scam"
    assert {"txt_credentials", "txt_threat", "txt_kyc", "url_risky_tld", "url_impersonation"} <= ids(r)
    assert any("OTP" in a for a in r.advice)


def test_apk_download_is_high():
    r = analyse("Your electricity will be disconnected tonight. Install app: https://bit.ly/x/update.apk")
    assert "url_download" in ids(r) or "url_shortener" in ids(r)
    assert r.verdict in {"likely_scam", "suspicious"}


def test_digital_arrest():
    r = analyse("This is CBI officer. Your parcel contains drugs. You are under digital arrest. "
                "Install AnyDesk and do not tell anyone.")
    assert r.verdict == "likely_scam"
    assert {"txt_digital_arrest", "txt_remote", "txt_secrecy"} <= ids(r)


def test_benign_message():
    r = analyse("Hey! Are we still on for dinner tomorrow at 8? I booked a table at the usual place.")
    assert r.verdict == "no_red_flags"
    assert r.signals == []


def test_benign_with_official_link():
    r = analyse("Your order has shipped. Track it at https://www.amazon.in/gp/your-account/order-history")
    assert r.verdict == "no_red_flags"


def test_idn_homograph():
    r = analyse("Sign in at https://аpple.com/id")  # Cyrillic 'а'
    assert "url_idn" in ids(r)
    assert r.verdict in {"likely_scam", "suspicious"}


def test_userinfo_trick():
    r = analyse("Login: https://www.paypal.com@203.0.113.9/secure")
    assert {"url_userinfo", "url_ip"} <= ids(r)
    assert r.verdict == "likely_scam"


RAW_EMAIL = """Received: from mail.evil.example (mail.evil.example [203.0.113.5])
Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=paypa1-support.com; dkim=none; dmarc=fail header.from=paypa1-support.com
Return-Path: <bounce@paypa1-support.com>
From: "PayPal Security" <service@paypa1-support.com>
Reply-To: <help.desk.paypal@gmail.com>
Subject: Urgent: your account has been suspended
Message-ID: <123@evil.example>
Content-Type: text/plain; charset=utf-8

Dear Customer,
We noticed unusual activity. Your account has been suspended. Verify within 24 hours:
https://paypal.com.secure-check.xyz/login
"""


def test_raw_phishing_email():
    r = analyse(RAW_EMAIL)
    assert r.input_kind == "email"
    assert r.verdict == "likely_scam"
    found = ids(r)
    assert "email_dmarc_fail" in found
    assert "email_spf_fail" in found
    assert "email_replyto_mismatch" in found
    assert "email_sender_lookalike" in found
    assert "url_impersonation" in found
