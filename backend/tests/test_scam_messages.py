import pytest

from app.modules.scamcheck import patterns
from app.modules.scamcheck.engine import analyse, impersonated_brand, online_targets, collect
from tests.scam_messages import GENUINE, KNOWN_MISSES, SCAMS


@pytest.mark.parametrize("text", SCAMS)
def test_scam_is_flagged(text):
    assert analyse(text).verdict != "no_red_flags"


@pytest.mark.parametrize("text", GENUINE)
def test_ordinary_message_is_not_flagged(text):
    r = analyse(text)
    assert r.verdict == "no_red_flags", [s.id for s in r.signals]


@pytest.mark.parametrize("text", KNOWN_MISSES)
def test_a_clean_result_says_it_can_be_wrong(text):
    r = analyse(text)
    assert r.verdict == "no_red_flags"
    assert any("can miss" in a for a in r.advice)


def test_a_minor_sign_is_not_called_clean():
    r = analyse("Please review the contract today, it's urgent.")
    assert r.verdict == "no_red_flags" and r.signals
    assert r.headline == "Check before you act"
    assert not any("didn't find" in a for a in r.advice)


@pytest.mark.parametrize("host", ["www.hdfcbank.bank.in", "sbi.bank.in", "retail.sbi.bank.in", "echallan.parivahan.gov.in",
                                  "finance.com", "email.com", "cloud.com", "kodak.com", "hdfclife.com"])
def test_real_sites_are_not_called_fake(host):
    assert impersonated_brand(host) is None


@pytest.mark.parametrize("host,brand", [
    ("sbi.bank.in.evil.com", "onlinesbi"), ("sbi-bank.in", "sbi"), ("hdfc-netbank.in.net", "hdfc"),
    ("netflix-billing.support-center.info", "netflix"), ("netfiix-pay.com", "netflix"), ("parivahan-echallan.in", "parivahan"),
])
def test_copies_of_them_are(host, brand):
    assert impersonated_brand(host) == brand


def test_reserved_bank_addresses_are_not_looked_up():
    assert online_targets(collect("https://sbi.bank.in and https://example.org/x"))["domains"] == ["example.org"]


def test_words_far_apart_do_not_make_a_rule_match():
    far = "x " * patterns.NEAR
    assert "txt_utility" not in {s.id for s in analyse("electricity " + far + "disconnected " + far + "call 9876543210").signals}


@pytest.mark.parametrize("text,severity", [
    ("Tell me the OTP you got", "high"), ("ओटीपी बताएं", "high"),
    ("Do not share your OTP with anyone. Now send me the OTP", "high"),  # advice does not hide a request
    ("482913 is your OTP. Never share it.", None), ("SBI never asks for your PIN", None),
])
def test_asking_for_a_code_and_warning_about_it_are_different(text, severity):
    found = {s.id: s.severity for s in analyse(text).signals}
    assert found.get("txt_credentials") == severity
