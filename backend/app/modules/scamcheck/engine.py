"""Scam Check analysis engine.

Pure function: text in, verdict out. It never fetches the URLs it finds, so a
pasted message can't make our servers contact attacker infrastructure (no SSRF).
Online reputation checks run later in sandboxed workers.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from urllib.parse import urlsplit

import tldextract

from app.modules.scamcheck import data, patterns

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # bundled PSL snapshot, offline

def label(brand: str) -> str:
    return data.BRAND_LABELS.get(brand, brand.title())


WEIGHT = {"high": 35, "medium": 15, "low": 7}


@dataclass
class Signal:
    id: str
    severity: str  # high | medium | low
    title: str
    explanation: str
    evidence: str | None = None


@dataclass
class UrlFinding:
    url: str
    host: str
    registered_domain: str
    flags: list[str] = field(default_factory=list)


@dataclass
class Result:
    verdict: str  # likely_scam | suspicious | no_red_flags
    score: int
    headline: str
    summary: str
    signals: list[Signal]
    urls: list[UrlFinding]
    advice: list[str]
    input_kind: str  # email | message | qr
    online: dict | None = None  # results of online checks, for display

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- helpers
def refang(text: str) -> str:
    """Undo common 'defanging' so hxxps://evil[.]com is still analysed."""
    t = re.sub(r"\bhxxp(s?)://", r"http\1://", text, flags=re.I)
    t = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}", ".", t)
    t = t.replace("[:]", ":").replace("[://]", "://")
    return t


# Characters nobody sees. Scammers put them inside words so that filters don't recognise "OTP".
_INVISIBLE = dict.fromkeys([0x00, 0xAD, 0x34F, 0x61C, 0x180E, 0xFEFF, *range(0x200B, 0x2010), *range(0x202A, 0x202F),
                            *range(0x2060, 0x2070)])
_HIDDEN_IN_WORD = re.compile("[A-Za-z0-9][\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]+[A-Za-z0-9]")


def plain_letters(text: str) -> str:
    """Bold, italic, circled and full-width letters written as ordinary ones, so words are recognised."""
    if text.isascii():
        return text
    out = unicodedata.normalize("NFKC", text)
    # A few characters expand up to 18 times. Real messages barely grow, so keep the work bounded.
    return out if len(out) <= 2 * len(text) + 100 else text


_URL_RE = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"'`)\]}]+""")
_BARE_RE = re.compile(
    r"""(?i)(?<![@\w.-])((?:[a-z0-9\u00a1-\uffff](?:[a-z0-9\u00a1-\uffff-]{0,61}[a-z0-9\u00a1-\uffff])?\.)+"""
    r"""[a-z\u00a1-\uffff]{2,24})(/[^\s<>"'`)\]}]*)?"""
)


MAX_LINKS = 200


def extract_urls(text: str, limit: int = MAX_LINKS) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    spans: list[tuple[int, int]] = []
    for m in _URL_RE.finditer(text):
        u = m.group(0).rstrip(".,;:!?")
        spans.append(m.span())
        if u.lower() not in seen:
            seen.add(u.lower())
            found.append(u)
    for m in _BARE_RE.finditer(text):
        if any(s <= m.start() < e for s, e in spans):
            continue
        host = m.group(1)
        ext = _extract(host)
        if not ext.suffix or not ext.domain:
            continue
        # Skip things like "e.g" or "file.txt": require a real suffix and a path or a known-ish TLD length
        u = (host + (m.group(2) or "")).rstrip(".,;:!?")
        if u.lower() not in seen:
            seen.add(u.lower())
            found.append(u)
        if len(found) >= limit:
            break
    return found[:limit]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def deconfuse(label: str) -> str:
    s = label.lower()
    for src, dst in data.HOMOGLYPHS:
        s = s.replace(src, dst)
    return s


def _scripts(s: str) -> set[str]:
    out = set()
    for ch in s:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            out.add(name.split(" ")[0] if name else "UNKNOWN")
    return out


def _reserved(host: str) -> bool:
    """Names that scammers can't register: .bank.in is issued only to banks, by IDRBT for the RBI
    (circular RBI/2025-26/28), and .gov.in / .nic.in only to government bodies."""
    return host.lower().rstrip(".").endswith((".bank.in", ".gov.in", ".nic.in"))


def registered_domain(host: str) -> str:
    if host.lower().rstrip(".").endswith(".bank.in"):  # newer than the bundled suffix list
        return ".".join(host.lower().rstrip(".").split(".")[-3:])
    ext = _extract(host)
    return ".".join(p for p in (ext.domain, ext.suffix) if p).lower()


def impersonated_brand(host: str) -> str | None:
    """Return the brand this host pretends to be, if it isn't that brand's real domain."""
    host = host.lower().rstrip(".")
    if _reserved(host):
        return None
    reg = registered_domain(host)
    ext = _extract(host)
    sld = ext.domain
    labels = [l for l in host.split(".") if l]
    # Computed once (not per brand): a pasted "host" can hold tens of thousands of labels.
    sub_labels = set(labels[: max(0, len(labels) - len(reg.split(".")))])
    sub_words = {w for l in sub_labels if "-" in l for w in l.split("-")}
    for brand, official in data.BRANDS.items():
        if reg in official:
            return None  # it IS an official domain
    for brand, official in data.BRANDS.items():
        exact_only = brand in data.EXACT_ONLY_BRANDS
        cand = deconfuse(sld)
        stripped = cand.replace("-", "")
        if cand == brand or stripped == brand or brand in cand.split("-"):
            return brand  # exact, or a whole hyphenated word: sbi-kyc-update
        if not exact_only:
            if brand in stripped and len(brand) >= 4:
                return brand  # e.g. paypal-secure-login
            if len(brand) >= 5 and any(w not in data.NOT_LOOKALIKES and levenshtein(w, brand) == 1
                                       for w in {stripped, *cand.split("-")[:8]}):
                return brand  # e.g. paypai, amazn
        # brand used as a subdomain of someone else's domain: paypal.com.evil.xyz
        # or as a word in one: netflix-billing.support-center.info
        if brand in sub_labels or brand in sub_words or any(o.split(".")[0] in sub_labels for o in official):
            return brand
    return None


# ---------------------------------------------------------------- URL analysis
def _split(u: str):
    """urlsplit, for addresses made to be unreadable too. Returns (parts or None, was it readable)."""
    for attempt in (u, unicodedata.normalize("NFKC", u)):
        try:
            parts = urlsplit(attempt)
            parts.hostname  # also parsed lazily
            return parts, attempt == u
        except ValueError:
            continue
    return None, False


def analyse_url(raw: str) -> tuple[UrlFinding, list[Signal]]:
    u = raw if re.match(r"(?i)^[a-z][a-z0-9+.-]*://", raw) else "http://" + raw
    parts, readable = _split(u)
    sigs: list[Signal] = []
    flags: list[str] = []

    def add(id_, sev, title, expl, flag):
        sigs.append(Signal(id_, sev, title, expl, raw))
        flags.append(flag)

    if not readable:
        add("url_malformed", "medium", "Link is damaged or disguised",
            "This link is written in a way normal links never are. It can be a mistake, or a trick to get past scam checks. Don't open it.",
            "damaged link")
    if parts is None:
        return UrlFinding(url=raw, host="", registered_domain="", flags=flags), sigs
    scheme = parts.scheme.lower()
    netloc = parts.netloc
    host = (parts.hostname or "").lower()

    if "@" in netloc:
        add("url_userinfo", "high", "Link hides its real destination",
            "Everything before the '@' in this link is ignored by your browser. It's a trick to make the link look like a trusted site.",
            "hidden destination")

    is_ip = False
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        add("url_ip", "high", "Link points to a bare IP address",
            "Real companies use their own domain name, not a raw number like 192.0.2.10.", "raw IP address")

    try:
        ascii_host = host.encode("idna").decode() if host else host
    except (UnicodeError, OverflowError):
        ascii_host = host
    if "xn--" in ascii_host or any(ord(c) > 127 for c in host):
        display = host
        if "xn--" in host:
            try:
                display = host.encode().decode("idna")
            except (UnicodeError, OverflowError):  # OverflowError: Python's decoder on invalid names
                pass
        scripts = _scripts(display.replace(".", ""))
        sev = "high" if len(scripts) > 1 or impersonated_brand(deconfuse_unicode(display)) else "medium"
        add("url_idn", sev, "Link uses look-alike foreign characters",
            "This web address contains non-English letters that can look identical to normal ones (e.g. Cyrillic 'а' vs Latin 'a').",
            "look-alike characters")

    reg = registered_domain(host) if not is_ip else host
    if not is_ip and host:
        brand = impersonated_brand(host) or impersonated_brand(deconfuse_unicode(host))
        if brand:
            official = ", ".join(sorted(data.BRANDS[brand])[:2])
            add("url_impersonation", "high", f"Fake {label(brand)} link",
                f"This link mentions {label(brand)} but goes to '{reg}', which is not theirs. The real site is {official}.",
                f"impersonates {brand}")

        tld = host.rsplit(".", 1)[-1]
        if tld in data.RISKY_TLDS:
            add("url_risky_tld", "medium", f"Unusual web address ending (.{tld})",
                f"Addresses ending in .{tld} are cheap and very common in scams. Legitimate banks and stores rarely use them.",
                f".{tld} domain")
        if reg in data.URL_SHORTENERS:
            add("url_shortener", "medium", "Shortened link hides where it goes",
                "Link shorteners hide the real destination. Scammers use them to disguise fake sites.", "shortened link")
        if any(host == s or host.endswith("." + s) for s in data.ABUSED_HOSTING_SUFFIXES):
            add("url_free_hosting", "medium", "Hosted on a free website service",
                "Anyone can make a page on this service in minutes. Real companies don't host their login pages there.",
                "free hosting")
        if host.count(".") >= 4:
            add("url_deep_subdomains", "low", "Very long, layered web address",
                "Long chains of words before the real domain are used to push the true site name out of view.",
                "many subdomains")

    path = (parts.path or "").lower()
    if path.endswith(data.DANGEROUS_EXTENSIONS):
        ext = path.rsplit(".", 1)[-1]
        add("url_download", "high", f"Link downloads an app or program (.{ext})",
            "Installing apps from links in messages is how phones and PCs get taken over. Only install apps from the official app store.",
            "downloads a file")

    bait = [w for w in data.URL_BAIT_WORDS if w in (host + path)]
    if bait and (sigs or scheme == "http"):
        add("url_bait_words", "low", "Link asks you to log in or verify",
            f"The link contains words like '{bait[0]}', typical of fake sign-in pages.", "login bait")

    if scheme == "http" and raw.lower().startswith("http://") and bait:
        add("url_no_tls", "medium", "Login link without encryption (http)",
            "A page asking for details over plain http:// isn't encrypted. No real bank does this.", "no HTTPS")

    return UrlFinding(url=raw, host=host, registered_domain=reg, flags=flags), sigs


_CONFUSABLE_UNICODE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ԁ": "d", "ɡ": "g", "ⅼ": "l", "ｏ": "o", "ӏ": "l", "ѕ": "s", "ԛ": "q", "ԝ": "w", "ɑ": "a",
})


def deconfuse_unicode(s: str) -> str:
    return unicodedata.normalize("NFKC", s).translate(_CONFUSABLE_UNICODE)


# ---------------------------------------------------------------- text analysis
def analyse_text(text: str) -> list[Signal]:
    sigs = []
    if secret := patterns.secret_request(text):
        severity, evidence = secret
        if severity == "high":
            title, why = ("Asks for your OTP, PIN or password",
                          "No bank, app or government office will ever ask you to share an OTP, PIN, CVV or password by message or call.")
        else:
            title, why = ("Mentions an OTP, PIN or password",
                          "Never pass one on. Anyone who asks for it, whatever the reason, is trying to get into your account.")
        sigs.append(Signal("txt_credentials", severity, title, why, evidence[:80]))
    sigs += [Signal(r.id, r.severity, r.title, r.explanation, hit[:80]) for r, hit in patterns.matches(text)]
    return sigs


# ---------------------------------------------------------------- email analysis
_HEADER_HINT = re.compile(r"^(received|from|return-path|authentication-results|message-id|reply-to|subject|dkim-signature):", re.I | re.M)


def looks_like_raw_email(text: str) -> bool:
    head = text[:5000]
    return len(set(m.group(1).lower() for m in _HEADER_HINT.finditer(head))) >= 3


def _domain_of(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    return registered_domain(email_addr.rsplit("@", 1)[-1]) if "@" in email_addr else ""


def analyse_email(raw: str) -> tuple[list[Signal], str]:
    msg = Parser(policy=policy.default).parsestr(raw)
    sigs: list[Signal] = []

    from_hdr = str(msg.get("From", ""))
    display, from_addr = parseaddr(from_hdr)
    from_dom = _domain_of(from_hdr)

    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", []) or []).lower()
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(fail|softfail|permerror|none)\b", auth)
        if m:
            sev = "high" if mech == "dmarc" or m.group(1) == "fail" else "medium"
            sigs.append(Signal(f"email_{mech}_{m.group(1)}", sev,
                               f"Sender check failed ({mech.upper()}={m.group(1)})",
                               f"The receiving mail server could not confirm this email really came from {from_dom or 'the claimed sender'}. Forged senders fail this check.",
                               f"{mech}={m.group(1)}"))

    reply_dom = _domain_of(str(msg.get("Reply-To", "")))
    if reply_dom and from_dom and reply_dom != from_dom:
        sigs.append(Signal("email_replyto_mismatch", "medium", "Replies go to a different address",
                           f"The email says it's from {from_dom}, but your reply would go to {reply_dom}.",
                           f"Reply-To: {reply_dom}"))

    rp_dom = _domain_of(str(msg.get("Return-Path", "")))
    if rp_dom and from_dom and rp_dom != from_dom and not sigs:
        sigs.append(Signal("email_returnpath_mismatch", "low", "Sent through a different domain",
                           f"The technical sender ({rp_dom}) differs from the visible one ({from_dom}). Often harmless (newsletters), but worth noting.",
                           f"Return-Path: {rp_dom}"))

    if from_dom:
        brand = impersonated_brand(from_dom)
        if brand:
            sigs.append(Signal("email_sender_lookalike", "high", f"Sender address imitates {label(brand)}",
                               f"The sender's domain '{from_dom}' is made to look like {label(brand)}, but it isn't theirs.", from_addr))
    disp = deconfuse(re.sub(r"[^a-z0-9]", "", display.lower()))
    for brand, official in data.BRANDS.items():
        if brand in disp and from_dom and from_dom not in official:
            sev = "high" if from_dom in data.FREEMAIL else "medium"
            sigs.append(Signal("email_display_spoof", sev, f"Name says {label(brand)}, address doesn't",
                               f"It shows the name '{display}' but was sent from {from_addr}. {label(brand)} sends from {', '.join(sorted(official)[:2])}.",
                               from_hdr[:120]))
            break

    body_parts = []
    for part in msg.walk() if msg.is_multipart() else [msg]:
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            try:
                content = part.get_content()
            except (LookupError, ValueError):
                continue
            if ctype == "text/html":
                hrefs = re.findall(r"""href\s*=\s*["']([^"']+)""", content, re.I)
                # [^<>] (not [^>]): with "<" excluded each match attempt stops at the next "<",
                # so a run of unclosed "<" is linear instead of quadratic (found by test_redos).
                content = re.sub(r"<[^<>]*>", " ", content) + "\n" + "\n".join(hrefs)
            body_parts.append(content)
        fn = part.get_filename()
        if fn and fn.lower().endswith(data.DANGEROUS_EXTENSIONS + (".html", ".htm", ".svg")):
            sigs.append(Signal("email_risky_attachment", "high", "Risky attachment",
                               f"The attachment '{fn}' can run code or open a fake login page when opened.", fn))
    body = str(msg.get("Subject", "")) + "\n" + "\n".join(body_parts)
    return sigs, body


# ---------------------------------------------------------------- UPI payment requests
_UPI_RE = re.compile(r"(?i)\bupi://pay\?[^\s\"'<>]+")


def analyse_upi(text: str) -> list[Signal]:
    """A UPI 'pay' link or QR always takes money FROM whoever scans it.
    Scammers tell victims to scan it 'to receive' a refund or payment."""
    m = _UPI_RE.search(text)
    if not m:
        return []
    from urllib.parse import parse_qs

    q = {k.lower(): v[0] for k, v in parse_qs(m.group(0).split("?", 1)[1].split("#", 1)[0]).items()}
    payee = q.get("pa", "unknown")[:80]
    name = q.get("pn", "")[:60]
    amount = q.get("am")
    who = f"{name} ({payee})" if name else payee
    amt = f"₹{amount} " if amount else "money "
    sigs = [Signal("upi_pay_request", "medium", "This is a payment request: you would PAY",
                   f"Scanning this and entering your UPI PIN sends {amt}from your account to {who}. "
                   "You never need to scan a QR or enter a PIN to receive money.", m.group(0)[:120])]
    if re.search(r"(?i)\b(receive|refund|cash ?back|won|prize|reward|credited|get paid|payment for your (item|order))\b", text):
        sigs.append(Signal("upi_receive_trick", "high", "'Scan to receive money' trick",
                           "The message says you'll receive money, but this code takes money from you. This is one of the most common UPI scams.",
                           None))
    return sigs


# ---------------------------------------------------------------- pipeline
@dataclass
class Collected:
    signals: list[Signal]
    urls: list[UrlFinding]
    kind: str
    text: str


def collect(text: str, source: str = "paste") -> Collected:
    """Offline analysis: everything we can tell without touching the network."""
    signals: list[Signal] = []
    if m := _HIDDEN_IN_WORD.search(text):
        signals.append(Signal("txt_hidden_chars", "medium", "Invisible characters hidden inside words",
                              "Ordinary messages don't have these. They are used to get past spam and scam filters.",
                              text[max(0, m.start() - 20):m.end() + 20].translate(_INVISIBLE)))
    text = text.translate(_INVISIBLE)
    kind = "qr" if source == "qr" else "message"
    body = text
    if looks_like_raw_email(text):
        kind = "email"
        try:
            email_sigs, body = analyse_email(text)
        except Exception:  # the standard library's email parser can fail on headers built to break it
            email_sigs = [Signal("email_malformed", "medium", "This email is damaged or disguised",
                                 "Some of its technical details can't be read. That can be a trick to get past checks.", None)]
        signals.extend(email_sigs)

    clean = refang(body)
    signals.extend(analyse_text(plain_letters(clean)))
    signals.extend(analyse_upi(clean))

    url_findings: list[UrlFinding] = []
    links = extract_urls(_UPI_RE.sub(" ", clean), MAX_LINKS + 1)
    if len(links) > MAX_LINKS:
        signals.append(Signal("url_too_many", "medium", f"More than {MAX_LINKS} links",
                              f"Aegis checked the first {MAX_LINKS}. A long list can be used to bury a bad link, so check the one you want to open by itself.",
                              None))
    for u in links[:MAX_LINKS]:
        uf, us = analyse_url(u)
        url_findings.append(uf)
        signals.extend(us)
    return Collected(signals, url_findings, kind, clean)


def _known_good(reg: str) -> bool:
    return _reserved("." + reg) or reg in data.URL_SHORTENERS or any(reg in official for official in data.BRANDS.values())


def online_targets(c: Collected) -> dict:
    """What the scanner worker should look up. Official brand domains are skipped."""
    domains, shorts, urls = [], [], []
    for f in c.urls:
        reg = f.registered_domain
        if reg in data.URL_SHORTENERS:
            shorts.append(f.url)
        elif reg and not _known_good(reg) and not f.host.replace(".", "").isdigit():
            domains.append(reg)
        urls.append(f.url if "://" in f.url else "http://" + f.url)
    return {"domains": list(dict.fromkeys(domains))[:10], "short_links": shorts[:10], "urls": urls[:20]}


def online_signals(c: Collected, online: dict) -> list[Signal]:
    sigs: list[Signal] = []
    for dom, info in (online.get("domains") or {}).items():
        age = info.get("age_days")
        if age is None:
            continue
        when = "today" if age == 0 else f"{age} day{'s' if age != 1 else ''} ago"
        if age <= 30:
            sigs.append(Signal("online_new_domain", "high", f"Website was created {when}",
                               f"'{dom}' was registered on {info.get('created')}. Scam sites are usually days or weeks old; real banks and stores have had their sites for years.",
                               dom))
        elif age <= 180:
            sigs.append(Signal("online_young_domain", "medium", f"Website is only {age} days old",
                               f"'{dom}' was registered on {info.get('created')}. Young websites deserve extra caution.", dom))

    for s in online.get("short_links") or []:
        dest = s.get("destination")
        if dest:
            uf, us = analyse_url(dest)
            c.urls.append(UrlFinding(url=dest, host=uf.host, registered_domain=uf.registered_domain,
                                     flags=["reached via short link"] + uf.flags))
            for x in us:
                x.evidence = f"{s['url']} → {dest}"
                sigs.append(x)
        elif s.get("error") == "link_removed":
            sigs.append(Signal("online_short_removed", "low", "Short link was taken down",
                               "The link shortener has removed this link, which often happens after it's reported for abuse.", s["url"]))

    for url, threats in (online.get("safe_browsing") or {}).items():
        kinds = ", ".join(t.replace("_", " ").lower() for t in threats)
        sigs.append(Signal("online_blocklisted", "high", "Link is on a known-dangerous list",
                           f"Google Safe Browsing lists this link as dangerous ({kinds}).", url))
    return sigs


def _advice(verdict: str, ids: set[str], kind: str) -> list[str]:
    out: list[str] = []
    if verdict == "no_red_flags":
        out.append(("There is something to check here, and no tool can be 100% sure." if ids else
                    "We didn't find common scam signs, but no tool can be 100% sure.") +
                   " If it asks for money or codes, check with the sender through a number or app you already trust.")
        out.append("This check looks for known tricks. It can miss new ones, and friendly chats that only ask for money later.")
        if kind == "qr":
            out.append("QR codes in public places (parking, posters) can be stickers placed over the real one. Check the address before paying.")
        return out
    out.append("Don't click the links, call numbers, or reply to this message." if kind != "qr"
               else "Don't open or pay with this QR code.")
    if ids & {"upi_pay_request", "upi_receive_trick"}:
        out.append("To receive money you never scan a QR code or enter your UPI PIN. Entering your PIN always sends money.")
    if ids & {"txt_credentials"}:
        out.append("Never share an OTP, PIN, CVV or password with anyone, even if they say they're from your bank.")
    if ids & {"txt_new_number", "txt_emergency", "txt_boss_payment"}:
        out.append("Call the person on the number you already have. If you can't reach them, ask something only they would know.")
    if "txt_utility" in ids:
        out.append("Check your bill in the company's own app, or call the number printed on an old bill. Not the number in this message.")
    if "txt_blackmail" in ids:
        out.append("Don't pay and don't reply. Keep screenshots, tell someone you trust, and report it. Paying usually brings more demands.")
    if "txt_investment" in ids:
        out.append("Before investing, look the adviser up on SEBI's own website. Never send money to a personal account or UPI ID.")
    if ids & {"txt_payment", "txt_job", "txt_prize"}:
        out.append("Don't pay any 'fee' to receive money, a prize or a job. Real ones never ask for this.")
    if ids & {"txt_remote", "url_download", "txt_apk", "txt_tech_support"}:
        out.append("Don't install any app they suggest. If you already did, uninstall it and disconnect from the internet.")
    if any(i.startswith("url_impersonation") or i.startswith("email_") for i in ids):
        out.append("To check your account, open the official app or type the company's website yourself.")
    if "txt_digital_arrest" in ids:
        out.append("Hang up. Police and courts don't do video-call arrests. In India report it at cybercrime.gov.in or call 1930.")
    out.append("If you already shared details or paid: call your bank right away to block the card/account, then report it (India: 1930 / cybercrime.gov.in).")
    return out


def finalize(c: Collected, online: dict | None = None, online_status: dict | None = None) -> Result:
    signals = list(c.signals)
    if online:
        signals.extend(online_signals(c, online))

    # De-duplicate by signal id, keeping the most severe instance.
    order = {"high": 0, "medium": 1, "low": 2}
    best: dict[str, Signal] = {}
    for s in signals:
        if s.id not in best or order[s.severity] < order[best[s.id].severity]:
            best[s.id] = s
    signals = sorted(best.values(), key=lambda s: order[s.severity])

    score = sum(WEIGHT[s.severity] for s in signals)
    ids = set(best)
    # Classic combos that are almost always scams.
    if "txt_credentials" in ids and ({"txt_urgency", "txt_threat", "txt_kyc"} & ids):
        score += 20
    if c.urls and ({"txt_threat", "txt_urgency"} & ids) and any(f.flags for f in c.urls):
        score += 10
    if "upi_receive_trick" in ids:  # 'scan to receive' + a pay request is the scam itself
        score += 20
    score = min(score, 100)

    if score >= 60:
        verdict, headline = "likely_scam", "This looks like a scam"
    elif score >= 25:
        verdict, headline = "suspicious", "Be careful: this is suspicious"
    else:
        verdict = "no_red_flags"
        headline = "Check before you act" if signals else "No obvious scam signs found"

    n_high = sum(1 for s in signals if s.severity == "high")
    if signals:
        summary = f"We found {len(signals)} warning sign{'s' if len(signals) != 1 else ''}" + (
            f", {n_high} of them serious." if n_high else ".")
    else:
        summary = "Nothing in this message matched known scam patterns."

    return Result(verdict, score, headline, summary, signals, c.urls, _advice(verdict, ids, c.kind), c.kind,
                  online_status)


def analyse(text: str, source: str = "paste") -> Result:
    """Offline-only analysis."""
    return finalize(collect(text, source))
