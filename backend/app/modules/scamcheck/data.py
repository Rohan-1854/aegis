"""Reference data for Scam Check. Keep lists short, curated and reviewed;
they're a first line, not the whole defence."""

# brand keyword -> official registrable domains
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "google": {"google.com", "google.co.in", "gmail.com", "youtube.com", "goo.gl", "googleusercontent.com", "googleapis.com", "gstatic.com", "withgoogle.com"},
    "gmail": {"gmail.com", "google.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "office365.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com", "office.com"},
    "office365": {"office.com", "microsoft.com", "office365.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amzn.to", "amazon.ca", "amazonaws.com", "media-amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "fb.me"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "linkedin": {"linkedin.com", "lnkd.in"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "hsbc": {"hsbc.com", "hsbc.co.in", "hsbc.co.uk"},
    "onlinesbi": {"onlinesbi.sbi", "sbi.co.in"},
    "sbi": {"onlinesbi.sbi", "sbi.co.in", "sbicard.com", "sbi"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfclife.com", "hdfcergo.com", "hdfcfund.com", "hdfcsec.com"},
    "icici": {"icicibank.com", "icicidirect.com", "iciciprulife.com", "icicilombard.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "airtel": {"airtel.in"},
    "jio": {"jio.com"},
    "irctc": {"irctc.co.in"},
    "incometax": {"incometax.gov.in"},
    "indiapost": {"indiapost.gov.in"},
    "flipkart": {"flipkart.com"},
    "parivahan": {"parivahan.gov.in"},
    "echallan": {"parivahan.gov.in"},
    "pmkisan": {"pmkisan.gov.in"},
    "uidai": {"uidai.gov.in"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "yahoo": {"yahoo.com"},
}

BRAND_LABELS = {
    "sbi": "SBI", "onlinesbi": "SBI", "hdfcbank": "HDFC Bank", "icicibank": "ICICI Bank", "hdfc": "HDFC", "icici": "ICICI", "axisbank": "Axis Bank",
    "paypal": "PayPal", "icloud": "iCloud", "linkedin": "LinkedIn", "whatsapp": "WhatsApp", "dhl": "DHL",
    "fedex": "FedEx", "usps": "USPS", "wellsfargo": "Wells Fargo", "bankofamerica": "Bank of America",
    "hsbc": "HSBC", "phonepe": "PhonePe", "irctc": "IRCTC", "incometax": "Income Tax Dept.",
    "indiapost": "India Post", "metamask": "MetaMask", "parivahan": "Parivahan (traffic fines)", "echallan": "e-Challan",
    "pmkisan": "PM-KISAN", "uidai": "UIDAI (Aadhaar)", "docusign": "DocuSign", "office365": "Office 365",
    "youtube": "YouTube", "jio": "Jio",
}

# Single words that are also common English words: only match on exact label,
# never as substrings, to avoid false alarms ("chase" in "purchase").
EXACT_ONLY_BRANDS = {"chase", "apple", "steam", "jio", "dhl", "adobe", "sbi", "hdfc", "icici"}

# Ordinary words and unrelated companies one letter away from a brand (binance, gmail, icloud, kotak, google).
NOT_LOOKALIKES = {"finance", "email", "cloud", "kodak", "goggle", "boogle"}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
    "ow.ly", "buff.ly", "tiny.cc", "rebrand.ly", "s.id", "t.ly", "v.gd", "shorturl.gg",
}

# TLDs heavily over-represented in phishing feeds (Spamhaus / Interisle reports).
RISKY_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga", "work",
    "support", "rest", "cam", "icu", "buzz", "sbs", "cfd", "loan", "kim", "monster", "quest", "bond",
}

# Free hosting / tunnelling services often abused to host phishing pages.
ABUSED_HOSTING_SUFFIXES = (
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev", "pages.dev", "web.app",
    "firebaseapp.com", "glitch.me", "netlify.app", "vercel.app", "000webhostapp.com",
    "weebly.com", "wixsite.com", "blogspot.com", "github.io", "duckdns.org", "replit.app",
    "r2.dev", "ipfs.io", "square.site", "godaddysites.com",
)

FREEMAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com",
            "proton.me", "protonmail.com", "icloud.com", "rediffmail.com", "gmx.com", "yandex.com"}

DANGEROUS_EXTENSIONS = (".apk", ".exe", ".scr", ".msi", ".js", ".vbs", ".bat", ".cmd",
                        ".iso", ".img", ".jar", ".hta", ".lnk", ".ps1", ".xapk")

URL_BAIT_WORDS = ("login", "signin", "verify", "secure", "update", "account", "wallet",
                  "kyc", "unlock", "confirm", "billing", "password", "auth", "recover")

# Visually confusable substitutions, applied when comparing a label to brand names.
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"),
              ("5", "s"), ("7", "t"), ("8", "b"), ("$", "s"), ("@", "a"), ("!", "i"), ("|", "l")]

REMOTE_ACCESS_APPS = ("anydesk", "teamviewer", "quicksupport", "rustdesk", "airdroid", "ultraviewer")
