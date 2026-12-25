"""What Scam Check looks for in the words of a message (English, Hindi and Hinglish).

A rule matches when every pattern in `all_of` appears, each pair at most NEAR characters apart. That
lets a rule say "a code" next to "send it to me" instead of reacting to the word OTP alone, and keeps
a long email from matching on words that have nothing to do with each other.

Speed matters: anyone can paste 100,000 characters. Every gap inside a pattern is bounded, distances are
compared in one pass, and tests/test_redos.py pumps the words used here. Devanagari patterns avoid \\b,
because Python does not count Hindi vowel signs as word characters.

The scam types follow public warnings from I4C, Sanchar Saathi, RBI, PIB Fact Check and Indian banks
(sources in readme/scam-check.md).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.modules.scamcheck import data

NEAR = 200


def _rx(*parts: str) -> re.Pattern:
    return re.compile("|".join(parts), re.I)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    explanation: str
    all_of: tuple[re.Pattern, ...]


SECRET = _rx(r"\b(otp|one[- ]time (?:pass(?:word|code)|code)|cvv|upi pin|atm pin|m?pin|(?<!wifi )(?<!wi-fi )password|passcode|e-?sim (?:code|number)"
             r"|(?:verification|security|login|\d[- ]digit) code|login details)\b",
             "ओटीपी", "ओ टी पी", "पासवर्ड", "सीवीवी", "यूपीआई पिन", "एटीएम पिन")
# Asking for it, as opposed to mentioning it.
HAND_OVER = _rx(r"\b(share|send|tell|give|provide|enter|submit|forward|read (?:out|me)|reply with|confirm|type)\b",
                r"\b(bata(?:o|iye|ye|ao|yen|en|na)|bhej(?:o|iye|e|en|na|do)?|(?:share|send) (?:kare|karo|kijiye)|de do|dijiye)\b",
                "बताएं", "बताएँ", "बताइए", "बताओ", "बता दें", "भेजें", "भेजिए", "भेज दें", "शेयर करें", "साझा करें", "दर्ज करें")
# "Do not share this OTP", "SBI never asks for your PIN", "किसी को न बताएं": advice, not a request.
SAFETY_ADVICE = _rx(
    r"\b(?:do not|don'?t|dont|never|no one|nobody|not|won'?t)\b[^.!?;,\n]{0,40}\b(?:share|ask|tell|give|disclose|send|reveal|forward)\w*[^.!?;\n]{0,70}",
    r"\b(?:share|bata|batana|send) (?:na|mat|nahi) (?:kare|karen|karein|karo)\b", r"\b(?:na|mat|nahi) (?:bata|share|bhej)\w*",
    r"(?:साझा|शेयर)\s*(?:न|ना|मत|नहीं)\s*(?:कर|कि)[^\s।]{0,6}", r"(?:न|ना|मत|नहीं)\s*(?:बता|साझा|शेयर|भेज|मांग|माँग)[^\s।]{0,6}")
# A code being delivered to its owner: "482913 is your OTP".
# The one code people really are asked to pass on: at the door, once the goods are in their hands.
HANDOVER_CODE = _rx(r"\b(?:only )?(?:after|once|when) (?:you |we )?(?:get|receiv|deliver|check|the (?:package|parcel|order) (?:is|has))\w*", r"\bat the time of delivery\b",
                    r"\bwith (?:your|the) (?:driver|captain)\b")
CODE_DELIVERY = _rx(r"\b\d{4,8} is (?:your|the)\b", r"\b(?:otp|code|password)\b[^.!?\n]{0,60}\bis:? \d{4,8}\b", r"\b(?:otp|code):? \d{4,8}\b")

URGENT = _rx(
    r"\b(urgent(?:ly)?|immediate(?:ly)?|act now|right away|asap|last chance|final (?:notice|warning|reminder)"
    r"|(?:with)?in (?:the next )?\d+\s*(?:hours?|hrs?|minutes?|mins?)|expir(?:es?|ing) (?:today|tonight|soon)|today only|by (?:today|tonight)"
    r"|(?:block|suspend|disconnect|deactivat|clos|expir)\w* (?:today|tonight)|pay (?:now|today|in \d+ hours?|in one hour))\b",
    r"\b(turant|jaldi (?:kare|karo|se)|abhi ke abhi|aaj hi|aaj raat)\b", "तुरंत", "तुरन्त", "तत्काल", "आज ही", "आज रात", "अभी कॉल", "जल्दी करें")

POWER = _rx(r"\b(electricity|electric|power|bijli|bijlee|gas|water)\b", "बिजली", "गैस कनेक्शन")
CUT_OFF = _rx(r"\b(disconnect\w*|cut off|be cut|kat (?:jay|jaay|di|diya|jae)\w*|kaat (?:di|do)\w*)\b", "काट", "कट जा", "कट जाए", "बंद कर दी", "बंद हो जा")
CALL_SOMEONE = _rx(r"\b(call|contact|phone|whatsapp|sampark)\b[^.!?\n]{0,60}(?:\+?\d[\d \-]{8,}|officer|number)",
                   r"(?:\+91[ -]?)?[6-9]\d{4}[ -]?\d{5}\s*(?:par|पर)", r"(?:कॉल|संपर्क|फोन)[^।\n]{0,40}\d{10}", r"\d{10}\s*पर")

MONEY = _rx(r"\b(money|cash|rs\.? ?\d|inr ?\d|lakhs?|rupees|payment|paise|paisa|upi|\d{4,7}|\d{1,3}(?:,\d{2,3}){1,3})\b", r"₹ ?\d", "पैसे", "रुपये", "रुपए")
NEED_IT = _rx(r"\b(need|send|transfer|pay|lend|bhej(?:o|do|na|iye)?|chahiye|help me)\b", "भेज", "चाहिए")
SEND_IT = _rx(r"\b(send|transfer|need|bhej(?:o|do|na|iye)?|chahiye)\b", "भेज", "चाहिए")
NEW_NUMBER = _rx(r"\b(?:this is|save|here'?s|using) my (?:new|temporary|temp|other|friend'?s) (?:number|phone|no)\b", r"\bmy new (?:number|phone)\b",
                 r"\b(?:my )?(?:phone|mobile|cell) (?:is |got |has |was )?(?:broken?|broke|lost|damaged|stolen|fell)\b",
                 r"\b(?:mera|yeh mera|ye mera) (?:naya|new) number\b", "मेरा नया नंबर")

CHAT_APP = _rx(r"\b(whatsapp|telegram|wa\.me|t\.me)\b", "व्हाट्सएप", "टेलीग्राम")
JOIN_IN = _rx(r"\b(join|contact|message|msg|add|text|reach|dm|link)\b", "जुड़ें", "संपर्क")
JOB = _rx(r"\b(work (?:from|at) home|part[- ]?time (?:job|work)|daily (?:income|earnings?|salary|payout)|earn (?:up ?to )?(?:rs\.?|inr|₹|\$)\s?\d+"
          r"|(?:rs\.?|₹)?\s?\d[\d,]* ?/?-? ?(?:daily|per day|a day)|lik(?:e|ing) (?:videos|youtube|posts)|(?:simple|online|easy) tasks?|telegram task|(?:rate|review) (?:hotels|restaurants|places|products)|per (?:review|like|task|rating)"
          r"|ghar baithe (?:kama|paise)\w*)\b", "घर बैठे", "पार्ट टाइम")

INVEST = _rx(r"\b(guaranteed (?:\w+ ){0,2}(?:profits?|returns?|income)|(?:profits?|returns?) guaranteed|assured returns?|double your (?:money|investment)|sure[- ]shot"
             r"|\d{2,5} ?% (?:\w+ )?(?:profits?|returns?|gains?)|(?:vip|premium|insider) (?:\w+ ){0,2}(?:stock|trading|share|crypto) (?:group|tips?|calls?)"
             r"|paisa double)\b", "गारंटीड", "पैसा डबल", "पैसे डबल")

INTIMATE = _rx(r"\b(?:private|nude|naked|intimate|obscene|personal) (?:videos?|photos?|pictures?|pics|clips?|chats?)\b", "अश्लील", "न्यूड")
RELATIVE = _rx(r"\b(mummy|mumma|mom|mum|maa|papa|dad|daddy|beta|bhaiya|didi|uncle|aunty|your (?:son|daughter|child|husband|wife|brother|sister|father|mother)|aapka (?:beta|bhai)|aapki beti)\b",
               "मम्मी", "पापा", "आपका बेटा", "आपके बेटे", "आपकी बेटी")
TROUBLE = _rx(r"\b(accident|hospital|police|arrested|kidnapp?ed|in custody|jail|thane|emergency)\b", "एक्सीडेंट", "दुर्घटना", "अस्पताल", "पुलिस")
CANT_TALK = _rx(r"\b(?:in a meeting|can(?:'?t|not) (?:talk|take calls?|speak)|don'?t call|only (?:text|message|whatsapp))\b")
FORTUNE = _rx(r"\b(?:donat(?:e|ion)|inherit(?:ance)?|next of kin|unclaimed (?:funds?|money)|widow)\b")
FORTUNE_SUM = _rx(r"\b(?:million|billion|crores?)\b")
REPLY_DETAILS = _rx(r"\b(?:reply|contact me|get back to me|your (?:full )?(?:name|address|details))\b")
SOLDIER = _rx(r"\b(army|crpf|cisf|bsf|military|navy|air ?force) (?:officer|man|jawan|personnel|person|camp|cantt?)\b", r"\bin (?:the )?(?:indian )?(?:army|crpf|cisf|bsf)\b")
ADVANCE = _rx(r"\b(advance|token (?:amount|money)|transport(?:ation)? (?:charge|cost|fee)s?|gate ?pass|courier charges?|booking amount|refundable)\b")
FAKE_OFFICER = _rx(r"\b(?:this is|i am|i'm|speaking|calling from) (?:\w+ ){0,3}(?:inspector|officer|police|cbi|customs|narcotics|cyber ?crime|cyber cell|enforcement directorate)\b")
CASE_OR_CALL = _rx(r"\b(fir|case|complaint|warrant|skype|video call|enquiry|inquiry|investigation|statement|aadhaar)\b")
GIFT = _rx(r"\b(gifts?|parcel|package|courier|consignment)\b")
CUSTOMS = _rx(r"\bcustoms\b", "कस्टम")
PAY = _rx(r"\b(pay|payment|charges?|fees?|clearance|deposit)\b")
BY_MISTAKE = _rx(r"\b(accident(?:al)?ly|by mistake|mistakenly|wrongly|galti se)\b", "गलती से")
SEND_BACK = _rx(r"\b(?:(?:send|transfer|pay|give) (?:it |me |the money |the amount )?back|return (?:it|the money|the amount|my money)|refund (?:it|me)|(?:wapas|vapas) (?:kar|bhej|kr)\w*)\b", "वापस")
INFECTED = _rx(r"\b(?:virus(?:es)?|infected|malware|trojan|compromised)\b")
DEVICE = _rx(r"\b(computer|laptop|pc|phone|device|windows|system)\b")
PHONE_US = _rx(r"\b(?:call|contact|dial|helpline|toll[- ]?free)\b[^.!?\n]{0,60}\d[\d \-]{6,}")
PRESS = _rx(r"\b(?:press|dial) (?:\d|zero|one|two|nine)\b[^.!?\n]{0,40}\b(?:speak|talk|connect|officer|police|agent|more|avoid)\b")

BLACKMAIL = _rx(
    r"\b(?:or(?: else)?|otherwise),? (?:i|we)(?: will|'ll|’ll)? (?:send|share|post|leak|upload|publish|forward|expose|viral)\b",
    r"\b(?:photos?|videos?|pictures?|pics|clip) (?:will be sent )?(?:to|with) (?:all )?(?:of )?your (?:contacts?|contact list|friends|relatives)\b",
    r"\b(?:hacked|access(?:ed)? to|control of) your (?:web ?cam|camera|device|phone|computer)\b", r"\brecorded (?:you|a video of you)\b",
    r"\bmorphed (?:photos?|pictures?|images?)\b", r"(?:फोटो|वीडियो)[^।\n]{0,30}वायरल", r"\b(?:photo|video)s? viral\b", r"\b(?:goes?|go|make (?:it|them|this)) viral (?:to|on|among)\b")

APK = _rx(r"\b[\w\-]{0,60}\.(?:apk|xapk)\b", r"\b(?:install|download)\b[^.!?\n]{0,30}\bapk\b", r"\bapk (?:file|download)\b")

BANK_DETAILS = _rx(r"\b(?:bank (?:account )?|account |card |debit card |credit card )(?:details|number|information)\b", "खाता नंबर", "बैंक विवरण", "कार्ड नंबर")

ACCOUNT = _rx(r"\b(accounts?|card|sim|khata|a/c|netbanking|service|number|membership|subscription|upi|voter id|licen[cs]e|pension)\b", "खाता", "खाते", "सिम", "कार्ड", "अकाउंट")
SHUT = _rx(r"\b(?:will be|has been|have been|is|gets?|getting|to be|be|kar(?:na)?|ho)\s+(?:\w+ ){0,1}(?:suspend|block|lock|clos|deactivat|terminat|disconnect|freez|frozen|cancel|band)\w*",
           r"\b(?:suspension|deactivation|disconnection)\b", r"\b(?:id|card|account|licen[cs]e|pension) (?:cancelled|blocked|suspended|expired|will stop)\b", r"\b(?:band|block) (?:ho|kar) (?:jay|jaay|diya|di|raha|jae)\w*",
           r"(?:बंद|ब्लॉक|निलंबित|सस्पेंड) (?:हो|कर|किया)")

RULES: tuple[Rule, ...] = (
    Rule("txt_utility", "high", "'Your power will be cut' message",
         "Power and gas companies don't text a personal number to call before cutting you off. Check your bill in the "
         "company's own app, or call the number printed on an old bill.", (POWER, CUT_OFF, CALL_SOMEONE)),
    Rule("txt_new_number", "high", "'This is my new number' and a request for money",
         "Scammers pretend to be your child, relative or friend on a new number. Call the person on the number you already have "
         "before sending anything.", (NEW_NUMBER, NEED_IT, MONEY)),
    Rule("txt_investment", "high", "Promises guaranteed profit",
         "No real investment can promise a profit. Fake trading groups show made-up gains, then block you when you try to withdraw.", (INVEST,)),
    Rule("txt_blackmail", "high", "Threatens to share your photos or videos",
         "This is blackmail. Paying usually leads to more demands. Don't reply, keep screenshots, and report it: in India call 1930 or use "
         "cybercrime.gov.in.", (BLACKMAIL,)),
    Rule("txt_blackmail", "high", "Threatens to share your photos or videos",
         "This is blackmail. Paying usually leads to more demands. Don't reply, keep screenshots, and report it: in India call 1930 or use "
         "cybercrime.gov.in.", (INTIMATE, NEED_IT, MONEY)),
    Rule("txt_emergency", "high", "An emergency and a request for money",
         "It may be real, but scammers invent accidents and arrests so you pay before checking, and can even copy a voice. Hang up and call "
         "the person, or someone near them, on a number you already have.", (TROUBLE, RELATIVE, SEND_IT, MONEY)),
    Rule("txt_digital_arrest", "high", "'Digital arrest' or fake officer",
         "Police, CBI, customs or courts never 'arrest' anyone over a video call or ask for money to clear your name.", (FAKE_OFFICER, CASE_OR_CALL)),
    Rule("txt_customs_gift", "high", "A gift or parcel stuck at customs",
         "Someone you met online 'sends a gift', then a fake customs officer asks for a fee. There is no gift, and the fees never stop.", (GIFT, CUSTOMS, PAY)),
    Rule("txt_sent_by_mistake", "high", "'I sent you money by mistake'",
         "Check your balance in your own bank app first, not in the message. If money really came, ask your bank to reverse it instead of sending it yourself.",
         (BY_MISTAKE, SEND_BACK, MONEY)),
    Rule("txt_boss_payment", "high", "Someone who 'can't talk' wants a payment",
         "Scammers pose as your boss or a colleague and say they can't take calls so you won't check. Call them on the number you already have.",
         (CANT_TALK, SEND_IT, MONEY)),
    Rule("txt_fortune", "high", "A stranger offers you a fortune",
         "Donations and inheritances from strangers don't exist. They ask for your details first and then for fees.", (FORTUNE, FORTUNE_SUM, REPLY_DETAILS)),
    Rule("txt_forward_chain", "medium", "Asks you to forward it to other people",
         "Offers that you must pass on to friends or groups spread scams. Real schemes are announced on official websites.",
         (_rx(r"\b(?:forward|share|send)(?: this| it)?(?: message| link)? (?:to|with|in) (?:at least )?(?:\d+|all|your) (?:\w+ )?(?:groups?|friends|people|contacts)\b"),)),
    Rule("txt_soldier_seller", "high", "'Army officer' asking for an advance",
         "Scammers pose as soldiers being posted elsewhere to seem trustworthy when selling or renting. Never pay before you have seen the item.",
         (SOLDIER, ADVANCE)),
    Rule("txt_tech_support", "high", "Fake virus or support warning",
         "Microsoft, Apple and Google never send a phone number to call about a virus. The person who answers will ask for money or control of your device.",
         (INFECTED, DEVICE, PHONE_US)),
    Rule("txt_apk", "high", "Asks you to install an app file (APK)",
         "An app sent as a file can read your messages and OTPs. Banks and government offices never send apps this way. Only use the official app store.", (APK,)),
    Rule("txt_bank_details", "medium", "Asks for your bank or card details",
         "Don't send account or card details in reply to a message. Contact the company through its official app or number.", (BANK_DETAILS, HAND_OVER)),
    Rule("txt_threat", "medium", "Threatens to close or block something",
         "Scammers scare you (account blocked, SIM stopped, membership cancelled) so you act before thinking.", (ACCOUNT, SHUT)),
    Rule("txt_threat", "medium", "Threatens you with a penalty",
         "Scammers scare you (account blocked, police, power cut) so you act before thinking.",
         (_rx(r"\b(legal action|arrest(?:ed)?|warrant|police case|court case|fir (?:has been )?(?:filed|registered)|penalty"
              r"|avoid (?:court|legal|arrest|disconnection|suspension|deactivation|blocking))\b", "गिरफ्तार", "कानूनी कार्रवाई", "पुलिस केस"),)),
    Rule("txt_threat", "medium", "Threatens to cut off a service",
         "Scammers scare you (account blocked, police, power cut) so you act before thinking.", (POWER, CUT_OFF)),
    Rule("txt_urgency", "medium", "Pressures you to act fast",
         "Short deadlines ('within 24 hours', 'today only') are designed to stop you from checking.", (URGENT,)),
    Rule("txt_prize", "medium", "Promises a prize, refund or free money",
         "Unexpected winnings, refunds or cashback that need you to act are a classic hook.",
         (_rx(r"\b(you(?:'ve| have)? won|has won|winner|lottery|jackpot|lucky draw|prize|claim your|cash ?back|reward points?|free gift|refund (?:of|is) (?:pending|approved)"
              r"|eligible for (?:\w+ ){0,3}(?:refund|subsidy|cashback|reward|bonus)|inaam|lottery (?:lagi|jeet))\b", "लॉटरी", "इनाम", "जीता है", "जीते हैं", "जीत चुके"),)),
    Rule("txt_payment", "high", "Asks for an unusual payment",
         "Gift cards, crypto, or a 'fee' to receive money are payment methods scammers prefer because they can't be reversed.",
         (_rx(r"\b(gift ?cards?|itunes card|google play card|bitcoin|btc|usdt|crypto(?:currency)?|wire transfer|western union"
              r"|(?:processing|registration|clearance|release|file|insurance) (?:fee|charge)s?|pay (?:rs\.? ?|₹ ?)?\d+ (?:for )?registration|customs (?:fee|duty|charge)|refundable deposit"
              r"|pay .{0,30}to (?:receive|claim|release|unlock))\b", "प्रोसेसिंग फीस", "रजिस्ट्रेशन फीस"),)),
    Rule("txt_kyc", "medium", "Asks you to 'update KYC' or ID details",
         "Fake 'KYC update' and PAN/Aadhaar messages are among the most common banking scams.",
         (_rx(r"\b(kyc|pan (?:card|verification|update)|aadhaar|aadhar|(?:update|link) your (?:details|pan|kyc|account)|re-?verify)\b", "केवाईसी", "आधार कार्ड", "पैन कार्ड"),)),
    Rule("txt_remote", "high", "Asks you to install a remote-control app",
         "Apps like AnyDesk or TeamViewer give a stranger full control of your phone or computer.",
         (_rx(r"\b(" + "|".join(data.REMOTE_ACCESS_APPS) + r")\b"),)),
    Rule("txt_job", "high", "Job or task offer that runs through WhatsApp or Telegram",
         "Real employers don't hire by chat message. These 'jobs' pay a little at first, then ask for a deposit you never get back.", (JOB, CHAT_APP)),
    Rule("txt_job", "medium", "Too-good-to-be-true job or task offer",
         "'Earn daily from home by liking videos' offers usually end with you paying a 'deposit' you never get back.", (JOB,)),
    Rule("txt_move_chat", "medium", "Wants to move you to WhatsApp or Telegram",
         "Scammers move people to private chats, where no one else can warn them.", (JOIN_IN, CHAT_APP)),
    Rule("txt_secrecy", "medium", "Tells you to keep it secret",
         "Being told not to tell family or the bank is a strong scam sign: they don't want anyone to warn you.",
         (_rx(r"\b((?:don'?t|do not|never) (?:tell|inform) (?:anyone|anybody|your (?:family|bank|parents))(?! (?:your|the|this) (?:otp|pin|password|code|cvv))"
              r"|keep (?:this|it) (?:confidential|secret)|(?:don'?t|do not) (?:share|discuss) (?:this|with)(?! (?:otp|pin|password|code|cvv|one[- ]time|verification|anyone)))\b",
              r"\bkisi ko (?:mat|na) bata\w*"),)),
    Rule("txt_digital_arrest", "high", "'Digital arrest' or fake officer",
         "Police, CBI, customs or courts never 'arrest' anyone over a video call or ask for money to clear your name.",
         (_rx(r"\b(digital(?:ly)? arrest(?:ed)?|(?:cbi|customs|narcotics|crime branch|ed|trai|cyber cell) (?:officer|officer?s|department calling)|money laundering case"
              r"|(?:your|a|the) (?:parcel|package|courier)[^.!?\n]{0,40}(?:drugs|illegal|narcotics)|(?:drugs|illegal (?:items?|goods|substances?)|narcotics)[^.!?\n]{0,40}(?:parcel|package|courier))\b", "डिजिटल अरेस्ट", "सीबीआई अधिकारी"),)),
    Rule("txt_press_key", "medium", "Tells you to press a key to reach an officer or agent",
         "Recorded calls that ask you to press a key are a common way to pass you to a scammer. Hang up.", (PRESS,)),
    Rule("txt_delivery", "low", "Delivery problem message",
         "Fake 'your parcel is held' messages lead to small payment pages that steal card details.",
         (_rx(r"\b(parcel|package|shipment|delivery)\b.{0,40}\b(held|pending|failed|unsuccessful|on hold|redeliver|reschedule|address (?:is )?incomplete|incomplete address)\b"),)),
    Rule("txt_generic_greeting", "low", "Generic greeting",
         "Real companies usually use your name. 'Dear customer' is common in mass scam messages.",
         (_rx(r"\bdear (customer|user|client|consumer|valued|account holder|sir/madam|beneficiary)\b", "प्रिय ग्राहक", "प्रिय उपभोक्ता"),)),
)


def _near(text: str, patterns: tuple[re.Pattern, ...]) -> str | None:
    """The first piece of text where every pattern appears within NEAR characters of the first one."""
    first = patterns[0]
    if len(patterns) == 1:
        m = first.search(text)
        return m.group(0) if m else None
    others = []
    for p in patterns[1:]:
        spans = [(m.start(), m.end()) for m in p.finditer(text)]
        if not spans:
            return None
        others.append(spans)
    at = [0] * len(others)
    for m in first.finditer(text):
        lo, hi = m.start(), m.end()
        for i, spans in enumerate(others):
            while at[i] < len(spans) and spans[at[i]][1] < m.start() - NEAR:
                at[i] += 1  # behind every later match of the first pattern too
            if at[i] == len(spans):
                return None
            if spans[at[i]][0] > m.end() + NEAR:
                break
            lo, hi = min(lo, spans[at[i]][0]), max(hi, spans[at[i]][1])
        else:
            return text[lo:hi]
    return None


def secret_request(text: str) -> tuple[str, str] | None:
    """(severity, evidence) if the message asks for a code or password (high) or just brings one up (medium)."""
    if not SECRET.search(text):
        return None
    asked = _near(SAFETY_ADVICE.sub(" ", text), (SECRET, HAND_OVER))
    if asked and not HANDOVER_CODE.search(text):
        return "high", asked
    if SAFETY_ADVICE.search(text) or CODE_DELIVERY.search(text):
        return None
    return "medium", SECRET.search(text).group(0)


def matches(text: str) -> list[tuple[Rule, str]]:
    found, seen = [], set()
    for rule in RULES:
        if rule.id not in seen and (hit := _near(text, rule.all_of)):
            seen.add(rule.id)
            found.append((rule, hit))
    return found
