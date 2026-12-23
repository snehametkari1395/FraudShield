"""Name the kind of scam a reported message is, in plain language.

Deterministic keyword scoring: the category is a fact-based label that the
LLM can explain but not change. Each category comes with short advice for the
person who reported it.
"""

import re

# Domains attackers often imitate. Lookalikes of these (or of known supplier
# domains) are flagged; exact matches are not.
WELL_KNOWN_DOMAINS = [
    "microsoft.com", "office.com", "outlook.com", "live.com", "google.com",
    "gmail.com", "apple.com", "icloud.com", "amazon.com", "amazon.de",
    "paypal.com", "dhl.com", "dhl.de", "ups.com", "fedex.com", "dpd.com",
    "docusign.com", "dropbox.com", "linkedin.com", "facebook.com",
    "instagram.com", "netflix.com", "sparkasse.de", "deutsche-bank.de",
    "commerzbank.de", "ing.de", "n26.com", "revolut.com", "elster.de",
]

THREAT_TYPES: dict[str, dict] = {
    "credential_phishing": {
        "label": "Password phishing",
        "keywords": ("password", "log in", "login", "sign in", "verify your account",
                     "mfa", "verification code", "mailbox", "account will be locked",
                     "expires today", "re-activate", "reactivate",
                    "passwort", "kennwort", "zugangsdaten", "anmelden", "einloggen", "postfach", "benutzername", "speicherlimit", "läuft heute ab"),
        "indicators": ("credential_request", "brand_account"),
        "advice": "Don't enter your password. If you already did, change it now and tell IT.",
    },
    "invoice_fraud": {
        "label": "Invoice or bank-detail fraud",
        "keywords": ("bank details", "new account", "iban", "invoice", "remittance",
                     "payment details", "account has changed", "wire transfer", "swift",
                    "bankverbindung", "neue iban", "neues konto", "kontodaten", "rechnung", "überweisen", "mahnung", "überfällig"),
        "indicators": ("payment_request", "payroll_change", "bank_change_request"),
        "advice": "Don't pay or change anything yet. Phone the supplier or colleague on a number you already have to confirm any bank change.",
    },
    "ceo_fraud": {
        "label": "CEO or boss fraud",
        "keywords": ("gift card", "are you available", "quick favour", "quick favor",
                     "keep this confidential", "i'm in a meeting", "i am in a meeting",
                     "ceo", "managing director", "director", "urgent task", "discreet",
                     "confidential", "at your desk",
                    "vertraulich", "diskret", "gefallen", "gutscheine", "am platz", "kurz zeit", "besprechung", "mit niemandem", "niemandem verraten", "geschäftsführung", "eilüberweisung"),
        "indicators": ("freemail_executive",),
        "advice": "Check with the person directly by phone or in person before doing anything.",
    },
    "delivery_scam": {
        "label": "Delivery scam",
        "keywords": ("parcel", "package", "delivery", "redelivery", "courier",
                     "customs fee", "tracking number", "could not be delivered", "shipment",
                    "paket", "sendung", "zustellung", "zugestellt", "zollgebühr", "einfuhrgebühr", "nachgebühr", "paketdienst"),
        "indicators": ("brand_delivery",),
        "advice": "Check deliveries only on the courier's official website or app, never through the link.",
    },
    "job_scam": {
        "label": "Job or recruitment scam",
        "keywords": ("job offer", "work from home", "recruiter", "hiring", "position",
                     "salary", "per hour", "per week", "per day", "interview", "part-time", "remote job",
                     "mystery shopper", "earn extra money",
                    "nebenjob", "nebenverdienst", "homeoffice", "von zu hause", "verdienen sie", "am tag", "im monat", "produkttester", "keine erfahrung"),
        "indicators": ("easy_money_job",),
        "advice": "Real employers don't ask for fees or bank details before you start. Don't reply.",
    },
    "tech_support_scam": {
        "label": "Fake tech support",
        "keywords": ("virus detected", "your computer is infected", "call microsoft",
                     "technical support", "tech support", "remote access", "anydesk", "teamviewer",
                    "virus", "infiziert", "fernwartung", "techniker", "hotline"),
        "indicators": ("remote_access_request", "callback_scam"),
        "advice": "Don't call the number or install anything. Real IT and real companies don't contact you like this.",
    },
    "prize_scam": {
        "label": "Prize or lottery scam",
        "keywords": ("you have won", "you've won", "winner", "lottery", "prize",
                     "claim your reward", "congratulations", "selected to receive",
                    "gewonnen", "gewinn", "gewinner", "glückwunsch", "ausgelost", "gewinnspiel"),
        "indicators": (),
        "advice": "You can't win a contest you didn't enter. Delete it.",
    },
    "extortion": {
        "label": "Extortion or blackmail",
        "keywords": ("bitcoin", "btc wallet", "recorded you", "webcam", "your device was hacked",
                     "i know your password", "48 hours", "embarrassing", "decryption key", "ransom",
                     "will be published", "do not contact the police",
                    "gehackt", "aufgenommen", "veröffentlicht", "verschlüsselt", "polizei", "erpress"),
        "indicators": ("threat",),
        "advice": "Don't pay or reply. These emails are almost always bluffs. Report it and change any password it mentions.",
    },
    "government_impersonation": {
        "label": "Tax or government impersonation",
        "keywords": ("tax refund", "finanzamt", "hmrc", "irs", "tax office", "fine",
                     "court", "police", "government", "elster", "social security",
                    "steuererstattung", "steuerrückerstattung", "erstattung", "bußgeld", "bussgeld", "rundfunkbeitrag", "beitragsservice", "bundeszentralamt", "behörde"),
        "indicators": ("brand_government",),
        "advice": "Tax offices and police don't demand payment by email link. Contact them through their official website.",
    },
    "bank_impersonation": {
        "label": "Bank impersonation",
        "keywords": ("your bank", "card has been blocked", "card blocked", "suspicious transaction",
                     "online banking", "unusual activity", "confirm your card",
                    "ihre bank", "karte wurde", "online-banking", "onlinebanking", "tan-verfahren", "sparkasse", "volksbank", "entsperren"),
        "indicators": ("brand_bank",),
        "advice": "Call your bank on the number on the back of your card. Never use links in the message.",
    },
    "qr_phishing": {
        "label": "QR-code phishing",
        "keywords": ("scan the qr", "scan this qr", "qr code", "qr-code",
                    "scannen sie"),
        "indicators": ("qr_request",),
        "advice": "Don't scan QR codes from unexpected emails or letters. They hide fake websites.",
    },
    "family_impersonation": {
        "label": "Fake relative with a new number",
        "keywords": ("new number", "neue nummer"),
        "indicators": ("relative_new_number",),
        "advice": "Don't reply or send money. Call your relative on the number you already had.",
    },
    "malware": {
        "label": "Malware attachment",
        "keywords": ("enable macros", "enable content", "open the attachment", "see attached file",
                    "öffnen sie den anhang", "bearbeitung aktivieren", "aktivieren sie die bearbeitung", "inhalt aktivieren", "makros"),
        "indicators": ("dangerous_attachment",),
        "advice": "Don't open the attachment. If you did, disconnect from the network and call IT.",
    },
}

STRONG_INDICATORS = {
    "brand_account", "brand_delivery", "brand_bank", "brand_government",
    "freemail_executive", "remote_access_request", "qr_request",
    "payroll_change", "bank_change_request", "relative_new_number", "callback_scam", "easy_money_job",
}

UNCLASSIFIED = {
    "key": "unclassified",
    "label": "No clear scam pattern",
    "advice": "Nothing obvious was found, but if it feels wrong, don't click and wait for the security team.",
}


# "Our bank details have not changed" is reassurance, not a request, so it isn't read as a clue.
UNCHANGED_BANK = re.compile(
    r"\b(?:bank (?:details|account)|payment details|iban)\s+(?:(?:have|has)\s+not\s+(?:been\s+)?changed|"
    r"(?:have|has)n't\s+changed|(?:are|is|remains?)\s+(?:unchanged|the same))\b|"
    r"\b(?:bankverbindung|kontoverbindung|iban)\s+(?:(?:ist|bleibt)\s+)?unverändert\b",
    re.I,
)


def _contains(text: str, phrase: str) -> bool:
    return re.search(rf"(?<![a-z]){re.escape(phrase)}(?![a-z])", text) is not None


def classify_threat(
    subject: str,
    body: str,
    sender: str = "",
    indicator_codes: set[str] | None = None,
) -> dict:
    """Return the most likely scam type, the matched clues and advice."""
    text = UNCHANGED_BANK.sub(" ", f"{subject}\n{sender}\n{body}".casefold())
    codes = indicator_codes or set()
    scored: list[tuple[int, str, list[str]]] = []
    for key, spec in THREAT_TYPES.items():
        matched = [phrase for phrase in spec["keywords"] if _contains(text, phrase)]
        # Who is writing (a fake courier, a boss on free-mail) says more than one word does.
        score = len(matched) * 2 + sum(
            5 if code in STRONG_INDICATORS else 3 for code in spec["indicators"] if code in codes
        )
        if score:
            scored.append((score, key, matched))
    if not scored:
        return {**UNCLASSIFIED, "confidence": "low", "clues": [], "also": []}
    scored.sort(key=lambda item: item[0], reverse=True)
    best_score, best_key, clues = scored[0]
    spec = THREAT_TYPES[best_key]
    confidence = "high" if best_score >= 6 else "medium" if best_score >= 4 else "low"
    return {
        "key": best_key,
        "label": spec["label"],
        "advice": spec["advice"],
        "confidence": confidence,
        "clues": clues[:5],
        "also": [THREAT_TYPES[key]["label"] for score, key, _ in scored[1:3] if score >= 4],
    }


def label_for(key: str) -> str:
    if key in THREAT_TYPES:
        return THREAT_TYPES[key]["label"]
    return UNCLASSIFIED["label"] if key in {"", "unclassified"} else key
