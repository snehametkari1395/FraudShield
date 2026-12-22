"""Who is really writing, and what are they asking for?

Context checks that need no keyword list per scam: brand names on the wrong
domain, "IT" or "HR" writing from outside, executives on free-mail, links in
text messages, QR codes and remote-access tools from strangers, and risky
attachment types. Each check returns an indicator and its points.
"""

import re
from urllib.parse import urlparse

# Official domains per brand that attackers often name in the display name.
BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "microsoft": ("microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com", "sharepoint.com"),
    "teams": ("microsoft.com", "office.com", "microsoftonline.com"),
    "outlook": ("microsoft.com", "outlook.com", "office.com"),
    "office 365": ("microsoft.com", "office.com"),
    "zoom": ("zoom.us", "zoom.com"),
    "google": ("google.com",),
    "apple": ("apple.com", "icloud.com"),
    "dhl": ("dhl.com", "dhl.de"),
    "deutsche post": ("deutschepost.de", "dhl.de"),
    "hermes": ("myhermes.de", "hermesworld.com"),
    "dpd": ("dpd.de", "dpd.com"),
    "ups": ("ups.com",),
    "fedex": ("fedex.com",),
    "amazon": ("amazon.de", "amazon.com"),
    "paypal": ("paypal.com", "paypal.de"),
    "sparkasse": ("sparkasse.de",),
    "volksbank": ("vr.de", "volksbank.de"),
    "deutsche bank": ("deutsche-bank.de", "db.com"),
    "commerzbank": ("commerzbank.de",),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com",),
    "linkedin": ("linkedin.com",),
    "efax": ("efax.com",),
    "zoll": ("zoll.de",),
    "finanzamt": ("elster.de", "finanzamt.de"),
    "elster": ("elster.de",),
    "polizei": ("polizei.de",),
    "rentenversicherung": ("deutsche-rentenversicherung.de",),
    "bundeszentralamt": ("bzst.de", "bund.de"),
    "beitragsservice": ("rundfunkbeitrag.de",),
    "gls": ("gls-group.eu", "gls-pakete.de"),
}

# What kind of organisation each brand is, so the scam type can follow it.
BRAND_KIND = {
    **dict.fromkeys(("dhl", "deutsche post", "hermes", "dpd", "gls", "ups", "fedex", "amazon"), "delivery"),
    **dict.fromkeys(("paypal", "sparkasse", "volksbank", "deutsche bank", "commerzbank"), "bank"),
    **dict.fromkeys(("zoll", "finanzamt", "elster", "polizei", "rentenversicherung", "bundeszentralamt",
                     "beitragsservice"), "government"),
}

FREEMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "gmx.de", "gmx.net", "web.de", "t-online.de", "yahoo.com",
    "yahoo.de", "hotmail.com", "outlook.com", "live.com", "icloud.com", "proton.me",
    "protonmail.com", "aol.com", "mail.com", "freemail.example",
}

EXECUTIVE_TITLE = re.compile(
    r"\b(dr|prof|ceo|cfo|coo|director|managing director|geschäftsführ\w*|geschaeftsfuehr\w*|"
    r"chefarzt|chefärztin|vorstand|president)\b",
    re.I,
)
INTERNAL_ROLE = re.compile(
    r"\b(it|it[- ]support|it[- ]service|it security|helpdesk|help desk|service desk|hr|"
    r"human resources|payroll|personalabteilung|intranet|administrator|admin|mail administrator)\b",
    re.I,
)

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "com", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "msi", "jar",
    "lnk", "iso", "img", "vhd", "vhdx", "one", "htm", "html", "shtml", "svg",
    "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam",
}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "cab"}
FILE_EXTENSIONS = DANGEROUS_EXTENSIONS | ARCHIVE_EXTENSIONS | {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "jpg", "jpeg", "png", "gif",
    "eml", "msg", "xml", "json", "mp3", "mp4", "wav",
}

URL_PATTERN = re.compile(r"https?://[^\s<>\"]+", re.I)
# Web addresses written without http, e.g. "dhl-paket.example/pay" in a text message.
BARE_DOMAIN = re.compile(
    r"(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(/[^\s<>\"]*)?",
    re.I,
)
ACTION_WORDS = re.compile(
    r"\b(sign in|log in|login|view|listen|activate|unlock|verify|confirm|join|download|"
    r"pay|update|renew|register|claim|track|arrange|reset|install|"
    r"click|tap|validate|re-validate|revalidate|retrieve|release|restore|recover|rectify|upgrade|"
    # German
    r"anmelden|einloggen|bestätigen|bestaetigen|verifizieren|bezahlen|zahlen|aktualisieren|"
    r"entsperren|freischalten|bewerben|anhören|anhoeren|abrufen|herunterladen|registrieren|"
    r"vereinbaren|aktivieren)\b",
    re.I,
)


def base_domain(hostname: str) -> str:
    parts = (hostname or "").casefold().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (hostname or "").casefold()


def link_hosts(body: str) -> list[str]:
    """Hostnames of every link, with or without http://, in order of appearance."""
    hosts = [urlparse(url).hostname or "" for url in URL_PATTERN.findall(body)]
    without_urls = URL_PATTERN.sub(" ", body)
    for match in BARE_DOMAIN.finditer(without_urls):
        host, tld = match.group(1), match.group(2).casefold()
        if tld in FILE_EXTENSIONS or host[0].isdigit():
            continue
        hosts.append(host)
    return list(dict.fromkeys(host.casefold().strip(".") for host in hosts if host))


def display_name(sender: str) -> str:
    match = re.match(r'\s*"?([^"<]*)"?\s*<', sender or "")
    return (match.group(1) if match else ("" if "@" in (sender or "") else sender or "")).strip()


def _signal(code: str, title: str, detail: str, points: int, kind: str = "") -> tuple[dict, int]:
    severity = "high" if points >= 25 else "medium"
    indicator = {"code": code, "title": title, "detail": detail, "severity": severity}
    if kind:
        indicator["kind"] = kind
    return indicator, points


def is_trusted(domain: str, trusted: set[str]) -> bool:
    return bool(domain) and base_domain(domain) in trusted


# Where phishing pages are usually hosted: free, anonymous file hosting and link shorteners that hide
# the real destination. Legitimate organisations rarely send staff to these.
RISKY_HOSTS = (
    "ipfs.io", "ipfs.dweb.link", "ipfs.cf-ipfs.com", "cloudflare-ipfs.com", "r2.dev", "workers.dev",
    "pages.dev", "web.app", "firebaseapp.com", "firebasestorage.googleapis.com", "glitch.me", "repl.co",
    "000webhostapp.com", "weebly.com", "wixsite.com", "square.site", "godaddysites.com", "blogspot.com",
    "bit.ly", "cutt.ly", "rb.gy", "tinyurl.com", "is.gd", "t.ly", "shorturl.at", "rebrand.ly", "ow.ly",
    "s.id", "qrco.de", "tiny.cc", "linktr.ee",
)


def risky_host(host: str) -> bool:
    host = host.casefold().split(":", 1)[0]
    return any(host == item or host.endswith("." + item) or (".ipfs." in host) for item in RISKY_HOSTS)


def context_signals(
    *,
    channel: str,
    sender: str,
    sender_domain: str,
    body: str,
    subject: str,
    hosts: list[str],
    trusted: set[str],
    org_domains: set[str],
    sender_trusted: bool,
) -> list[tuple[dict, int]]:
    text = f"{subject}\n{body}".casefold()
    name = display_name(sender)
    name_folded = name.casefold()
    found: list[tuple[dict, int]] = []
    untrusted_hosts = [host for host in hosts if not is_trusted(host, trusted)]

    # A brand named in the display name (or SMS sender) but not its real domain.
    for brand, official in BRAND_DOMAINS.items():
        if not re.search(rf"(?<![a-z]){re.escape(brand)}(?![a-z])", name_folded):
            continue
        official_set = {base_domain(domain) for domain in official}
        if sender_domain and base_domain(sender_domain) not in official_set:
            found.append(_signal(
                "brand_impersonation", "Pretends to be a known brand",
                f'Says "{name}" but writes from {sender_domain}, not an official {brand} domain.', 30,
                BRAND_KIND.get(brand, "account"),
            ))
        elif not sender_domain and any(base_domain(host) not in official_set for host in hosts):
            found.append(_signal(
                "brand_impersonation", "Pretends to be a known brand",
                f'Text from "{name}" links to a site that is not an official {brand} domain.', 30,
                BRAND_KIND.get(brand, "account"),
            ))
        break

    # "IT", "HR", "Payroll" writing from outside the organisation.
    if org_domains and sender_domain and INTERNAL_ROLE.search(name) and base_domain(sender_domain) not in org_domains:
        found.append(_signal(
            "internal_role_spoof", "Internal team writing from outside",
            f'"{name}" sounds internal, but the address is {sender_domain}.', 25,
        ))

    # A doctor, director or CEO writing from a free-mail address.
    if sender_domain in FREEMAIL_DOMAINS and EXECUTIVE_TITLE.search(name):
        found.append(_signal(
            "freemail_executive", "Senior person on a private address",
            f'"{name}" writes from a free-mail address ({sender_domain}). Bosses asking for favours this way is a classic scam.', 25,
        ))

    if not sender_trusted:
        risky = [host for host in untrusted_hosts if risky_host(host)]
        if risky:
            found.append(_signal(
                "risky_link_host", "Link to free hosting or a link shortener",
                f"A link goes to {risky[0]}, a free hosting site or shortener that hides the real destination. "
                "Scam pages are often put there.", 15,
            ))
        if channel.casefold() == "sms" and untrusted_hosts:
            found.append(_signal(
                "sms_link", "Link in a text message",
                f"Text message with a link to {untrusted_hosts[0]}. Banks, couriers and IT don't send login or payment links by SMS.", 25,
            ))
        elif untrusted_hosts and ACTION_WORDS.search(text):
            found.append(_signal(
                "link_action", "Asks you to act on an unknown site",
                f"Asks you to click through to {untrusted_hosts[0]}, a site we don't know.", 15,
            ))
        if re.search(r"\bqr[- ]?code\b", text) and "scan" in text:
            found.append(_signal(
                "qr_request", "Asks you to scan a QR code",
                "A QR code from an unknown sender hides where the link goes; phones are less protected.", 30,
            ))
        if re.search(r"\b(teamviewer|anydesk|quick ?assist|remote access|remote maintenance)\b", text):
            found.append(_signal(
                "remote_access_request", "Asks for remote access",
                "Asks you to install or allow a remote-control tool. Real IT never asks this by email.", 30,
            ))
    return found


def attachment_signals(attachments: list[dict], sender_trusted: bool) -> list[tuple[dict, int]]:
    found: list[tuple[dict, int]] = []
    for attachment in attachments:
        filename = attachment.get("filename", "")
        mime_type = (attachment.get("mime_type") or "").casefold()
        extension = filename.rsplit(".", 1)[-1].casefold() if "." in filename else ""
        if (
            extension in DANGEROUS_EXTENSIONS
            or "macroenabled" in mime_type
            or mime_type in {"application/x-msdownload", "application/vnd.microsoft.portable-executable"}
        ):
            found.append(_signal(
                "dangerous_attachment", "Potentially dangerous attachment",
                f"{filename} can run code, hide a fake login page or contain macros.", 40,
            ))
        elif extension in ARCHIVE_EXTENSIONS and not sender_trusted:
            found.append(_signal(
                "archive_attachment", "Packed attachment from an unknown sender",
                f"{filename} is an archive; scanners can't always see inside.", 20,
            ))
    return found
