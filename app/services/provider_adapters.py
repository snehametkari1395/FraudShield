import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AdapterStatus:
    name: str
    mode: str
    configured: bool
    detail: str


def live_adapter_statuses() -> list[AdapterStatus]:
    gmail = bool(os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET"))
    microsoft = bool(os.getenv("MICROSOFT_CLIENT_ID") and os.getenv("MICROSOFT_CLIENT_SECRET"))
    bank = bool(os.getenv("OPEN_BANKING_CLIENT_ID") and os.getenv("OPEN_BANKING_API_KEY"))
    payment = bool(os.getenv("STRIPE_SECRET_KEY") or os.getenv("PAYPAL_CLIENT_ID"))
    cloud = bool(os.getenv("MICROSOFT_GRAPH_TOKEN") or os.getenv("GOOGLE_DRIVE_TOKEN"))
    browser_push = bool(os.getenv("VAPID_PUBLIC_KEY") and os.getenv("VAPID_PRIVATE_KEY"))
    safe_browsing = bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY"))
    return [
        AdapterStatus("Email ingestion", "Live" if gmail or microsoft else "Demo", gmail or microsoft, "Google/Microsoft OAuth credentials"),
        AdapterStatus("Bank feeds", "Live" if bank else "Demo", bank, "Open Banking credentials"),
        AdapterStatus("Payment providers", "Live" if payment else "Demo", payment, "Stripe or PayPal credentials"),
        AdapterStatus("Cloud storage", "Live" if cloud else "Demo", cloud, "Drive/OneDrive credentials"),
        AdapterStatus("Browser push", "Live" if browser_push else "Demo", browser_push, "VAPID key pair"),
        AdapterStatus("URL reputation", "Live" if safe_browsing else "Demo", safe_browsing, "Google Safe Browsing API key"),
    ]
