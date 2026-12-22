"""Connections: report buttons in Outlook and Gmail, Gmail scanning, sign-in, threat feeds."""

import streamlit as st

from app.config import FRAUDSHIELD_PUBLIC_URL, _env
from app.services import gmail_scan
from app.services.production_adapters import adapter_statuses
from app.services.threat_feeds import feed_status
from app.ui.sso import sso_providers
from app.ui.style import page_header

page_header(
    "Integrations",
    "Let staff report from where they already work. Setup steps for each are in docs/INTEGRATIONS.md.",
)

key_set = bool(_env("FRAUDSHIELD_API_KEY"))
https = FRAUDSHIELD_PUBLIC_URL.startswith("https://")
feeds = {item["source"]: item for item in feed_status()}
sso = sso_providers()


def card(icon: str, name: str, detail: str, ready: bool, status: str, todo: str = "") -> None:
    with st.container(border=True, width="stretch", height="stretch"):
        st.markdown(f"{icon} **{name}**")
        st.caption(detail)
        st.badge(status, color="green" if ready else "orange")
        if todo and not ready:
            st.caption(f"To do: {todo}")


with st.container(horizontal=True):
    card(":material/outgoing_mail:", "Outlook add-in", "A 'Report scam' button in Outlook.",
         key_set and https, "Ready" if key_set and https else "Needs setup",
         "set FRAUDSHIELD_API_KEY and an https FRAUDSHIELD_PUBLIC_URL" if not (key_set and https) else "")
    card(":material/mail:", "Gmail add-on", "A 'Report this email' button next to Gmail messages.",
         key_set and https, "Ready" if key_set and https else "Needs setup",
         "same as Outlook, then install the Apps Script in integrations/gmail_addon")
    card(":material/mark_email_read:", "Gmail inbox scan", "People check their own inbox in personal mode (read-only).",
         gmail_scan.is_configured(), "Ready" if gmail_scan.is_configured() else "Needs setup",
         "add gmail-client.json (Google Desktop-app OAuth client)")

with st.container(horizontal=True):
    card(":material/login:", "Google / Microsoft sign-in",
         "Sign in with a work account; an Admin links each email under Users & roles.",
         bool(sso), ("On: " + ", ".join(sso.values())) if sso else "Needs setup",
         "add an [auth] section to .streamlit/secrets.toml")
    card(":material/dataset:", "Public threat feeds", "Known scam links from OpenPhish (and URLhaus with a key).",
         bool(feeds), f"{sum(f['entries'] for f in feeds.values())} links loaded" if feeds else "Not loaded",
         "press 'Update feeds now' on Threat intel")
    with st.container(border=True, width="stretch", height="stretch"):
        st.markdown(":material/send: **Telegram bot** and :material/webhook: **Webhook**")
        st.caption("Forward a message to a bot; push new verdicts to your own systems.")
        st.badge("Coming soon", color="violet")

if key_set and https:
    st.link_button("Download the Outlook add-in manifest", f"{FRAUDSHIELD_PUBLIC_URL}/addin/outlook/manifest.xml",
                   icon=":material/download:")
elif key_set:
    st.caption(f"Outlook and Gmail need an https address. FRAUDSHIELD_PUBLIC_URL is {FRAUDSHIELD_PUBLIC_URL}; "
               "for a demo, a tunnel such as `cloudflared tunnel --url http://localhost:8000` gives you one.")

st.subheader("Configured adapters", anchor=False)
st.dataframe(
    [{"Adapter": item.name, "Mode": item.mode, "Needs": item.detail} for item in adapter_statuses()],
    hide_index=True,
)
