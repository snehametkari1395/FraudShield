"""Connections: report buttons, mailbox scanning, sign-in, threat feeds, Telegram and the webhook."""

import streamlit as st

from app.config import FRAUDSHIELD_PUBLIC_URL, _env
from app.services import file_reputation, gmail_scan, google_workspace_scan, m365_scan, telegram_bot, webhooks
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
    card(":material/corporate_fare:", "Google Workspace mailbox scan",
         "Checks new mail in staff Gmail inboxes, read-only, filed under each person's department.",
         google_workspace_scan.is_configured(), "Ready" if google_workspace_scan.is_configured() else "Needs setup",
         "service account with domain-wide delegation, then GOOGLE_WORKSPACE_* in .env")
    card(":material/fingerprint:", "VirusTotal file check",
         "Checks attachments' fingerprints against known malware; the files themselves never leave.",
         file_reputation.is_configured(), "Ready" if file_reputation.is_configured() else "Needs setup",
         "add a free VIRUSTOTAL_API_KEY to .env")

telegram_users = len(telegram_bot.allowed_users())
with st.container(horizontal=True):
    card(":material/domain:", "Microsoft 365 mailbox scan",
         "Checks new mail in staff inboxes, read-only, filed under each person's department.",
         m365_scan.is_configured(), "Ready" if m365_scan.is_configured() else "Needs setup",
         "register an app with Mail.Read and User.Read.All, then add M365_* to .env")
    card(":material/send:", "Telegram bot", "Staff forward a suspicious message to the bot and get an answer.",
         telegram_bot.is_configured() and telegram_users > 0,
         f"Ready for {telegram_users} people" if telegram_bot.is_configured() and telegram_users else "Needs setup",
         "add TELEGRAM_BOT_TOKEN and TELEGRAM_ALLOWED_USERS, then run python -m app.telegram_bot")
    card(":material/webhook:", "Webhook", "Sends flagged reports and new incidents to your own systems.",
         webhooks.is_configured(), "Ready" if webhooks.is_configured() else "Needs setup",
         "add FRAUDSHIELD_WEBHOOK_URL (and FRAUDSHIELD_WEBHOOK_SECRET)")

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


def mailbox_scan_section(module, title: str, key: str, **options) -> None:
    if not module.is_configured():
        return
    st.subheader(title, anchor=False)
    st.caption("Runs every 30 minutes when the background worker is on. You can also run it now.")
    if st.button("Scan mailboxes now", icon=":material/search:", key=f"scan_{key}"):
        with st.spinner("Checking new mail..."):
            try:
                st.session_state[key] = module.scan_mailboxes(**options)
            except Exception as error:  # show a short reason, never the secret
                st.session_state[key] = {"error": str(error)[:200] if isinstance(error, RuntimeError)
                                         else error.__class__.__name__}
    result = st.session_state.get(key)
    if result and "error" in result:
        st.error(f"The scan didn't run: {result['error']}")
    elif result:
        st.success(f"Checked {result['checked']} new messages in {result['mailboxes']} mailboxes; "
                   f"{len(result['flagged'])} flagged.")
        if result["flagged"]:
            st.dataframe(result["flagged"], hide_index=True)
        if result["errors"]:
            st.warning("Some mailboxes couldn't be read: " + "; ".join(result["errors"][:5]))


mailbox_scan_section(m365_scan, "Microsoft 365 mailboxes", "m365_results", hours=24)
mailbox_scan_section(google_workspace_scan, "Google Workspace mailboxes", "gws_results", days=1)

if webhooks.is_configured():
    st.subheader("Webhook", anchor=False)
    st.caption("Each call is signed (X-FraudShield-Signature) so your system can check it came from here.")
    if st.button("Send a test event", icon=":material/send:"):
        webhooks.send("test", {"message": "Hello from FraudShield"}, wait=True)
    if webhooks.RECENT:
        st.dataframe([{"When": item["time"].astimezone().strftime("%H:%M:%S"), "Event": item["type"],
                       "Delivered": "Yes" if item["ok"] else "No", "Answer": item["detail"]}
                      for item in webhooks.RECENT], hide_index=True)
