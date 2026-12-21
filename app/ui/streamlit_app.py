import os
import sys

import streamlit as st

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PAGE_ROOT = os.path.join("..", "..", "app_pages")
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.db import initialize_database
from app.config import ORGANISATION_NAME
from app.services.auth import admin_exists, authenticate_user, list_users, register_user

st.set_page_config(
    page_title="SentinelDesk",
    page_icon=":material/security:",
    layout="wide",
)
initialize_database()
LOGO = "logo-light.svg" if st.context.theme.type == "light" else "logo.svg"
st.logo(os.path.join(ROOT, "app", "ui", LOGO), size="large")

st.session_state.setdefault("chat_messages", [])
st.session_state.setdefault("authenticated_user", None)
st.session_state.setdefault("pending_mfa_user", None)

if st.session_state.pending_mfa_user is not None:
    from app.services.mfa import verify_totp

    pending = st.session_state.pending_mfa_user
    st.title("SentinelDesk MFA")
    st.caption("Enter the 6-digit code from your authenticator app.")
    code = st.text_input("Authenticator code")
    if st.button("Verify", type="primary"):
        if verify_totp(pending.username, code):
            st.session_state.authenticated_user = pending
            st.session_state.pending_mfa_user = None
            st.rerun()
        else:
            st.error("Invalid or expired authenticator code.")
    if st.button("Cancel"):
        st.session_state.pending_mfa_user = None
        st.rerun()
    st.stop()

if st.session_state.authenticated_user is None:
    st.title("SentinelDesk sign in")
    st.caption("Local security operations authentication protects this demo workspace.")
    sign_in_tab, sign_up_tab = st.tabs(["Sign in", "Create account"])
    with sign_in_tab:
        with st.form("paperpilot_sign_in"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign in", type="primary")
        if submitted:
            user = authenticate_user(username, password)
            if user is None:
                st.error("Username or password is incorrect.")
            elif user.mfa_enabled:
                st.session_state.pending_mfa_user = user
                st.rerun()
            else:
                st.session_state.authenticated_user = user
                st.rerun()
    with sign_up_tab:
        with st.form("paperpilot_sign_up"):
            display_name = st.text_input("Display name")
            new_username = st.text_input("New username")
            new_password = st.text_input("New password", type="password")
            if admin_exists():
                st.caption(
                    "New accounts start as Staff. An administrator can give you "
                    "Finance or Security analyst access."
                )
            else:
                st.caption(
                    "No administrator exists yet, so this account will be the "
                    "workspace Admin."
                )
            submitted = st.form_submit_button("Create local account")
        if submitted:
            try:
                user = register_user(
                    new_username,
                    new_password,
                    display_name=display_name,
                )
                st.session_state.authenticated_user = user
                st.success("Account created.")
                st.rerun()
            except ValueError as error:
                st.error(str(error))
    st.stop()

role = st.session_state.authenticated_user.role
personal = st.session_state.get("workspace") == "Personal"


def make_page(file: str, title: str, icon: str, help_text: str, default: bool = False) -> st.Page:
    return st.Page(os.path.join(PAGE_ROOT, file), title=title, icon=icon, default=default)


overview = make_page("dashboard.py", "Overview", ":material/space_dashboard:", "", default=role != "Staff" and not personal)
quick_check = make_page(
    "sentinel_quick_check.py", "Check a message" if personal else "Quick check", ":material/search_check:", "",
    default=role == "Staff" and not personal,
)
personal_home = make_page("personal_home.py", "Home", ":material/home:", "", default=personal)
bills_page = make_page("obligations.py", "Bills", ":material/receipt_long:", "")
inspect_page = make_page("sentinel_reports.py", "Inspect a message", ":material/mail_lock:", "")
fraud_page = make_page("sentinel_suppliers.py", "Fraud & payments", ":material/payments:", "")
copilot = make_page("chat.py", "Security copilot", ":material/forum:", "")
investigation = make_page("sentinel_investigation.py", "Investigations", ":material/troubleshoot:", "")
incidents_page = make_page("sentinel_incidents.py", "Incidents", ":material/emergency:", "")
campaigns_page = make_page("sentinel_campaigns.py", "Campaigns", ":material/hub:", "")
ai_ops_page = make_page("sentinel_ai_ops.py", "AI Ops", ":material/monitoring:", "")

supplier_document_pages = [
    make_page("upload.py", "Upload document", ":material/upload_file:", ""),
    make_page("documents.py", "Documents", ":material/folder:", ""),
    make_page("obligations.py", "Payment deadlines", ":material/event_upcoming:", ""),
    make_page("cases.py", "Invoice risk cases", ":material/gpp_maybe:", ""),
    make_page("actions.py", "Approval queue", ":material/approval:", ""),
]

if personal:
    pages = {
        "": [
            personal_home,
            quick_check,
            bills_page,
            make_page("upload.py", "Add a bill", ":material/upload_file:", ""),
            make_page("documents.py", "My documents", ":material/folder:", ""),
        ],
    }
elif role == "Staff":
    pages = {
        "": [quick_check, overview, inspect_page, make_page("sentinel_awareness.py", "Awareness", ":material/school:", ""), copilot],
    }
elif role == "Finance":
    pages = {
        "": [overview, fraud_page, inspect_page, copilot],
        "Supplier documents": supplier_document_pages,
        "Respond": [incidents_page],
    }
else:
    pages = {
        "": [overview, inspect_page, fraud_page],
        "Respond": [
            investigation,
            campaigns_page,
            incidents_page,
            make_page("sentinel_threats.py", "Threat intel", ":material/dataset:", ""),
            make_page("sentinel_exposure.py", "Exposure monitor", ":material/radar:", ""),
        ],
        "People": [
            quick_check,
            make_page("sentinel_awareness.py", "Awareness", ":material/school:", ""),
            make_page("sentinel_simulations.py", "Phishing tests", ":material/phishing:", ""),
        ],
        "Supplier documents": supplier_document_pages,
        "System": [
            copilot,
            make_page("sentinel_reports_management.py", "Management reports", ":material/summarize:", ""),
            ai_ops_page,
            make_page("developer.py", "Settings", ":material/tune:", ""),
        ],
    }

# Pages other pages can jump to with st.switch_page.
st.session_state["page_links"] = {
    "inspect": inspect_page, "copilot": copilot, "fraud": fraud_page,
    "quick_check": quick_check, "bills": bills_page,
    **({"incidents": incidents_page} if role != "Staff" else {}),
    **({"investigation": investigation, "campaigns": campaigns_page, "ai_ops": ai_ops_page}
       if role in {"Admin", "Security analyst"} else {}),
}


def notification_bell(user) -> None:
    from app.services.notifications import mark_seen, notifications_for, seen_keys

    items = notifications_for(user.username, user.role)
    if "seen_notifications" not in st.session_state:
        st.session_state.seen_notifications = seen_keys(user.username)
    seen = st.session_state.seen_notifications
    unseen = [item for item in items if item["key"] not in seen]
    icons = {"campaign": ":material/campaign:", "approval": ":material/approval:",
             "overdue": ":material/alarm:", "drift": ":material/trending_down:"}
    with st.popover(
        str(len(unseen)) if unseen else "",
        icon=":material/notifications_active:" if unseen else ":material/notifications:",
        help="Notifications",
        type="tertiary",
    ):
        if not items:
            st.caption("Nothing needs your attention.")
            return
        for index, item in enumerate(items[:12]):
            with st.container(horizontal=True, vertical_alignment="center", gap="small"):
                new = "" if item["key"] in seen else " :blue-badge[new]"
                st.markdown(
                    f"{icons[item['kind']]} **{item['title']}**{new}  \n"
                    f":gray[{item['detail']} · {item['time']:%d %b %H:%M}]",
                    width="stretch",
                )
                target = st.session_state["page_links"].get(item["page"])
                if target is not None and st.button(
                    "", icon=":material/arrow_forward:", key=f"notification_open_{index}", type="tertiary"
                ):
                    seen.add(item["key"])
                    mark_seen(user.username, {item["key"]})
                    st.switch_page(target)
        if unseen and st.button("Mark all as read", icon=":material/done_all:", key="notifications_read"):
            seen.update(item["key"] for item in items)
            mark_seen(user.username, {item["key"] for item in items})
            st.rerun()

def switch_workspace() -> None:
    st.session_state.workspace = st.session_state.workspace_choice
    st.session_state.workspace_switched = True
    for key in ("quick_result", "quick_clicked", "quick_open"):
        st.session_state.pop(key, None)


with st.sidebar:
    user = st.session_state.authenticated_user
    with st.container(border=True, gap="xxsmall"):
        st.caption("WORKSPACE")
        if personal:
            st.markdown(f"**{user.display_name}**")
            st.caption("Personal · bills, scam checks, family")
        else:
            st.markdown(f"**{ORGANISATION_NAME}**")
            st.caption(f"Organisation · {len([u for u in list_users() if u['is_active']])} user(s)")
        st.segmented_control(
            "Workspace",
            ["Work", "Personal"],
            default="Personal" if personal else "Work",
            required=True,
            key="workspace_choice",
            on_change=switch_workspace,
            label_visibility="collapsed",
            width="stretch",
        )
    with st.container(horizontal=True, vertical_alignment="center"):
        st.markdown(f"**{user.display_name}**  \n:gray[{user.role}]", width="stretch")
        if not personal:
            notification_bell(user)
        if st.button("", icon=":material/logout:", help="Sign out", type="tertiary"):
            st.session_state.authenticated_user = None
            for key in ("seen_notifications", "workspace", "workspace_choice", "quick_result",
                        "quick_clicked", "quick_open", "_chat_defaults_loaded"):
                st.session_state.pop(key, None)
            st.rerun()

page = st.navigation(pages, position="sidebar")
if st.session_state.pop("workspace_switched", False):
    st.switch_page(personal_home if personal else (quick_check if role == "Staff" else overview))
page.run()
