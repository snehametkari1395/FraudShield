import os
import sys

import streamlit as st

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PAGE_ROOT = os.path.join("..", "..", "app_pages")
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.config import ORGANISATION_NAME
from app.services.auth import admin_exists, authenticate_user, list_users, register_user
from app.ui.sso import account_for_sso, sso_buttons, sso_logout
from app.ui.startup import preload_assistant, prepare_database

st.set_page_config(
    page_title="FraudShield",
    page_icon=":material/security:",
    layout="wide",
)
prepare_database()
preload_assistant()
# logo.svg follows the computer's light/dark setting itself (Streamlit can report the
# wrong theme on a first visit, which made the logo text unreadable).
# Signed-out pages show their own large brand, so the small logo would repeat it.
if st.session_state.get("authenticated_user") is not None:
    st.logo(os.path.join(ROOT, "app", "ui", "logo.svg"), size="large")
# Streamlit's largest logo size is still small; make it bigger (top bar and sidebar).
st.html("""<style>
img.stLogo { height: 2.75rem !important; max-width: none !important; }
[data-testid="stHeaderLogoContainer"] { height: auto !important; max-width: none !important; }
</style>""")

st.session_state.setdefault("chat_messages", [])
st.session_state.setdefault("authenticated_user", None)
st.session_state.setdefault("pending_mfa_user", None)

if st.session_state.pending_mfa_user is not None:
    from app.services.mfa import verify_totp

    pending = st.session_state.pending_mfa_user
    st.title("FraudShield MFA")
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

# Google or Microsoft sign-in: the identity provider has checked the password and MFA.
if st.session_state.authenticated_user is None:
    sso_user = account_for_sso()
    if sso_user is not None:
        st.session_state.authenticated_user = sso_user
        st.rerun()

if st.session_state.authenticated_user is None:
    from app.ui.style import palette

    colours = palette()
    blue = colours["accent"]
    # The sign-in look of the mockup (asked for explicitly): pill tabs, a white card,
    # a big glowing shield. Only our own keyed elements are styled.
    st.html(f"""<style>
    .st-key-auth_mode button {{ border-radius: 999px !important; padding: 0.45rem 1.4rem; }}
    .st-key-auth_mode button[aria-checked="true"] {{ background: {blue} !important; border-color: {blue} !important; }}
    .st-key-auth_mode button[aria-checked="true"] p, .st-key-auth_mode button[aria-checked="true"] span {{ color: #ffffff !important; }}
    .st-key-auth_card {{ border-radius: 16px !important; padding: 1.4rem !important;
        box-shadow: 0 10px 40px {blue}1a; }}
    .st-key-auth_card [data-testid="stFormSubmitButton"] button {{
        background: linear-gradient(90deg, {blue}, #0ea5e9); border: none; min-height: 3rem; font-weight: 600; }}
    </style>""")

    form_side, art_side = st.columns([5, 4], gap="large")
    with form_side:
        # One brand mark: a large shield and the name, coloured for the light or dark theme.
        st.html(
            '<div style="display:flex;align-items:center;gap:.6rem;margin-bottom:.2rem">'
            f'<span style="font-family:\'Material Symbols Rounded\';font-size:4rem;line-height:1;'
            f'color:{colours["teal"]};font-variation-settings:\'wght\' 600">verified_user</span>'
            '<span style="font-size:2.4rem;font-weight:800;letter-spacing:-.01em">FraudShield</span></div>'
        )
        st.markdown(":gray[Spots fake invoices and changed bank details before you pay.]")
        mode = st.segmented_control(
            "Sign in or create an account", ["Sign in", "Create account"], default="Sign in", required=True,
            format_func=lambda option: (":material/person: " if option == "Sign in" else ":material/add: ") + option,
            key="auth_mode", label_visibility="collapsed",
        )
        card = st.container(border=True, key="auth_card")
        with card:
            if mode == "Sign in":
                with st.form("fraudshield_sign_in", border=False):
                    username = st.text_input(":material/person: Username", placeholder="Enter your username")
                    password = st.text_input(":material/lock: Password", type="password",
                                             placeholder="Enter your password")
                    submitted = st.form_submit_button("Sign in", type="primary", icon=":material/login:",
                                                      width="stretch")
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
                from app.ui.sso import sso_providers

                if sso_providers():
                    st.markdown(":gray[or]", text_alignment="center")
                    sso_buttons(caption=False)
                # A blue link like the mockup; it opens a short note, as there is no self-service reset.
                with st.container(horizontal_alignment="center"):
                    with st.popover(":blue[Forgot your password?]", type="tertiary"):
                        st.markdown("**Can't sign in?**")
                        st.markdown(
                            "Contact your FraudShield administrator (usually the IT or security team). "
                            "They can help you get back into your account."
                        )
                        st.caption("For your safety, passwords are never sent by email or chat.")
            else:
                with st.form("fraudshield_sign_up", border=False):
                    display_name = st.text_input(":material/badge: Display name", placeholder="e.g. Leyla K.")
                    new_username = st.text_input(":material/person: New username", placeholder="At least 3 characters")
                    new_password = st.text_input(":material/lock: New password", type="password",
                                                 placeholder="At least 8 characters")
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
                    submitted = st.form_submit_button("Create local account", type="primary",
                                                      icon=":material/person_add:", width="stretch")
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

    with art_side, st.container(horizontal_alignment="center"):
        from app.ui.login_art import login_art

        login_art()
    st.stop()

role = st.session_state.authenticated_user.role
personal = st.session_state.get("workspace") == "Personal"


ANALYST_ROLES = {"Admin", "Security analyst"}
FINANCE_ROLES = {"Admin", "Finance"}


def make_page(file: str, title: str, icon: str, help_text: str = "", default: bool = False, url_path: str | None = None) -> st.Page:
    return st.Page(
        os.path.join(PAGE_ROOT, file), title=title, icon=icon, default=default,
        help=help_text or None, url_path=url_path,
    )


def badge(count: int, color: str = "orange") -> str:
    """A small count after a menu label, only when something needs action."""
    return f" :{color}-badge[{count}]" if count else ""


# ---- Personal workspace: a short, separate menu -------------------------------
if personal:
    # Same text-only look as the work menu, in two short sections.
    personal_home = make_page("personal_home.py", "Home", None, "Bills, scam checks and family at a glance.",
                              default=True)
    quick_check = make_page("quick_check.py", "Check a message", None,
                            "Paste a strange email or text and get a plain answer.")
    gmail_page = make_page("gmail_scan.py", "Scan my Gmail", None,
                           "Check your recent Gmail inbox for scams (read-only).")
    bills_page = make_page("obligations.py", "Bills", None, "Bills and when they are due.")
    upload_page = make_page("upload.py", "Add a bill", None, "Upload a bill or letter.")
    documents_page = make_page("documents.py", "My documents", None, "Bills and letters you saved.")
    pages = {"": [personal_home, quick_check, gmail_page, bills_page, upload_page, documents_page]}
    page_links = {"quick_check": quick_check, "bills": bills_page, "gmail": gmail_page}
    search_index = []
    home_page = personal_home
    menu = {
        "My day": [(item.title, [item], icon) for item, icon in (
            (personal_home, ":material/home:"), (quick_check, ":material/search_check:"),
            (gmail_page, ":material/mail:"))],
        "Bills & papers": [(item.title, [item], icon) for item, icon in (
            (bills_page, ":material/receipt_long:"), (upload_page, ":material/upload_file:"),
            (documents_page, ":material/folder:"))],
    }
    plain_titles = {}
    page_icons = {}

# ---- Work workspace: each role sees only its own sections ---------------------
else:
    from app.services.notifications import attention_counts

    counts = attention_counts()
    analyst = role in ANALYST_ROLES
    finance = role in FINANCE_ROLES
    if role == "Staff":
        home_key = "quick_check"
    elif analyst:
        home_key = "overview"
    else:
        home_key = "fraud"

    # key: (file, plain title, menu title, icon, help)
    catalogue = {
        "quick_check": ("quick_check.py", "Quick check", "Quick check", ":material/search_check:",
                        "Paste a message or link and get a plain answer."),
        "my_reports": ("my_reports.py", "My reports", "My reports", ":material/history:",
                       "What you checked or reported, and what the security team did with it."),
        "clicked": ("clicked.py", "I clicked something", ":red[**I clicked something**]",
                    ":material/emergency_home:",
                    "Clicked a link, opened a file or typed a password? Get help now."),
        "awareness": ("awareness.py", "Awareness", "Awareness", ":material/school:",
                      "Scam of the week, quizzes and near misses."),
        "copilot": ("chat.py", "Assistant", "Assistant", ":material/forum:",
                    "Ask about reports, incidents, campaigns and suppliers."),
        "simulations": ("simulations.py", "Phishing tests", "Phishing tests", ":material/phishing:",
                        "Send harmless practice phishing emails and see results per department."),
        "fraud": ("suppliers.py", "Invoices & suppliers",
                  "Invoices & suppliers" + badge(counts["payments"], "red"), ":material/payments:",
                  "Check payment requests against known supplier bank details."),
        "cases": ("cases.py", "Invoice risk cases", "Invoice risk cases", ":material/gpp_maybe:",
                  "Invoices that were flagged and why."),
        "documents": ("documents.py", "Supplier documents", "Supplier documents", ":material/folder:",
                      "Saved invoices, contracts and letters."),
        "upload": ("upload.py", "Upload document", "Upload document", ":material/upload_file:",
                   "Add an invoice, contract or letter."),
        "deadlines": ("obligations.py", "Payment deadlines", "Payment deadlines", ":material/event_upcoming:",
                      "Upcoming payment and contract deadlines."),
        "drafts": ("actions.py", "Document approvals", "Document approvals", ":material/approval:",
                   "Drafted replies and actions on documents, waiting for approval."),
        "overview": ("dashboard.py", "Overview", "Overview", ":material/space_dashboard:",
                     "Reports, campaigns, incidents and payments at a glance."),
        "inspect": ("reports.py", "Inspect (advanced)", "Inspect (advanced)", ":material/mail_lock:",
                    "Upload an .eml, PDF or link and watch each agent's finding."),
        "investigation": ("investigation.py", "Investigations", "Investigations", ":material/troubleshoot:",
                          "Full evidence for one reported message."),
        "campaigns": ("campaigns.py", "Campaigns", "Campaigns" + badge(counts["campaigns"]), ":material/hub:",
                      "Similar reports grouped into campaigns."),
        "threats": ("threats.py", "Threat intel", "Threat intel", ":material/dataset:",
                    "Bad domains, IBANs and senders, plus threat feeds."),
        "threat_log": ("threat_log.py", "Threat log", "Threat log", ":material/table_view:",
                       "Every check in one table: filter, search and export."),
        "departments": ("departments.py", "Departments", "Departments", ":material/domain:",
                        "Reports, clicks and scams per department (no names)."),
        "approvals": ("approvals.py", "Approvals", "Approvals" + badge(counts["approvals"]),
                      ":material/rule:", "Every action waiting for a human decision."),
        "incidents": ("incidents.py", "Incidents", "Incidents", ":material/emergency:",
                      "Open incidents with owner, deadline, checklist and timeline."),
        "exposure": ("exposure.py", "Exposure monitor", "Exposure monitor", ":material/radar:",
                     "Watched domains and leaked accounts."),
        "reports": ("reports_management.py", "Reports", "Reports", ":material/summarize:",
                    "Weekly and monthly management reports."),
        "ai_ops": ("ai_ops.py", "AI Ops", "AI Ops", ":material/monitoring:",
                   "Detection quality, drift and model costs."),
        "ai_usage": ("ai_usage.py", "AI usage", "AI usage", ":material/data_usage:",
                     "Which AI models run, who uses them, tokens, cost and limits."),
        "settings": ("developer.py", "Developer settings", "Developer settings", ":material/tune:",
                     "Model, tools, prompt, limits and evaluation."),
        "users": ("admin_users.py", "Users & roles", "Users & roles", ":material/group:",
                  "Who can sign in and what each role can do."),
        "integrations": ("admin_integrations.py", "Integrations", "Integrations",
                         ":material/extension:", "Outlook and Gmail report buttons, Gmail scan, sign-in and feeds."),
        "audit": ("admin_audit.py", "Audit log", "Audit log", ":material/policy:",
                  "Who did what, and when."),
        "tour": ("demo_tour.py", "Guided tour", "Guided tour", ":material/tour:",
                 "Eight short steps through FraudShield, with sample data."),
        "agent_graph": ("agent_graph.py", "How the agents work", "How the agents work", ":material/account_tree:",
                        "The LangGraph graphs behind the investigation and the assistant."),
    }

    # Section -> menu entries. Each entry is (menu label, pages); an entry with
    # several pages opens its first one and shows the others as tabs on top.
    def entry(label: str, keys: list[str], count: int = 0, color: str = "orange") -> tuple[str, list[str]]:
        return label + badge(count, color), keys

    sections: dict[str, list[tuple[str, list[str]]]] = {
        "Check": [entry("Guided tour", ["tour"]), entry("Quick check", ["quick_check", "my_reports"])],
    }
    if analyst:
        sections["Check"].append(entry("Inspect (step by step)", ["inspect"]))
        sections["Security"] = [
            entry("Overview", ["overview", "reports"]),
            entry("Threat log & search", ["threat_log"]),
            entry("Investigations", ["investigation"]),
            entry("Campaigns & intel", ["campaigns", "threats"], counts["campaigns"], "red"),
            entry("Incidents & approvals", ["incidents", "approvals"], counts["approvals"], "yellow"),
            entry("Exposure monitor", ["exposure"]),
        ]
    if finance:
        sections["Finance"] = [
            entry("Fraud & suppliers", ["fraud", "cases", "documents", "upload", "deadlines", "drafts"],
                  counts["payments"], "red"),
        ]
        if role == "Finance":
            sections["Finance"].append(entry("Incidents", ["incidents"]))
    sections["People"] = [
        entry("Awareness & risk", ["awareness"] + (["departments", "simulations"] if analyst else [])),
        entry("Assistant", ["copilot", "agent_graph"]),
    ]
    if role == "Admin":
        sections["Admin"] = [
            entry("AI Ops", ["ai_ops", "ai_usage"]),
            entry("Developer settings", ["settings"]),
            entry("Users, audit & integrations", ["users", "audit", "integrations"]),
        ]

    keys_in_menu = [key for entries in sections.values() for _, keys in entries for key in keys] + ["clicked"]
    page_links = {}
    for key in keys_in_menu:
        file, _, title, icon, help_text = catalogue[key]
        page_links[key] = make_page(file, catalogue[key][1], None, help_text, default=key == home_key)
    pages = {"": list(page_links.values())}
    search_index = [(catalogue[key][1], page) for key, page in page_links.items()]
    home_page = page_links[home_key]
    # Sidebar icons, as in the sidebar mockup (pages keep their own icons elsewhere).
    menu_icons = {
        "Guided tour": ":material/tour:", "Quick check": ":material/policy:",
        "Inspect (step by step)": ":material/search:", "Overview": ":material/home:",
        "Threat log & search": ":material/manage_search:", "Investigations": ":material/troubleshoot:",
        "Campaigns & intel": ":material/hub:", "Incidents & approvals": ":material/crisis_alert:",
        "Incidents": ":material/crisis_alert:", "Exposure monitor": ":material/radar:",
        "Fraud & suppliers": ":material/payments:", "Awareness & risk": ":material/groups:",
        "Assistant": ":material/smart_toy:", "AI Ops": ":material/monitoring:",
        "Developer settings": ":material/settings:", "Users, audit & integrations": ":material/manage_accounts:",
    }
    menu = {
        section: [(label, [page_links[key] for key in keys], menu_icons.get(label.split(" :")[0], catalogue[keys[0]][3]))
                  for label, keys in entries]
        for section, entries in sections.items()
    }
    plain_titles = {page_links[key].url_path: catalogue[key][1] for key in page_links}
    page_icons = {page_links[key].url_path: catalogue[key][3] for key in page_links}

# Pages other pages can jump to with st.switch_page; only pages this role can open.
st.session_state["page_links"] = page_links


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
        f":red-badge[{len(unseen)}]" if unseen else "",
        icon=":material/notifications:",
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
    for key in ("quick_result", "quick_clicked", "quick_open", "quick_steps", "quick_read"):
        st.session_state.pop(key, None)


def initials(name: str) -> str:
    parts = [part for part in name.replace(".", " ").split() if part[:1].isalpha()]
    return "".join(part[0] for part in parts[:2]).upper() or "?"


# The menu is drawn by hand below, so search sits on top and the emergency
# page gets its own button; st.navigation still does the routing.
page = st.navigation(pages, position="hidden")

def sidebar_style() -> None:
    """Spacing for the hand-drawn menu (asked for explicitly). Targets only the
    st-key-* classes of our own keyed containers, plus the public badge class."""
    from app.ui.style import palette

    accent = palette()["accent"]
    red = palette()["red"]
    st.html(f"""<style>
    .st-key-fs_search button {{ justify-content: flex-start; padding: 0.5rem 0.75rem; min-height: 2.5rem; }}
    .st-key-fs_search button > div, .st-key-fs_search button > div > span {{ width: 100%; }}
    .st-key-fs_search button p {{ opacity: 0.6; }}
    .st-key-fs_search kbd {{ margin-left: auto; font-size: 0.7rem; padding: 0.05rem 0.35rem; border-radius: 4px; }}
    .st-key-fs_nav {{ gap: 1.4rem !important; margin-top: 0.6rem; }}
    .st-key-fs_nav [class*="st-key-fs_section_"] {{ gap: 0.15rem !important; }}
    .st-key-fs_nav [class*="st-key-fs_head_"] p {{
        font-size: 0.72rem; font-weight: 600; letter-spacing: 0.08em; opacity: 0.55;
        margin: 0 0 0 0.75rem;
    }}
    .st-key-fs_nav [class*="st-key-fs_head_"] {{ min-height: 1.75rem; }}
    .st-key-fs_nav a {{ padding: 0.55rem 0.75rem; border-radius: 8px; }}
    .st-key-fs_nav a > span:last-child, .st-key-fs_nav a > span:last-child > div {{ width: 100%; }}
    /* Slightly larger menu icons, as in the sidebar mockup. */
    .st-key-fs_nav a [data-testid="stIconMaterial"] {{
        font-size: 1.3rem; margin-right: 0.35rem;
    }}
    .st-key-fs_nav a p {{
        display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
        font-size: 0.95rem; line-height: 1.5rem;
    }}
    .st-key-fs_nav .stMarkdownBadge {{
        min-width: 1.4rem; text-align: center; border-radius: 6px; padding: 0 0.4rem;
        font-size: 0.72rem !important; font-weight: 600; line-height: 1.25rem;
    }}
    .st-key-fs_active a {{ background: linear-gradient(90deg, {accent}, {accent}cc);
        box-shadow: 0 4px 14px {accent}55; }}
    .st-key-fs_active a p, .st-key-fs_active a span {{ color: #ffffff !important; font-weight: 600; }}
    .st-key-fs_status {{ border-radius: 10px; padding: 0.5rem 0.75rem !important; }}
    .st-key-fs_status p {{ font-size: 0.8rem; }}
    .st-key-fs_avatar button {{ width: 2.4rem; height: 2.4rem; border-radius: 50%; padding: 0;
        background: {accent}33; font-weight: 600; }}
    .st-key-fs_emergency {{ border-color: {red}66 !important; margin-top: 0.6rem; padding: 0.3rem !important; }}
    .st-key-fs_emergency a {{ padding: 0.45rem 0.75rem; }}
    .st-key-fs_emergency a > span:last-child, .st-key-fs_emergency a > span:last-child > div {{ width: 100%; }}
    .st-key-fs_emergency a p {{ text-align: center; }}
    </style>""")


with st.sidebar:
    user = st.session_state.authenticated_user
    sidebar_style()
    if not personal:
        from app.ui.search import search_dialog

        if st.button("Search...", width="stretch", shortcut="Ctrl+K", key="fs_search",
                     help="Find a domain, IBAN, sender, report, incident or page"):
            search_dialog(user, search_index)

    # One link per menu entry. An entry with several pages links to the open
    # page while you are on one of them, so the entry stays highlighted.
    with st.container(key="fs_nav", gap=None):
        for number, (section, entries) in enumerate(menu.items()):
            with st.container(key=f"fs_section_{number}", gap=None):
                if section:
                    with st.container(key=f"fs_head_{number}"):
                        st.markdown(section.upper())
                for label, group, icon in entries:
                    target = next((item for item in group if item.url_path == page.url_path), None)
                    if target is not None:
                        with st.container(key="fs_active"):
                            st.page_link(target, label=label, icon=icon, width="stretch")
                    else:
                        st.page_link(group[0], label=label, icon=icon, width="stretch")

    emergency = page_links.get("clicked")
    if emergency is not None:
        with st.container(border=True, key="fs_emergency"):
            st.page_link(emergency, label=":red[**I clicked something**]", width="stretch")

    st.space("medium")
    if personal:
        help_text = "Personal · bills, scam checks, family"
    else:
        active = len([u for u in list_users() if u["is_active"]])
        help_text = f"{ORGANISATION_NAME} · {active} user(s)"
    st.segmented_control(
        "Workspace",
        ["Work", "Personal"],
        default="Personal" if personal else "Work",
        required=True,
        key="workspace_choice",
        on_change=switch_workspace,
        label_visibility="collapsed",
        width="stretch",
        help=help_text,
    )
    # Honest status: the database answered (this page loaded) and whether the AI model is set up.
    from app.config import OPENAI_API_KEY

    with st.container(border=True, key="fs_status"):
        if OPENAI_API_KEY:
            st.markdown(":green[:material/circle:] All systems operational",
                        help="Database is up and the AI model is configured.")
        else:
            st.markdown(":orange[:material/circle:] AI off · rules only",
                        help="Database is up; no AI key, so checks use the built-in rules.")


def sign_out() -> None:
    st.session_state.authenticated_user = None
    sso_logout()
    for key in ("seen_notifications", "workspace", "workspace_choice", "quick_result",
                "quick_clicked", "quick_open", "quick_steps", "quick_read", "_chat_defaults_loaded", "clicked_page_done",
                "global_search_query", "gmail_results", "feed_results"):
        st.session_state.pop(key, None)


if st.session_state.pop("workspace_switched", False):
    st.switch_page(home_page)

# Top bar: the section's pages as tabs on the left, notifications and the account on the right.
group = next((g for entries in menu.values() for _, g, _ in entries
              if len(g) > 1 and any(item.url_path == page.url_path for item in g)), None)
from app.ui.style import palette  # noqa: E402

_accent = palette()["accent"]
# The section tabs look like the pill tabs inside the pages: separate rounded buttons, the open one filled blue.
st.html(f"""<style>
/* Keep the bell and account on the same line: many section tabs wrap onto a second row instead. */
.st-key-fs_topbar {{ flex-wrap: nowrap !important; }}
[class*="st-key-subnav_"] {{ min-width: 0; flex: 1 1 auto; }}
[class*="st-key-subnav_"] [data-testid="stButtonGroup"] > div {{ gap: .5rem; flex-wrap: wrap; }}
[class*="st-key-subnav_"] button {{ white-space: nowrap; }}

[class*="st-key-subnav_"] button {{ border-radius: 12px !important; padding: .45rem 1.2rem !important;
    border: 1px solid {palette()["grid"]} !important; min-height: 2.5rem; }}
[class*="st-key-subnav_"] button p {{ font-size: 1rem; font-weight: 600; }}
[class*="st-key-subnav_"] button[aria-checked="true"] {{ background: {_accent} !important; border-color: {_accent} !important;
    box-shadow: 0 4px 14px {_accent}55; }}
[class*="st-key-subnav_"] button[aria-checked="true"] p {{ color: #ffffff !important; }}
/* Every picked option button on a page (segmented controls and pills) is filled blue, the same everywhere.
   :where() keeps this weaker than a page's own styling (e.g. a red "High" risk pill). */
:where([data-testid="stMain"] [data-testid="stButtonGroup"] button[data-selected]) {{
    background: {_accent} !important; border-color: {_accent} !important; }}
:where([data-testid="stMain"] [data-testid="stButtonGroup"] button[data-selected]) :where(p, span) {{ color: #ffffff !important; }}
</style>""")
if group and len(group) >= 5:  # many pages in this section: slightly narrower tabs so they all fit
    st.html("""<style>
    [class*="st-key-subnav_"] button { padding: .35rem .65rem !important; }
    [class*="st-key-subnav_"] button p { font-size: .86rem !important; }
    [class*="st-key-subnav_"] [data-testid="stButtonGroup"] > div { gap: .35rem !important; row-gap: .4rem !important; }
    </style>""")
with st.container(horizontal=True, vertical_alignment="center", key="fs_topbar"):
    if group:
        by_title = {plain_titles.get(item.url_path, item.title): item for item in group}
        current_title = plain_titles.get(page.url_path, page.title)
        chosen = st.segmented_control(
            "Section pages", list(by_title), default=current_title, required=True,
            key=f"subnav_{page.url_path}", label_visibility="collapsed",
        )
        if chosen and chosen != current_title:
            st.switch_page(by_title[chosen])
    st.space("stretch")
    if not personal:
        notification_bell(user)
    with st.container(key="fs_avatar", width="content"):
        with st.popover(initials(user.display_name), help="Your account", type="tertiary"):
            st.markdown(f"**{user.display_name}**  \n:gray[{user.role}]")
            if st.button("Sign out", icon=":material/logout:", width="stretch"):
                sign_out()
                st.rerun()
# The banner (style.page_header) shows the page's own menu icon.
st.session_state["_page_icon"] = page_icons.get(page.url_path)
page.run()
