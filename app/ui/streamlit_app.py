import html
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
from app.ui.sso import account_for_sso, sso_buttons, sso_logout

st.set_page_config(
    page_title="FraudShield",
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
    st.title("FraudShield")
    st.caption("Local security operations authentication protects this demo workspace.")
    sso_buttons()
    sign_in_tab, sign_up_tab = st.tabs(["Sign in", "Create account"])
    with sign_in_tab:
        with st.form("fraudshield_sign_in"):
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
        with st.form("fraudshield_sign_up"):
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
        "My day": [(item.title, [item]) for item in (personal_home, quick_check, gmail_page)],
        "Bills & papers": [(item.title, [item]) for item in (bills_page, upload_page, documents_page)],
    }
    plain_titles = {}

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
        # The work menu is text-only, like a console; icons stay in the personal menu.
        page_links[key] = make_page(file, catalogue[key][1], None, help_text, default=key == home_key)
    pages = {"": list(page_links.values())}
    search_index = [(catalogue[key][1], page) for key, page in page_links.items()]
    home_page = page_links[home_key]
    menu = {
        section: [(label, [page_links[key] for key in keys]) for label, keys in entries]
        for section, entries in sections.items()
    }
    plain_titles = {page_links[key].url_path: catalogue[key][1] for key in page_links}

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
        f":yellow[**{len(unseen)} new**]" if unseen else "",
        icon=None if unseen else ":material/notifications:",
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


def avatar(name: str) -> None:
    from app.ui.style import palette

    colours = palette()
    st.html(
        f'<div aria-hidden="true" style="width:34px;height:34px;border-radius:50%;'
        f'background:{colours["teal"]}22;color:{colours["teal"]};display:flex;align-items:center;'
        f'justify-content:center;font-weight:600;font-size:13px">{html.escape(initials(name))}</div>',
        width="content",
    )


# The menu is drawn by hand below, so search sits on top and the emergency
# page gets its own button; st.navigation still does the routing.
page = st.navigation(pages, position="hidden")

def sidebar_style() -> None:
    """Spacing for the hand-drawn menu (asked for explicitly). Targets only the
    st-key-* classes of our own keyed containers, plus the public badge class."""
    from app.ui.style import palette

    teal = palette()["teal"]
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
    .st-key-fs_nav a p {{
        display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
        font-size: 0.95rem; line-height: 1.5rem;
    }}
    .st-key-fs_nav .stMarkdownBadge {{
        min-width: 1.4rem; text-align: center; border-radius: 6px; padding: 0 0.4rem;
        font-size: 0.72rem !important; font-weight: 600; line-height: 1.25rem;
    }}
    .st-key-fs_active a {{ background: {teal}1f; }}
    .st-key-fs_active a p {{ color: {teal}; font-weight: 600; }}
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
                for label, group in entries:
                    target = next((item for item in group if item.url_path == page.url_path), None)
                    if target is not None:
                        with st.container(key="fs_active"):
                            st.page_link(target, label=label, width="stretch")
                    else:
                        st.page_link(group[0], label=label, width="stretch")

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
    with st.container(horizontal=True, vertical_alignment="center", gap="small"):
        avatar(user.display_name)
        st.markdown(f"**{user.display_name}**  \n:gray[{user.role}]", width="stretch")
        if not personal:
            notification_bell(user)
        if st.button("", icon=":material/logout:", help="Sign out", type="tertiary"):
            st.session_state.authenticated_user = None
            sso_logout()
            for key in ("seen_notifications", "workspace", "workspace_choice", "quick_result",
                        "quick_clicked", "quick_open", "quick_steps", "quick_read", "_chat_defaults_loaded", "clicked_page_done",
                        "global_search_query", "gmail_results", "feed_results"):
                st.session_state.pop(key, None)
            st.rerun()

if st.session_state.pop("workspace_switched", False):
    st.switch_page(home_page)

# Menu entries that hold several pages show them as tabs above the page.
group = next((g for entries in menu.values() for _, g in entries
              if len(g) > 1 and any(item.url_path == page.url_path for item in g)), None)
if group:
    by_title = {plain_titles.get(item.url_path, item.title): item for item in group}
    current_title = plain_titles.get(page.url_path, page.title)
    chosen = st.segmented_control(
        "Section pages", list(by_title), default=current_title, required=True,
        key=f"subnav_{page.url_path}", label_visibility="collapsed",
    )
    if chosen and chosen != current_title:
        st.switch_page(by_title[chosen])
page.run()
