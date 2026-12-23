"""Personal mode home: bills, scam checks and Family Guardian, in big plain text."""

import streamlit as st

from app.services.documents import list_obligations, update_obligation_status
from app.services.family_guardian import (
    RISKY,
    bills_due,
    get_guardian,
    list_guardian_alerts,
    load_example_bills,
    personal_checks,
    set_guardian,
)

user = st.session_state.authenticated_user
first_name = (user.display_name or user.username).split()[0]
links = st.session_state.get("page_links", {})

VERDICT_TEXT = {
    "Malicious": ":red[Scam]",
    "Suspicious": ":orange[Probably a scam]",
    "Needs review": ":gray[Not sure]",
    "No threats found": ":gray[No warning signs]",
}


def mark_paid(bill_id: int) -> None:
    update_obligation_status(bill_id, "Paid")


st.markdown(f"# Hello {first_name}")
st.markdown("Here is what needs your attention.")

if st.button("Check a message", icon=":material/search_check:", type="primary", width="stretch"):
    st.session_state.quick_open = True
    st.session_state.pop("quick_result", None)
    st.session_state.pop("quick_clicked", None)
    st.session_state.pop("quick_steps", None)
    st.switch_page(links["quick_check"])

bills, checks, guardian_column = st.columns(3)

with bills, st.container(border=True, height="stretch"):
    st.markdown("### :material/receipt_long: Bills")
    due = bills_due(user.username, days=30)
    if not due:
        st.markdown("No bills due in the next 30 days.")
        if not list_obligations(owner=user.username) and st.button(
            "Add example bills", icon=":material/science:", help="Three made-up bills to try this page with."
        ):
            load_example_bills(user.username)
            st.rerun()
    for bill in due[:5]:
        amount = f"{bill['amount']:,.2f} {bill['currency']}" if bill["amount"] is not None else ""
        if bill["days_left"] < 0:
            when = f":red[{-bill['days_left']} day(s) late]"
        elif bill["days_left"] == 0:
            when = ":orange[due today]"
        else:
            when = f"due in {bill['days_left']} day(s)"
        text, action = st.columns([2.4, 1], vertical_alignment="center")
        text.markdown(f"**{bill['provider']}**  \n{amount} · {when}")
        action.button("Paid", key=f"paid_{bill['id']}", on_click=mark_paid, args=(bill["id"],),
                      width="stretch")
    if "bills" in links:
        st.page_link(links["bills"], label="All bills", icon=":material/arrow_forward:")

with checks, st.container(border=True, height="stretch"):
    st.markdown("### :material/shield: Scam checks")
    recent = personal_checks(user.display_name, limit=5)
    if not recent:
        st.markdown("You haven't checked any messages yet.")
    for report in recent:
        label = VERDICT_TEXT.get(report.verdict, report.verdict)
        what = report.subject or (report.raw_content or "")[:40] or "Message"
        st.markdown(f"{label} · {what}  \n:gray[{report.created_at:%d %b}]")
    scams = sum(1 for report in recent if report.verdict in RISKY)
    if scams:
        st.caption(f"{scams} scam(s) caught recently. Well done for checking.")

with guardian_column, st.container(border=True, height="stretch"):
    st.markdown("### :material/family_restroom: Family Guardian")
    guardian = get_guardian(user.username)
    if guardian:
        relation = f" ({guardian['relation']})" if guardian.get("relation") else ""
        st.markdown(f"**{guardian['name']}**{relation} is told when you meet a scam.")
    else:
        st.markdown("Choose someone you trust to be told when you meet a scam.")
    alerts = list_guardian_alerts(user.username, limit=5)
    for alert in alerts:
        st.markdown(f":material/notifications: {alert.title}  \n:gray[{alert.created_at:%d %b %H:%M}]")
    st.caption("Messages are recorded here only. FraudShield does not send texts or emails yet.")
    with st.popover("Change contact" if guardian else "Add a contact", icon=":material/person_add:", width="stretch"):
        with st.form("guardian_form"):
            name = st.text_input("Name", value=(guardian or {}).get("name", ""))
            relation = st.text_input("Relation", value=(guardian or {}).get("relation", ""), placeholder="Daughter")
            phone = st.text_input("Phone", value=(guardian or {}).get("phone", ""))
            st.caption("Leave the name empty to remove the contact.")
            if st.form_submit_button("Save", type="primary"):
                set_guardian(user.username, name, relation, phone)
                st.rerun()
