"""Panels shared by more than one page: the approval queue, users and roles,
and the audit log."""

import streamlit as st

from app.services.fraudshield import list_incidents, update_incident_action


def pending_approvals() -> list[tuple]:
    """(incident, action index, action) for every action waiting for a decision."""
    return [
        (incident, index, action)
        for incident in list_incidents()
        if incident.status != "Closed"
        for index, action in enumerate(incident.proposed_actions or [])
        if action.get("status") == "Pending"
    ]


def _set_action(incident_id: int, index: int, status: str) -> None:
    user = st.session_state.get("authenticated_user")
    update_incident_action(incident_id, index, status, author=user.username if user else "")


def approval_queue() -> None:
    pending = pending_approvals()
    if not pending:
        st.success("Nothing waiting for approval.", icon=":material/task_alt:")
        return
    st.caption(f"{len(pending)} action(s) waiting for an analyst decision. Nothing runs until approved.")
    for incident, index, action in pending:
        with st.container(border=True, horizontal=True, vertical_alignment="center"):
            with st.container(gap=None):
                st.markdown(f"**{action['action']}**")
                st.caption(f"Incident #{incident.id} · {incident.severity.title()} · {incident.title}")
            st.button(
                "Approve", key=f"queue_approve_{incident.id}_{index}", type="primary",
                icon=":material/check:", on_click=_set_action, args=(incident.id, index, "Approved"),
            )
            st.button(
                "Reject", key=f"queue_reject_{incident.id}_{index}",
                icon=":material/close:", on_click=_set_action, args=(incident.id, index, "Rejected"),
            )


def users_and_roles(acting_user) -> None:
    from app.services.auth import ROLES, list_users, set_user_email, update_user_access

    if acting_user.role != "Admin":
        st.warning("Only an Admin can change users and roles.", icon=":material/lock:")
        return
    st.caption(
        "New sign-ups start as Staff. Give Finance or Security analyst access "
        "here; at least one active Admin is always kept."
    )
    users = list_users()
    edited = st.data_editor(
        users,
        column_config={
            "id": None,
            "username": st.column_config.TextColumn("Username", disabled=True),
            "display_name": st.column_config.TextColumn("Name", disabled=True),
            "role": st.column_config.SelectboxColumn("Role", options=ROLES, required=True),
            "is_active": st.column_config.CheckboxColumn("Active"),
            "mfa_enabled": st.column_config.CheckboxColumn("MFA", disabled=True),
            "email": st.column_config.TextColumn(
                "Sign-in email", help="Work email for 'Sign in with Google/Microsoft'. Leave empty for password only."),
        },
        hide_index=True,
        key="user_admin_editor",
        alt="Workspace users with their roles and status",
    )
    if st.button("Save user changes", type="primary", icon=":material/save:"):
        errors = []
        for before, after in zip(users, edited):
            if (before["email"] or "") != (after["email"] or ""):
                try:
                    set_user_email(before["id"], after["email"] or "", acting_user.id)
                except ValueError as error:
                    errors.append(f"{before['username']}: {error}")
            if (before["role"], before["is_active"]) != (after["role"], after["is_active"]):
                try:
                    update_user_access(
                        before["id"], after["role"], bool(after["is_active"]), acting_user.id
                    )
                except ValueError as error:
                    errors.append(f"{before['username']}: {error}")
        if errors:
            for message in errors:
                st.error(message)
        else:
            st.success("User access updated.")
            st.rerun()


AUDIT_GROUPS = {
    "Approvals": ("action_", "payment_decided"),
    "Incidents": ("incident_",),
    "Reports": ("verdict_", "reporter_", "security_report", "report_"),
    "Users & settings": ("user_", "settings_"),
    "Suppliers & payments": ("supplier_", "payment_checked"),
    "Phishing tests": ("phishing_test",),
}
AUDIT_LABELS = {
    "action_approved": "Approved an action", "action_rejected": "Rejected an action",
    "action_completed": "Completed an action", "action_pending": "Reset an action",
    "payment_decided": "Decided a payment", "payment_checked": "Checked a payment",
    "incident_status_changed": "Changed incident status", "incident_assigned": "Assigned an incident",
    "incident_note_added": "Added an incident note", "incident_created_from_report": "Opened an incident",
    "incident_created_from_campaign": "Opened an incident", "verdict_disputed": "Disputed a verdict",
    "reporter_clicked": "Reported a click", "user_access_changed": "Changed user access",
    "user_email_changed": "Changed a sign-in email",
    "settings_saved": "Changed settings", "phishing_test_status": "Changed a phishing test",
}


def audit_group(action: str) -> str:
    for group, prefixes in AUDIT_GROUPS.items():
        if action.startswith(prefixes):
            return group
    return "Other"


def audit_log() -> None:
    """Who did what, and when, with filters and a CSV download."""
    from datetime import date, timedelta, timezone

    from app.services.documents import list_audit_entries

    entries = list_audit_entries(limit=500)
    if not entries:
        st.info("No audited workspace actions have been recorded yet.")
        return
    rows = []
    for entry in entries:
        created = entry.created_at if entry.created_at.tzinfo else entry.created_at.replace(tzinfo=timezone.utc)
        rows.append({
            "Time": created,
            "Who": entry.actor or "System",
            "What": AUDIT_LABELS.get(entry.action, entry.action.replace("_", " ").capitalize()),
            "Area": audit_group(entry.action),
            "Item": f"{entry.entity_type.replace('_', ' ')} #{entry.entity_id}" if entry.entity_id else entry.entity_type.replace("_", " "),
            "Detail": entry.detail,
        })
    with st.container(horizontal=True, vertical_alignment="bottom"):
        areas = st.multiselect("Area", list(AUDIT_GROUPS) + ["Other"], placeholder="All areas")
        people = st.multiselect("Who", sorted({row["Who"] for row in rows}), placeholder="Everyone")
        since = st.date_input("From", value=date.today() - timedelta(days=30), width=160)
        needle = st.text_input("Search", placeholder="incident, supplier, user…")
    shown = [
        row for row in rows
        if (not areas or row["Area"] in areas)
        and (not people or row["Who"] in people)
        and row["Time"].date() >= since
        and (not needle or needle.casefold() in " ".join(str(v) for v in row.values()).casefold())
    ]
    approvals = sum(1 for row in shown if row["Area"] == "Approvals")
    st.caption(f"{len(shown)} of {len(rows)} entries · {approvals} approval decision(s) · newest first, last 500 kept on screen")
    st.dataframe(
        shown,
        hide_index=True,
        column_config={"Time": st.column_config.DatetimeColumn("Time", format="D MMM YYYY, HH:mm")},
    )
    from app.services.threat_log import to_csv

    st.download_button("Download CSV", to_csv(shown, ["Time", "Who", "What", "Area", "Item", "Detail"]),
                       file_name="fraudshield-audit-log.csv",
                       mime="text/csv", icon=":material/download:")
