import html
import re
from datetime import datetime, time, timedelta, timezone

import streamlit as st

from app.services.nis2 import draft_nis2_report, nis2_deadlines
from app.ui.style import page_header, palette
from app.services.auth import list_users
from app.services.sentinel import (
    create_incident,
    list_incidents,
    list_playbooks,
    list_security_reports,
    seed_playbooks,
    update_incident_action,
    search_playbooks,
)
from app.services.sentinel_workflows import (
    INCIDENT_STATUSES,
    add_incident_note,
    add_incident_task,
    assign_incident,
    incident_deadline_status,
    remove_incident_task,
    set_incident_task_done,
    task_progress,
    update_incident_status,
)

auth_user = st.session_state.authenticated_user
current_user = auth_user.display_name
responders = {
    user["username"]: user["display_name"] or user["username"]
    for user in list_users()
    if user["is_active"] and user["role"] != "Staff"
}


def owner_name(username: str) -> str:
    return responders.get(username, username) if username else "Unassigned"


def toggle_task(incident_id: int, index: int, key: str) -> None:
    try:
        set_incident_task_done(incident_id, index, st.session_state[key], current_user)
    except ValueError as error:
        st.toast(str(error))


def when(value: str) -> str:
    try:
        moment = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return str(value)
    return f"{moment:%d %b %H:%M}"


def playbook_steps(content: str) -> list[str]:
    """The numbered steps of a playbook ("1. Reset the account. 2. ...")."""
    parts = re.split(r"(?:^|\s)\d+\.\s+", content)
    return [part.strip().rstrip(".") for part in parts[1:] if part.strip()]


def show_timeline(events: list[dict]) -> None:
    colours = palette()
    items = "".join(
        f'<div style="position:relative;padding:0 0 14px 18px;border-left:2px solid {colours["grid"]}">'
        f'<span style="position:absolute;left:-6px;top:3px;width:10px;height:10px;border-radius:50%;'
        f'background:{colours["teal"]}"></span>'
        f'<div style="font-size:0.8rem;color:{colours["gray"]}">{html.escape(when(event.get("time", "")))}</div>'
        f'<div>{html.escape(str(event.get("event", "")))}</div></div>'
        for event in events
    )
    st.html(f'<div style="margin-left:6px">{items}</div>')


def set_action(incident_id: int, index: int, status: str) -> None:
    update_incident_action(incident_id, index, status)


page_header(
    "Incident response",
    "Build a timeline, recommend playbook actions, and require analyst approval.",
    ":material/emergency:",
)

def incident_queue() -> None:
    incidents = list_incidents()
    if not incidents:
        st.info("No incidents created.")
        return
    status_filter = st.pills(
        "Status",
        INCIDENT_STATUSES,
        selection_mode="multi",
        default=[status for status in INCIDENT_STATUSES if status != "Closed"],
        key="incident_status_filter",
    )
    only_mine = st.toggle("Only incidents assigned to me", key="incident_only_mine")
    if status_filter:
        incidents = [item for item in incidents if item.status in status_filter]
    if only_mine:
        incidents = [item for item in incidents if item.assignee == auth_user.username]
    if not incidents:
        st.info("No incidents match these filters.")
        return
    deadlines = {item.id: incident_deadline_status(item) for item in incidents}
    overdue = sum(1 for item in deadlines.values() if item["state"] == "overdue")
    if overdue:
        st.warning(f"{overdue} incident(s) are past their response deadline.", icon=":material/alarm:")

    def incident_label(incident) -> str:
        done, total = task_progress(incident)
        flag = "⚠ " if deadlines[incident.id]["state"] == "overdue" else ""
        return (
            f"{flag}#{incident.id} · {incident.status} · {incident.severity.title()} · "
            f"{owner_name(incident.assignee)} · {done}/{total} tasks · {incident.title}"
        )

    labels = {incident.id: incident_label(incident) for incident in incidents}
    selected_id = st.selectbox(
        "Select incident",
        list(labels),
        format_func=labels.get,
    )
    incident = next(item for item in incidents if item.id == selected_id)
    left, right = st.columns([1, 2])
    with left:
        new_status = st.selectbox(
            "Status",
            INCIDENT_STATUSES,
            index=INCIDENT_STATUSES.index(incident.status)
            if incident.status in INCIDENT_STATUSES
            else 0,
            key=f"incident_status_{incident.id}",
        )
        if new_status != incident.status and st.button(
            "Update status",
            key=f"update_status_{incident.id}",
            type="primary",
            width="stretch",
        ):
            update_incident_status(incident.id, new_status, current_user)
            st.rerun()
        st.badge(
            f"{incident.severity.title()} severity",
            color={"high": "red", "medium": "orange", "low": "green"}[incident.severity],
        )
        deadline = deadlines[incident.id]
        st.badge(deadline["label"], icon=":material/schedule:", color=deadline["color"])
        st.markdown(f"**Owner:** {owner_name(incident.assignee)}")
        with st.popover("Assign and set deadline", icon=":material/person_add:", width="stretch"):
            options = ["", *responders]
            if incident.assignee and incident.assignee not in options:
                options.append(incident.assignee)
            with st.form(f"assign_incident_{incident.id}"):
                assignee = st.selectbox(
                    "Owner",
                    options,
                    index=options.index(incident.assignee or ""),
                    format_func=owner_name,
                )
                current_due = incident.due_at
                if current_due is not None and current_due.tzinfo is None:
                    current_due = current_due.replace(tzinfo=timezone.utc)
                default_due = current_due or datetime.now(timezone.utc) + timedelta(days=1)
                due_date = st.date_input("Due date", value=default_due.date())
                due_time = st.time_input("Due time (UTC)", value=default_due.time().replace(second=0, microsecond=0))
                clear_deadline = st.checkbox("No deadline")
                if st.form_submit_button("Save", type="primary"):
                    due_at = None if clear_deadline else datetime.combine(
                        due_date, due_time or time(17, 0), tzinfo=timezone.utc
                    )
                    assign_incident(incident.id, assignee, due_at, current_user)
                    st.rerun()
        if incident.assignee != auth_user.username and st.button(
            "Assign to me", key=f"assign_me_{incident.id}", width="stretch"
        ):
            assign_incident(incident.id, auth_user.username, incident.due_at, current_user)
            st.rerun()
        st.caption(f"Linked reports: {len(incident.report_ids)}")
        st.markdown("**Proposed actions**")
        for action_index, action in enumerate(incident.proposed_actions):
            colour = {"Approved": "green", "Rejected": "red", "Completed": "blue"}.get(action["status"], "orange")
            st.markdown(f"**{action['action']}**  \n:{colour}-badge[{action['status']}]")
            if action["status"] != "Pending":
                continue
            action_columns = st.columns(2)
            action_columns[0].button(
                "Approve",
                key=f"approve_action_{incident.id}_{action_index}",
                width="stretch",
                on_click=set_action,
                args=(incident.id, action_index, "Approved"),
            )
            action_columns[1].button(
                "Reject",
                key=f"reject_action_{incident.id}_{action_index}",
                width="stretch",
                on_click=set_action,
                args=(incident.id, action_index, "Rejected"),
            )
    with right:
        response_tab, timeline_tab, nis2_tab = st.tabs(["Response", "Timeline", "NIS2 draft"])
    with response_tab:
        st.markdown(f"**Summary**  \n{incident.summary}")
        tasks = incident.tasks or []
        done_count, total_count = task_progress(incident)
        st.markdown("**Response checklist**")
        if total_count:
            st.progress(done_count / total_count, text=f"{done_count} of {total_count} done")
        for task_index, task in enumerate(tasks):
            task_columns = st.columns([12, 1], vertical_alignment="center")
            key = f"task_{incident.id}_{task_index}_{total_count}"
            label = task["text"]
            if task.get("done") and task.get("done_by"):
                label += f" — done by {task['done_by']}"
            task_columns[0].checkbox(
                label,
                value=bool(task.get("done")),
                key=key,
                on_change=toggle_task,
                args=(incident.id, task_index, key),
            )
            if task_columns[1].button(
                "",
                icon=":material/delete:",
                key=f"remove_task_{incident.id}_{task_index}_{total_count}",
                help="Remove task",
                type="tertiary",
            ):
                remove_incident_task(incident.id, task_index, current_user)
                st.rerun()
        with st.form(f"add_task_{incident.id}", clear_on_submit=True, border=False):
            task_columns = st.columns([4, 1], vertical_alignment="bottom")
            new_task = task_columns[0].text_input("New task", placeholder="e.g. Reset password for affected user")
            if task_columns[1].form_submit_button("Add task", width="stretch"):
                try:
                    add_incident_task(incident.id, new_task, current_user)
                    st.rerun()
                except ValueError as error:
                    st.error(str(error))
        matches = search_playbooks(f"{incident.title} {incident.summary}", limit=1)
        if matches:
            playbook = matches[0]
            steps = playbook_steps(playbook["content"])
            with st.container(border=True):
                st.markdown(f"**Suggested playbook: {playbook['name']}**")
                if playbook["mitre"]:
                    st.caption(f"MITRE: {playbook['mitre']}")
                for number, step in enumerate(steps, start=1):
                    st.markdown(f"{number}. {step}")
                existing = {task["text"].casefold() for task in tasks}
                missing = [step for step in steps if step.casefold() not in existing]
                if missing and st.button(
                    f"Add {len(missing)} step(s) to checklist",
                    icon=":material/playlist_add:",
                    key=f"add_steps_{incident.id}",
                ):
                    for step in missing:
                        add_incident_task(incident.id, step, current_user)
                    st.rerun()
    with timeline_tab:
        show_timeline(incident.timeline or [])
        with st.form(f"incident_note_{incident.id}", clear_on_submit=True):
            note = st.text_area("Add a note to the timeline", height=90)
            if st.form_submit_button("Add note", icon=":material/note_add:"):
                try:
                    add_incident_note(incident.id, note, current_user)
                    st.rerun()
                except ValueError as error:
                    st.error(str(error))
    with nis2_tab:
        now = datetime.now(timezone.utc)
        stage_columns = st.columns(3)
        for column, stage in zip(stage_columns, nis2_deadlines(incident)):
            hours_left = (stage["due"] - now).total_seconds() / 3600
            with column.container(border=True):
                st.caption(stage["stage"])
                st.markdown(f"**{stage['due']:%d %b %H:%M}** UTC")
                if hours_left < 0:
                    st.badge("Overdue", color="red")
                elif hours_left < 24:
                    st.badge(f"{hours_left:.0f} h left", color="orange")
                else:
                    st.badge(f"{hours_left / 24:.0f} days left", color="green")
        if incident.regulatory_tags:
            st.caption("Review tags: " + " · ".join(incident.regulatory_tags))
        report = draft_nis2_report(incident, now)
        st.warning(
            "Draft only. Whether this must be reported, and what to send to the BSI, "
            "needs legal/compliance review.",
            icon=":material/gavel:",
        )
        st.download_button(
            "Download draft (Markdown)",
            report,
            file_name=f"nis2-draft-incident-{incident.id}.md",
            mime="text/markdown",
            icon=":material/download:",
            key=f"nis2_download_{incident.id}",
        )
        with st.container(border=True, height=420):
            st.markdown(report)


def approval_queue() -> None:
    pending = [
        (incident, index, action)
        for incident in list_incidents()
        if incident.status != "Closed"
        for index, action in enumerate(incident.proposed_actions or [])
        if action.get("status") == "Pending"
    ]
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
                icon=":material/check:", on_click=set_action, args=(incident.id, index, "Approved"),
            )
            st.button(
                "Reject", key=f"queue_reject_{incident.id}_{index}",
                icon=":material/close:", on_click=set_action, args=(incident.id, index, "Rejected"),
            )


seed_playbooks()
waiting = sum(
    1
    for incident in list_incidents()
    if incident.status != "Closed"
    for action in incident.proposed_actions or []
    if action.get("status") == "Pending"
)
tabs = st.tabs(["Incident queue", f"Approval queue ({waiting})", "Create incident", "Playbooks"])

with tabs[0]:
    incident_queue()

with tabs[1]:
    approval_queue()

with tabs[2]:
    reports = list_security_reports()
    with st.form("create_incident"):
        title = st.text_input("Incident title")
        summary = st.text_area("Incident summary", height=160)
        severity = st.selectbox("Severity", ["low", "medium", "high"])
        report_ids = st.multiselect(
            "Linked reports",
            [item.id for item in reports],
            format_func=lambda value: (
                f"#{value} · "
                f"{next(item.risk_level for item in reports if item.id == value)} risk"
            ),
        )
        submitted = st.form_submit_button("Create incident", type="primary")
    if submitted:
        try:
            incident = create_incident(
                title,
                summary,
                severity,
                report_ids,
            )
            st.success(f"Incident #{incident.id} created.")
            st.rerun()
        except ValueError as error:
            st.error(str(error))

with tabs[3]:
    playbooks = list_playbooks()
    playbook_query = st.text_input(
        "Search playbooks",
        placeholder="payment fraud, credential compromise, phishing",
    )
    if playbook_query:
        retrieved = search_playbooks(playbook_query, limit=5)
        if retrieved:
            st.markdown("**Retrieved procedures**")
            for item in retrieved:
                with st.container(border=True):
                    st.markdown(f"**{item['name']}**")
                    st.caption(item["trigger_type"])
                    st.markdown(item["content"])
                    if item["mitre"]:
                        st.caption(f"MITRE: {item['mitre']}")
    for playbook in playbooks:
        with st.container(border=True):
            st.subheader(playbook.name)
            st.caption(playbook.trigger_type)
            st.markdown(playbook.content)
            if playbook.mitre_techniques:
                st.markdown(
                    "**MITRE:** "
                    + ", ".join(playbook.mitre_techniques)
                )
