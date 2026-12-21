import streamlit as st

from app.ui.style import page_header
from app.services.documents import prepare_document
from app.services.sentinel import (
    defang_url,
    dispute_verdict,
    list_security_reports,
    parse_eml,
    parse_pasted_message,
    record_analyst_feedback,
    update_report_verdict,
)
from app.services.sentinel_agents import stream_investigation
from app.services.threat_classifier import THREAT_TYPES, UNCLASSIFIED, label_for
from app.services.sentinel_workflows import (
    REPORT_STATUSES,
    create_incident_from_report,
    filter_security_reports,
    get_security_report,
    report_status_message,
)

current_user = st.session_state.authenticated_user
is_analyst = current_user.role in {"Admin", "Security analyst"}
RISK_COLORS = {"high": "red", "medium": "orange", "low": "green"}
DEPARTMENTS = ["Administration", "Radiology", "Nursing", "Finance", "IT", "General"]
AGENTS = [
    ("sender", "Sender agent", "SPF, DKIM, DMARC, reply-to, lookalike sender"),
    ("links", "Domain & link agent", "Lookalike domains, raw IP links, known bad links"),
    ("attachments", "Attachment agent", "File type and hash, never opened"),
    ("language", "Language agent", "Urgency, threats, password and payment requests"),
    ("scam_type", "Scam-type agent", "Which known scam it looks like"),
    ("verdict", "Verdict agent", "Combines the evidence into a risk score"),
    ("campaign", "Memory agent", "Past reports, known senders, campaigns"),
]
PASTE_EXAMPLE = (
    "From: IT Service Desk <support@hospltal-berlin.de>\n"
    "Subject: ACTION REQUIRED: Your password expires today\n\n"
    "Dear colleague,\nyour network password expires in 2 hours. Confirm your login here:\n"
    "https://hospltal-berlin.de/sso/verify"
)


@st.dialog("I clicked a link or opened an attachment")
def clicked_guidance():
    st.markdown("Don't panic. Acting quickly limits the damage. Do these now:")
    st.markdown(
        "1. **Stop.** Don't enter anything else on that page, and close it.\n"
        "2. **If you typed a password**, change it now from the real website or ask IT. "
        "Change it anywhere else you use the same password.\n"
        "3. **If you opened an attachment or installed something**, unplug the network "
        "cable or turn off Wi-Fi, and leave the computer on for IT.\n"
        "4. **If you shared bank or card details**, call your bank on the number on your card.\n"
        "5. **Report the message** on this page so the security team can protect others.\n"
        "6. **Call IT** and tell them what you clicked and when."
    )
    st.info("You're not in trouble. Reporting fast is the most helpful thing you can do.", icon=":material/favorite:")


def status_text(step: dict | None) -> str:
    if step is None:
        return ":gray[Waiting]"
    color = "red" if step["flagged"] else "green"
    if step["agent"] == "verdict" and not step["flagged"]:
        color = "green"
    return f":{color}[**{step['short']}**]"


def show_result(result: dict) -> None:
    verdict = result["verdict"]
    report = get_security_report(verdict["report_id"])
    threat_key = verdict.get("threat_category") or "unclassified"
    threat = THREAT_TYPES.get(threat_key, UNCLASSIFIED)
    level = verdict["risk_level"]
    banner = {"high": st.error, "medium": st.warning, "low": st.success}[level]
    title = f"**{verdict['verdict']} · {label_for(threat_key)}**"
    banner(f"{title}  \nRisk {verdict['score']}/100 · report #{verdict['report_id']}", icon=":material/gpp_bad:" if level != "low" else ":material/verified_user:")
    with st.container(horizontal=True):
        for technique in (report.mitre_techniques if report else []):
            st.badge(f"MITRE {technique}", color="gray")
        campaign_step = next((s for s in result["steps"] if s["agent"] == "campaign"), None)
        if campaign_step and campaign_step["short"].startswith("Campaign"):
            st.badge(f"Part of {campaign_step['short'].lower()}", color="orange")
        if "investigation" in st.session_state.get("page_links", {}):
            if st.button("Open full investigation", icon=":material/troubleshoot:", type="tertiary"):
                st.session_state.investigate_report_id = verdict["report_id"]
                st.switch_page(st.session_state.page_links["investigation"])
    why, todo = st.columns([3, 2])
    with why, st.container(border=True, height="stretch"):
        st.subheader("Why we think so", anchor=False)
        indicators = report.indicators if report else []
        if indicators:
            st.markdown("\n".join(
                f"{index}. **{item['title']}**: {item['detail']}" for index, item in enumerate(indicators, 1)
            ))
        else:
            st.markdown("No warning signs were found in the sender, links, attachments or wording.")
        for url in (report.extracted_urls if report else [])[:3]:
            st.code(defang_url(url), language=None)
    with todo, st.container(border=True, height="stretch"):
        st.subheader("What to do now", anchor=False)
        if level == "low":
            st.markdown(f"- {threat['advice']}\n- If something still feels wrong, wait for the security team's review.")
        else:
            st.markdown(f"- Don't click links or reply.\n- {threat['advice']}\n- Thank you: reporting it protects your colleagues.")
        with st.container(horizontal=True):
            if st.button("I already clicked", type="primary", icon=":material/emergency_home:", key="result_clicked"):
                clicked_guidance()
            with st.popover("Wrong verdict?", icon=":material/flag:"):
                with st.form("dispute", border=False):
                    opinion = st.radio("I think…", ["I think it's safe", "I think it's dangerous"], label_visibility="collapsed")
                    note = st.text_input("Why? (optional)")
                    if st.form_submit_button("Send to the security team"):
                        dispute_verdict(verdict["report_id"], opinion, note, current_user.display_name)
                        st.toast("Thanks. An analyst will review it.", icon=":material/check:")


page_header(
    "Inspect a message",
    "Paste or upload an email, SMS, PDF letter or link. Seven agents check it and explain the verdict.",
)

tabs = st.tabs(["Inspect", "Investigation queue" if is_analyst else "My reports"])

with tabs[0]:
    left, right = st.columns([3, 2])
    with left, st.container(border=True, height="stretch"):
        kind = st.segmented_control(
            "Type", ["Email", "SMS text", "PDF letter", "Link"], default="Email", label_visibility="collapsed"
        ) or "Email"
        upload = None
        if kind == "Email":
            upload = st.file_uploader("Drop a .eml file, or paste the message below", type=["eml"])
        elif kind == "PDF letter":
            upload = st.file_uploader("Drop a PDF letter", type=["pdf"])
        text = st.text_area(
            "Message" if kind != "Link" else "Link",
            height=230 if kind != "Link" else 70,
            placeholder=PASTE_EXAMPLE if kind == "Email" else "Paste it here. Never paste passwords or codes.",
            help="For emails, keep the From: and Subject: lines at the top so the sender can be checked.",
        )
        with st.expander("Who is reporting"):
            reporter = st.text_input("Name", value=current_user.display_name)
            department = st.selectbox("Department", DEPARTMENTS)
        with st.container(horizontal=True, vertical_alignment="center"):
            analyse = st.button("Analyse", type="primary", icon=":material/policy:")
            st.caption("Links are never opened. Attachments are checked by hash only.")
            if st.button("I already clicked something", icon=":material/emergency_home:", type="tertiary"):
                clicked_guidance()

    with right, st.container(border=True, height="stretch"):
        st.subheader("Agents at work", anchor=False)
        st.caption("Facts come from code checks. The AI only classifies and explains.")
        previous = {step["agent"]: step for step in (st.session_state.get("last_investigation") or {}).get("steps", [])}
        placeholders = {}
        for agent, name, description in AGENTS:
            row = st.columns([3, 2], vertical_alignment="center")
            row[0].markdown(f"**{name}**  \n:gray[{description}]")
            placeholders[agent] = row[1].empty()
            placeholders[agent].markdown(status_text(previous.get(agent)))

    if analyse:
        message = {"subject": "", "sender": "", "reply_to": "", "raw_headers": "", "body": text}
        attachments = []
        error = None
        try:
            if upload is not None and kind == "Email":
                parsed = parse_eml(upload.getvalue())
                message = {
                    "subject": parsed["subject"],
                    "sender": parsed["sender"],
                    "reply_to": parsed["reply_to"],
                    "raw_headers": "\n".join([parsed["authentication_results"], parsed["headers"], parsed["return_path"]]),
                    "body": parsed["body"],
                }
                attachments = parsed["attachments"]
            elif upload is not None and kind == "PDF letter":
                document = prepare_document(upload.name, upload.getvalue())
                message["body"] = document.raw_text or text
                message["subject"] = upload.name
            elif kind == "Email":
                message = parse_pasted_message(text)
        except ValueError as problem:
            error = str(problem)
        if error:
            st.error(error)
        elif not (message["body"].strip() or message["subject"].strip()):
            st.error("Paste a message or upload a file first.")
        else:
            for agent in placeholders:
                placeholders[agent].markdown(":gray[Checking…]")
            result = {}
            for event in stream_investigation({
                "reporter_name": reporter,
                "department": department,
                "report_type": {"SMS text": "SMS", "PDF letter": "Invoice"}.get(kind, kind),
                **message,
                "eml_attachment_data": attachments,
            }):
                if event["type"] == "step":
                    placeholders[event["agent"]].markdown(status_text(event))
                else:
                    result = event
            st.session_state.last_investigation = result

    if st.session_state.get("last_investigation"):
        show_result(st.session_state.last_investigation)

with tabs[1]:
    reports = list_security_reports()
    if not is_analyst:
        mine = filter_security_reports(reports, reporter=current_user.display_name)
        if not mine:
            st.info("You haven't reported anything yet. Thank you for staying alert.")
            st.stop()
        for report in mine:
            with st.container(border=True):
                st.markdown(
                    f"**#{report.id} · {report.subject or report.report_type}**"
                )
                st.caption(report.created_at.strftime("%Y-%m-%d %H:%M"))
                st.badge(
                    f"{report.risk_level.title()} risk",
                    color={"high": "red", "medium": "orange", "low": "green"}[report.risk_level],
                )
                if report.threat_category and report.threat_category != "unclassified":
                    st.caption(f"Type: {label_for(report.threat_category)}")
                st.markdown(report_status_message(report))
        st.stop()
    if not reports:
        st.info("No security reports have been created.")
        st.stop()
    with st.container(horizontal=True, vertical_alignment="bottom"):
        risk_filter = st.pills(
            "Risk",
            ["high", "medium", "low"],
            selection_mode="multi",
            format_func=str.title,
            key="report_risk_filter",
        )
        status_filter = st.multiselect(
            "Status",
            REPORT_STATUSES,
            default=["Open", "Needs review", "Escalated"],
            key="report_status_filter",
        )
        department_filter = st.multiselect(
            "Department",
            sorted({item.department for item in reports}),
            key="report_department_filter",
        )
        search_text = st.text_input(
            "Search subject, sender or text",
            key="report_search",
        )
    reports = filter_security_reports(
        reports,
        risk_levels=risk_filter,
        statuses=status_filter,
        departments=department_filter,
        text=search_text,
    )
    st.caption(f"{len(reports)} report(s) match the filters.")
    if not reports:
        st.info("No reports match the filters.")
        st.stop()
    labels = {
        report.id: (
            f"#{report.id} · {report.risk_level.title()} · "
            f"{report.sender or 'Unknown sender'}"
        )
        for report in reports
    }
    selected_id = st.selectbox(
        "Select report",
        list(labels),
        format_func=labels.get,
    )
    report = next(item for item in reports if item.id == selected_id)
    left, right = st.columns([1, 2])
    with left:
        st.metric("Risk score", f"{report.score}/100")
        st.badge(
            f"{report.risk_level.title()} risk",
            color={"high": "red", "medium": "orange", "low": "green"}[report.risk_level],
        )
        st.caption(report.department)
        st.caption(report.created_at.strftime("%Y-%m-%d %H:%M"))
        st.caption(f"Verdict: {report.verdict} · Status: {report.status}")
        if report.reporter_feedback:
            st.warning(f"Reporter disagrees: {report.reporter_feedback}", icon=":material/flag:")
        if report.threat_category and report.threat_category != "unclassified":
            st.badge(label_for(report.threat_category), icon=":material/category:", color="violet")
        if report.status != "Escalated" and st.button(
            "Escalate to incident",
            key=f"escalate_report_{report.id}",
            icon=":material/emergency:",
            width="stretch",
        ):
            incident = create_incident_from_report(report.id, current_user.display_name)
            st.success(f"Incident #{incident.id} created. Open Incident response to manage it.")
        if report.mitre_techniques:
            st.markdown("**MITRE**")
            for technique in report.mitre_techniques:
                st.markdown(f"- {technique}")
    with right:
        st.markdown(f"**Subject:** {report.subject or 'No subject'}")
        st.markdown(f"**Sender:** {report.sender or 'Unknown'}")
        st.markdown(f"**Reply-To:** {report.reply_to or 'Not supplied'}")
        if report.extracted_urls:
            st.markdown("**Defanged links**")
            for url in report.extracted_urls:
                st.code(defang_url(url))
        if report.indicators:
            st.markdown("**Evidence**")
            for indicator in report.indicators:
                st.markdown(
                    f"- **{indicator['title']}** — {indicator['detail']}"
                )
        if report.attachment_hashes:
            st.markdown("**Attachment metadata**")
            for attachment in report.attachment_hashes:
                st.code(
                    f"{attachment['filename']} | "
                    f"{attachment['mime_type']} | "
                    f"SHA-256 {attachment['sha256']}"
                )
        st.subheader("Analyst decision")
        analyst_verdict = st.selectbox(
            "Verdict",
            ["Needs review", "Suspicious", "Malicious", "Benign"],
            index=["Needs review", "Suspicious", "Malicious", "Benign"].index(
                report.verdict
                if report.verdict in {"Needs review", "Suspicious", "Malicious", "Benign"}
                else "Needs review"
            ),
            key=f"analyst_verdict_{report.id}",
        )
        feedback_note = st.text_area(
            "Feedback notes",
            key=f"feedback_notes_{report.id}",
            height=90,
        )
        if st.button(
            "Save verdict and feedback",
            key=f"save_feedback_{report.id}",
            type="primary",
        ):
            update_report_verdict(report.id, analyst_verdict)
            record_analyst_feedback(
                report.id,
                analyst_verdict,
                feedback_note,
            )
            st.success("Analyst verdict and feedback saved.")
            st.rerun()
