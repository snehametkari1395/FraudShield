import streamlit as st

from app.ui.style import card_style, gradient_button, hero_banner, palette
from app.services.documents import prepare_document
from app.services.fraudshield import (
    defang_url,
    dispute_verdict,
    list_security_reports,
    parse_eml,
    parse_pasted_message,
    record_analyst_feedback,
    update_report_verdict,
)
from app.services.fraudshield_agents import stream_investigation
from app.ui.investigation_stepper import LiveStepper, steps_by_agent, why_link
from app.services.plain_answer import shown_verdict
from app.services.threat_classifier import THREAT_TYPES, UNCLASSIFIED, label_for
from app.services.fraudshield_workflows import (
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


def show_result(result: dict) -> None:
    verdict = result["verdict"]
    report = get_security_report(verdict["report_id"])
    threat_key = verdict.get("threat_category") or "unclassified"
    threat = THREAT_TYPES.get(threat_key, UNCLASSIFIED)
    level = verdict["risk_level"]
    banner = {"high": st.error, "medium": st.warning, "low": st.success}[level]
    if verdict["verdict"] == "No threats found":
        banner = st.info
    title = f"**{shown_verdict(verdict['verdict'])} · {label_for(threat_key)}**"
    banner(f"{title}  \nRisk {verdict['score']}/100 · report #{verdict['report_id']}", icon=":material/gpp_bad:" if level != "low" else ":material/search_check:")
    if level != "low":
        why_link(verdict)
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


colours = palette()
dark = st.context.theme.type != "light"
blue = colours["blue"]
# The look of the mockup (asked for explicitly). Only this page's keyed containers and its
# tabs are styled; the banner comes from hero_banner.
st.html(f"""<style>
[data-testid="stTab"] {{ border: 1px solid {colours["grid"]}; border-radius: 12px; padding: .45rem 1.2rem !important;
    margin-right: .5rem; height: auto !important; }}
[data-testid="stTab"][aria-selected="true"] {{ background: {colours["accent"]}; border-color: {colours["accent"]}; }}
[data-testid="stTab"][aria-selected="true"] p {{ color: #ffffff !important; }}
[data-testid="stTab"] p {{ font-size: 1rem; font-weight: 600; }}
[data-baseweb="tab-highlight"], [data-baseweb="tab-border"] {{ display: none; }}
.st-key-insp_kind button {{ border-radius: 12px !important; padding: .5rem 1.1rem !important; margin-right: .45rem; }}
.st-key-insp_kind button p {{ font-size: 1rem; font-weight: 600; }}
.st-key-insp_kind button[aria-checked="true"] {{ background: {colours["accent"]} !important; border-color: {colours["accent"]} !important; }}
.st-key-insp_kind button[aria-checked="true"] p, .st-key-insp_kind button[aria-checked="true"] span {{ color: #fff !important; }}
.st-key-insp_form label p, .st-key-insp_checks h3 {{ font-weight: 700; }}
.st-key-insp_form [data-testid="stWidgetLabel"] p {{ font-size: 1rem; }}
.st-key-insp_analyse button {{ min-height: 3.1rem; padding: 0 1.8rem; border-radius: 12px; border: none;
    background: linear-gradient(90deg, {colours["accent"]}, #3b82f6); box-shadow: 0 6px 22px {colours["accent"]}55; }}
.st-key-insp_analyse button p {{ font-size: 1.15rem; font-weight: 700; }}
.st-key-insp_actions {{ row-gap: .4rem; }}
.st-key-insp_form [data-testid="stFileUploaderDropzone"] {{ border: 1.5px dashed {blue}99; border-radius: 12px;
    background: {blue}0d; justify-content: center; min-height: 4.5rem; }}
.st-key-insp_mode button {{ border-radius: 10px !important; }}
.st-key-insp_mode button[aria-checked="true"] {{ background: {colours["accent"]} !important; border-color: {colours["accent"]} !important; }}
.st-key-insp_mode button[aria-checked="true"] p {{ color: #fff !important; }}
</style>""")
hero_banner(
    "insp_hero",
    "Inspect a message",
    "Paste or upload an email, SMS, PDF letter or link. Seven agents check it and explain the verdict.",
    icon=":material/search:",
)

KIND_ICONS = {"Email": ":material/mail:", "SMS text": ":material/sms:", "PDF letter": ":material/description:",
              "Link": ":material/link:"}
tabs = st.tabs(["Inspect", "Investigation queue" if is_analyst else "My reports"])

with tabs[0]:
    left, right = st.columns([3, 2])
    with left, st.container(border=True, height="stretch", key="insp_form"):
        card_style("insp_form", blue)
        kind = st.segmented_control(
            "Type", list(KIND_ICONS), default="Email", label_visibility="collapsed", key="insp_kind",
            format_func=lambda option: f"{KIND_ICONS[option]} {option}",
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
        with st.container(horizontal=True, vertical_alignment="center", gap="medium", key="insp_actions"):
            with st.container(key="insp_analyse", width="content"):
                analyse = st.button("Analyse", type="primary", icon=":material/verified_user:")
            st.caption(":material/info: Links are never opened.  \nAttachments are checked by hash only.", width="content")
            st.space("stretch")
            if st.button("I already clicked something", icon=":material/emergency_home:", type="tertiary"):
                clicked_guidance()

    with right, st.container(border=True, height="stretch", key="insp_checks"):
        card_style("insp_checks", blue)
        with st.container(horizontal=True, vertical_alignment="center"):
            st.subheader("Checks", anchor=False, width="stretch")
            if is_analyst:
                with st.container(key="insp_mode", width="content"):
                    view_mode = st.segmented_control(
                        "View", ["Simple", "Expert"], default="Simple", required=True,
                        key="stepper_mode", label_visibility="collapsed",
                    )
            else:
                view_mode = "Simple"
        st.caption("Links are never opened. Facts come from code checks; the AI only classifies and explains.")
        last = st.session_state.get("last_investigation") or {}
        if view_mode == "Expert":
            st.caption(":blue[:material/data_object:] **Expert view:** each finished check also shows how long it "
                       "took and a **Show details** button with the tool and its raw result."
                       + ("" if last else " Analyse a message to see them."))
        with st.container(gap=None):
            stepper = LiveStepper(
                view_mode, steps=steps_by_agent(last), why_agent=(last.get("verdict") or {}).get("why_agent", "")
            )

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
                    "raw_headers": "\n".join([parsed["authentication_results"], parsed["headers"], parsed["return_path"],
                                               parsed["list_headers"]]),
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
            stepper.reset()
            result = {}
            for event in stream_investigation({
                "reporter_name": reporter,
                "department": department,
                "report_type": {"SMS text": "SMS", "PDF letter": "Invoice"}.get(kind, kind),
                **message,
                "eml_attachment_data": attachments,
            }):
                stepper.handle(event)
                if event["type"] == "done":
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
    red, green, violet = colours["red"], colours["green"], colours["violet"]
    # The Investigation queue look of the mockup: only this tab's keyed containers are styled.
    st.html(f"""<style>
.st-key-rq_filters {{ flex-wrap: nowrap !important; }}
.st-key-rq_filters [data-testid="stWidgetLabel"] p, .st-key-rq_pick [data-testid="stWidgetLabel"] p {{ font-weight: 600; }}
.st-key-report_risk_filter button {{ border-radius: 999px !important; padding: .3rem 1rem !important; }}
.st-key-report_risk_filter button[data-selected] {{ background: {red} !important; border-color: {red} !important; }}
.st-key-report_risk_filter button[data-selected] p {{ color: #fff !important; }}
.st-key-rq_case, .st-key-rq_detail {{ border-radius: 16px !important; }}
.st-key-rq_scorebox {{ flex-wrap: nowrap !important; }}
.st-key-rq_scorebox .rq-label {{ font-size: 1.05rem; opacity: .85; }}
.st-key-rq_scorebox .rq-score {{ font-size: 2.1rem; font-weight: 800; line-height: 1.15; white-space: nowrap; }}
.st-key-rq_shield p {{ font-size: 3.4rem; line-height: 1; margin: 0; }}
.st-key-rq_headers {{ border-left: 1px solid {colours["grid"]}; padding-left: 1.5rem; }}
.st-key-rq_headers p {{ margin-bottom: .15rem; }}
.st-key-rq_mitre {{ border-radius: 12px !important; }}
.st-key-rq_escalate button {{ min-height: 2.9rem; border-radius: 12px; }}
.st-key-rq_tabs [role="tablist"] {{ gap: .5rem; }}
[class*="st-key-rq_block_"] {{ flex-wrap: nowrap !important; }}
[class*="st-key-rq_block_"] > div:first-child p {{ font-size: 2rem; line-height: 1; margin: 0; }}
[class*="st-key-rq_block_"] strong {{ font-size: 1.05rem; }}
.st-key-rq_decide {{ border-radius: 14px !important; background: {colours["blue"]}14; }}
</style>""")
    with st.container(horizontal=True, vertical_alignment="bottom", gap="medium", key="rq_filters"):
        risk_filter = st.pills(
            "Risk level",
            ["high", "medium", "low"],
            selection_mode="multi",
            format_func=str.title,
            key="report_risk_filter",
            width="content",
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
            "Search",
            key="report_search",
            placeholder="Search subject, sender or text...",
            icon=":material/search:",
            label_visibility="collapsed",
        )
    reports = filter_security_reports(
        reports,
        risk_levels=risk_filter,
        statuses=status_filter,
        departments=department_filter,
        text=search_text,
    )
    if not reports:
        st.info("No reports match the filters.")
        st.stop()
    labels = {
        report.id: f"#{report.id} - {report.risk_level.title()} - {report.sender or 'Unknown sender'}"
        for report in reports
    }
    with st.container(key="rq_pick"):
        selected_id = st.selectbox(
            f"Select report ({len(reports)} match the filters)",
            list(labels),
            format_func=labels.get,
        )
    report = next(item for item in reports if item.id == selected_id)
    tone = RISK_COLORS[report.risk_level]
    tone_hex = {"red": red, "orange": colours["orange"], "green": green}[tone]
    threat = THREAT_TYPES.get(report.threat_category or "", UNCLASSIFIED)
    has_type = report.threat_category in THREAT_TYPES

    left, right = st.columns([11, 10])
    with left, st.container(border=True, height="stretch", key="rq_case"):
        card_style("rq_case", blue)
        score_part, header_part = st.columns([5, 6], gap="medium")
        with score_part:
            with st.container(horizontal=True, vertical_alignment="center", gap="medium", key="rq_scorebox"):
                with st.container(key="rq_shield", width="content"):
                    shield = ":material/gpp_bad:" if report.risk_level != "low" else ":material/verified_user:"
                    st.markdown(f":{tone}[{shield}]")
                with st.container(gap="xsmall", width="content"):
                    st.html(f'<div class="rq-label">Risk score</div><div class="rq-score">{report.score}/100</div>',
                            width="content")
                    st.badge(f"{report.risk_level.title()} risk", color=tone)
        with header_part:
            with st.container(key="rq_headers", gap="small"):
                st.markdown(f"**Subject:** {report.subject or 'No subject'}")
                st.markdown(f"**Sender:** {(report.sender or 'Unknown')}")
                st.markdown(f"**Reply-To:** {report.reply_to or 'Not supplied'}")
                if report.extracted_urls:
                    st.markdown("**Defanged links**")
                    for url in report.extracted_urls:
                        st.code(defang_url(url), language=None, wrap_lines=True)
        st.markdown(f":blue[:material/calendar_month:] {report.created_at:%Y-%m-%d %H:%M} · {report.department}")
        st.markdown(f":blue[:material/verified:] Verdict: {shown_verdict(report.verdict)} · Status: {report.status}")
        if has_type:
            st.badge(label_for(report.threat_category), icon=":material/phishing:", color="violet")
        if report.reporter_feedback:
            st.warning(f"Reporter disagrees: {report.reporter_feedback}", icon=":material/flag:")
        if report.status != "Escalated":
            with st.container(key="rq_escalate"):
                if st.button("Escalate to incident", key=f"escalate_report_{report.id}",
                             icon=":material/directions_run:", width="stretch"):
                    incident = create_incident_from_report(report.id, current_user.display_name)
                    st.success(f"Incident #{incident.id} created. Open Incident response to manage it.")
        if report.mitre_techniques:
            st.markdown("#### MITRE")
            with st.container(border=True, key="rq_mitre"):
                st.markdown("\n".join(f"- {technique}" for technique in report.mitre_techniques))

    with right, st.container(border=True, height="stretch", key="rq_detail"):
        card_style("rq_detail", blue)
        analysis_tab, evidence_tab, raw_tab = st.tabs(["Analysis", "Evidence", "Raw data"], key="rq_tabs")
        indicators = report.indicators or []

        def block(key: str, icon: str, title: str, body) -> None:
            with st.container(horizontal=True, gap="medium", key=f"rq_block_{key}"):
                st.markdown(icon, width="content")
                with st.container(gap="xsmall"):
                    st.markdown(f"**{title}**")
                    body()

        with analysis_tab:
            if indicators:
                signs = ", ".join(item["title"].lower() for item in indicators[:2])
                summary = (f"This message looks like {threat['label'].lower() if has_type else 'a suspicious message'}"
                           f" ({report.verdict.lower()}, {report.score}/100). The main warning signs: {signs}.")
            else:
                summary = f"No warning signs were found ({report.score}/100). That doesn't prove it is safe."
            block("summary", f":{tone}[:material/warning:]", "Threat summary", lambda: st.markdown(summary))
            block("signs", ":blue[:material/shield:]", "Key indicators", lambda: st.markdown(
                "  \n".join(f":green[:material/check:] {item['title']}" for item in indicators[:5])
                if indicators else "None found."))
            block("advice", ":blue[:material/lightbulb:]", "Recommendation", lambda: st.markdown(
                threat["advice"] if has_type else "Don't click links or reply until the security team has checked it."))
        with evidence_tab:
            if indicators:
                for item in indicators:
                    points = f" (+{item['points']})" if item.get("points") else ""
                    st.markdown(f":orange[:material/error:] **{item['title']}**{points}: {item['detail']}")
            else:
                st.markdown("No warning signs found.")
            for attachment in report.attachment_hashes or []:
                st.code(f"{attachment['filename']} | {attachment['mime_type']} | SHA-256 {attachment['sha256']}",
                        language=None)
        with raw_tab:
            st.caption("A safe copy: links are defanged and nothing can be clicked.")
            raw = report.raw_content or ""
            for url in report.extracted_urls or []:
                raw = raw.replace(url, defang_url(url))
            st.code(raw or "(empty)", language=None, wrap_lines=True, height=260)

        st.space("stretch")
        with st.container(border=True, key="rq_decide"):
            options = ["Needs review", "Suspicious", "Malicious", "Benign"]
            with st.container(horizontal=True, vertical_alignment="bottom"):
                analyst_verdict = st.selectbox(
                    "Your verdict", options,
                    index=options.index(report.verdict if report.verdict in options else "Needs review"),
                    key=f"analyst_verdict_{report.id}",
                )
                feedback_note = st.text_input("Feedback notes", key=f"feedback_notes_{report.id}",
                                              placeholder="Why, for the audit log")
            with st.container(key="rq_save", width="content"):
                gradient_button("rq_save")
                if st.button("Save verdict and feedback", key=f"save_feedback_{report.id}",
                             icon=":material/verified_user:"):
                    update_report_verdict(report.id, analyst_verdict)
                    record_analyst_feedback(report.id, analyst_verdict, feedback_note)
                    st.success("Analyst verdict and feedback saved.")
                    st.rerun()
