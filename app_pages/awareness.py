import zlib
from collections import Counter
from datetime import date

import streamlit as st

from app.ui.art import LAPTOP_HOOK, MAIL_ALERT, SHIELD_ORBIT
from app.ui.style import card_style, hero_banner, no_wrap_row, palette, pill_tabs
from app.services.awareness import (
    build_quiz,
    department_quiz_scores,
    record_quiz_attempt,
    scam_of_the_week,
)
from app.services.fraudshield import list_security_reports
from app.services.fraudshield_simulations import department_test_results

DEPARTMENTS = ["Administration", "Radiology", "Nursing", "Finance", "IT", "General"]
user = st.session_state.authenticated_user

colours = palette()
links = st.session_state.get("page_links", {})
hero_banner("aw_banner", "Awareness", "Learn from the scams your organisation actually receives.",
            art=SHIELD_ORBIT, art_width=150)

week_tab, quiz_tab, risk_tab, near_miss_tab = st.tabs(
    [":material/calendar_month: Scam of the week", ":material/help: Quiz",
     ":material/groups: Department risk", ":material/warning: Near misses"],
    key="aw_tabs",
)
pill_tabs("aw_tabs")
st.html(f"""<style>
[class*="st-key-aw_sign_"] {{ padding: 0.35rem 0.8rem !important; border-radius: 8px !important; }}
.st-key-aw_todo {{ background: {colours['green']}1f; border: 1px solid {colours['green']}66 !important;
    border-radius: 12px; padding: 0.7rem 1rem; }}
.st-key-aw_art {{ border-radius: 14px !important; }}
</style>""")

RISK_BADGE = {"high": ("High risk", "red"), "medium": ("Medium risk", "orange"), "low": ("Low risk", "green")}

with week_tab:
    scam = scam_of_the_week()
    if scam is None:
        st.info("No scams have been reported recently. Reported messages will appear here as lessons.")
    else:
        period = "this week" if scam["days"] == 7 else "this month"
        with st.container(border=True, key="aw_scam"):
            card_style("aw_scam", colours["blue"])
            with st.container(horizontal=True, vertical_alignment="center", gap="medium"):
                st.image(MAIL_ALERT, width=64, alt="Envelope with a warning mark")
                with st.container(gap=None, width="stretch"):
                    st.subheader(scam["label"], anchor=False)
                    st.caption(
                        f":material/calendar_today: Reported {scam['count']} time(s) {period} "
                        f"&nbsp;&nbsp; :material/apartment: {', '.join(scam['departments'])}"
                    )
                if scam["risk_level"] in RISK_BADGE:
                    label, colour = RISK_BADGE[scam["risk_level"]]
                    st.badge(label, icon=":material/shield:", color=colour)

            lesson, picture = st.columns([5, 2], gap="medium")
            with lesson:
                st.markdown(f":blue[:material/link:] **A real example (links disabled)**")
                with st.container(border=True, key="aw_example"), no_wrap_row("aw_example_row"):
                    st.text(f"From: {scam['example_sender']}\nSubject: {scam['example_subject']}", width="stretch")
                    with st.popover("View example", icon=":material/visibility_off:"):
                        st.caption("The message text, with links made unclickable.")
                        st.code(scam["example_body"] or "No message text.", language=None, wrap_lines=True)
                if scam["warning_signs"]:
                    st.markdown(f":orange[:material/warning:] **Warning signs**")
                    with st.container(gap="xsmall"):
                        for number, sign in enumerate(scam["warning_signs"]):
                            with st.container(border=True, key=f"aw_sign_{number}"):
                                st.markdown(f":blue[:material/check_box:] &nbsp; {sign}")
            with picture:
                with st.container(border=True, key="aw_art", height="stretch", horizontal_alignment="center",
                                  vertical_alignment="center"):
                    st.image(LAPTOP_HOOK, width="stretch", alt="A laptop with a fishing hook pulling an email")
                    st.markdown("Think before you click", text_alignment="center")

            with st.container(key="aw_todo", horizontal=True, vertical_alignment="center"):
                st.markdown(f":green[:material/lightbulb:] &nbsp; **What to do:** {scam['advice']}", width="stretch")
                if "quick_check" in links:
                    st.page_link(links["quick_check"], label="Check a message", icon=":material/chevron_right:")

with quiz_tab:
    st.caption("5 quick questions, some built from real messages reported here. Takes about 2 minutes.")
    week_seed = date.today().isocalendar().week * 1000 + zlib.crc32(user.username.encode()) % 1000
    quiz_key = f"quiz_{week_seed}"
    if quiz_key not in st.session_state:
        st.session_state[quiz_key] = build_quiz(seed=week_seed)
    questions = st.session_state[quiz_key]
    result_key = f"{quiz_key}_result"
    with st.form("awareness_quiz"):
        department = st.selectbox("Your department", DEPARTMENTS, key="quiz_department")
        answers = []
        for index, question in enumerate(questions):
            st.markdown(f"**{index + 1}. {question['prompt']}**")
            message = question.get("message")
            if message:
                with st.container(border=True):
                    st.text(
                        f"From: {message['sender']}\nSubject: {message['subject']}\n\n{message['body']}"
                    )
            answers.append(
                st.radio(
                    "Answer",
                    range(len(question["options"])),
                    format_func=lambda value, options=question["options"]: options[value],
                    index=None,
                    key=f"{quiz_key}_q{index}",
                    label_visibility="collapsed",
                )
            )
        submitted = st.form_submit_button("Check my answers", type="primary")
    if submitted:
        if any(answer is None for answer in answers):
            st.warning("Answer every question first.")
        else:
            correct = sum(answer == q["answer"] for answer, q in zip(answers, questions))
            record_quiz_attempt(user.username, department, correct, len(questions))
            st.session_state[result_key] = (answers, correct)
    if result_key in st.session_state:
        answers, correct = st.session_state[result_key]
        st.metric("Your score", f"{correct}/{len(questions)}")
        for index, (answer, question) in enumerate(zip(answers, questions)):
            right = answer == question["answer"]
            icon = ":material/check_circle:" if right else ":material/cancel:"
            text = f"**{index + 1}.** Correct answer: {question['options'][question['answer']]}. {question['explanation']}"
            (st.success if right else st.error)(text, icon=icon)
        if st.button("New quiz", icon=":material/refresh:"):
            del st.session_state[quiz_key]
            del st.session_state[result_key]
            st.rerun()

with risk_tab:
    reports = list_security_reports()
    report_risk: Counter[str] = Counter()
    for report in reports:
        if report.verdict == "Phishing test":
            continue
        report_risk[report.department] += 3 if report.risk_level == "high" else 2 if report.risk_level == "medium" else 1
    clicks = {item["department"]: item for item in department_test_results()}
    quizzes = {item["department"]: item for item in department_quiz_scores()}
    rows = [
        {
            "Department": department,
            "Threats received": report_risk.get(department, 0),
            "Clicked in tests": clicks[department]["click_rate"] if department in clicks else None,
            "Reported in tests": clicks[department]["report_rate"] if department in clicks else None,
            "Quiz score": quizzes[department]["score"] if department in quizzes else None,
        }
        for department in sorted(set(report_risk) | set(clicks) | set(quizzes))
    ]
    if not rows:
        st.info("No reports, phishing tests or quizzes yet.")
    else:
        st.caption("Where to focus training. Results are per department, never per person.")
        st.dataframe(
            rows,
            hide_index=True,
            width="stretch",
            column_config={
                "Threats received": st.column_config.NumberColumn(help="Weighted: high risk 3, medium 2, low 1."),
                "Clicked in tests": st.column_config.ProgressColumn(format="percent", min_value=0, max_value=1, help="Lower is better."),
                "Reported in tests": st.column_config.ProgressColumn(format="percent", min_value=0, max_value=1, help="Higher is better."),
                "Quiz score": st.column_config.ProgressColumn(format="percent", min_value=0, max_value=1, help="Higher is better."),
            },
        )

with near_miss_tab:
    suspicious = [
        report for report in list_security_reports()
        if report.risk_level in {"medium", "high"} and report.verdict != "Phishing test"
    ]
    if not suspicious:
        st.info("Report a suspicious message to see its warning signs explained here.")
    else:
        selected = st.selectbox(
            "Reported message",
            suspicious,
            format_func=lambda item: f"#{item.id} · {item.subject or 'No subject'}",
        )
        st.markdown(f"**The warning signs in report #{selected.id}:**")
        for indicator in selected.indicators:
            st.markdown(f"- **{indicator['title']}** — {indicator['detail']}")
        st.info(
            "Check unexpected requests through a channel you already trust, "
            "not links or phone numbers in the message.",
            icon=":material/lightbulb:",
        )
