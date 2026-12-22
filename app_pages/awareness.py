import zlib
from collections import Counter
from datetime import date

import streamlit as st

from app.ui.style import page_header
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

page_header(
    "Awareness",
    "Learn from the scams your organisation actually receives.",
    ":material/school:",
)

week_tab, quiz_tab, risk_tab, near_miss_tab = st.tabs(
    ["Scam of the week", "Quiz", "Department risk", "Near misses"]
)

with week_tab:
    scam = scam_of_the_week()
    if scam is None:
        st.info("No scams have been reported recently. Reported messages will appear here as lessons.")
    else:
        period = "this week" if scam["days"] == 7 else "this month"
        with st.container(border=True):
            st.subheader(scam["label"], anchor=False)
            st.caption(
                f"Reported {scam['count']} time(s) {period} · "
                f"{', '.join(scam['departments'])}"
            )
            st.markdown("**A real example (links disabled)**")
            with st.container(border=True):
                st.text(f"From: {scam['example_sender']}\nSubject: {scam['example_subject']}")
            if scam["warning_signs"]:
                st.markdown("**Warning signs**")
                for sign in scam["warning_signs"]:
                    st.markdown(f"- {sign}")
            st.success(f"**What to do:** {scam['advice']}", icon=":material/lightbulb:")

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
