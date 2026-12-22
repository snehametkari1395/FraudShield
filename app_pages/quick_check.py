"""Quick check: the phone-sized page for nurses and other staff.

One big button, a plain answer, and a big "I clicked" button. No scores,
no jargon.
"""

import streamlit as st

from app.services.family_guardian import PERSONAL_DEPARTMENT, RISKY, get_guardian, record_guardian_alert
from app.services.fraudshield import parse_pasted_message
from app.services.fraudshield_agents import stream_investigation
from app.ui.investigation_stepper import LiveStepper, steps_by_agent, why_link
from app.services.fraudshield_workflows import CLICK_ACTIONS, get_security_report, report_click
from app.services.threat_classifier import THREAT_TYPES, UNCLASSIFIED

user = st.session_state.authenticated_user
first_name = (user.display_name or user.username).split()[0]
personal = st.session_state.get("workspace") == "Personal"

ANSWERS = {
    "Malicious": ("red", ":material/dangerous:", "Don't click anything", "This is a scam."),
    "Suspicious": ("orange", ":material/warning:", "Be careful", "This looks like a scam."),
    "Needs review": ("yellow", ":material/help:", "Not sure yet", "Something about it is unusual."),
    "No threats found": ("green", ":material/verified_user:", "Looks safe", "We found nothing wrong."),
    "Phishing test": ("blue", ":material/school:", "Well spotted!", "This was a practice test from IT."),
}

# One narrow column, centred: comfortable on a phone and on a desktop.
with st.container(horizontal_alignment="center"), st.container(width=560):
    st.markdown(f"## Hi {first_name} 👋")
    st.markdown("Got a strange email or text? Check it here before you click.")

    # The paste box is open straight away; after an answer it waits behind
    # "Check another message" so the answer stays in view.
    show_form = st.session_state.get("quick_open") or not st.session_state.get("quick_result")
    if show_form:
        with st.container(border=True):
            kind = st.segmented_control("It came as", ["Email", "Text (SMS)"], default="Email", required=True)
            text = st.text_area(
                "Paste the message",
                height=180,
                placeholder="Copy the whole message, including who sent it, and paste it here.",
            )
            if st.button("Check it", type="primary", width="stretch", icon=":material/shield:"):
                if not text.strip():
                    st.warning("Paste the message first.")
                else:
                    message = parse_pasted_message(text) if kind == "Email" else {
                        "subject": "", "sender": "", "reply_to": "", "raw_headers": "", "body": text,
                    }
                    with st.container(border=True):
                        stepper = LiveStepper("Simple")
                        result = {}
                        for event in stream_investigation({
                            "reporter_name": user.display_name,
                            "department": PERSONAL_DEPARTMENT if personal else "Staff",
                            "report_type": "SMS" if kind != "Email" else "Email",
                            **message,
                            "eml_attachment_data": [],
                        }):
                            stepper.handle(event)
                            if event["type"] == "done":
                                result = event
                    st.session_state.quick_result = result["verdict"]
                    st.session_state.quick_steps = steps_by_agent(result)
                    if personal and result["verdict"]["verdict"] in RISKY:
                        record_guardian_alert(
                            user.username, user.display_name, "received a likely scam and checked it before clicking.",
                            result["verdict"]["report_id"],
                        )
                    st.session_state.quick_open = False
                    st.rerun()


    if show_form and not st.session_state.get("quick_result"):
        st.caption("SIGNS OF A SCAM")
        with st.container(horizontal=True):
            for icon, title, detail in (
                (":material/timer:", "Rush", "“Today only”, “account closes”, “pay now”."),
                (":material/link:", "Odd link", "The web address doesn't match the company's real one."),
                (":material/account_balance:", "New bank details", "Any change to where money goes."),
            ):
                with st.container(border=True, gap="xxsmall", width="stretch"):
                    st.markdown(f"{icon} **{title}**")
                    st.caption(detail)

    verdict = st.session_state.get("quick_result")
    if verdict:
        colour, icon, headline, line = ANSWERS.get(verdict["verdict"], ANSWERS["Needs review"])
        report = get_security_report(verdict["report_id"])
        threat = THREAT_TYPES.get(verdict.get("threat_category") or "", UNCLASSIFIED)
        with st.container(border=True):
            st.markdown(f"# :{colour}[{headline}]")
            st.markdown(f"**{line}**")
            if verdict["verdict"] in {"Malicious", "Suspicious"} and report and report.indicators:
                top = max(report.indicators, key=lambda item: item.get("points", 0))
                st.markdown(f"Why: {top['title'].lower()}.")
            if verdict["verdict"] in {"Malicious", "Suspicious"}:
                why_link(verdict, "Why? See the check")
            st.markdown(threat["advice"])
            st.caption(
                "Saved in your scam checks." if personal
                else "The security team has a copy. You don't need to forward it."
            )

        if st.session_state.get("quick_clicked"):
            st.success(st.session_state.quick_clicked, icon=":material/support_agent:")
        else:
            with st.popover("I already clicked", icon=":material/touch_app:", width="stretch", type="primary"):
                st.markdown("**What did you do?** Tick all that apply.")
                chosen = [action for action in CLICK_ACTIONS if st.checkbox(action.capitalize(), key=f"click_{action}")]
                if st.button("Get help now", type="primary", width="stretch"):
                    if personal:
                        guardian = get_guardian(user.username)
                        record_guardian_alert(
                            user.username, user.display_name,
                            "clicked a scam (" + (", ".join(chosen) or "opened the link") + ") and may need help.",
                            verdict["report_id"],
                        )
                        steps = [
                            "Close the page and don't type anything else.",
                            "Change that password now, from your usual app or website." if "typed a password" in chosen else "",
                            "Turn off Wi-Fi on that device." if "opened an attachment" in chosen else "",
                            "Call your bank on the number on your card and tell them." if "shared bank or card details" in chosen else "",
                            f"Call {guardian['name']}." if guardian else "Tell someone you trust.",
                        ]
                        st.session_state.quick_clicked = (
                            "Now: " + " ".join(step for step in steps if step)
                            + " It happens to everyone; acting quickly is what matters."
                        )
                        st.rerun()
                    incident = report_click(verdict["report_id"], chosen, author=user.username)
                    steps = [
                        "Close the page and don't type anything else.",
                        "Change your password now on a hospital PC, or ask IT." if "typed a password" in chosen else "",
                        "Unplug the network cable or turn off Wi-Fi, and leave the computer on." if "opened an attachment" in chosen else "",
                        "Call your bank on the number on your card." if "shared bank or card details" in chosen else "",
                        "Call IT on the internal hotline.",
                    ]
                    st.session_state.quick_clicked = (
                        ("IT has been alerted and will contact you. " if incident else "The security team knows. ")
                        + "Now: " + " ".join(step for step in steps if step)
                        + " You're not in trouble; telling us fast is the best thing you can do."
                    )
                    st.rerun()

        if st.session_state.get("quick_steps"):
            st.markdown("**How we checked**")
            LiveStepper("Simple", steps=st.session_state.quick_steps, why_agent=verdict.get("why_agent", ""))

        if st.button("Check another message", width="stretch", icon=":material/refresh:"):
            for key in ("quick_result", "quick_clicked", "quick_steps"):
                st.session_state.pop(key, None)
            st.session_state.quick_open = True
            st.rerun()
