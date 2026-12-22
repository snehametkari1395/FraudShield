"""Emergency page: someone clicked a link, opened a file or gave details away."""

import streamlit as st

from app.services.fraudshield import create_incident
from app.services.fraudshield_workflows import CLICK_ACTIONS, add_incident_note
from app.ui.style import page_header

user = st.session_state.authenticated_user

page_header(
    "I clicked something",
    "Clicked a link, opened an attachment or typed a password? Tell us now. You're not in trouble.",
)

if st.session_state.get("clicked_page_done"):
    st.success(st.session_state.clicked_page_done, icon=":material/support_agent:")
    if st.button("Report something else", icon=":material/refresh:"):
        st.session_state.pop("clicked_page_done", None)
        st.rerun()
    st.stop()

left, right = st.columns([3, 2])
with left, st.container(border=True, height="stretch"):
    st.subheader("What happened?", anchor=False)
    chosen = [
        action for action in CLICK_ACTIONS
        if st.checkbox(action.capitalize(), key=f"clicked_page_{action}")
    ]
    source = st.text_input(
        "Where did it come from? (optional)",
        placeholder="Sender, subject or the link, e.g. 'IT Service Desk, password expires today'",
    )
    if st.button("Get help now", type="primary", icon=":material/emergency_home:", width="stretch"):
        what = ", ".join(chosen) or "clicked something"
        urgent = any(CLICK_ACTIONS[action] for action in chosen)
        incident = create_incident(
            f"{user.display_name} {what}",
            f"Reported from the 'I clicked something' page. Source: {source.strip() or 'not given'}.",
            "high" if urgent else "medium",
            [],
        )
        add_incident_note(incident.id, f"Reporter says they {what}.", user.username)
        steps = [
            "Close the page and don't type anything else.",
            "Change your password now on a work PC, or ask IT." if "typed a password" in chosen else "",
            "Unplug the network cable or turn off Wi-Fi, and leave the computer on."
            if "opened an attachment" in chosen else "",
            "Call your bank on the number on your card." if "shared bank or card details" in chosen else "",
            "Call IT on the internal hotline.",
        ]
        st.session_state.clicked_page_done = (
            f"The security team has been alerted (incident #{incident.id}). Now: "
            + " ".join(step for step in steps if step)
            + " Telling us fast is the best thing you can do."
        )
        st.rerun()

with right, st.container(border=True, height="stretch"):
    st.subheader("Do this now", anchor=False)
    st.markdown(
        "1. **Stop.** Don't enter anything else on that page, and close it.\n"
        "2. **Typed a password?** Change it from the real website, and anywhere you reuse it.\n"
        "3. **Opened a file?** Unplug the network cable or turn off Wi-Fi. Leave the computer on.\n"
        "4. **Shared bank or card details?** Call your bank on the number on your card.\n"
        "5. **Call IT** and say what you clicked and when."
    )
