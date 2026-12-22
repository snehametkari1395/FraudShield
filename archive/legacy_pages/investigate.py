import streamlit as st

from app.config import SAFE_BROWSING_API_KEY
from app.ui.style import page_header
from app.services.fraud_investigation import (
    investigate_message,
    list_investigations,
)


page_header(
    "Message investigator",
    "Investigate pasted SMS, email, or chat messages for scam indicators.",
    ":material/radar:",
)

st.info(
    "The result is a risk triage aid, not a guarantee. Verify unexpected requests through a known official channel.",
    icon=":material/shield:",
)

left, right = st.columns([2, 1])
with left:
    message_type = st.selectbox(
        "Message type",
        ["SMS", "Email", "Chat or social message", "Job or investment offer"],
    )
    message = st.text_area(
        "Paste the suspicious message",
        height=260,
        placeholder="Paste text only. Do not include passwords or verification codes.",
    )
    external_lookup = st.checkbox(
        "Run external URL and domain reputation checks",
        value=False,
        help=(
            "Uses Google Safe Browsing when configured and RDAP domain-registration "
            "data. Message text stays local."
        ),
    )
    if external_lookup and not SAFE_BROWSING_API_KEY:
        st.caption(
            "Safe Browsing is not configured. Domain/RDAP checks may still run."
        )
    if st.button("Investigate message", type="primary", width="stretch"):
        try:
            investigation = investigate_message(
                message,
                message_type=message_type,
                check_external=external_lookup,
            )
            st.session_state.latest_investigation_id = investigation.id
            st.rerun()
        except ValueError as error:
            st.error(str(error))

with right:
    st.markdown("**Indicators checked**")
    st.markdown(
        "- Urgency or threats\n"
        "- Credential requests\n"
        "- Payment requests\n"
        "- Provider impersonation\n"
        "- Links and phone numbers\n"
        "- Optional URL reputation\n"
        "- Optional domain registration age"
    )

investigations = list_investigations()
if investigations:
    st.subheader("Investigation history")
    selected_id = st.selectbox(
        "Select investigation",
        [item.id for item in investigations],
        format_func=lambda value: (
            f"Case #{value} · "
            f"{next(item.risk_level for item in investigations if item.id == value)} risk"
        ),
    )
    selected = next(item for item in investigations if item.id == selected_id)
    level_color = {
        "high": "red",
        "medium": "orange",
        "low": "green",
    }
    c1, c2 = st.columns([1, 2])
    with c1:
        st.badge(
            f"{selected.risk_level.title()} risk",
            color=level_color[selected.risk_level],
        )
        st.metric("Local score", f"{selected.score}/100")
        st.caption(selected.message_type)
        st.caption(f"Recorded {selected.created_at:%Y-%m-%d %H:%M}")
    with c2:
        st.markdown(f"**Summary:** {selected.summary}")
        if selected.extracted_urls:
            st.markdown("**Extracted URLs**")
            for url in selected.extracted_urls:
                st.code(url)
        if selected.findings:
            st.markdown("**Evidence**")
            for finding in selected.findings:
                st.markdown(
                    f"- **{finding['title']}** — {finding['detail']}"
                )
        else:
            st.success("No local warning signs were found.")
