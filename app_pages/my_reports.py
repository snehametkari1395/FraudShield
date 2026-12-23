"""Everything the signed-in person has reported, with what happened to it."""

import streamlit as st

from app.services.fraudshield import list_security_reports
from app.services.fraudshield_workflows import filter_security_reports, report_status_message
from app.services.threat_classifier import label_for
from app.services.threat_log import defang
from app.ui.art import MAIL_ALERT, MAIL_OK, REPORTS
from app.ui.style import card_style, hero_banner, palette

user = st.session_state.authenticated_user
colours = palette()
STATUS_ICON = {"red": ":material/warning:", "orange": ":material/warning:",
               "green": ":material/check_circle:", "blue": ":material/info:"}
RISK_BADGE = {"high": ("red", ":material/gpp_bad:"), "medium": ("orange", ":material/warning:"),
              "low": ("green", ":material/verified_user:")}

hero_banner("mr_banner", "My reports", "What you checked or reported, and what the security team did with it.",
            art=REPORTS, art_width=150)

mine = filter_security_reports(list_security_reports(), reporter=user.display_name)
if not mine:
    st.info("You haven't reported anything yet. Thank you for staying alert.", icon=":material/inbox:")
    if st.button("Check a message", type="primary", icon=":material/search_check:"):
        st.switch_page(st.session_state.page_links["quick_check"])
    st.stop()


def tone(report) -> str:
    """The colour of the status box: red for a real threat, green when it was safe or a test."""
    if report.verdict == "Phishing test" or report.status == "Closed" or report.verdict == "Benign":
        return "green"
    if report.status == "Escalated" or report.verdict == "Malicious":
        return "red"
    if report.verdict == "Suspicious":
        return "orange"
    return "blue"


st.markdown(f"**{len(mine)} report(s)**")
for report in mine:
    key = f"mr_card_{report.id}"
    status_colour = colours[tone(report)]
    st.html(f"""<style>
    .st-key-{key}_status {{ background: {status_colour}1a; border: 1px solid {status_colour}66;
        border-radius: 10px; padding: 0.45rem 0.9rem; }}
    .st-key-{key}_art {{ border-right: 1px solid {colours['blue']}55; padding-right: 1.2rem; }}
    </style>""")
    with st.container(border=True, key=key):
        card_style(key, colours["blue"])
        with st.container(horizontal=True, vertical_alignment="center", gap="medium"):
            with st.container(key=f"{key}_art", width="content", horizontal_alignment="center"):
                safe = tone(report) == "green" or report.risk_level == "low"
                st.image(MAIL_OK if safe else MAIL_ALERT, width=76,
                         alt="Envelope with a tick" if safe else "Envelope with a warning mark")
            with st.container(width="stretch", gap="small"):
                with st.container(horizontal=True, vertical_alignment="center"):
                    st.markdown(f"### #{report.id} · {report.subject or report.report_type}", width="stretch")
                    colour, icon = RISK_BADGE.get(report.risk_level, ("gray", ":material/help:"))
                    st.badge(f"{report.risk_level.title()} risk", icon=icon, color=colour)
                    with st.popover("Open", icon=":material/open_in_new:"):
                        st.markdown(f"**#{report.id} · {report.subject or report.report_type}**")
                        st.caption(f"From: {defang(report.sender or 'Unknown sender')} · Status: {report.status}")
                        if report.indicators:
                            st.markdown("**Warning signs**")
                            for indicator in report.indicators:
                                st.markdown(f"- **{indicator['title']}**: {indicator['detail']}")
                        else:
                            st.caption("No warning signs were found.")
                details = [f":blue[:material/calendar_month:] {report.created_at.strftime('%d %b %Y, %H:%M')}"]
                if report.threat_category and report.threat_category != "unclassified":
                    details.append(f":violet[:material/phishing:] {label_for(report.threat_category)}")
                st.markdown(" &nbsp;&nbsp;|&nbsp;&nbsp; ".join(details))
                head, _, rest = report_status_message(report).partition(":")
                with st.container(key=f"{key}_status"):
                    st.markdown(f":{tone(report)}[{STATUS_ICON[tone(report)]} **{head}**]{':' + rest if rest else ''}")
