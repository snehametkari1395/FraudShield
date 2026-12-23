"""Quick check: the phone-sized page for nurses and other staff.

One big button, a plain answer, and a big "I clicked" button. No scores,
no jargon.
"""

import streamlit as st

from app.services.app_settings import get_setting
from app.services.family_guardian import PERSONAL_DEPARTMENT, RISKY, get_guardian, record_guardian_alert
from app.services.fraudshield import parse_pasted_message
from app.services.fraudshield_agents import stream_investigation
from app.ui.investigation_stepper import LiveStepper, steps_by_agent, why_link
from app.services.fraudshield_workflows import CLICK_ACTIONS, get_security_report, report_click
from app.services.screenshot_check import (
    NoVisionModel, message_from_screenshot, prepare_image, read_qr_codes, read_screenshot_text, vision_available,
)
from app.services.second_opinion import AiDeclined, NoAiProvider, provider_available, second_opinion
from app.services.threat_classifier import THREAT_TYPES, UNCLASSIFIED
from app.services.usage_limits import UsageLimitError
from app.ui.style import card_style, hero_banner, icon_tile, no_wrap_row, palette

user = st.session_state.authenticated_user
first_name = (user.display_name or user.username).split()[0]
personal = st.session_state.get("workspace") == "Personal"

ANSWERS = {
    "Malicious": ("red", ":material/dangerous:", "Don't click anything", "This is a scam."),
    "Suspicious": ("orange", ":material/warning:", "Be careful", "This looks like a scam."),
    "Needs review": ("yellow", ":material/help:", "Not sure yet", "Something about it is unusual."),
    "No threats found": ("gray", ":material/search_check:", "No warning signs found",
                         "But we can't be sure it's safe."),
    "Phishing test": ("blue", ":material/school:", "Well spotted!", "This was a practice test from IT."),
}

STANCE = {
    "agree": ("green", ":material/thumb_up:", "The AI agrees with this answer."),
    "disagree": ("orange", ":material/flag:", "The AI sees it differently. The security team has been told."),
    "unsure": ("gray", ":material/help:", "The AI isn't sure either."),
}


def ai_second_opinion(report) -> None:
    """On request, an AI explains the answer in plain words and says whether it agrees."""
    provider = provider_available()
    if not provider:
        return
    opinions = st.session_state.setdefault("quick_opinions", {})
    opinion = opinions.get(report.id)
    if opinion is None:
        if st.button("Explain with AI", icon=":material/auto_awesome:", width="stretch",
                     help=f"{provider} explains the answer in plain words and double-checks it. "
                          "If our checks found nothing but the AI sees a scam, the answer becomes 'Not sure yet'."):
            try:
                with st.spinner("Asking the AI…"):
                    opinions[report.id] = second_opinion(report, user.username)
                # The AI may have raised a clean answer to "Needs review".
                st.session_state.quick_result = {**st.session_state.quick_result,
                                                 "verdict": report.verdict, "score": report.score}
                st.rerun()
            except (NoAiProvider, AiDeclined, UsageLimitError) as error:
                st.warning(str(error) or "The AI couldn't explain this one.")
            except Exception:  # noqa: BLE001 - provider or network trouble
                st.warning("The AI service isn't reachable right now. The answer above still stands.")
        return
    colour, icon, stance_text = STANCE[opinion.stance]
    with st.container(border=True):
        st.markdown("**:material/auto_awesome: In plain words**")
        st.markdown(opinion.explanation)
        st.markdown(f":{colour}[{icon} {stance_text}]" + (f" {opinion.reason}" if opinion.reason else ""))
        for step in opinion.next_steps:
            st.markdown(f"- {step}")
        st.caption(f"Written by AI ({provider}). It can be wrong. It can make FraudShield's answer more careful, never less.")


HEX = palette()
BLUE = HEX["accent"]
KINDS = {"Email": ":material/mail:", "Text (SMS)": ":material/sms:", "Screenshot": ":material/image:"}
# Blue like the rest of the app (asked for explicitly): a blue check button, the chosen type
# filled blue, a glowing form card. Only our own keyed elements are styled.
st.html(f"""<style>
.st-key-quick_check_button button {{
    background: linear-gradient(90deg, {BLUE}, #3b82f6); border: none; color: #ffffff; font-weight: 600;
    box-shadow: 0 6px 22px {BLUE}55; min-height: 2.9rem; border-radius: 12px;
}}
.st-key-quick_check_button button p {{ color: #ffffff; font-size: 1.05rem; font-weight: 700; }}
.st-key-quick_kind button {{ border-radius: 12px !important; margin-right: .45rem; padding: .45rem 1.1rem !important; }}
.st-key-quick_kind button p {{ font-weight: 600; }}
.st-key-quick_kind button[aria-checked="true"] {{
    border-color: {BLUE} !important; background: {BLUE} !important;
}}
.st-key-quick_kind button[aria-checked="true"] p, .st-key-quick_kind button[aria-checked="true"] span {{ color: #ffffff !important; }}
.st-key-quick_art {{ align-items: center; padding: .5rem 0 1rem 0 !important; }}
</style>""")

form_open = st.session_state.get("quick_open") or not st.session_state.get("quick_result")
hero_banner("quick_banner", f"Hi {first_name} 👋", "Got a strange email, text or invoice? Check it here before you click or pay.",
            icon=":material/policy:")
if form_open:
    main, side = st.columns([3, 1], gap="large")
else:  # The answer reads best in one centred column.
    main, side = st.container(horizontal_alignment="center").container(width=720), None

if side is not None:
    with side:
        with st.container(key="quick_art", gap="small"):
            with no_wrap_row("quick_art_row"):
                icon_tile("quick_art_mail", ":material/mark_email_unread:", HEX["blue"], size="2.6rem")
                icon_tile("quick_art_shield", ":material/verified_user:", HEX["blue"], size="2.6rem")
        card = st.container(border=True, key="quick_tip")
        card_style("quick_tip", BLUE)
        with card:
            with no_wrap_row("quick_tip_head"):
                st.markdown(":blue[:material/lightbulb:] **:blue[Pro tip]**")
            st.markdown("Include the full message (the text, the links and who sent it) for the most accurate check.")
            st.caption("For a picture, choose **Screenshot**: QR codes are read on this computer.")

# The form sits in the wide column; on a phone the columns stack.
with main:
    # The paste box is open straight away; after an answer it waits behind
    # "Check another message" so the answer stays in view.
    show_form = form_open
    if show_form:
        form_card = st.container(border=True, key="quick_form")
        card_style("quick_form", BLUE)
        with form_card:
            st.markdown("**1.  Choose the type of content**")
            kind = st.segmented_control("It came as", list(KINDS), default="Email", required=True,
                                        format_func=lambda option: f"{KINDS[option]} {option}",
                                        key="quick_kind", label_visibility="collapsed")
            text, upload, consent = "", None, False
            if kind == "Screenshot":
                st.markdown("**2.  Add the picture**")
                upload = st.file_uploader(
                    "Add a screenshot or photo", type=["png", "jpg", "jpeg", "webp", "gif"],
                    help="A screenshot of a text, WhatsApp, email or letter, or a photo of a QR code.",
                )
                provider = vision_available()
                if provider:
                    consent = st.checkbox(
                        f"Let the AI ({provider}) read the text in the picture",
                        help="The picture is sent to the AI provider only to copy out the text. "
                             "QR codes are read on this computer. The verdict comes from FraudShield's own checks.",
                    )
                else:
                    st.caption("No AI key is set, so only QR codes in the picture can be read.")
            else:
                st.markdown("**2.  Paste the message**")
                text = st.text_area(
                    "Paste the message",
                    height=150,
                    max_chars=20000,
                    placeholder="Copy the whole message, including who sent it, and paste it here...",
                    label_visibility="collapsed",
                )
            if provider_available() and not personal and get_setting("ai_check_clean_messages"):
                st.caption(f"If our own checks find nothing, {provider_available()}'s AI also reads the message.")
            if st.button("Check it", type="primary", width="stretch", icon=":material/shield:",
                         key="quick_check_button"):
                st.session_state.pop("quick_read", None)
                message, report_type = None, "SMS" if kind == "Text (SMS)" else "Email"
                if kind == "Screenshot":
                    if upload is None:
                        st.warning("Add a picture first.")
                    else:
                        try:
                            png, _ = prepare_image(upload.getvalue())
                            codes = read_qr_codes(png)
                            read = None
                            if consent:
                                with st.spinner("Reading the picture…"):
                                    read = read_screenshot_text(png, user.username)
                            message = message_from_screenshot(read, codes)
                            report_type = message.pop("report_type")
                            channel = message.pop("channel")
                            if not message["body"].strip():
                                message = None
                                st.warning(
                                    "No message or QR code found in the picture. "
                                    + ("Try a clearer screenshot, or paste the text instead." if consent
                                       else "Tick the box to let the AI read the text, or paste it instead.")
                                )
                            else:
                                st.session_state.quick_read = (channel, message["body"])
                        except (ValueError, NoVisionModel, UsageLimitError) as error:
                            st.error(str(error))
                        except Exception:  # noqa: BLE001 - network or provider trouble: keep the page usable
                            st.error("The AI service couldn't read the picture right now. Paste the text instead.")
                elif not text.strip():
                    st.warning("Paste the message first.")
                else:
                    message = parse_pasted_message(text) if kind == "Email" else {
                        "subject": "", "sender": "", "reply_to": "", "raw_headers": "", "body": text,
                    }
                if message is not None:
                    with st.container(border=True):
                        stepper = LiveStepper("Simple")
                        result = {}
                        for event in stream_investigation({
                            "reporter_name": user.display_name,
                            "department": PERSONAL_DEPARTMENT if personal else "Staff",
                            "report_type": report_type,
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
        awareness = st.session_state.get("page_links", {}).get("awareness")
        with st.container(horizontal=True):
            for number, (icon, colour, title, detail) in enumerate((
                (":material/alarm:", "red", "Rush", "“Today only”, “account closes”."),
                (":material/link_off:", "amber", "Odd link", "The web address doesn't match the sender."),
                (":material/account_balance:", "violet", "New bank details", "Any change to where you send money."),
            )):
                with st.container(border=True, width="stretch"), no_wrap_row(f"quick_sign_{number}"):
                    icon_tile(f"quick_sign_icon_{number}", icon, HEX[colour], size="1.3rem")
                    with st.container(gap=None, width="stretch"):
                        st.markdown(f"**{title}**")
                        st.caption(detail)
                    if awareness is not None and st.button(
                        "", icon=":material/chevron_right:", key=f"quick_sign_more_{number}", type="tertiary",
                        help="Learn more about this sign",
                    ):
                        st.switch_page(awareness)

    verdict = st.session_state.get("quick_result")
    if verdict:
        colour, icon, headline, line = ANSWERS.get(verdict["verdict"], ANSWERS["Needs review"])
        report = get_security_report(verdict["report_id"])
        threat = THREAT_TYPES.get(verdict.get("threat_category") or "", UNCLASSIFIED)
        with st.container(border=True):
            st.markdown(f"# :{colour}[{headline}]")
            st.markdown(f"**{line}**")
            if st.session_state.get("quick_read"):
                channel, body = st.session_state.quick_read
                with st.expander(f"What FraudShield read in the picture ({channel})"):
                    st.text(body)
            if verdict["verdict"] in {"Malicious", "Suspicious"} and report and report.indicators:
                top = max(report.indicators, key=lambda item: item.get("points", 0))
                st.markdown(f"Why: {top['title'].lower()}.")
            if verdict["verdict"] in {"Malicious", "Suspicious"}:
                why_link(verdict, "Why? See the check")
            if verdict["verdict"] == "No threats found":
                st.markdown("If it asks for money, a password or a bank change, phone the person on a number you already have.")
            else:
                st.markdown(threat["advice"])
            fraud_page = st.session_state.get("page_links", {}).get("fraud")
            if fraud_page is not None and verdict.get("threat_category") == "invoice_fraud":
                st.page_link(fraud_page, label="Compare the bank details with the supplier's record",
                             icon=":material/account_balance:")
            st.caption(
                "Saved in your scam checks." if personal
                else "The security team has a copy. You don't need to forward it."
            )

        if report is not None:
            ai_second_opinion(report)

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
            for key in ("quick_result", "quick_clicked", "quick_steps", "quick_read"):
                st.session_state.pop(key, None)
            st.session_state.quick_open = True
            st.rerun()
