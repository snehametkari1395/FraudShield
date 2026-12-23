import uuid

import streamlit as st

from app.ui.style import card_style, hero_banner, palette
from anthropic import APIError as AnthropicAPIError
from openai import APIError, OpenAI
from sqlalchemy.exc import SQLAlchemyError

from app.config import (
    ANTHROPIC_CHAT_MODEL_OPTIONS,
    LOCAL_CHAT_MODEL_OPTIONS,
    OPENAI_API_KEY,
    OPENAI_CHAT_MODEL_OPTIONS,
    OPENAI_PROVIDER_LABEL,
    VOICE_AVAILABLE,
    VOICE_MODEL,
)
from app.services.chat_agent import (
    answer_locally,
    ask_agent_with_pending_approval,
    available_providers,
    TOOL_LABELS,
    default_model_name,
    resume_pending_action,
)
from app.services.usage_limits import UsageLimitError
from app.ui.chat_settings import load_chat_defaults
from app.services.help_guide import answer_help_question
from app.services.documents import record_chat_feedback
from app.services.security import check_untrusted_text


def chat_error_message(error: Exception) -> str:
    """A plain explanation; never the raw error text, which can contain request details."""
    status = getattr(error, "status_code", None)
    name = error.__class__.__name__
    if status == 401 or "Authentication" in name or "not configured" in str(error):
        return "The AI provider did not accept the API key. Check the key in the .env file, or pick another provider in Developer settings."
    if status == 429 or "RateLimit" in name:
        return "The AI provider is busy or your account's rate limit was reached. Try again in a minute."
    if status in {402, 403} or "PermissionDenied" in name:
        return "The AI account can't use this model (no access or no credit). Pick another model in Developer settings."
    if "Connection" in name or "Timeout" in name:
        return "Could not reach the AI provider. Check the internet connection, or that the local model server is running."
    return f"FraudShield could not complete the chat request ({name}). Your local documents were not changed."

st.session_state.setdefault("chat_messages", [])
st.session_state.setdefault("chat_thread_id", str(uuid.uuid4()))
st.session_state.setdefault("pending_action_approval", None)
load_chat_defaults()

hero_banner(
    "chat_hero",
    "Assistant",
    "Ask about security reports, incidents, campaigns, supplier payments and documents.",
    icon=":material/smart_toy:",
)

colours = palette()
dark = st.context.theme.type != "light"
blue, violet, teal = colours["blue"], colours["violet"], colours["teal"]
# Rows of the mockup: an icon, a title with a subtitle under it, a chevron on the right.
ROWS = {
    "chat_row_prefs": ("Set your preferred style and behaviour", violet),
    "chat_row_tools": ("Enable tools like searches and data lookups", blue),
    "chat_row_voice": ("Speak your question instead of typing", teal),
    "chat_row_help": ("Learn how to use the assistant effectively", blue),
}
row_css = "".join(
    f""".st-key-{key} details {{ border-color: {colour}66 !important;
        background: linear-gradient(100deg, {colour}{"2e" if dark else "14"} 0%, {colour}0a 70%); }}
    .st-key-{key} summary [data-testid="stExpanderIcon"] {{ color: {colour}; }}
    .st-key-{key} summary [data-testid="stMarkdownContainer"] p::after {{ content: "{subtitle}"; }}
    """
    for key, (subtitle, colour) in ROWS.items()
)
# The look of the mockup (asked for explicitly); only this page's keyed elements and its
# chat input are styled.
st.html(f"""<style>
[class*="st-key-chat_row_"] details {{ border-radius: 12px !important; }}
[class*="st-key-chat_row_"] summary {{ padding: .7rem 1rem; display: flex; align-items: center; }}
[class*="st-key-chat_row_"] summary > span {{ flex: 1 1 auto; display: flex; align-items: center; gap: .9rem; }}
[class*="st-key-chat_row_"] summary [data-testid="stExpanderIcon"] {{ font-size: 2.1rem; width: 2.4rem; }}
[class*="st-key-chat_row_"] summary::after {{ content: "chevron_right"; font-family: "Material Symbols Rounded";
    font-size: 1.9rem; margin-left: auto; transition: transform .15s; }}
[class*="st-key-chat_row_"] details[open] summary::after {{ transform: rotate(90deg); }}
[class*="st-key-chat_row_"] summary [data-testid="stMarkdownContainer"] p {{ font-size: 1.08rem; font-weight: 700; margin: 0; }}
[class*="st-key-chat_row_"] summary [data-testid="stMarkdownContainer"] p::after {{ display: block;
    font-size: .9rem; font-weight: 400; opacity: .8; margin-top: .1rem; }}
{row_css}
[class*="st-key-chat_suggest_"] button {{ justify-content: flex-start; border-radius: 10px; min-height: 2.6rem;
    border-color: {blue}55; background: {blue}0f; padding: 0 1rem; }}
[class*="st-key-chat_suggest_"] button:hover {{ border-color: {blue}; background: {blue}1f; }}
[class*="st-key-chat_suggest_"] button [data-testid="stIconMaterial"] {{ font-size: 1.35rem; margin-right: .4rem; color: {blue}; }}
[class*="st-key-chat_suggest_"] button > div, [class*="st-key-chat_suggest_"] button > div > span {{ justify-content: flex-start; width: 100%; }}
.st-key-chat_suggestions {{ gap: .45rem; }}
[data-testid="stChatInput"] {{ border: 1px solid {blue}88 !important; border-radius: 14px !important;
    box-shadow: 0 0 22px {blue}26; }}
[data-testid="stChatInput"] > div {{ position: relative; }}
[data-testid="stChatInput"] textarea {{ padding-left: 2.6rem !important; }}
[data-testid="stChatInput"]::before {{ content: "auto_awesome"; font-family: "Material Symbols Rounded";
    position: absolute; left: .9rem; top: 50%; transform: translateY(-50%); font-size: 1.5rem; color: {blue}; z-index: 1; }}
[data-testid="stChatInput"] {{ position: relative; }}
[data-testid="stChatInputSubmitButton"] {{ background: {colours["accent"]} !important; color: #fff !important;
    border-radius: 10px !important; }}
[data-testid="stChatInputSubmitButton"] svg, [data-testid="stChatInputSubmitButton"] span {{ color: #fff !important; fill: #fff; }}
.st-key-chat_approval {{ border-radius: 14px !important; }}
</style>""")

provider_keys = available_providers()

if provider_keys:
    use_ai = st.checkbox(
        "Allow relevant local excerpts to be sent to the selected AI provider",
        value=False,
        key="chat_use_ai",
        help="When unchecked, FraudShield only runs local keyword retrieval and displays matching excerpts.",
    )
    with st.expander("Chat preferences", icon=":material/tune:", key="chat_row_prefs"):
        model_choices = [
            (provider, model)
            for provider in provider_keys
            for model in {
                "Anthropic": ANTHROPIC_CHAT_MODEL_OPTIONS,
                "Local": LOCAL_CHAT_MODEL_OPTIONS,
            }.get(provider, OPENAI_CHAT_MODEL_OPTIONS)
        ]
        current_choice = (
            st.session_state.chat_provider,
            st.session_state.chat_model
            or default_model_name(st.session_state.chat_provider),
        )
        selected_provider, selected_model = st.selectbox(
            "AI model",
            model_choices,
            index=model_choices.index(current_choice)
            if current_choice in model_choices
            else 0,
            format_func=lambda choice: f"{choice[1]} ({OPENAI_PROVIDER_LABEL if choice[0] == 'OpenAI' else choice[0]})",
            help="Only connected providers are listed. Local models run on this machine.",
        )
        st.session_state.chat_provider = selected_provider
        st.session_state.chat_model = selected_model
        st.session_state.chat_personality = st.selectbox(
            "Response style",
            ["Professional", "Friendly", "Concise"],
            index=["Professional", "Friendly", "Concise"].index(
                st.session_state.chat_personality
            ),
        )
        st.caption(
            "Temperature and token limits are managed by an administrator in "
            "Developer settings."
        )
else:
    use_ai = False
    st.info(
        "No AI model is connected, so the assistant only searches documents locally. An admin can "
        "connect OpenAI, Claude or a local model under Developer settings.",
        icon=":material/key_off:",
    )

with st.expander("Chat tools", icon=":material/handyman:", key="chat_row_tools"):
    enabled = []
    for tool_name, label in TOOL_LABELS.items():
        if st.toggle(
            label,
            value=tool_name in st.session_state.chat_enabled_tools,
            key=f"chat_tool_{tool_name}",
        ):
            enabled.append(tool_name)
    st.session_state.chat_enabled_tools = enabled

with st.expander("Voice input", icon=":material/mic:", key="chat_row_voice"):
    if VOICE_AVAILABLE:
        voice_consent = st.checkbox(
            "Send recorded audio to OpenAI for transcription",
            key="voice_transcription_consent",
        )
        recorded_audio = st.audio_input(
            "Record a question",
            key="fraudshield_voice_input",
        )
        if recorded_audio and voice_consent:
            if st.button("Transcribe and ask", type="primary"):
                try:
                    transcription = OpenAI(api_key=OPENAI_API_KEY).audio.transcriptions.create(
                        model=VOICE_MODEL,
                        file=(recorded_audio.name, recorded_audio.getvalue()),
                    )
                    st.session_state.pending_question = transcription.text
                    st.rerun()
                except APIError as error:
                    st.error(
                        f"Voice transcription failed ({error.__class__.__name__}).",
                        icon=":material/error:",
                    )
    else:
        st.caption("Voice questions need a direct OpenAI key (OPENAI_API_KEY). "
                   "OpenRouter keys don't offer speech to text.")

suggestions = [
    "What high-risk reports need review?",
    "Summarise the open incidents",
    "Is this IBAN right for Northstar Medical Supply?",
]
with st.container(key="chat_suggestions"):
    for index, suggestion in enumerate(suggestions):
        with st.container(key=f"chat_suggest_{index}"):
            if st.button(suggestion, key=f"prompt_{suggestion}", icon=":material/chat_bubble:", width="stretch"):
                st.session_state.pending_question = suggestion
                st.rerun()

with st.expander("Help guide", icon=":material/help:", key="chat_row_help"):
    st.caption(
        "Ask how to use the app. The guide answers offline and never sends "
        "your question to an AI provider."
    )
    help_question = st.text_input(
        "What do you need help with?",
        placeholder="e.g. How do I report a phishing email?",
        key="help_guide_question",
    )
    if help_question:
        topics = answer_help_question(help_question)
        if topics:
            for topic in topics:
                st.markdown(f"**{topic.title}**\n\n{topic.answer}")
        else:
            st.info(
                "No help topic matched. Try words like report, invoice, model, "
                "tools, feedback, approval, privacy or MFA."
            )

pending_approval = st.session_state.pending_action_approval
if pending_approval:
    with st.container(border=True, key="chat_approval"):
        card_style("chat_approval", colours["amber"])
        st.subheader("External action approval", icon=":material/approval:")
        st.warning(
            "Review this proposed action. FraudShield will not send or execute it."
        )
        st.markdown(f"**Type:** {pending_approval.get('action_type', 'Action')}")
        st.markdown(f"**Recipient:** {pending_approval.get('recipient', 'Not specified')}")
        st.markdown(f"**Subject:** {pending_approval.get('subject', 'Not specified')}")
        st.text(pending_approval.get("content", ""))
        approve, reject = st.columns(2)
        if approve.button("Approve and create draft", type="primary", width="stretch"):
            answer = resume_pending_action(
                st.session_state.chat_thread_id,
                "approve",
                enabled_tools=st.session_state.chat_enabled_tools,
                personality=st.session_state.chat_personality,
                username=st.session_state.authenticated_user.username,
                temperature=st.session_state.chat_temperature,
                max_output_tokens=st.session_state.chat_max_tokens,
                provider=st.session_state.chat_provider,
                model_name=st.session_state.chat_model,
            )
            st.session_state.pending_action_approval = None
            st.session_state.chat_messages.append(
                {"role": "assistant", "content": answer, "citations": []}
            )
            st.rerun()
        if reject.button("Reject", width="stretch"):
            answer = resume_pending_action(
                st.session_state.chat_thread_id,
                "reject",
                enabled_tools=st.session_state.chat_enabled_tools,
                personality=st.session_state.chat_personality,
                username=st.session_state.authenticated_user.username,
                temperature=st.session_state.chat_temperature,
                max_output_tokens=st.session_state.chat_max_tokens,
                provider=st.session_state.chat_provider,
                model_name=st.session_state.chat_model,
            )
            st.session_state.pending_action_approval = None
            st.session_state.chat_messages.append(
                {"role": "assistant", "content": answer, "citations": []}
            )
            st.rerun()

for message_index, message in enumerate(st.session_state.chat_messages):
    with st.chat_message(message["role"]):
        st.markdown(message["content"])
        citations = message.get("citations") or []
        tools_used = [item for item in citations if item.get("kind") == "tool"]
        playbooks = [item for item in citations if item.get("kind") == "playbook"]
        sources = [item for item in citations if "filename" in item]
        if tools_used:
            st.caption(" · ".join(f":material/build: {item['label']}" for item in tools_used))
        if playbooks:
            with st.container(horizontal=True, gap="small"):
                for playbook in playbooks:
                    st.badge(
                        f"Playbook: {playbook['name']}" + (f" · {playbook['mitre']}" if playbook.get("mitre") else ""),
                        icon=":material/menu_book:",
                        color="blue",
                    )
        if sources:
            with st.expander("Sources"):
                for citation in sources:
                    location = (
                        f"page {citation['page']}"
                        if citation["page"] is not None
                        else "reviewed fields"
                    )
                    st.markdown(f"- **{citation['filename']}** — {location}")
        if message["role"] == "assistant" and message_index > 0:
            feedback_key = f"chat_feedback_{message_index}"
            if feedback_key not in st.session_state:
                left, right = st.columns(2)
                if left.button(
                    "Helpful",
                    key=f"helpful_{message_index}",
                    width="stretch",
                    icon=":material/thumb_up:",
                ):
                    previous_user = st.session_state.chat_messages[message_index - 1]
                    record_chat_feedback(
                        st.session_state.chat_thread_id,
                        st.session_state.authenticated_user.username,
                        "helpful",
                        previous_user["content"],
                        message["content"],
                    )
                    st.session_state[feedback_key] = "Helpful"
                    st.rerun()
                with right.popover(
                    "Needs improvement",
                    icon=":material/thumb_down:",
                    width="stretch",
                ):
                    improvement_comment = st.text_area(
                        "What should be better? (optional)",
                        key=f"improve_comment_{message_index}",
                        max_chars=1000,
                    )
                    if st.button(
                        "Send feedback",
                        key=f"improve_{message_index}",
                        type="primary",
                    ):
                        previous_user = st.session_state.chat_messages[message_index - 1]
                        record_chat_feedback(
                            st.session_state.chat_thread_id,
                            st.session_state.authenticated_user.username,
                            "needs_improvement",
                            previous_user["content"],
                            message["content"],
                            improvement_comment,
                        )
                        st.session_state[feedback_key] = "Needs improvement"
                        st.rerun()
            else:
                st.caption(f"Feedback saved: {st.session_state[feedback_key]}")

prompt = st.chat_input(placeholder="Ask about reports, incidents, suppliers or documents…")
suggested_prompt = st.session_state.pop("pending_question", None)
active_prompt = prompt or suggested_prompt
if active_prompt:
    prompt_security = check_untrusted_text(active_prompt)
    if not prompt_security.safe:
        st.warning(
            "Potential instruction override patterns were detected. "
            "The prompt will not receive special execution privileges.",
            icon=":material/security:",
        )
    st.session_state.chat_messages.append(
        {"role": "user", "content": active_prompt}
    )
    try:
        if use_ai:
            answer, citations, pending = ask_agent_with_pending_approval(
                active_prompt,
                thread_id=st.session_state.chat_thread_id,
                enabled_tools=st.session_state.chat_enabled_tools,
                personality=st.session_state.chat_personality,
                username=st.session_state.authenticated_user.username,
                temperature=st.session_state.chat_temperature,
                max_output_tokens=st.session_state.chat_max_tokens,
                provider=st.session_state.chat_provider,
                model_name=st.session_state.chat_model,
            )
            if pending:
                st.session_state.pending_action_approval = pending
        else:
            answer, citations = answer_locally(active_prompt)
        st.session_state.chat_messages.append(
            {"role": "assistant", "content": answer, "citations": citations}
        )
        st.rerun()
    except UsageLimitError as error:
        st.session_state.chat_messages.pop()
        st.warning(str(error), icon=":material/hourglass_bottom:")
    except (APIError, AnthropicAPIError, SQLAlchemyError, OSError, RuntimeError) as error:
        st.session_state.chat_messages.pop()
        st.error(chat_error_message(error), icon=":material/error:")
