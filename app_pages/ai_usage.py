"""AI usage tracker: which models run, who uses them, and what it costs."""

import pandas as pd
import streamlit as st

from app.config import (
    ANTHROPIC_CHAT_MODEL,
    CHAT_MODEL,
    LOCAL_CHAT_MODEL,
    LOCAL_CHAT_MODEL_OPTIONS,
    LOCAL_LLM_BASE_URL,
    OPENAI_PROVIDER_LABEL,
    VISION_MODEL,
    VOICE_AVAILABLE,
    VOICE_MODEL,
    openai_model,
)
from app.services.app_settings import get_settings
from app.services.chat_agent import available_providers, default_model_name
from app.services.usage_limits import usage_breakdown, usage_rows, usage_summary
from app.ui.style import page_header, pill_tabs

local_models = set(LOCAL_CHAT_MODEL_OPTIONS) if LOCAL_LLM_BASE_URL else None

page_header("AI usage", "Which AI models FraudShield uses, who uses them, and what it costs.")

# ---- Limits and totals -----------------------------------------------------------
summary = usage_summary(local_models=local_models)
with st.container(horizontal=True):
    token_limit = summary["daily_token_limit"]
    st.metric(
        "Tokens today",
        f"{summary['tokens_today']:,}",
        help="Input plus output tokens since midnight (UTC).",
        border=True,
    )
    st.metric(
        "Daily token limit",
        f"{token_limit:,}" if token_limit else "No limit",
        delta=f"{summary['tokens_today'] / token_limit:.0%} used" if token_limit else None,
        delta_color="off",
        border=True,
    )
    cost_limit = summary["monthly_cost_limit_usd"]
    st.metric("Cost this month", f"${summary['cost_this_month']:,.2f}", border=True)
    st.metric(
        "Monthly cost limit",
        f"${cost_limit:,.2f}" if cost_limit else "No limit",
        delta=f"{summary['cost_this_month'] / cost_limit:.0%} used" if cost_limit else None,
        delta_color="off",
        border=True,
    )
    st.metric("Calls this month", f"{summary['calls_this_month']:,}", border=True)

if summary["token_limit_reached"] or summary["cost_limit_reached"]:
    st.error("A usage limit is reached, so the assistant is paused. Raise it in Developer settings › Limits.",
             icon=":material/block:")
elif (token_limit and summary["tokens_today"] >= 0.8 * token_limit) or (
    cost_limit and summary["cost_this_month"] >= 0.8 * cost_limit
):
    st.warning("Over 80% of a usage limit is used.", icon=":material/warning:")

# ---- Models in use -----------------------------------------------------------------
st.subheader("Models in use", anchor=False)
saved = get_settings()
providers = available_providers()
copilot_provider = saved["chat_provider"] if saved["chat_provider"] in providers else (providers[0] if providers else "")
copilot_model = saved["chat_model"] or (default_model_name(copilot_provider) if copilot_provider else "")
# Internally the OpenAI-style client is called "OpenAI"; with an OpenRouter key it talks to OpenRouter.
names = {"OpenAI": OPENAI_PROVIDER_LABEL, "Anthropic": "Anthropic", "Local": "Local model"}
connected = set(providers)
models = [
    {"Use": "Assistant (chosen in Developer settings)", "Model": copilot_model or "No provider connected",
     "Provider": names.get(copilot_provider, "—"), "Connected": bool(copilot_provider)},
    {"Use": "Assistant · Anthropic", "Model": ANTHROPIC_CHAT_MODEL, "Provider": "Anthropic",
     "Connected": "Anthropic" in connected},
    {"Use": f"Assistant · {OPENAI_PROVIDER_LABEL}", "Model": openai_model(CHAT_MODEL),
     "Provider": OPENAI_PROVIDER_LABEL, "Connected": "OpenAI" in connected},
]
if LOCAL_LLM_BASE_URL:
    models.append({"Use": "Assistant · local model", "Model": LOCAL_CHAT_MODEL, "Provider": "Local model",
                   "Connected": True})
models += [
    # Same rule as app/services/llm_structured.py: Claude when an Anthropic key is set.
    {"Use": "Second opinion on a verdict, reading screenshots",
     "Model": ANTHROPIC_CHAT_MODEL if "Anthropic" in connected else openai_model(VISION_MODEL),
     "Provider": "Anthropic" if "Anthropic" in connected else OPENAI_PROVIDER_LABEL,
     "Connected": bool({"Anthropic", "OpenAI"} & connected)},
    {"Use": "Voice questions (speech to text)", "Model": VOICE_MODEL, "Provider": "OpenAI",
     "Connected": VOICE_AVAILABLE},
    {"Use": "Scam detection, document search, QR codes", "Model": "No AI model (rules and local search)",
     "Provider": "This machine", "Connected": True},
]
st.dataframe(
    models,
    hide_index=True,
    column_config={"Connected": st.column_config.CheckboxColumn("Ready")},
    alt="AI models FraudShield uses for each task, with their provider",
)
if "OpenAI" in connected and not VOICE_AVAILABLE:
    st.caption("Voice questions need a direct OpenAI key: OpenRouter does not offer speech to text.")

# ---- Activity ------------------------------------------------------------------------
days = st.segmented_control("Period", [7, 30, 90], default=30, format_func=lambda d: f"Last {d} days",
                            key="ai_usage_days", required=True)
rows = usage_rows(days, local_models=local_models)
if not rows:
    st.info(
        "No AI calls recorded in this period. Usage appears here as soon as someone asks the assistant.",
        icon=":material/query_stats:",
    )
    st.stop()

frame = pd.DataFrame(rows)
daily = (
    frame.groupby("day", as_index=False)
    .agg(tokens=("tokens", "sum"), cost=("cost", "sum"), calls=("model", "count"))
    .set_index("day")
    .reindex(pd.date_range(end=pd.Timestamp.now(tz="UTC").date(), periods=days).date, fill_value=0)
    .rename_axis("day")
    .reset_index()
)
left, right = st.columns(2)
with left, st.container(border=True):
    st.markdown("**Tokens per day**")
    st.bar_chart(daily, x="day", y="tokens", x_label="", y_label="Tokens", height=240,
                 alt=f"Bar chart of AI tokens used per day over the last {days} days")
with right, st.container(border=True):
    st.markdown("**Cost per day (US$)**")
    st.bar_chart(daily, x="day", y="cost", x_label="", y_label="US$", height=240,
                 alt=f"Bar chart of estimated AI cost per day over the last {days} days")

money = st.column_config.NumberColumn("Cost (US$)", format="$%.4f")
breakdown_config = {
    "calls": st.column_config.NumberColumn("Calls"),
    "tokens": st.column_config.NumberColumn("Tokens", format="localized"),
    "cost": money,
    "avg_latency_ms": st.column_config.NumberColumn("Avg. response (ms)"),
    "success_rate": st.column_config.ProgressColumn("Succeeded", min_value=0, max_value=1, format="percent"),
}
by_model, by_person, by_feature = st.tabs(["By model", "By person", "By feature"], key="use_tabs")
pill_tabs("use_tabs")
with by_model:
    st.dataframe(usage_breakdown(rows, "model"), hide_index=True, alt="AI usage per model",
                 column_config={"model": "Model", **breakdown_config})
with by_person:
    st.dataframe(usage_breakdown(rows, "person"), hide_index=True, alt="AI usage per person",
                 column_config={"person": "Person", **breakdown_config})
with by_feature:
    st.dataframe(usage_breakdown(rows, "feature"), hide_index=True, alt="AI usage per feature",
                 column_config={"feature": "Feature", **breakdown_config})

st.subheader("Recent calls", anchor=False)
st.dataframe(
    frame.drop(columns=["day", "tokens"]).head(200),
    hide_index=True,
    alt="The most recent AI calls with model, person, tokens, cost and response time",
    column_config={
        "time": st.column_config.DatetimeColumn("Time", format="D MMM, HH:mm"),
        "model": "Model", "provider": "Provider", "person": "Person", "feature": "Feature",
        "input_tokens": st.column_config.NumberColumn("Input tokens"),
        "output_tokens": st.column_config.NumberColumn("Output tokens"),
        "cost": money,
        "latency_ms": st.column_config.NumberColumn("Response (ms)"),
        "success": st.column_config.CheckboxColumn("OK"),
    },
)
st.caption(
    "Costs are estimates from list prices; your provider's bill is the final word. "
    "Calls recorded before this page existed show the person as Unknown."
)
