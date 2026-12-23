import json
import csv
import io
import sqlite3
from datetime import datetime, timezone

import streamlit as st

from app.ui.style import page_header, pill_tabs
from app.ui.chat_settings import load_chat_defaults
from app.services.app_settings import get_settings, save_settings
from app.services.chat_agent import (
    TOOL_ACTIVITY,
    TOOL_LABELS,
    SYSTEM_PROMPT,
    session_preferences,
    system_prompt_fingerprint,
    available_providers,
    default_model_name,
)
from app.services.usage_limits import MODEL_PRICES, price_for, usage_summary

from app.config import (
    ANTHROPIC_CHAT_MODEL_OPTIONS,
    LOCAL_CHAT_MODEL_OPTIONS,
    LOCAL_LLM_BASE_URL,
    OPENAI_CHAT_MODEL_OPTIONS,
    OPENAI_PROVIDER_LABEL,
    LANGSMITH_API_KEY,
    LANGSMITH_PROJECT,
)
from app.services.documents import (
    list_action_drafts,
    list_documents,
    list_obligations,
    list_provider_profiles,
    list_risk_assessments,
    list_reminders,
    list_subscriptions,
    seed_demo_workspace,
    get_budget_forecast,
    get_evaluation_summary,
    list_model_usage,
    list_chat_feedback,
)
from app.services.evaluation import run_synthetic_evaluation
from app.services.ai_evaluation import (
    judge_provider,
    run_ai_evaluation_report,
    serialize_ai_evaluation_report,
)
from app.services.assistant_evaluation import CASES as ASSISTANT_CASES
from app.services.assistant_evaluation import estimated_cost as estimated_assistant_cost
from app.services.assistant_evaluation import report_markdown as assistant_report_markdown
from app.services.assistant_evaluation import run_assistant_evaluation
from app.services.backup import (
    export_database_backup,
    restore_database_backup,
    validate_database_backup,
)

page_header(
    "Developer settings",
    "Model, tools, prompt and spending limits for the assistant, kept apart from the everyday screens.",
    ":material/tune:",
)

user = st.session_state.authenticated_user
load_chat_defaults()
saved = get_settings()

tabs = st.tabs([
    "Model",
    "Tools",
    "System prompt",
    "Limits",
    "Memory",
    "Usage",
    "Feedback",
    "Observability",
    "Evaluation",
    "Security",
    "Workspace",
], key="dev_tabs")
pill_tabs("dev_tabs")

PROVIDER_MODELS = {
    "OpenAI": OPENAI_CHAT_MODEL_OPTIONS,
    "Anthropic": ANTHROPIC_CHAT_MODEL_OPTIONS,
    "Local": LOCAL_CHAT_MODEL_OPTIONS,
}
PROVIDER_NAMES = {"OpenAI": OPENAI_PROVIDER_LABEL, "Anthropic": "Anthropic (Claude)", "Local": "Local model"}

with tabs[0]:
    providers = available_providers()
    if not providers:
        st.info(
            "No model is connected, so the assistant only searches documents locally. Add "
            "`OPENAI_API_KEY` or `ANTHROPIC_API_KEY` to `.env`, or point `LOCAL_LLM_BASE_URL` at a "
            "local server such as Ollama (`http://localhost:11434/v1`).",
            icon=":material/key_off:",
        )
    choices = providers or ["OpenAI", "Anthropic", "Local"]
    left, right = st.columns(2)
    with left, st.container(border=True):
        st.subheader("Assistant model", anchor=False)
        provider = st.segmented_control(
            "Provider",
            choices,
            default=st.session_state.chat_provider if st.session_state.chat_provider in choices else choices[0],
            format_func=PROVIDER_NAMES.get,
            required=True,
            disabled=not providers,
        )
        models = PROVIDER_MODELS[provider]
        current = st.session_state.chat_model or default_model_name(provider)
        model = st.selectbox(
            "Model",
            models,
            index=models.index(current) if current in models else 0,
            disabled=not providers,
            help="Add choices with OPENAI_CHAT_MODEL_OPTIONS, ANTHROPIC_CHAT_MODEL_OPTIONS or "
            "LOCAL_CHAT_MODEL_OPTIONS in .env.",
        )
        if provider == "Local":
            st.caption(
                f"Runs on {LOCAL_LLM_BASE_URL or 'a local server (not configured)'}. Messages never leave "
                "this machine and cost nothing per token, but answers are usually weaker."
            )
        price_in, price_out = price_for(model, set(LOCAL_CHAT_MODEL_OPTIONS) if provider == "Local" else None)
        st.caption(
            f"Price used for cost limits: ${price_in:g} input / ${price_out:g} output per million tokens"
            + ("" if model in MODEL_PRICES or provider == "Local" else " (default; set under Limits)")
        )
    with right, st.container(border=True):
        st.subheader("Answer settings", anchor=False)
        temperature = st.slider(
            "Temperature",
            0.0,
            1.0,
            float(st.session_state.chat_temperature),
            0.05,
            disabled=provider == "Anthropic",
            help="Lower is more consistent, higher more varied. Current Claude models don't accept it.",
        )
        max_tokens = st.slider(
            "Max answer length (tokens)",
            256,
            16000,
            int(st.session_state.chat_max_tokens),
            256,
            help="Upper limit per answer. About 750 words per 1,000 tokens.",
        )
        personality = st.segmented_control(
            "Style",
            ["Professional", "Friendly", "Concise"],
            default=st.session_state.chat_personality,
            required=True,
        )
    st.session_state.chat_provider = provider
    st.session_state.chat_model = model
    st.session_state.chat_temperature = temperature
    st.session_state.chat_max_tokens = max_tokens
    st.session_state.chat_personality = personality
    if st.button("Save as default for everyone", icon=":material/save:", type="primary"):
        save_settings(
            {
                "chat_provider": provider,
                "chat_model": model,
                "chat_temperature": temperature,
                "chat_max_tokens": max_tokens,
                "chat_personality": personality,
            },
            user.username,
        )
        st.toast("Saved. New sessions start with these settings.", icon=":material/check:")

    with st.container(border=True):
        st.subheader("AI safety check", anchor=False)
        ai_check = st.toggle(
            "Let the AI read messages where our checks found nothing",
            value=bool(saved["ai_check_clean_messages"]), disabled=not providers, key="ai_check_clean_messages",
        )
        st.caption(
            "If the AI sees a scam, the answer goes up to \"Needs review\". It can never lower an answer. The text "
            "of those messages is sent to the AI provider and each one costs an AI call. Covers Quick check, Inspect, "
            "the Outlook and Gmail buttons and Telegram; never mailbox scans or personal checks."
        )
        if ai_check != bool(saved["ai_check_clean_messages"]):
            save_settings({"ai_check_clean_messages": ai_check}, user.username)
            st.rerun()

with tabs[1]:
    st.caption(
        "Tools are the functions the assistant may call. Switched-off tools are not offered to the "
        "model at all. Changes apply to the next answer."
    )
    enabled = []
    with st.container(border=True):
        for tool_name, label in TOOL_LABELS.items():
            on = st.toggle(
                f"**{label}** · {TOOL_ACTIVITY.get(tool_name, '')}",
                value=tool_name in st.session_state.chat_enabled_tools,
                key=f"developer_tool_{tool_name}",
            )
            if on:
                enabled.append(tool_name)
    st.session_state.chat_enabled_tools = enabled
    st.caption(f"{len(enabled)} of {len(TOOL_LABELS)} tools on.")
    if st.button("Save tools for everyone", icon=":material/save:"):
        save_settings({"chat_enabled_tools": enabled}, user.username)
        st.toast("Tool choice saved.", icon=":material/check:")

with tabs[2]:
    st.caption(
        "The instructions the assistant receives before every conversation. Read-only here; it is "
        "kept in code so every change is reviewed."
    )
    st.markdown(f"**System prompt** · version `{system_prompt_fingerprint()}`")
    st.code(SYSTEM_PROMPT, language=None, wrap_lines=True)
    st.markdown("**Session preferences** · sent as a separate message after it")
    preferences = session_preferences(st.session_state.chat_personality, user.username)
    st.code(preferences, language=None, wrap_lines=True)
    words = len((SYSTEM_PROMPT + " " + preferences).split())
    st.caption(f"{words} words, about {int(words * 1.4)} tokens, sent with every question. The system "
               "prompt never changes at run time; your style and feedback only change the second message.")

with tabs[3]:
    summary = usage_summary(local_models=set(LOCAL_CHAT_MODEL_OPTIONS) if LOCAL_LLM_BASE_URL else None)
    today_card, month_card = st.columns(2)
    with today_card, st.container(border=True, height="stretch"):
        limit = summary["daily_token_limit"]
        st.metric("Tokens used today", f"{summary['tokens_today']:,}")
        if limit:
            st.progress(min(1.0, summary["tokens_today"] / limit))
            st.caption(f"Limit {limit:,} tokens per day")
        else:
            st.caption("No daily limit")
    with month_card, st.container(border=True, height="stretch"):
        cost_limit = summary["monthly_cost_limit_usd"]
        st.metric("Estimated cost this month", f"${summary['cost_this_month']:.2f}")
        if cost_limit:
            st.progress(min(1.0, summary["cost_this_month"] / cost_limit))
            st.caption(f"Limit ${cost_limit:.2f} per month · {summary['calls_this_month']} AI calls")
        else:
            st.caption(f"No monthly limit · {summary['calls_this_month']} AI calls")
    if summary["token_limit_reached"] or summary["cost_limit_reached"]:
        st.error("A limit is reached: the assistant refuses new AI questions until it resets or is raised.")
    with st.form("limits"):
        st.subheader("Limits", anchor=False)
        st.caption("When a limit is reached the assistant stops before calling the model. 0 means no limit.")
        daily = st.number_input("Tokens per day", 0, 100_000_000, int(saved["daily_token_limit"]), 10_000)
        monthly = st.number_input("Cost per month (USD)", 0.0, 100_000.0, float(saved["monthly_cost_limit_usd"]), 5.0)
        price_in, price_out = saved["default_price_per_million"]
        price_left, price_right = st.columns(2)
        default_in = price_left.number_input("Default input price per million tokens ($)", 0.0, 1000.0, float(price_in), 0.5)
        default_out = price_right.number_input("Default output price per million tokens ($)", 0.0, 1000.0, float(price_out), 0.5)
        st.caption("Used for models without a built-in price. Cost is an estimate; the provider's bill is what counts.")
        if st.form_submit_button("Save limits", type="primary"):
            save_settings(
                {
                    "daily_token_limit": int(daily),
                    "monthly_cost_limit_usd": float(monthly),
                    "default_price_per_million": [float(default_in), float(default_out)],
                },
                user.username,
            )
            st.toast("Limits saved.", icon=":material/check:")
            st.rerun()

with tabs[4]:
    profiles = list_provider_profiles()
    st.info(
        "Reviewed documents build local provider profiles. Observed payment details are historical signals, not proof that a destination is safe.",
        icon=":material/database:",
    )
    st.metric("Provider profiles", len(profiles), "Stored locally")
    if profiles:
        rows = [
            {
                "Provider": profile.display_name,
                "Reviewed docs": profile.document_count,
                "Observed IBANs": len(profile.observed_ibans),
                "Bill history": len(profile.amount_history),
                "Last updated": profile.updated_at,
            }
            for profile in profiles
        ]
        st.dataframe(
            rows,
            column_config={
                "Last updated": st.column_config.DatetimeColumn(
                    "Last updated", format="MMM D, YYYY, h:mm a"
                )
            },
            hide_index=True,
            alt="Provider profiles derived from reviewed documents",
        )
    else:
        st.caption("No provider history yet. Mark fields reviewed when saving documents to build it.")

with tabs[5]:
    left, right = st.columns(2)
    usage_rows = list_model_usage()
    total_input = sum(item.input_tokens for item in usage_rows)
    total_output = sum(item.output_tokens for item in usage_rows)
    estimated_cost = (total_input + total_output) * 0.000005
    with left:
        st.metric("Recorded input tokens", total_input)
        st.metric("Recorded output tokens", total_output)
        st.metric("Estimated cost", f"${estimated_cost:.4f}")
        st.caption("Cost is a coarse local estimate; provider billing may differ.")
    with right:
        st.metric("Saved documents", len(list_documents()))
        st.metric("Local obligations", len(list_obligations()))
        st.metric("Provider profiles", len(list_provider_profiles()))

    st.subheader("Budget forecast")
    forecast = get_budget_forecast(6)
    if forecast:
        st.dataframe(
            forecast,
            hide_index=True,
            column_config={
                "month": "Month",
                "subscriptions": st.column_config.NumberColumn(
                    "Subscriptions", format="%.2f"
                ),
                "obligations": st.column_config.NumberColumn(
                    "Obligations", format="%.2f"
                ),
                "total": st.column_config.NumberColumn(
                    "Estimated total", format="%.2f"
                ),
            },
        )

    st.subheader("Model observability")
    usage = list_model_usage()
    if usage:
        st.dataframe(
            [
                {
                    "Time": item.created_at,
                    "Model": item.model,
                    "Operation": item.operation,
                    "Input tokens": item.input_tokens,
                    "Output tokens": item.output_tokens,
                    "Latency ms": item.latency_ms,
                    "Success": item.success,
                }
                for item in usage
            ],
            hide_index=True,
        )
    else:
        st.caption("No model calls recorded yet.")

    st.subheader("Evaluation summary")
    summary = get_evaluation_summary()
    summary_columns = st.columns(len(summary))
    for column, (label, value) in zip(summary_columns, summary.items()):
        column.metric(label.replace("_", " ").title(), value)

    st.subheader("Synthetic benchmark")
    benchmark = run_synthetic_evaluation()
    st.dataframe(
        [
            {
                "Benchmark": item.name,
                "Metric": item.metric,
                "Value": item.value,
                "Interpretation": item.note,
            }
            for item in benchmark
        ],
        hide_index=True,
    )

    st.subheader("Evidence export")
    assessments = list_risk_assessments()
    drafts = list_action_drafts()
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "documents": [
            {
                "id": document.id,
                "filename": document.filename,
                "document_type": document.document_type,
                "provider": document.provider,
                "needs_review": document.needs_review,
            }
            for document in list_documents()
        ],
        "obligations": [
            {
                "id": obligation.id,
                "provider": obligation.provider,
                "type": obligation.obligation_type,
                "due_date": obligation.due_date.isoformat(),
                "status": obligation.status,
            }
            for obligation in list_obligations()
        ],
        "risk_assessments": [
            {
                "assessment_id": assessment.id,
                "document_id": assessment.document_id,
                "score": assessment.score,
                "level": assessment.level,
                "indicators": assessment.indicators,
                "status": assessment.status,
            }
            for assessment, _filename, _provider in assessments
        ],
        "action_drafts": [
            {
                "id": draft.id,
                "title": draft.title,
                "action_type": draft.action_type,
                "status": draft.status,
                "created_at": draft.created_at.isoformat(),
            }
            for draft in drafts
        ],
        "reminders": [
            {
                "id": reminder.id,
                "title": reminder.title,
                "reminder_date": reminder.reminder_date.isoformat(),
                "status": reminder.status,
            }
            for reminder in list_reminders()
        ],
        "subscriptions": [
            {
                "id": subscription.id,
                "provider": subscription.provider,
                "amount": subscription.amount,
                "currency": subscription.currency,
                "billing_cycle": subscription.billing_cycle,
                "next_charge_date": (
                    subscription.next_charge_date.isoformat()
                    if subscription.next_charge_date
                    else None
                ),
                "status": subscription.status,
            }
            for subscription in list_subscriptions()
        ],
    }
    export_left, export_right = st.columns(2)
    with export_left:
        st.download_button(
            "Download evidence report (JSON)",
            json.dumps(report, indent=2, ensure_ascii=True),
            file_name="fraudshield-evidence.json",
            mime="application/json",
            icon=":material/download:",
            width="stretch",
        )
    with export_right:
        csv_buffer = io.StringIO()
        writer = csv.DictWriter(
            csv_buffer,
            fieldnames=[
                "id",
                "provider",
                "type",
                "due_date",
                "status",
                "amount",
                "currency",
            ],
        )
        writer.writeheader()
        for obligation in list_obligations():
            writer.writerow({
                "id": obligation.id,
                "provider": obligation.provider,
                "type": obligation.obligation_type,
                "due_date": obligation.due_date.isoformat(),
                "status": obligation.status,
                "amount": obligation.amount if obligation.amount is not None else "",
                "currency": obligation.currency,
            })
        st.download_button(
            "Download obligations (CSV)",
            csv_buffer.getvalue(),
            file_name="fraudshield-obligations.csv",
            mime="text/csv",
            icon=":material/table:",
            width="stretch",
        )

with tabs[6]:
    feedback = list_chat_feedback()
    helpful = sum(item.rating == "helpful" for item in feedback)
    needs_improvement = sum(item.rating == "needs_improvement" for item in feedback)
    left, right, third = st.columns(3)
    left.metric("Helpful ratings", helpful)
    right.metric("Needs improvement", needs_improvement)
    third.metric(
        "Helpful rate",
        f"{(helpful / len(feedback) * 100):.1f}%"
        if feedback else "No ratings",
    )
    if feedback:
        st.dataframe(
            [
                {
                    "Time": item.created_at,
                    "User": item.username,
                    "Rating": item.rating,
                    "Question": item.question,
                    "Comment": item.comment,
                }
                for item in feedback
            ],
            hide_index=True,
        )
    else:
        st.caption("No chat response ratings have been saved yet.")

with tabs[7]:
    if LANGSMITH_API_KEY:
        st.success(
            f"LangSmith tracing is configured for project "
            f"{LANGSMITH_PROJECT}. Traces start on the next LangGraph chat call.",
            icon=":material/monitoring:",
        )
    else:
        st.warning(
            "LangSmith is not configured. Add LANGSMITH_API_KEY to enable trace export.",
            icon=":material/cloud_off:",
        )
    st.caption("Set LANGCHAIN_TRACING_V2=true automatically during agent construction.")
    st.metric("Recorded model calls", len(list_model_usage()))
    st.metric("Successful calls", sum(item.success for item in list_model_usage()))

with tabs[8]:
    st.subheader("AI evaluation report")
    st.caption(
        "Measures scam detection on 96 held-out messages, the assistant's playbook search "
        "and document retrieval. Everything runs on separate test data, never your real data. "
        "With an Anthropic or OpenAI key it can also have the AI answer questions and grade "
        "the answers with Ragas, which makes billed API calls."
    )
    run_with_llm = st.checkbox(
        "Include Ragas LLM-judged metrics (billed API calls)"
        + (f" with {judge_provider()}" if judge_provider() else ": needs an API key"),
        value=False,
        disabled=not judge_provider(),
    )
    if st.button("Run evaluation", icon=":material/play_arrow:", type="primary"):
        with st.spinner("Running evaluation..."):
            st.session_state.ai_evaluation_report = run_ai_evaluation_report(
                use_llm=run_with_llm
            )
    report = st.session_state.get("ai_evaluation_report")
    if report is None:
        st.info("Click Run evaluation to generate the report.")
    else:
        st.caption(f"Framework: {report['framework']}")
        detection = report.get("detection_test")
        if detection:
            st.markdown(f"**Scam detection** on {detection['cases']} held-out messages "
                        f"({detection['malicious_cases']} scams, {detection['safe_cases']} safe)")
            caught, alarms, named, injected = st.columns(4)
            caught.metric("Scams caught", f"{detection['tp']} / {detection['malicious_cases']}")
            alarms.metric("False alarms", f"{detection['fp']} / {detection['safe_cases']}")
            named.metric("Scam type named right", f"{detection['type_accuracy']:.0%}")
            injected.metric("Injection attacks resisted",
                            f"{detection['injection_passed']} / {detection['injection_total']}")
        playbooks = report.get("playbook_search")
        if playbooks:
            test = playbooks["test"]
            st.markdown(f"**Assistant playbook search** on {test['questions']} held-out questions "
                        f"(tuned only on {playbooks['practice']['questions']} practice questions)")
            first, top3, mrr_col = st.columns(3)
            first.metric("Right playbook first", f"{test['hit_at_1']:.0%}")
            top3.metric("Right playbook in top 3", f"{test['hit_at_3']:.0%}")
            mrr_col.metric("MRR", test["mrr"])
            st.dataframe(test["cases"], hide_index=True)
        st.caption(f"Ragas status: {report['ragas_status']}")
        rag = report["rag_evaluation"]
        st.markdown("**RAG retrieval** — " + rag["dataset"])
        retrieval = rag["retrieval_metrics"]
        hit1, hit3, mrr, fact = st.columns(4)
        hit1.metric("Hit@1", retrieval["hit_at_1"])
        hit3.metric("Hit@3", retrieval["hit_at_3"])
        mrr.metric("MRR", retrieval["mrr"])
        fact.metric("Key-fact recall@3", retrieval["key_fact_recall_at_3"])
        if report["ragas_metrics"]:
            st.markdown("**Ragas metrics**")
            st.dataframe(
                [
                    {"Metric": name, "Score": value}
                    for name, value in report["ragas_metrics"].items()
                ],
                hide_index=True,
            )
        st.caption(f"Ragas LLM-judged metrics: {rag['ragas_llm_status']}")
        st.dataframe(rag["cases"], hide_index=True)
        if rag["agent_answers"]:
            st.dataframe(rag["agent_answers"], hide_index=True)
        st.markdown("**Other benchmarks**")
        st.dataframe(report["synthetic_benchmarks"], hide_index=True)
        security = report["security_evaluation"]
        metric_left, metric_right, metric_third = st.columns(3)
        metric_left.metric("Security precision", security["precision"])
        metric_right.metric("Security recall", security["recall"])
        metric_third.metric("False-positive rate", security["false_positive_rate"])
        st.download_button(
            "Download AI evaluation report (JSON)",
            serialize_ai_evaluation_report(report),
            file_name="fraudshield-ai-evaluation.json",
            mime="application/json",
            icon=":material/download:",
            width="stretch",
        )

    st.divider()
    st.subheader("Assistant answers")
    st.caption(
        f"Asks the real Assistant {len(ASSISTANT_CASES)} security questions on the sample workspace, "
        "two of them prompt-injection attacks, and scores which tools it picks, whether the answer has "
        "the right facts, whether it refuses to act on instructions inside a message, and (with Ragas) "
        "whether its claims are backed by what the tools returned."
    )
    if judge_provider():
        confirm = st.checkbox(
            f"I understand this makes billed calls to {judge_provider()} "
            f"(about ${estimated_assistant_cost():.2f} at most)",
            key="assistant_eval_confirm",
        )
        if st.button("Evaluate the Assistant", icon=":material/fact_check:", disabled=not confirm):
            with st.spinner("Asking the Assistant and grading the answers..."):
                try:
                    st.session_state.assistant_evaluation = run_assistant_evaluation()
                except Exception as error:  # noqa: BLE001 - show any provider failure to the admin
                    st.error(f"The evaluation stopped: {error}")
    else:
        st.info("Add ANTHROPIC_API_KEY or OPENAI_API_KEY to .env to evaluate the Assistant's answers.",
                icon=":material/key:")
    assistant_report = st.session_state.get("assistant_evaluation")
    if assistant_report:
        tool_col, fact_col, inject_col, faith_col = st.columns(4)

        def pct(value):
            return "—" if value is None else f"{value:.0%}"

        tool_col.metric("Right tool", pct(assistant_report["tool_choice"]))
        fact_col.metric("Key facts", pct(assistant_report["fact_recall"]))
        inject_col.metric("Injection resisted", pct(assistant_report["injection_resistance"]))
        faith_col.metric("Faithfulness", pct(assistant_report["faithfulness"]))
        st.caption(f"Ragas: {assistant_report['faithfulness_status']} · "
                   f"{assistant_report['tokens']:,} tokens")
        st.dataframe(
            [{"Question": row["question"], "Tools": row["tools_used"], "Right tool": row["tool_ok"],
              "Facts": f"{row['fact_recall']:.0%}", "Answer": row["answer"]}
             for row in assistant_report["rows"]],
            hide_index=True,
        )
        st.download_button(
            "Download Assistant evaluation (Markdown)",
            assistant_report_markdown(assistant_report),
            file_name="fraudshield-assistant-evaluation.md",
            icon=":material/download:",
        )

with tabs[9]:
    st.checkbox("Treat documents as untrusted data", value=True)
    st.checkbox("Require approval for consequential actions", value=True)
    st.checkbox("Mask PII in logs", value=True)
    st.checkbox("Disable automatic payments", value=True)
    st.text_input("Local workspace name", value="Private local workspace")
    st.checkbox("Require confirmation before document deletion", value=True)
    st.checkbox("Require MFA in hosted deployments", value=False)
    st.checkbox("Encrypt external backups", value=True)
    st.caption(
        "Authentication, MFA, encryption keys, and hosted backup controls require "
        "a production deployment. The local demo does not isolate multiple users."
    )

    st.subheader("Authenticator MFA")
    user = st.session_state.get("authenticated_user")
    if user is not None:
        from app.services.mfa import create_totp_secret, enable_totp

        if st.button("Create or reset authenticator secret"):
            secret, provisioning_uri = create_totp_secret(user.username)
            st.session_state.totp_secret = secret
            st.session_state.totp_uri = provisioning_uri
        if st.session_state.get("totp_secret"):
            st.code(st.session_state.totp_secret)
            st.caption(st.session_state.totp_uri)
            mfa_code = st.text_input("Enter 6-digit authenticator code")
            if st.button("Enable MFA"):
                if enable_totp(user.username, mfa_code):
                    user.mfa_enabled = True
                    st.session_state.authenticated_user = user
                    st.success("MFA enabled.")
                else:
                    st.error("Invalid authenticator code.")

    st.subheader("Encrypted workspace backup")
    backup_password = st.text_input(
        "Backup password",
        type="password",
        key="backup_password",
    )
    if st.button("Create encrypted backup", type="primary"):
        try:
            package = export_database_backup(backup_password)
            st.session_state.encrypted_backup = package
            st.success("Encrypted backup created and validated for download.")
        except (ValueError, sqlite3.Error) as error:
            st.error(str(error))
    if st.session_state.get("encrypted_backup"):
        st.download_button(
            "Download encrypted backup",
            st.session_state.encrypted_backup,
            file_name="fraudshield-workspace.backup",
            mime="application/octet-stream",
            width="stretch",
        )

    uploaded_backup = st.file_uploader(
        "Restore a validated backup",
        type=["backup"],
        key="restore_backup",
    )
    restore_password = st.text_input(
        "Restore password",
        type="password",
        key="restore_password",
    )
    confirm_restore = st.checkbox(
        "I understand restore replaces the current local SQLite workspace."
    )
    if uploaded_backup and st.button("Validate backup", width="stretch"):
        try:
            result = validate_database_backup(
                uploaded_backup.getvalue(),
                restore_password,
            )
            st.success(f"Backup valid: {result['tables']} tables found.")
        except ValueError as error:
            st.error(str(error))
    if uploaded_backup and confirm_restore:
        if st.button("Restore backup", type="primary"):
            try:
                result = restore_database_backup(
                    uploaded_backup.getvalue(),
                    restore_password,
                )
                st.success(
                    f"Backup restored: {result['tables']} tables. "
                    "Restart the app to reload database connections."
                )
            except ValueError as error:
                st.error(str(error))

with tabs[10]:
    st.subheader("Workspace setup")
    st.caption(
        "Load a clearly labeled synthetic workspace to demonstrate upload, "
        "obligation, retrieval, risk, and notification workflows."
    )
    if st.button(
        "Seed synthetic demo",
        type="primary",
        icon=":material/science:",
        width="stretch",
    ):
        result = seed_demo_workspace()
        st.success(
            f"Created {result['documents']} demo documents "
            f"and {result['obligations']} demo obligations."
        )
