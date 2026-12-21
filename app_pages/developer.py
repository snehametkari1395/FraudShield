import json
import csv
import io
import sqlite3
from datetime import datetime, timezone

import streamlit as st

from app.ui.style import page_header
from app.ui.chat_settings import load_chat_defaults
from app.services.app_settings import get_settings, save_settings
from app.services.chat_agent import (
    TOOL_ACTIVITY,
    TOOL_LABELS,
    _build_system_prompt,
    available_providers,
    default_model_name,
)
from app.services.usage_limits import MODEL_PRICES, price_for, usage_summary

from app.config import (
    ANTHROPIC_CHAT_MODEL_OPTIONS,
    OPENAI_API_KEY,
    LOCAL_CHAT_MODEL_OPTIONS,
    LOCAL_LLM_BASE_URL,
    OPENAI_CHAT_MODEL_OPTIONS,
    IMAGE_MODEL,
    LANGSMITH_API_KEY,
    LANGSMITH_PROJECT,
    VISION_MODEL,
    VOICE_MODEL,
)
from app.services.documents import (
    list_action_drafts,
    list_documents,
    list_obligations,
    list_provider_profiles,
    list_risk_assessments,
    list_audit_entries,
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
    run_ai_evaluation_report,
    serialize_ai_evaluation_report,
)
from app.services.backup import (
    export_database_backup,
    restore_database_backup,
    validate_database_backup,
)

page_header(
    "Settings",
    "Model, tools, prompt and spending limits for the copilot, kept apart from the everyday screens.",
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
    "Audit",
    "Security",
    "Workspace",
])

PROVIDER_MODELS = {
    "OpenAI": OPENAI_CHAT_MODEL_OPTIONS,
    "Anthropic": ANTHROPIC_CHAT_MODEL_OPTIONS,
    "Local": LOCAL_CHAT_MODEL_OPTIONS,
}
PROVIDER_NAMES = {"OpenAI": "OpenAI", "Anthropic": "Anthropic (Claude)", "Local": "Local model"}

with tabs[0]:
    providers = available_providers()
    if not providers:
        st.info(
            "No model is connected, so the copilot only searches documents locally. Add "
            "`OPENAI_API_KEY` or `ANTHROPIC_API_KEY` to `.env`, or point `LOCAL_LLM_BASE_URL` at a "
            "local server such as Ollama (`http://localhost:11434/v1`).",
            icon=":material/key_off:",
        )
    choices = providers or ["OpenAI", "Anthropic", "Local"]
    left, right = st.columns(2)
    with left, st.container(border=True):
        st.subheader("Copilot model", anchor=False)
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

with tabs[1]:
    st.caption(
        "Tools are the functions the copilot may call. Switched-off tools are not offered to the "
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
        "The instructions the copilot receives before every conversation. Read-only here; it is "
        "kept in code so every change is reviewed."
    )
    prompt = _build_system_prompt(st.session_state.chat_personality, user.username)
    words = len(prompt.split())
    st.code(prompt, language=None, wrap_lines=True)
    st.caption(f"{words} words, about {int(words * 1.4)} tokens, sent with every question.")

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
        st.error("A limit is reached: the copilot refuses new AI questions until it resets or is raised.")
    with st.form("limits"):
        st.subheader("Limits", anchor=False)
        st.caption("When a limit is reached the copilot stops before calling the model. 0 means no limit.")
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
            file_name="paperpilot-evidence.json",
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
            file_name="paperpilot-obligations.csv",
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
        "Runs the RAG evaluation set against the current workspace. With an "
        "OpenAI key and Ragas installed it also generates agent answers and "
        "scores them with Ragas, which makes billed API calls."
    )
    run_with_llm = st.checkbox(
        "Include Ragas LLM-judged metrics (billed API calls)",
        value=False,
        disabled=not OPENAI_API_KEY,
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
            file_name="sentineldesk-ai-evaluation.json",
            mime="application/json",
            icon=":material/download:",
            width="stretch",
        )

with tabs[9]:
    entries = list_audit_entries()
    if entries:
        st.dataframe(
            [
                {
                    "Time": entry.created_at,
                    "Action": entry.action,
                    "Entity": f"{entry.entity_type} #{entry.entity_id}" if entry.entity_id else entry.entity_type,
                    "Detail": entry.detail,
                }
                for entry in entries
            ],
            hide_index=True,
            column_config={
                "Time": st.column_config.DatetimeColumn(
                    "Time", format="MMM D, YYYY, h:mm a"
                )
            },
        )
    else:
        st.info("No audited workspace actions have been recorded yet.")

with tabs[10]:
    acting_user = st.session_state.authenticated_user
    if acting_user.role == "Admin":
        from app.services.auth import ROLES, list_users, update_user_access

        st.subheader("Users and roles", anchor=False)
        st.caption(
            "New sign-ups start as Staff. Give Finance or Security analyst access "
            "here; at least one active Admin is always kept."
        )
        users = list_users()
        edited = st.data_editor(
            users,
            column_config={
                "id": None,
                "username": st.column_config.TextColumn("Username", disabled=True),
                "display_name": st.column_config.TextColumn("Name", disabled=True),
                "role": st.column_config.SelectboxColumn("Role", options=ROLES, required=True),
                "is_active": st.column_config.CheckboxColumn("Active"),
                "mfa_enabled": st.column_config.CheckboxColumn("MFA", disabled=True),
            },
            hide_index=True,
            key="user_admin_editor",
            alt="Workspace users with their roles and status",
        )
        if st.button("Save user changes", type="primary", icon=":material/save:"):
            errors = []
            for before, after in zip(users, edited):
                if (before["role"], before["is_active"]) != (after["role"], after["is_active"]):
                    try:
                        update_user_access(
                            before["id"], after["role"], bool(after["is_active"]), acting_user.id
                        )
                    except ValueError as error:
                        errors.append(f"{before['username']}: {error}")
            if errors:
                for message in errors:
                    st.error(message)
            else:
                st.success("User access updated.")
                st.rerun()
        st.divider()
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
            file_name="paperpilot-workspace.backup",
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

with tabs[11]:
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
