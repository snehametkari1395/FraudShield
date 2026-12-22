from datetime import date, datetime
import hmac
import os
import time
from collections import defaultdict

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from app.config import CHAT_MODEL, IMAGE_MODEL, OPENAI_API_KEY, VISION_MODEL, VOICE_MODEL
from app.db import initialize_database
from app.services.chat_agent import ask_agent
from app.services.documents import (
    create_action_draft,
    create_reminder,
    list_external_accounts,
    list_action_drafts,
    list_reminders,
    list_subscriptions,
    list_notifications,
    get_budget_forecast,
    get_evaluation_summary,
    set_external_account_demo,
    save_subscription,
)
from app.services.evaluation import run_synthetic_evaluation
from app.services.fraudshield import (
    analyze_security_report,
    create_incident,
    list_incidents,
    list_security_campaigns,
    list_security_reports,
    list_suppliers,
    list_threat_indicators,
    seed_fraudshield_demo,
    build_siem_events,
    get_observability_summary,
    get_security_evaluation,
)
from app.services.fraudshield_reporting import (
    build_fraudshield_json_report,
)
from app.services.production_adapters import (
    adapter_statuses,
    post_siem_event,
    submit_mailbox_report,
    submit_sandbox_attachment,
    lookup_abuseipdb_ip,
    lookup_virustotal_hash,
    send_browser_push,
)
from app.services.fraudshield_evaluation import run_fraudshield_evaluation
from app.services.fraudshield_simulations import record_simulation_click, training_page_html

app = FastAPI(title="FraudShield API", version="0.1.0")

from app.api.addins import router as addin_router  # noqa: E402  (Outlook/Gmail report buttons)

app.include_router(addin_router)

RATE_LIMITS: dict[str, list[float]] = defaultdict(list)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8501",
        "http://127.0.0.1:8501",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-FraudShield-API-Key", "X-Sentinel-API-Key"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    now = time.monotonic()
    client = request.client.host if request.client else "unknown"
    timestamps = [
        timestamp
        for timestamp in RATE_LIMITS[client]
        if now - timestamp < 60
    ]
    timestamps.append(now)
    RATE_LIMITS[client] = timestamps
    # Exceptions raised in middleware never reach FastAPI's handlers, so answer directly.
    if len(timestamps) > 120:
        return JSONResponse(status_code=429, content={"detail": "Too many requests."})
    from app.config import _env

    configured_key = _env("FRAUDSHIELD_API_KEY")
    if (
        configured_key
        and request.method in {"POST", "PUT", "PATCH", "DELETE"}
        and request.url.path not in {"/docs", "/openapi.json"}
        # X-Sentinel-API-Key is the header's name before the FraudShield rename.
        and not hmac.compare_digest(
            (request.headers.get("X-FraudShield-API-Key") or request.headers.get("X-Sentinel-API-Key") or "").encode(),
            configured_key.encode(),
        )
    ):
        return JSONResponse(status_code=401, content={"detail": "Invalid or missing API key."})
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    # The Outlook add-in's task pane is shown in a frame by Outlook; its CSP lists the allowed sites.
    if not request.url.path.startswith("/addin/outlook/"):
        response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if "Content-Security-Policy" not in response.headers:
        response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response


@app.get("/simulation/{token}", response_class=HTMLResponse, include_in_schema=False)
def phishing_test_landing(token: str):
    """Training page for phishing-test links. Records the first click."""
    result = record_simulation_click(token[:64])
    page = training_page_html(result["template_key"] if result else None)
    return HTMLResponse(
        page,
        status_code=200 if result else 404,
        headers={
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
        },
    )


@app.get("/health")
def health():
    return {"status": "ok", "live_models_configured": bool(OPENAI_API_KEY)}


@app.get("/models")
def models():
    return {
        "chat": CHAT_MODEL,
        "vision": VISION_MODEL,
        "voice": VOICE_MODEL,
        "image": IMAGE_MODEL,
    }


@app.post("/chat")
def chat(message: dict):
    text = str(message.get("message", "")).strip()
    if not text:
        return {"answer": "Please enter a question.", "citations": []}
    if not OPENAI_API_KEY:
        return {
            "answer": "Demo mode: configure OPENAI_API_KEY to enable the LangGraph agent.",
            "citations": [],
        }
    initialize_database()
    answer, citations = ask_agent(text, thread_id="api-default")
    return {"answer": answer, "citations": citations}


@app.post("/action-drafts")
def add_action_draft(draft: dict):
    try:
        record = create_action_draft(
            title=str(draft.get("title", "")),
            action_type=str(draft.get("action_type", "Review")),
            recipient=str(draft.get("recipient", "")),
            subject=str(draft.get("subject", "")),
            content=str(draft.get("content", "")),
        )
    except ValueError as error:
        return {"error": str(error)}
    return {"draft_id": record.id, "status": record.status}


@app.get("/action-drafts")
def action_drafts():
    return [
        {
            "id": draft.id,
            "title": draft.title,
            "action_type": draft.action_type,
            "status": draft.status,
        }
        for draft in list_action_drafts()
    ]


@app.get("/reminders")
def reminders():
    return [
        {
            "id": reminder.id,
            "title": reminder.title,
            "reminder_date": reminder.reminder_date.isoformat(),
            "status": reminder.status,
        }
        for reminder in list_reminders()
    ]


@app.post("/reminders")
def add_reminder(reminder: dict):
    title = str(reminder.get("title", "")).strip()
    raw_date = str(reminder.get("reminder_date", "")).strip()
    if not title or not raw_date:
        return {"error": "title and reminder_date are required"}
    try:
        reminder_at = datetime.fromisoformat(raw_date)
        record = create_reminder(
            title,
            reminder_at,
            document_id=reminder.get("document_id"),
            obligation_id=reminder.get("obligation_id"),
        )
    except (TypeError, ValueError) as error:
        return {"error": str(error)}
    return {
        "id": record.id,
        "title": record.title,
        "reminder_date": record.reminder_date.isoformat(),
        "status": record.status,
    }


@app.get("/integrations")
def integrations():
    return [
        {
            "id": account.id,
            "provider": account.provider,
            "account_type": account.account_type,
            "display_name": account.display_name,
            "status": account.status,
            "is_demo": account.is_demo,
        }
        for account in list_external_accounts()
    ]


@app.post("/integrations/demo")
def connect_demo_integration(integration: dict):
    provider = str(integration.get("provider", "")).strip()
    account_type = str(integration.get("account_type", "Demo")).strip()
    if not provider:
        return {"error": "provider is required"}
    account = set_external_account_demo(
        provider,
        account_type,
        str(integration.get("display_name", provider)),
    )
    return {
        "id": account.id,
        "provider": account.provider,
        "status": account.status,
        "is_demo": account.is_demo,
    }


@app.get("/subscriptions")
def subscriptions():
    return [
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
    ]


@app.post("/subscriptions")
def add_subscription(subscription: dict):
    try:
        raw_date = subscription.get("next_charge_date")
        next_charge = date.fromisoformat(raw_date) if raw_date else None
        raw_amount = subscription.get("amount")
        amount = float(raw_amount) if raw_amount is not None else None
        record = save_subscription(
            str(subscription.get("provider", "")),
            amount,
            str(subscription.get("currency", "EUR")),
            str(subscription.get("billing_cycle", "Monthly")),
            next_charge,
        )
    except (TypeError, ValueError) as error:
        return {"error": str(error)}
    return {
        "id": record.id,
        "provider": record.provider,
        "status": record.status,
    }


@app.get("/notifications")
def notifications():
    return [
        {
            "id": item.id,
            "category": item.category,
            "title": item.title,
            "detail": item.detail,
            "severity": item.severity,
            "status": item.status,
        }
        for item in list_notifications()
    ]


@app.get("/forecast")
def forecast():
    return get_budget_forecast(6)


@app.get("/evaluation")
def evaluation():
    return get_evaluation_summary()


@app.get("/benchmarks")
def benchmarks():
    return [
        {
            "name": item.name,
            "metric": item.metric,
            "value": item.value,
            "note": item.note,
        }
        for item in run_synthetic_evaluation()
    ]


@app.get("/fraudshield/reports")
def fraudshield_reports():
    return [
        {
            "id": item.id,
            "department": item.department,
            "report_type": item.report_type,
            "subject": item.subject,
            "sender": item.sender,
            "score": item.score,
            "risk_level": item.risk_level,
            "verdict": item.verdict,
            "campaign_id": item.campaign_id,
        }
        for item in list_security_reports()
    ]


@app.post("/fraudshield/reports")
def create_security_report(report: dict):
    try:
        record = analyze_security_report(
            reporter_name=str(report.get("reporter_name", "")),
            department=str(report.get("department", "General")),
            report_type=str(report.get("report_type", "Pasted message")),
            subject=str(report.get("subject", "")),
            sender=str(report.get("sender", "")),
            reply_to=str(report.get("reply_to", "")),
            body=str(report.get("body", "")),
            raw_headers=str(report.get("raw_headers", "")),
        )
    except ValueError as error:
        return {"error": str(error)}
    return {
        "id": record.id,
        "score": record.score,
        "risk_level": record.risk_level,
        "verdict": record.verdict,
        "campaign_id": record.campaign_id,
    }


MAX_FIELD = {"subject": 500, "sender": 320, "reply_to": 320, "body": 100_000, "raw_headers": 50_000}


@app.post("/fraudshield/investigations/stream")
def stream_security_investigation(report: dict):
    """Run the investigation and send each step to the browser as it happens (Server-Sent Events).

    Events: "start" (a check began), "step" (its finding: plain sentence, status, tool,
    raw result, time taken), "done" (verdict, report id, the step that mattered most),
    or "error". Every event has "position" and "total" for a progress bar.
    """
    import json

    from app.services.fraudshield_agents import stream_investigation

    state = {key: str(report.get(key, ""))[:limit] for key, limit in MAX_FIELD.items()}
    state.update(
        reporter_name=str(report.get("reporter_name", ""))[:120],
        department=str(report.get("department", "General"))[:100],
        report_type=str(report.get("report_type", "Email"))[:40],
        eml_attachment_data=[],
    )
    if not (state["body"].strip() or state["subject"].strip()):
        raise HTTPException(status_code=422, detail="Send a subject or body to check.")

    def events():
        try:
            for event in stream_investigation(state):
                yield f"event: {event['type']}\ndata: {json.dumps(event, default=str)}\n\n"
        except Exception as error:  # noqa: BLE001 - tell the browser instead of cutting the stream
            payload = json.dumps({"type": "error", "message": f"The investigation stopped ({error.__class__.__name__})."})
            yield f"event: error\ndata: {payload}\n\n"

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/fraudshield/campaigns")
def fraudshield_campaigns():
    return [
        {
            "id": item.id,
            "title": item.title,
            "severity": item.severity,
            "report_count": item.report_count,
            "department_count": item.department_count,
            "status": item.status,
        }
        for item in list_security_campaigns()
    ]


@app.get("/fraudshield/suppliers")
def fraudshield_suppliers():
    return [
        {
            "id": item.id,
            "name": item.name,
            "known_domains": item.known_domains,
            "known_ibans": item.known_ibans,
            "document_count": item.document_count,
        }
        for item in list_suppliers()
    ]


@app.get("/fraudshield/threats")
def fraudshield_threats():
    return [
        {
            "id": item.id,
            "type": item.indicator_type,
            "value": item.value,
            "source": item.source,
            "confidence": item.confidence,
            "status": item.status,
        }
        for item in list_threat_indicators()
    ]


@app.get("/fraudshield/incidents")
def fraudshield_incidents():
    return [
        {
            "id": item.id,
            "title": item.title,
            "severity": item.severity,
            "status": item.status,
            "report_ids": item.report_ids,
        }
        for item in list_incidents()
    ]


@app.post("/fraudshield/incidents")
def add_fraudshield_incident(incident: dict):
    try:
        record = create_incident(
            str(incident.get("title", "")),
            str(incident.get("summary", "")),
            str(incident.get("severity", "medium")),
            [int(item) for item in incident.get("report_ids", [])],
        )
    except (TypeError, ValueError) as error:
        return {"error": str(error)}
    return {"id": record.id, "status": record.status}


@app.post("/fraudshield/demo")
def fraudshield_demo():
    return seed_fraudshield_demo()


@app.get("/fraudshield/management-report")
def fraudshield_management_report():
    return build_fraudshield_json_report().decode("utf-8")


@app.get("/fraudshield/evaluation")
def fraudshield_evaluation():
    return get_security_evaluation()


@app.get("/fraudshield/observability")
def fraudshield_observability():
    return get_observability_summary()


@app.get("/fraudshield/siem")
def fraudshield_siem():
    return build_siem_events()


@app.get("/fraudshield/adapters")
def fraudshield_adapters():
    return [
        {
            "name": item.name,
            "enabled": item.enabled,
            "mode": item.mode,
            "detail": item.detail,
        }
        for item in adapter_statuses()
    ]


@app.post("/fraudshield/siem/test")
def fraudshield_siem_test(event: dict):
    return post_siem_event(event)


@app.post("/fraudshield/adapters/mailbox")
def fraudshield_mailbox_adapter(request: dict):
    return submit_mailbox_report(str(request.get("source", "")))


@app.post("/fraudshield/adapters/sandbox")
def fraudshield_sandbox_adapter(request: dict):
    return submit_sandbox_attachment(
        str(request.get("filename", "")),
        str(request.get("sha256", "")),
    )


@app.post("/fraudshield/adapters/virustotal")
def fraudshield_virustotal_adapter(request: dict):
    return lookup_virustotal_hash(str(request.get("sha256", "")))


@app.post("/fraudshield/adapters/abuseipdb")
def fraudshield_abuseipdb_adapter(request: dict):
    return lookup_abuseipdb_ip(str(request.get("ip", "")))


@app.post("/fraudshield/adapters/push")
def fraudshield_push_adapter(request: dict):
    subscription = request.get("subscription")
    if not isinstance(subscription, dict):
        return {"sent": False, "reason": "subscription is required"}
    return send_browser_push(
        subscription,
        str(request.get("title", "FraudShield alert")),
        str(request.get("body", "")),
    )


@app.get("/fraudshield/evaluation/labelled")
def fraudshield_labelled_evaluation(threshold: int = 30):
    threshold = max(0, min(100, threshold))
    return run_fraudshield_evaluation(threshold)
