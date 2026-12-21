"""Token and cost limits for the AI copilot, checked before every model call."""

from datetime import datetime, timezone

from sqlalchemy import select

from app.db import SessionLocal
from app.models import ModelUsageRecord
from app.services.app_settings import get_setting

# US dollars per million tokens (input, output). Local models cost nothing.
MODEL_PRICES: dict[str, tuple[float, float]] = {
    "claude-fable-5-2": (8.0, 40.0),
    "claude-opus-5-5": (4.0, 20.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-haiku-5-5": (0.10, 0.50),
}


class UsageLimitError(RuntimeError):
    """The copilot hit the organisation's token or cost limit."""


def price_for(model: str, local_models: set[str] | None = None) -> tuple[float, float]:
    if local_models and model in local_models:
        return (0.0, 0.0)
    if model in MODEL_PRICES:
        return MODEL_PRICES[model]
    default = get_setting("default_price_per_million") or [5.0, 25.0]
    return (float(default[0]), float(default[1]))


def _usage_since(since: datetime) -> list[ModelUsageRecord]:
    with SessionLocal() as session:
        return list(session.scalars(select(ModelUsageRecord).where(ModelUsageRecord.created_at >= since)))


def usage_summary(now: datetime | None = None, local_models: set[str] | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    month_start = day_start.replace(day=1)
    month = _usage_since(month_start)
    today = [row for row in month if _utc(row.created_at) >= day_start]
    cost = 0.0
    for row in month:
        price_in, price_out = price_for(row.model, local_models)
        cost += (row.input_tokens * price_in + row.output_tokens * price_out) / 1_000_000
    token_limit = int(get_setting("daily_token_limit") or 0)
    cost_limit = float(get_setting("monthly_cost_limit_usd") or 0)
    tokens_today = sum(row.input_tokens + row.output_tokens for row in today)
    return {
        "tokens_today": tokens_today,
        "daily_token_limit": token_limit,
        "cost_this_month": round(cost, 4),
        "monthly_cost_limit_usd": cost_limit,
        "calls_this_month": len(month),
        "token_limit_reached": bool(token_limit) and tokens_today >= token_limit,
        "cost_limit_reached": bool(cost_limit) and cost >= cost_limit,
    }


def check_usage_limits(local_models: set[str] | None = None) -> None:
    summary = usage_summary(local_models=local_models)
    if summary["token_limit_reached"]:
        raise UsageLimitError(
            f"The copilot reached today's limit of {summary['daily_token_limit']:,} tokens. "
            "An admin can raise it under Settings."
        )
    if summary["cost_limit_reached"]:
        raise UsageLimitError(
            f"The copilot reached this month's cost limit of ${summary['monthly_cost_limit_usd']:.2f}. "
            "An admin can raise it under Settings."
        )


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
