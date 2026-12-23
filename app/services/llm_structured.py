"""One structured AI call, shared by features that need a typed answer (screenshot reading, second opinion).

Claude is used when an Anthropic key is set, OpenAI otherwise. Every call checks the organisation's
usage limits first and is recorded on the AI usage page. Content blocks are given in a neutral form:
("text", str) or ("image_png", bytes).
"""

from __future__ import annotations

import base64
import time
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from app.config import ANTHROPIC_API_KEY, ANTHROPIC_CHAT_MODEL, OPENAI_API_KEY, VISION_MODEL

T = TypeVar("T", bound=BaseModel)


class NoAiProvider(RuntimeError):
    """No AI key is configured."""


class AiDeclined(ValueError):
    """The model declined or returned nothing usable."""


def provider_available() -> str:
    """'Anthropic', 'OpenAI' or '' (no key)."""
    return "Anthropic" if ANTHROPIC_API_KEY else ("OpenAI" if OPENAI_API_KEY else "")


def _claude(blocks, schema: type[T], operation: str, username: str, effort: str, max_tokens: int) -> T:
    import anthropic

    from app.services.documents import record_model_usage

    content = [
        {"type": "text", "text": value} if kind == "text" else
        {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                     "data": base64.standard_b64encode(value).decode("ascii")}}
        for kind, value in blocks
    ]
    started = time.perf_counter()
    try:
        response = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY).beta.messages.parse(
            model=ANTHROPIC_CHAT_MODEL,
            max_tokens=max_tokens,
            output_config={"effort": effort},
            # If the model declines (scam text can trip safety classifiers), retry on its default fallback.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            messages=[{"role": "user", "content": content}],
            output_format=schema,
        )
    except anthropic.APIError:
        record_model_usage(ANTHROPIC_CHAT_MODEL, operation, latency_ms=int((time.perf_counter() - started) * 1000),
                           success=False, provider="Anthropic", username=username)
        raise
    record_model_usage(
        response.model or ANTHROPIC_CHAT_MODEL, operation,
        input_tokens=response.usage.input_tokens, output_tokens=response.usage.output_tokens,
        latency_ms=int((time.perf_counter() - started) * 1000), provider="Anthropic", username=username,
    )
    if response.stop_reason == "refusal" or response.parsed_output is None:
        raise AiDeclined("The AI model declined to answer.")
    return response.parsed_output


def _openai(blocks, schema: type[T], operation: str, username: str) -> T:
    from openai import OpenAI

    from app.services.documents import record_model_usage

    content = [
        {"type": "input_text", "text": value} if kind == "text" else
        {"type": "input_image", "image_url": "data:image/png;base64," + base64.b64encode(value).decode("ascii")}
        for kind, value in blocks
    ]
    started = time.perf_counter()
    from app.config import openai_client_options, openai_model

    response = OpenAI(**openai_client_options()).responses.parse(
        model=openai_model(VISION_MODEL), input=[{"role": "user", "content": content}], text_format=schema,
    )
    usage = getattr(response, "usage", None)
    record_model_usage(
        VISION_MODEL, operation,
        input_tokens=getattr(usage, "input_tokens", 0) or 0, output_tokens=getattr(usage, "output_tokens", 0) or 0,
        latency_ms=int((time.perf_counter() - started) * 1000), provider="OpenAI", username=username,
    )
    if response.output_parsed is None:
        raise AiDeclined("The AI model returned nothing usable.")
    return response.output_parsed


def structured_call(blocks: list[tuple[str, object]], schema: type[T], *, operation: str, username: str = "",
                    effort: str = "low", max_tokens: int = 4096) -> T:
    from app.services.usage_limits import check_usage_limits

    provider = provider_available()
    if not provider:
        raise NoAiProvider("No AI key is set.")
    check_usage_limits()
    try:
        if provider == "Anthropic":
            return _claude(blocks, schema, operation, username, effort, max_tokens)
        return _openai(blocks, schema, operation, username)
    except ValidationError as error:
        # The schema itself is sent through the provider's structured-output parameter;
        # this catches answers that break the model's own rules (strict types, cross-field checks).
        raise AiDeclined("The AI answer did not pass validation.") from error
