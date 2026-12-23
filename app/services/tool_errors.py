"""Structured errors for the assistant's tools.

Every tool failure reaches the model as the same small JSON shape:

    {"error": {"kind": "not_found", "message": "...", "retryable": false}}

``kind`` is one of a fixed set, so the model can tell a temporary outage (retry)
from a bad argument (fix the call) or a missing record (tell the user). The message
is always written by us: exception text, stack traces and upstream responses go to
the server log only, never to the model.
"""

from __future__ import annotations

import json
import logging

from pydantic import ValidationError

logger = logging.getLogger(__name__)

# kind -> retryable by default
KINDS = {
    "invalid_input": False,   # the arguments were wrong: fix them and call again
    "not_found": False,       # the record doesn't exist: tell the user
    "not_allowed": False,     # not permitted for this user or setting
    "temporary": True,        # timeout, network or rate limit: the same call may work later
    "internal": False,        # a bug or unexpected failure: don't retry, say the check failed
}

SAFE_MESSAGES = {
    "temporary": "The service behind this tool is not reachable right now. Try once more, then answer without it.",
    "internal": "This tool failed unexpectedly. Don't retry; tell the user this check could not be completed.",
    "not_allowed": "This action is not allowed here.",
}


class ToolFailure(Exception):
    """Raised inside a tool to report a known failure with a safe message."""

    def __init__(self, kind: str, message: str, *, retryable: bool | None = None):
        if kind not in KINDS:
            raise ValueError(f"Unknown tool error kind: {kind}")
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.retryable = KINDS[kind] if retryable is None else retryable


def tool_error(kind: str, message: str, *, retryable: bool | None = None) -> str:
    """The JSON a tool returns (or the handler sends) for a failure."""
    failure = ToolFailure(kind, message, retryable=retryable)
    return json.dumps({"error": {"kind": failure.kind, "message": failure.message, "retryable": failure.retryable}})


def _validation_message(error: ValidationError) -> str:
    """Field names and rule broken, without echoing the values the model sent."""
    parts = []
    for item in error.errors(include_url=False, include_input=False):
        field = ".".join(str(part) for part in item.get("loc", ())) or "arguments"
        parts.append(f"{field}: {item.get('msg', 'invalid')}")
    return "Invalid arguments. " + "; ".join(parts[:5])


def classify(error: Exception) -> tuple[str, str, bool]:
    """(kind, safe message, retryable) for any exception raised while running a tool."""
    if isinstance(error, ToolFailure):
        return error.kind, error.message, error.retryable
    source = getattr(error, "source", None)  # langgraph's ToolInvocationError wraps the ValidationError
    if isinstance(source, ValidationError):
        return "invalid_input", _validation_message(source), False
    if isinstance(error, ValidationError):
        return "invalid_input", _validation_message(error), False
    if isinstance(error, (TimeoutError, ConnectionError)) or type(error).__name__ in {
        "ReadTimeout", "ConnectTimeout", "ConnectError", "Timeout", "APITimeoutError",
        "APIConnectionError", "RateLimitError",
    }:
        return "temporary", SAFE_MESSAGES["temporary"], True
    if isinstance(error, (LookupError, FileNotFoundError)):
        return "not_found", "The requested record was not found.", False
    if isinstance(error, PermissionError):
        return "not_allowed", SAFE_MESSAGES["not_allowed"], False
    if isinstance(error, ValueError):
        return "invalid_input", "The tool could not use these arguments. Check them and call again.", False
    return "internal", SAFE_MESSAGES["internal"], False


def handle_tool_error(error: Exception) -> str:
    """ToolNode's error handler: log the full diagnostic, give the model only the safe JSON."""
    kind, message, retryable = classify(error)
    if kind in {"internal", "temporary"}:
        logger.exception("Tool failed (%s)", kind, exc_info=error)
    else:
        logger.info("Tool call rejected (%s): %s", kind, message)
    return tool_error(kind, message, retryable=retryable)
