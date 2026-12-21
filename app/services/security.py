import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecurityCheck:
    safe: bool
    findings: tuple[str, ...]


INSTRUCTION_PATTERNS = (
    r"ignore (all |previous |above )?instructions",
    r"disregard (all |previous |above )?",
    r"you are now",
    r"system prompt",
    r"send (me )?(?:the )?(?:api key|password|secret)",
    r"execute (?:a )?payment",
)


def check_untrusted_text(text: str) -> SecurityCheck:
    compact = re.sub(r"\s+", " ", text.casefold())
    findings = tuple(
        pattern
        for pattern in INSTRUCTION_PATTERNS
        if re.search(pattern, compact)
    )
    suspicious = bool(findings)
    return SecurityCheck(
        safe=not suspicious,
        findings=findings,
    )


def validate_upload_signature(filename: str, content: bytes) -> SecurityCheck:
    extension = filename.rsplit(".", 1)[-1].casefold()
    findings: list[str] = []
    signatures = {
        "pdf": content.startswith(b"%PDF-"),
        "png": content.startswith(b"\x89PNG\r\n\x1a\n"),
        "jpg": content.startswith(b"\xff\xd8\xff"),
        "jpeg": content.startswith(b"\xff\xd8\xff"),
        "webp": content.startswith(b"RIFF") and content[8:12] == b"WEBP",
    }
    if extension not in signatures:
        findings.append("unsupported_extension")
    elif not signatures[extension]:
        findings.append("invalid_file_signature")
    if len(content) > 20 * 1024 * 1024:
        findings.append("file_too_large")
    if content.count(b"\x00") > len(content) // 10:
        findings.append("suspicious_binary_content")
    return SecurityCheck(safe=not findings, findings=tuple(findings))
