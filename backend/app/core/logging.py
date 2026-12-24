"""Structured logging with API key masking.

Per SECURE_CODING.md section 3: API keys must never appear in plaintext in logs.
Per SECURE_CODING.md section 5: Internal details must not leak to users.
"""

import logging
import re


# Patterns that look like API keys or secrets
_SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|token|password|secret|credential)[=:]\s*['\"]?(\S{8,})['\"]?"),
    re.compile(r"(?i)(Authorization:\s*Bearer\s+)(\S{8,})"),
]


def mask_secrets(message: str) -> str:
    """Mask API keys and secrets in log messages."""
    result = message
    for pattern in _SECRET_PATTERNS:
        result = pattern.sub(
            lambda m: f"{m.group(1)}***{m.group(2)[-4:]}" if len(m.groups()) >= 2 else m.group(0),
            result,
        )
    return result


class SecretMaskingFilter(logging.Filter):
    """Logging filter that masks secrets in log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = mask_secrets(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: mask_secrets(str(v)) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    mask_secrets(str(a)) if isinstance(a, str) else a
                    for a in record.args
                )
        return True


def setup_logging(level: str = "INFO") -> None:
    """Configure structured logging with secret masking."""
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    handler.addFilter(SecretMaskingFilter())

    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.handlers.clear()
    root.addHandler(handler)

    # Suppress noisy libraries
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
