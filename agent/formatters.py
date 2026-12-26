"""Module exposing functionalities to format technical details of the findings before emitting them."""

import re
from collections.abc import Callable
from typing import Any

TRUNCATE_SIZE = 256


def truncate(value: str | bytes, truncate_size: int = TRUNCATE_SIZE) -> str:
    """Truncate a string or bytes value.

    Args:
        value: the string or bytes value.
        truncate_size: how much to truncate.

    Returns:
        the truncated string or bytes value.
    """
    if isinstance(value, (str, bytes)):
        if len(value) > truncate_size:
            value = f"{str(value)[:truncate_size]}..."
        else:
            value = str(value)
    return value


def minify_dict(
    value: Any,
    handler: Callable[[str | bytes, int], str],
    truncate_size: int = TRUNCATE_SIZE,
) -> dict[object, object] | list[object] | object:
    """Recursive approach to minify dictionary values.

    Args:
        dic: The dictionary to minify.
        handler: Method that will be applied to all the values.

    Returns:
        the minified version of the dict.
    """
    if isinstance(value, list):
        return [minify_dict(v, handler) for v in value]
    elif isinstance(value, dict):
        new_dict = value.copy()
        for key, v in value.items():
            new_dict[key] = minify_dict(v, handler)
        return new_dict
    else:
        return handler(value, truncate_size)


_PRIVATE_HEADER = re.compile(
    r"(?im)^[ \t]*(set-cookie|cookie|authorization|proxy-authorization)[ \t]*:"
    r"[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*"
)
_PRIVATE_CURL = re.compile(
    r"(?i)\b(?:set-cookie|cookie|authorization|proxy-authorization)\s*:|"
    r"(?:^|\s)(?:--cookie(?:=|\s)|-b|--user(?:=|\s)|-u)"
)


def redact_report_headers(value: Any) -> Any:
    """Remove private header values before truncating or duplicating evidence."""
    if isinstance(value, dict):
        return {
            key: (
                "[redacted]"
                if _PRIVATE_HEADER.fullmatch(f"{key}:")
                else redact_report_headers(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_report_headers(item) for item in value]
    if isinstance(value, str):
        return _PRIVATE_HEADER.sub(r"\1: [redacted]", value)
    return value


def report_evidence(result: dict[str, Any]) -> dict[str, Any]:
    """Create a report copy after the original data has been used for matching."""
    evidence: dict[str, Any] = redact_report_headers(result)
    # A partial command can be misleading. Omit it if it embeds private headers.
    if _PRIVATE_CURL.search(result.get("curl-command") or ""):
        evidence.pop("curl-command", None)
    return evidence
