"""Bounded sanitization for untrusted structured event input."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit
from uuid import UUID

from app.proxy.event_mapper import EventMapper


_MAX_DEPTH = 8
_MAX_ITEMS = 100
_MAX_STRING_LENGTH = 4096
_MAX_KEY_DECODE_PASSES = 2
_MAX_NESTED_URLS = 4
_MAX_EMBEDDED_URLS = 20
_PROVENANCE_KEYS = {"eventorigin", "collectionmethod"}
_PERCENT_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
_INLINE_CREDENTIAL = re.compile(
    r"(?i)(\b(?:authorization|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"id[_-]?token|session[_-]?token|api[_-]?key|client[_-]?secret|password|passwd|"
    r"credential|signature|cookie|security[_-]?token)\b"
    r"\s*[:=]\s*)([^\s&,;]+)"
)
_BEARER_CREDENTIAL = re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_PATH_CREDENTIAL = re.compile(
    r"(?i)([\\/](?:authorization|access[_-]?token|refresh[_-]?token|api[_-]?key|"
    r"client[_-]?secret|credential|signature|password|security[_-]?token)[\\/])([^\\/?#]+)"
)
_SENSITIVE_MARKERS = (
    "authorization", "proxyauthorization", "authentication", "token", "secret",
    "signature", "credential", "password", "passwd", "apikey", "cookie",
    "privatekey", "securitytoken", "sessionkey", "authkey",
)

# Encoded schemes are detected at any encoding depth, but decoded only a fixed
# number of times; unsupported deeper encodings are redacted rather than kept.
_ENCODED_URL_START = re.compile(r"(?i)^(?:https?|ftp)%(?:25)*3a%(?:25)*2f%(?:25)*2f")
_EMBEDDED_URL = re.compile(
    r"(?i)(?<![a-z0-9])(?:https?|ftp)(?:://|%(?:25)*3a%(?:25)*2f%(?:25)*2f)[^\s<>\[\]{}\"']+"
)


def _normalize_key(key: Any) -> str:
    """Canonicalize a field name with at most two percent-decoding passes."""
    value = str(key)
    for _ in range(_MAX_KEY_DECODE_PASSES):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    value = unicodedata.normalize("NFKC", value).casefold()
    return re.sub(r"[^a-z0-9]", "", value)


def _has_overencoded_key(key: Any) -> bool:
    """Fail closed when a valid escape remains after the bounded decode budget."""
    value = str(key)
    for _ in range(_MAX_KEY_DECODE_PASSES):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return bool(_PERCENT_ESCAPE.search(value))


def sanitize_event_field(value: Any, field_name: str) -> Any:
    """Sanitize sensitive top-level event fields without changing safe IDs.

    Resource names are treated as path-like values. Session IDs produced by
    the proxy's one-way token fingerprint are preserved; other session values
    are replaced with a stable opaque digest. UUID correlation IDs are kept,
    while other values are converted to stable opaque IDs.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        return _sanitize_value(value, 0, strip_provenance=True)
    if field_name in {"resource_name", "resource_id"}:
        value = value[:_MAX_STRING_LENGTH]
        sanitized = _sanitize_url(value, depth=0)
        sanitized = _BEARER_CREDENTIAL.sub("[REDACTED]", sanitized)
        sanitized = _INLINE_CREDENTIAL.sub(r"\1[REDACTED]", sanitized)
        return _PATH_CREDENTIAL.sub(r"\1[REDACTED]", sanitized)
    if field_name == "session_id":
        if len(value) > 512:
            return None
        if re.fullmatch(r"session_[0-9a-fA-F]{12}", value):
            return value
        return "session_" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    if field_name == "correlation_id":
        if len(value) > 512:
            return None
        try:
            parsed = UUID(value)
            if str(parsed) == value.lower() or parsed.hex == value.lower():
                return value
        except (ValueError, AttributeError):
            pass
        return "corr_" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]
    return _sanitize_embedded_urls(value[:_MAX_STRING_LENGTH])


def is_safe_event_id(value: str) -> bool:
    """Reject event identifiers that are clearly URLs or credential material.

    IDs are persisted unchanged for deduplication compatibility. This narrow
    boundary check keeps recognizable secrets out of duplicate/error logs.
    """
    if not isinstance(value, str) or not value or len(value) > 128:
        return False
    lowered = value.casefold()
    normalized = _normalize_key(value)
    if any(marker in normalized for marker in _SENSITIVE_MARKERS):
        return False
    if any(char in value for char in ("?", "=", "&", "/", "\\", "@")) or _PERCENT_ESCAPE.search(value):
        return False
    if "://" in lowered or lowered.startswith("bearer "):
        return False
    if re.search(r"(?i)(?:access|refresh)?token|api.?key|client.?secret|credential|signature|password", value):
        return False
    if value.count(".") == 2 and all(re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in value.split(".")):
        return False
    return True


def _sensitive_key(key: Any) -> bool:
    normalized = _normalize_key(key)
    return EventMapper._is_sensitive_name(normalized) or any(
        marker in normalized for marker in _SENSITIVE_MARKERS
    )


def _is_provenance_key(key: Any) -> bool:
    return _normalize_key(key) in _PROVENANCE_KEYS


def _url_key(key: Any) -> bool:
    normalized = _normalize_key(key)
    return normalized in {"url", "uri", "path"} or normalized.endswith(("url", "uri", "path"))


def _header_key(key: Any) -> bool:
    # Header-map aliases include header_fields, requestHeaderFields, etc.
    return "header" in _normalize_key(key)


def _query_key(key: Any) -> bool:
    normalized = _normalize_key(key)
    return normalized in {"query", "querystring", "searchparams"} or normalized.endswith(
        ("querystring", "searchparams")
    )


def _is_header_record(value: Mapping) -> bool:
    names = {_normalize_key(key) for key in value}
    return "name" in names and "value" in names


def _sanitize_header_record(
    value: Mapping, *, strip_provenance: bool, depth: int
) -> dict[str, Any] | None:
    if depth > _MAX_DEPTH:
        return None
    clean: dict[str, Any] = {}
    raw_name = next((item for key, item in value.items() if _normalize_key(key) == "name"), None)
    if _has_overencoded_key(raw_name):
        return None
    if strip_provenance and _is_provenance_key(raw_name):
        return None
    sensitive_header = _sensitive_key(raw_name) if raw_name is not None else False
    for key, item in list(value.items())[:_MAX_ITEMS]:
        normalized = _normalize_key(key)
        if _has_overencoded_key(key):
            continue
        if strip_provenance and normalized in _PROVENANCE_KEYS:
            continue
        key_text = str(key)[:128]
        if normalized == "value" and sensitive_header:
            clean[key_text] = "[REDACTED]"
        elif _sensitive_key(key):
            clean[key_text] = "[REDACTED]"
        elif isinstance(item, (Mapping, list, tuple)):
            clean[key_text] = _sanitize_headers(
                item, strip_provenance=strip_provenance, depth=depth + 1
            )
        elif isinstance(item, str):
            cleaned = _sanitize_header_string(
                item, strip_provenance=strip_provenance, depth=depth + 1
            )
            clean[key_text] = cleaned if cleaned is not None else "[REDACTED]"
        else:
            clean[key_text] = _sanitize_value(
                item, depth + 1, strip_provenance=strip_provenance
            )
    return clean


def _sanitize_header_string(
    raw: str, *, strip_provenance: bool, depth: int
) -> str | None:
    """Sanitize a raw header string such as ``Authorization: Bearer ...``."""
    text = raw[:_MAX_STRING_LENGTH]
    stripped = text.strip()
    if ":" in text and not re.match(
        r"(?i)^(?:https?|ftp)(?:://|%(?:25)*3a%(?:25)*2f%(?:25)*2f)", stripped
    ):
        header_name, header_val = text.split(":", 1)
        name_stripped = header_name.strip()
        if (
            name_stripped
            and not header_val.startswith("//")
            and "," not in name_stripped
            and not any(ch.isspace() for ch in name_stripped)
        ):
            if _has_overencoded_key(name_stripped):
                return None
            if strip_provenance and _is_provenance_key(name_stripped):
                return None
            if _sensitive_key(name_stripped):
                return f"{name_stripped[:128]}: [REDACTED]"
    sanitized = _sanitize_embedded_urls(text, depth=0)
    sanitized = _BEARER_CREDENTIAL.sub("[REDACTED]", sanitized)
    return _INLINE_CREDENTIAL.sub(r"\1[REDACTED]", sanitized)


def _sanitize_headers(
    value: Any, *, strip_provenance: bool, depth: int
) -> Any:
    if depth > _MAX_DEPTH:
        return "[truncated]"
    if isinstance(value, str):
        cleaned = _sanitize_header_string(value, strip_provenance=strip_provenance, depth=depth)
        return cleaned if cleaned is not None else "[REDACTED]"
    if isinstance(value, Mapping):
        if _is_header_record(value):
            return _sanitize_header_record(
                value, strip_provenance=strip_provenance, depth=depth
            ) or {}
        if any(_has_overencoded_key(k) for k in value) and "value" in {
            _normalize_key(k) for k in value
        }:
            # Fail closed when a header-record-shaped mapping has an over-encoded
            # structural key (e.g. %25256eame); never leave an orphaned value.
            return {}
        clean: dict[str, Any] = {}
        for key, item in list(value.items())[:_MAX_ITEMS]:
            key_text = str(key)[:128]
            if _has_overencoded_key(key):
                continue
            if strip_provenance and _is_provenance_key(key):
                continue
            if _sensitive_key(key):
                clean[key_text] = "[REDACTED]"
            elif isinstance(item, (Mapping, list, tuple)):
                clean[key_text] = _sanitize_headers(
                    item, strip_provenance=strip_provenance, depth=depth + 1
                )
            elif isinstance(item, str):
                cleaned = _sanitize_header_string(
                    item, strip_provenance=strip_provenance, depth=depth + 1
                )
                clean[key_text] = cleaned if cleaned is not None else "[REDACTED]"
            else:
                clean[key_text] = _sanitize_value(
                    item, depth + 1, strip_provenance=strip_provenance
                )
        return clean
    if isinstance(value, (list, tuple)):
        result = []
        for item in list(value)[:_MAX_ITEMS]:
            if isinstance(item, Mapping):
                if any(_has_overencoded_key(k) for k in item):
                    continue
                record = _sanitize_header_record(
                    item, strip_provenance=strip_provenance, depth=depth + 1
                ) if _is_header_record(item) else _sanitize_headers(
                    item, strip_provenance=strip_provenance, depth=depth + 1
                )
                if record is not None:
                    result.append(record)
            elif (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and isinstance(item[0], str)
                and bool(item[0].strip())
                and ":" not in item[0]
                and not any(ch.isspace() for ch in item[0].strip())
            ):
                name, header_value = item
                if _has_overencoded_key(name):
                    continue
                if strip_provenance and _is_provenance_key(name):
                    continue
                if _sensitive_key(name):
                    clean_val: Any = "[REDACTED]"
                elif isinstance(header_value, (Mapping, list, tuple)):
                    clean_val = _sanitize_headers(
                        header_value, strip_provenance=strip_provenance, depth=depth + 1
                    )
                elif isinstance(header_value, str):
                    cleaned = _sanitize_header_string(
                        header_value, strip_provenance=strip_provenance, depth=depth + 1
                    )
                    clean_val = cleaned if cleaned is not None else "[REDACTED]"
                else:
                    clean_val = _sanitize_value(
                        header_value, depth + 1, strip_provenance=strip_provenance
                    )
                result.append([str(name)[:128], clean_val])
            elif isinstance(item, (list, tuple)):
                result.append(
                    _sanitize_headers(
                        item, strip_provenance=strip_provenance, depth=depth + 1
                    )
                )
            elif isinstance(item, str):
                cleaned = _sanitize_header_string(
                    item, strip_provenance=strip_provenance, depth=depth + 1
                )
                if cleaned is not None:
                    result.append(cleaned)
            else:
                result.append(_sanitize_value(item, depth + 1, strip_provenance=strip_provenance))
        return result
    return _sanitize_value(value, depth + 1, strip_provenance=strip_provenance)


def _sanitize_url(value: str, *, depth: int) -> str:
    if depth > _MAX_NESTED_URLS:
        return "[truncated]"
    value = value[:_MAX_STRING_LENGTH]
    if _ENCODED_URL_START.match(value):
        value = _decode_url_candidate(value)
        if not re.match(r"(?i)^(?:https?|ftp)://", value):
            return "[REDACTED]"
    try:
        parsed = urlsplit(value)
        # Windows paths are not URLs, but sanitize URL query/fragment suffixes.
        if re.match(r"^[A-Za-z]:[\\/]", value):
            local_path, marker, suffix = value.partition("?")
            if not marker:
                return local_path.partition("#")[0]
            query = suffix.partition("#")[0]
            safe_query = _sanitize_query(query, depth=depth + 1)
            return f"{local_path}?{safe_query}" if safe_query else local_path
        # Drop URL user information and fragments, which commonly hold credentials.
        netloc = parsed.netloc.rsplit("@", 1)[-1]
        query = _sanitize_query(parsed.query, depth=depth + 1) if parsed.query else ""
        path = _sanitize_embedded_urls(parsed.path, depth=depth + 1)
        return urlunsplit((parsed.scheme, netloc, path, query, ""))
    except (TypeError, ValueError):
        return "[REDACTED]"


def _decode_url_candidate(value: str) -> str:
    decoded = value
    for _ in range(_MAX_NESTED_URLS):
        if re.match(r"(?i)^(?:https?|ftp)://", decoded):
            break
        candidate = unquote(decoded)
        if candidate == decoded:
            break
        decoded = candidate
    return decoded


def _sanitize_embedded_urls(value: str, *, depth: int = 0) -> str:
    """Sanitize URL substrings only; preserve surrounding ordinary text."""
    value = value[:_MAX_STRING_LENGTH]
    matches = []
    for match in _EMBEDDED_URL.finditer(value):
        matches.append(match)
        if len(matches) > _MAX_EMBEDDED_URLS:
            # Fail closed once the bounded match budget is exceeded.
            return "[REDACTED]"
    if not matches:
        return value
    if depth > _MAX_NESTED_URLS:
        return _EMBEDDED_URL.sub("[REDACTED]", value, count=len(matches))

    def replace(match: re.Match) -> str:
        candidate = match.group(0)
        trailing = ""
        while candidate and candidate[-1] in ".,;!?)]":
            trailing = candidate[-1] + trailing
            candidate = candidate[:-1]
        decoded = _decode_url_candidate(candidate)
        if not re.match(r"(?i)^(?:https?|ftp)://", decoded):
            return "[REDACTED]" + trailing
        return _sanitize_url(decoded, depth=depth + 1) + trailing

    return _EMBEDDED_URL.sub(replace, value, count=len(matches))


def _sanitize_query(query: str, *, depth: int = 0) -> str:
    if depth > _MAX_NESTED_URLS:
        return "[REDACTED]" if query else ""
    try:
        pairs = parse_qsl(query[:_MAX_STRING_LENGTH], keep_blank_values=True, max_num_fields=_MAX_ITEMS)
    except ValueError:
        # Too many fields is rejected safely rather than retaining an unsanitized query.
        return "[REDACTED]"

    safe_pairs = []
    for key, item in pairs:
        if _has_overencoded_key(key):
            continue
        if _sensitive_key(key):
            safe_value = "[REDACTED]"
        else:
            safe_value = _sanitize_embedded_urls(item, depth=depth + 1)
            if _normalize_key(key) == "sourceurl":
                safe_value = re.sub(r"(?i)/personal/[^/]+/", "/personal/[REDACTED]/", safe_value)
        safe_pairs.append((key[:128], safe_value[:_MAX_STRING_LENGTH]))
    return urlencode(safe_pairs)


def _sanitize_value(value: Any, depth: int, *, strip_provenance: bool) -> Any:
    if depth > _MAX_DEPTH:
        return "[truncated]"
    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for key, item in list(value.items())[:_MAX_ITEMS]:
            if _has_overencoded_key(key):
                continue
            if strip_provenance and _is_provenance_key(key):
                continue
            key_text = str(key)[:128]
            if _sensitive_key(key):
                clean[key_text] = "[REDACTED]"
            elif _header_key(key):
                clean[key_text] = _sanitize_headers(
                    item, strip_provenance=strip_provenance, depth=depth + 1
                )
            elif _query_key(key) and isinstance(item, str):
                clean[key_text] = _sanitize_query(item)[:_MAX_STRING_LENGTH]
            elif _url_key(key) and isinstance(item, str):
                clean[key_text] = _sanitize_url(item, depth=0)
            else:
                clean[key_text] = _sanitize_value(
                    item, depth + 1, strip_provenance=strip_provenance
                )
        return clean
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_value(item, depth + 1, strip_provenance=strip_provenance)
            for item in list(value)[:_MAX_ITEMS]
        ]
    if isinstance(value, str):
        return _sanitize_embedded_urls(value[:_MAX_STRING_LENGTH])
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _sanitize_embedded_urls(str(value)[:_MAX_STRING_LENGTH])


def sanitize_event_metadata(value: Any, *, strip_provenance: bool = False) -> dict[str, Any]:
    """Sanitize bounded nested event data while retaining benign values.

    Key normalization is NFKC/casefold plus separator removal and at most two
    percent decodes (in addition to query-form decoding by the parser). URL
    candidates are decoded at most four times, with nested URL depth, string
    length, item count, and URL match count all bounded.
    """
    if not isinstance(value, Mapping):
        return {}
    result = _sanitize_value(value, 0, strip_provenance=strip_provenance)
    return result if isinstance(result, dict) else {}
