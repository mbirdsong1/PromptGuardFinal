"""Local detection for configured credentials and likely credential values."""
import math
import re
import unicodedata
from collections import Counter

import config
import integrations

FORMAT_CHARS = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}
TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9_+./=~-]{20,}(?![A-Za-z0-9])")
LABELED_SECRET_RE = re.compile(
    r"\b(?:api[\s_-]?key|access[\s_-]?token|auth[\s_-]?token|client[\s_-]?secret|"
    r"secret[\s_-]?key|password|credential|bearer)\b\s*(?:is\s+|[:=]\s*|->\s*)"
    r"[\"'`]?([A-Za-z0-9_+./=~-]{8,})",
    re.IGNORECASE,
)
KNOWN_FORMATS = (
    re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}\b", re.IGNORECASE),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", re.IGNORECASE),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", re.IGNORECASE),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b", re.IGNORECASE),
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b", re.IGNORECASE),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)


def _configured_secrets():
    values = []
    for name, value in vars(config).items():
        if (name == "SECRET_KEY" or
                name.endswith(("_API_KEY", "_PASSWORD", "_SECRET", "_TOKEN", "_WEBHOOK_URL"))):
            if isinstance(value, str) and len(value) >= 8:
                values.append(value)
    cached_key = integrations._key_cache.get("key")
    if isinstance(cached_key, str) and len(cached_key) >= 8:
        values.append(cached_key)
    return values


def _compact(text):
    normalized = unicodedata.normalize("NFKC", text).casefold()
    return "".join(ch for ch in normalized if not ch.isspace() and ch not in FORMAT_CHARS)


def _entropy(value):
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def contains_secret(text):
    """Return whether text contains a configured secret or a likely credential value."""
    normalized = unicodedata.normalize(
        "NFKC", "".join(ch for ch in text if ch not in FORMAT_CHARS))
    compact_text = _compact(text)
    if any(_compact(secret) in compact_text for secret in _configured_secrets()):
        return True
    if LABELED_SECRET_RE.search(normalized):
        return True
    if any(pattern.search(normalized) for pattern in KNOWN_FORMATS):
        return True
    for match in TOKEN_RE.finditer(normalized):
        token = match.group()
        if len(set(token)) >= 10 and _entropy(token) >= 3.5:
            return True
    return False
