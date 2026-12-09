"""Small helpers: time, redaction, paths."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Token shapes that are a credential wherever they appear. Name first, so a report can say which kind.
SECRET_SHAPES: list[tuple[str, re.Pattern]] = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}")),
    ("GitHub token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("Slack token", re.compile(r"xox[abprs]-[A-Za-z0-9-]{16,}")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitLab token", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("Stripe secret key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:[^-]{0,8000}-----END (?:[A-Z]+ )?PRIVATE KEY-----)?")),
]

_KEYED = re.compile(
    r"(?i)\b((?:[A-Z0-9_]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[A-Z0-9_]*)\s*[=:]\s*)"
    r"(\"[^\"\s]{6,}\"|'[^'\s]{6,}'|[^\s\"'&;,<>]{6,})"
)
_AUTH = re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\"']+")
_URL_USERINFO = re.compile(r"(://)[^/\s:@]+:[^/\s@]+@")


def find_secrets(text: str) -> list[tuple[str, str]]:
    """(kind, fingerprint) for each credential-shaped value. The value itself is never returned."""
    out = []
    for kind, rx in SECRET_SHAPES:
        for m in rx.finditer(text):
            out.append((kind, hashlib.sha256(m.group(0).encode()).hexdigest()[:12]))
    return out


def redact(text: str) -> str:
    """Remove credential values so a report can be shared."""
    for kind, rx in SECRET_SHAPES:
        text = rx.sub(f"<redacted {kind}>", text)
    text = _AUTH.sub(r"\1<redacted>", text)
    text = _URL_USERINFO.sub(r"\1<redacted>@", text)
    return _KEYED.sub(lambda m: m.group(0) if "<redacted" in m.group(2) else m.group(1) + "<redacted>", text)


def clip(text: str, width: int = 110) -> str:
    """One line, redacted, cut to width. Control characters are shown, never passed to the terminal."""
    text = redact(" ".join(text.split()))
    text = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text)
    return text if len(text) <= width else text[: width - 1] + "…"


def parse_ts(value: object) -> datetime | None:
    """ISO string, epoch seconds or epoch milliseconds, as an aware UTC datetime."""
    try:
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, (int, float)):
            seconds = value / 1000 if value > 1e11 else value
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        if isinstance(value, str) and value:
            dt = datetime.fromisoformat(value.strip())
            return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    return None


def parse_since(value: str, now: datetime) -> datetime:
    """'36h', '7d', '2w' or an ISO date."""
    m = re.fullmatch(r"(\d+)\s*([hdw])", value.strip().lower())
    if m:
        hours = int(m.group(1)) * {"h": 1, "d": 24, "w": 168}[m.group(2)]
        return now - timedelta(hours=hours)
    dt = parse_ts(value)
    if dt is None:
        raise ValueError(f"cannot read '{value}': use 36h, 7d, 2w or a date such as 2026-12-01")
    return dt


def duration(start: datetime | None, end: datetime | None) -> str:
    if not start or not end:
        return ""
    minutes = int((end - start).total_seconds() // 60)
    if minutes < 1:
        return "under 1m"
    return f"{minutes}m" if minutes < 60 else f"{minutes // 60}h{minutes % 60:02d}m"


class PathDisplay:
    """Shows paths under home as ~ so a report does not carry the username."""

    def __init__(self, home: Path):
        self.home = str(home).rstrip("/")

    def __call__(self, p: Path | str) -> str:
        s = "".join(c if c.isprintable() else "?" for c in str(p))
        if self.home and (s == self.home or s.startswith(self.home + "/")):
            return "~" + s[len(self.home):]
        return s

    def text(self, s: str) -> str:
        return s.replace(self.home + "/", "~/") if self.home else s
