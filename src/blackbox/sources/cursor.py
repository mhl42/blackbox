"""Cursor: agent transcripts as JSONL, and the editor's chat database (experimental)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ..model import PROMPT, REPLY, WRITE, Event, Session, SessionRef
from ..util import parse_ts
from .claude_code import _mtime
from .common import as_args, as_text, iter_jsonl, make_event

AGENT = "Cursor"
_DB_PLACES = (
    "Library/Application Support/Cursor/User/globalStorage/state.vscdb",   # macOS
    ".config/Cursor/User/globalStorage/state.vscdb",                       # Linux
    "AppData/Roaming/Cursor/User/globalStorage/state.vscdb",               # Windows
)


def discover(home: Path, environ: dict) -> list[SessionRef]:
    refs: dict[str, SessionRef] = {}
    root = home / ".cursor" / "projects"
    if root.is_dir():
        for path in sorted(root.glob("*/agent-transcripts/**/*.jsonl")):
            parts = path.relative_to(root).parts            # <project>/agent-transcripts/[<id>/[subagents/]]<file>
            sid = parts[2] if len(parts) > 3 else path.stem
            ref = refs.setdefault(sid, SessionRef(AGENT, sid, [], 0.0, {"project": parts[0]}))
            ref.paths.insert(0, path) if "subagents" not in parts else ref.paths.append(path)
            ref.mtime = max(ref.mtime, _mtime(path))
    for place in _DB_PLACES:
        db = home / place
        if db.is_file():
            for sid in _composer_ids(db):
                refs.setdefault(sid, SessionRef(AGENT, sid, [db], _mtime(db), {"db": True}))
    return list(refs.values())


def parse(ref: SessionRef) -> Session:
    if ref.extra.get("db"):
        return _parse_db(ref)
    session = Session(AGENT, ref.id, list(ref.paths), clock="file")
    for path in ref.paths:
        sub = "subagents" in path.parts
        pending: dict[str, Event] = {}
        fallback = parse_ts(_mtime(path) or None)
        for obj in iter_jsonl(path):
            if obj is None:
                session.skipped_lines += 1
                continue
            ts = next((t for t in (parse_ts(obj.get(k)) for k in ("timestamp_ms", "created_at_ms", "timestamp")) if t),
                      None)
            if ts:
                session.clock = "log"
            message = obj.get("message") if isinstance(obj.get("message"), dict) else {}
            content = message.get("content")
            blocks = [{"type": "text", "text": content}] if isinstance(content, str) else content
            for block in blocks if isinstance(blocks, list) else []:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "text" and str(block.get("text", "")).strip():
                    kind = REPLY if obj.get("role") == "assistant" else PROMPT
                    if kind == REPLY or not sub:
                        session.add(Event(kind, ts=ts or fallback, text=_user_text(str(block["text"])), sub=sub))
                elif btype == "tool_use":
                    args = block.get("input") if isinstance(block.get("input"), dict) else {}
                    event = session.add(make_event(str(block.get("name", "")), args, ts=ts or fallback, sub=sub))
                    pending[str(block.get("id"))] = event
                elif btype == "tool_result":
                    event = pending.get(str(block.get("tool_use_id")))
                    if event is not None and event.kind != WRITE:
                        event.output = as_text(block.get("content"))
    return session


def _user_text(text: str) -> str:
    """Cursor wraps what the person typed in <user_query> tags."""
    start, end = text.find("<user_query>"), text.find("</user_query>")
    return text[start + 12:end].strip() if 0 <= start < end else text.strip()


def _connect(db: Path) -> sqlite3.Connection:
    """Read-only. If Cursor holds the file, fall back to reading it as it stands on disk."""
    uri = db.resolve().as_uri()
    try:
        conn = sqlite3.connect(f"{uri}?mode=ro", uri=True, timeout=1)
        conn.execute("SELECT 1 FROM cursorDiskKV LIMIT 1")
        return conn
    except sqlite3.Error:
        return sqlite3.connect(f"{uri}?mode=ro&immutable=1", uri=True, timeout=1)


def _range(conn: sqlite3.Connection, prefix: str):
    """Rows whose key starts with prefix. A range on the primary key, so it stays fast on a large database."""
    return conn.execute("SELECT key, value FROM cursorDiskKV WHERE key >= ? AND key < ?",
                        (prefix, prefix[:-1] + chr(ord(prefix[-1]) + 1)))


def _composer_ids(db: Path) -> list[str]:
    try:
        conn = _connect(db)
        try:
            rows = conn.execute("SELECT key FROM cursorDiskKV WHERE key >= 'composerData:' AND key < 'composerData;'")
            return [key.split(":", 1)[1] for (key,) in rows]
        finally:
            conn.close()
    except sqlite3.Error:
        return []


def _parse_db(ref: SessionRef) -> Session:
    session = Session(AGENT, ref.id, list(ref.paths))
    try:
        conn = _connect(ref.paths[0])
    except sqlite3.Error:
        session.skipped_lines += 1
        return session
    try:
        row = conn.execute("SELECT value FROM cursorDiskKV WHERE key = ?", (f"composerData:{ref.id}",)).fetchone()
        composer = _load(row[0]) if row else {}
        bubbles = {key.rsplit(":", 1)[1]: _load(value) for key, value in _range(conn, f"bubbleId:{ref.id}:")}
    except sqlite3.Error:
        session.skipped_lines += 1
        return session
    finally:
        conn.close()
    order = [h.get("bubbleId") for h in composer.get("fullConversationHeadersOnly") or [] if isinstance(h, dict)]
    ordered = [bubbles[b] for b in order if b in bubbles] or list(bubbles.values())
    started = parse_ts(composer.get("createdAt"))
    for bubble in ordered:
        ts = parse_ts(bubble.get("createdAt")) or started
        text = str(bubble.get("text") or "").strip()
        tool = bubble.get("toolFormerData") if isinstance(bubble.get("toolFormerData"), dict) else None
        if tool and tool.get("name"):
            args = as_args(tool.get("rawArgs")) or as_args(tool.get("params"))
            event = session.add(make_event(str(tool["name"]), args, ts=ts))
            event.error = tool.get("status") == "error"
            if event.kind != WRITE and tool.get("result"):
                result = tool["result"]
                event.output = as_text(_load(result) or result)
        elif text:
            session.add(Event(PROMPT if bubble.get("type") == 1 else REPLY, ts=ts, text=text))
    return session


def _load(value: object) -> dict:
    try:
        data = json.loads(value) if isinstance(value, (str, bytes)) else None
    except ValueError:
        data = None
    return data if isinstance(data, dict) else {}
