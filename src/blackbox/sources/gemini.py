"""Gemini CLI: one JSON file per session under ~/.gemini/tmp/<project>/chats/."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ..model import PROMPT, REPLY, WRITE, Event, Session, SessionRef
from ..util import parse_ts
from .claude_code import _mtime
from .common import as_text, iter_jsonl, make_event

AGENT = "Gemini CLI"


def discover(home: Path, environ: dict) -> list[SessionRef]:
    root = home / ".gemini" / "tmp"
    if not root.is_dir():
        return []
    refs = []
    for path in sorted(root.glob("*/chats/session-*.json*")):
        if path.suffix in (".json", ".jsonl"):
            refs.append(SessionRef(AGENT, path.stem.removeprefix("session-"), [path], _mtime(path),
                                   {"project": path.parent.parent.name, "home": home}))
    return refs


def parse(ref: SessionRef) -> Session:
    path = ref.paths[0]
    session = Session(AGENT, ref.id, [path])
    meta: dict = {}
    messages: list = []
    if path.suffix == ".jsonl":
        for obj in iter_jsonl(path):
            if obj is None:
                session.skipped_lines += 1
            elif "sessionId" in obj and "type" not in obj:
                meta = obj
            else:
                messages.append(obj)
    else:
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            session.skipped_lines += 1
            return session
        if isinstance(data, dict):
            meta, messages = data, data.get("messages") if isinstance(data.get("messages"), list) else []
    if isinstance(meta.get("sessionId"), str):
        session.id = meta["sessionId"]
    session.cwd = _project_path(ref, str(meta.get("projectHash") or ""))
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        ts = parse_ts(msg.get("timestamp"))
        text = as_text(msg.get("content")).strip()
        if msg.get("type") == "user" and text:
            session.add(Event(PROMPT, ts=ts, text=text))
        elif msg.get("type") == "gemini":
            session.model = str(msg.get("model") or session.model)
            if text:
                session.add(Event(REPLY, ts=ts, text=text))
            for call in msg.get("toolCalls") or []:
                if not isinstance(call, dict):
                    continue
                args = call.get("args") if isinstance(call.get("args"), dict) else {}
                event = make_event(str(call.get("name", "")), args, ts=parse_ts(call.get("timestamp")) or ts)
                event.error = call.get("status") == "error"
                if event.kind != WRITE and call.get("result") is not None:
                    event.output = as_text(call.get("result"))
                session.add(event)
    return session


def _project_path(ref: SessionRef, project_hash: str) -> str:
    """Gemini names the folder by a hash of the project path, or by a short name listed in projects.json."""
    home, folder = ref.extra.get("home"), ref.extra.get("project", "")
    if not isinstance(home, Path):
        return ""
    try:
        projects = json.loads((home / ".gemini" / "projects.json").read_text(encoding="utf-8")).get("projects", {})
    except (OSError, ValueError, AttributeError):
        projects = {}
    if isinstance(projects, dict):
        for path, name in projects.items():
            if name == folder or hashlib.sha256(str(path).encode()).hexdigest() in (folder, project_hash):
                return str(path)
    return ""
