"""Claude Code: one JSONL transcript per session under ~/.claude/projects/<project>/."""

from __future__ import annotations

import os
from pathlib import Path

from ..model import PROMPT, REPLY, WRITE, Event, Session, SessionRef
from ..util import parse_ts
from .common import as_text, iter_jsonl, make_event

AGENT = "Claude Code"


def roots(home: Path, environ: dict) -> list[Path]:
    custom = environ.get("CLAUDE_CONFIG_DIR")
    return [Path(custom) / "projects"] if custom else [home / ".claude" / "projects"]


def discover(home: Path, environ: dict) -> list[SessionRef]:
    refs: dict[str, SessionRef] = {}
    side: list[tuple[str, Path]] = []
    for root in roots(home, environ):
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.jsonl")):
            parts = path.relative_to(root).parts
            if "subagents" in parts and len(parts) >= 4:
                side.append((parts[-3], path))            # <project>/<session>/subagents/agent-x.jsonl
            elif path.name.startswith("agent-"):
                side.append((_first_session_id(path), path))  # older layout: beside the main transcript
            else:
                refs[path.stem] = SessionRef(AGENT, path.stem, [path], _mtime(path))
    for parent, path in side:
        ref = refs.get(parent)
        if ref is None:
            ref = refs.setdefault(path.stem, SessionRef(AGENT, path.stem, [], 0.0))
        ref.paths.append(path)
        ref.mtime = max(ref.mtime, _mtime(path))
    return list(refs.values())


def parse(ref: SessionRef) -> Session:
    session = Session(AGENT, ref.id, list(ref.paths))
    seen: set[str] = set()
    events: list[Event] = []
    for path in ref.paths:
        pending: dict[str, Event] = {}
        for obj in iter_jsonl(path):
            if obj is None:
                session.skipped_lines += 1
                continue
            uuid = obj.get("uuid")
            if isinstance(uuid, str):
                if uuid in seen:
                    continue
                seen.add(uuid)
            kind = obj.get("type")
            if kind not in ("user", "assistant"):
                continue
            ts = parse_ts(obj.get("timestamp"))
            sub = bool(obj.get("isSidechain"))
            session.cwd = session.cwd or str(obj.get("cwd") or "")
            session.version = session.version or str(obj.get("version") or "")
            mode = obj.get("permissionMode")
            if isinstance(mode, str) and mode and (mode in ("bypassPermissions", "auto") or not session.approval):
                session.approval = mode  # keeps the loosest mode the session ever ran in
            message = obj.get("message") if isinstance(obj.get("message"), dict) else {}
            content = message.get("content")
            blocks = [{"type": "text", "text": content}] if isinstance(content, str) else content
            if not isinstance(blocks, list):
                continue
            if kind == "assistant" and isinstance(message.get("model"), str) and not message["model"].startswith("<"):
                session.model = message["model"]
            for block in blocks:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "text" and str(block.get("text", "")).strip():
                    text = str(block["text"]).strip()
                    if kind == "assistant":
                        events.append(Event(REPLY, ts=ts, text=text, sub=sub))
                    elif not sub and not obj.get("isMeta") and not obj.get("isCompactSummary"):
                        events.append(Event(PROMPT, ts=ts, text=text))
                elif btype == "tool_use" and kind == "assistant":
                    args = block.get("input") if isinstance(block.get("input"), dict) else {}
                    event = make_event(str(block.get("name", "")), args, ts=ts, sub=sub)
                    events.append(event)
                    if isinstance(block.get("id"), str):
                        pending[block["id"]] = event
                elif btype == "tool_result" and kind == "user":
                    event = pending.get(str(block.get("tool_use_id")))
                    if event is not None:
                        event.error = bool(block.get("is_error"))
                        # What a write tool returns is the agent's own text, not something it read.
                        event.output = None if event.kind == WRITE else as_text(block.get("content"))
    if len(ref.paths) > 1 and all(e.ts for e in events):
        events.sort(key=lambda e: e.ts)  # stable: weaves sub-agent work into the main timeline
    for event in events:
        session.add(event)
    return session


def _first_session_id(path: Path) -> str:
    for obj in iter_jsonl(path):
        if obj and isinstance(obj.get("sessionId"), str):
            return obj["sessionId"]
        break
    return path.stem


def _mtime(path: Path) -> float:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0
