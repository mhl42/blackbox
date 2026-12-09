"""Codex CLI: one rollout JSONL per session under ~/.codex/sessions/YYYY/MM/DD/."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..model import FETCH, PROMPT, REPLY, WRITE, Event, Session, SessionRef
from ..util import parse_ts
from .claude_code import _mtime
from .common import as_args, as_text, iter_jsonl, make_event

AGENT = "Codex"
_ID = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
_ITEM_TYPES = {"message", "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output",
               "local_shell_call", "web_search_call", "reasoning"}


def discover(home: Path, environ: dict) -> list[SessionRef]:
    base = Path(environ["CODEX_HOME"]) if environ.get("CODEX_HOME") else home / ".codex"
    refs = []
    for folder in ("sessions", "archived_sessions"):
        root = base / folder
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("rollout-*.jsonl")):
            m = _ID.search(path.stem)
            refs.append(SessionRef(AGENT, m.group(1) if m else path.stem, [path], _mtime(path)))
    return refs


def parse(ref: SessionRef) -> Session:
    session = Session(AGENT, ref.id, list(ref.paths))
    pending: dict[str, Event] = {}
    for obj in iter_jsonl(ref.paths[0]):
        if obj is None:
            session.skipped_lines += 1
            continue
        ts = parse_ts(obj.get("timestamp"))
        kind, payload = obj.get("type"), obj.get("payload")
        if not isinstance(payload, dict):
            # Early Codex versions wrote the item itself as the line, with no envelope.
            if kind in _ITEM_TYPES:
                kind, payload = "response_item", obj
            elif "id" in obj and "timestamp" in obj and kind is None:
                kind, payload = "session_meta", obj
            else:
                continue
        if kind == "session_meta":
            session.cwd = session.cwd or str(payload.get("cwd") or "")
            session.version = str(payload.get("cli_version") or session.version)
        elif kind == "turn_context":
            session.cwd = session.cwd or str(payload.get("cwd") or "")
            session.model = str(payload.get("model") or session.model)
            if payload.get("approval_policy"):
                session.approval = str(payload["approval_policy"])
            policy = payload.get("sandbox_policy")
            mode = policy.get("type") or policy.get("mode") if isinstance(policy, dict) else policy
            if mode:
                session.sandbox = str(mode)
        elif kind == "response_item":
            _item(session, pending, payload, ts)
        elif kind == "event_msg" and payload.get("type") == "mcp_tool_call_end":
            _mcp_event(session, payload, ts)
    return session


def _item(session: Session, pending: dict[str, Event], item: dict, ts) -> None:
    itype = item.get("type")
    call_id = str(item.get("call_id") or item.get("id") or "")
    if itype == "message":
        text = as_text(item.get("content")).strip()
        role = item.get("role")
        # Codex puts its own context into user messages, wrapped in tags. Those are not a person typing.
        if role == "user" and text and not text.startswith("<"):
            session.add(Event(PROMPT, ts=ts, text=text))
        elif role == "assistant" and text:
            session.add(Event(REPLY, ts=ts, text=text))
    elif itype == "function_call":
        event = make_event(str(item.get("name", "")), as_args(item.get("arguments")),
                           namespace=str(item.get("namespace") or ""), ts=ts)
        pending[call_id] = session.add(event)
    elif itype == "custom_tool_call":
        name = str(item.get("name", ""))
        raw = item.get("input")
        args = {"input": raw} if name == "apply_patch" or not isinstance(raw, str) else as_args(raw)
        pending[call_id] = session.add(make_event(name, args, ts=ts))
    elif itype == "local_shell_call":
        action = item.get("action") if isinstance(item.get("action"), dict) else {}
        pending[call_id] = session.add(make_event("local_shell", {"command": action.get("command")}, ts=ts))
    elif itype == "web_search_call":
        action = item.get("action") if isinstance(item.get("action"), dict) else {}
        query = action.get("query") or action.get("url") or item.get("query") or ""
        session.add(Event(FETCH, ts=ts, tool="web_search", text=str(query)))
    elif itype in ("function_call_output", "custom_tool_call_output"):
        event = pending.get(call_id)
        if event is None:
            return
        output, code = _output(item.get("output"))
        event.error = code not in (None, 0)
        event.output = None if event.kind == WRITE else output


def _output(raw: object) -> tuple[str, int | None]:
    """Output is a string, a JSON string with metadata, or an object."""
    if isinstance(raw, str) and raw.startswith("{"):
        try:
            raw = json.loads(raw)
        except ValueError:
            pass
    if isinstance(raw, dict):
        meta = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
        code = meta.get("exit_code")
        return as_text(raw.get("output") if "output" in raw else raw.get("content")), code if isinstance(code, int) else None
    text = as_text(raw)
    m = re.match(r"Exit code: (\d+)", text)
    return text, int(m.group(1)) if m else None


def _mcp_event(session: Session, payload: dict, ts) -> None:
    """Some versions log MCP calls as events. Skip them when the same call is already there as an item."""
    call = payload.get("invocation") if isinstance(payload.get("invocation"), dict) else {}
    server, tool = str(call.get("server") or ""), str(call.get("tool") or "")
    if not tool or any(e.kind == "mcp" and e.tool == tool and e.server == server and e.output is not None
                       for e in session.events[-6:]):
        return
    for event in reversed(session.events[-6:]):
        if event.kind == "mcp" and event.tool == tool and event.output is None:
            event.output = as_text(payload.get("result"))
            return
    session.add(Event("mcp", ts=ts, tool=tool, server=server, args=as_args(call.get("arguments")),
                      text=json.dumps(call.get("arguments") or {}, ensure_ascii=False),
                      output=as_text(payload.get("result"))))
