"""Gemini CLI: one JSON file per session under ~/.gemini/tmp/<project>/chats/."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from ..model import PROMPT, REPLY, WRITE, Event, Session, SessionRef
from ..util import parse_ts, redact_start
from .claude_code import _mtime
from .common import MAX_WHOLE, as_text, iter_jsonl, kept, make_event, open_log, read_problem, tolerant

AGENT = "Gemini CLI"
# session-2026-12-06T08-00-92f625c6.json: the time the session began, then the start of its ID.
_NAME = re.compile(r"session-(?:\d{4}-\d{2}-\d{2}T\d{2}-\d{2}(?:-\d{2})?-)?(.+)")


def discover(home: Path, environ: dict) -> list[SessionRef]:
    root = home / ".gemini" / "tmp"
    if not root.is_dir():
        return []
    refs = []
    for path in sorted(root.glob("*/chats/session-*.json*")):
        if path.suffix in (".json", ".jsonl"):
            # The ID a session is listed under must be the one it can be asked for by.
            named = _NAME.fullmatch(path.stem)      # session-.json has no ID after the prefix: listed by its name
            # It was listed under the whole name before, time first, and can still be asked for by that.
            refs.append(SessionRef(AGENT, named.group(1) if named else path.stem, [path], _mtime(path),
                                   {"project": path.parent.parent.name, "home": home,
                                    "names": [path.stem.removeprefix("session-")]}))
    return refs


def parse(ref: SessionRef) -> Session:
    path = ref.paths[0]
    session = Session(AGENT, ref.id, [path])
    meta: dict = {}
    messages: list = []
    if path.suffix == ".jsonl":
        for obj in iter_jsonl(path, session.problems):
            if obj is None:
                session.skipped_lines += 1
            elif "sessionId" in obj and "type" not in obj:
                meta = obj
            else:
                messages.append(obj)
    else:
        # The whole session is one JSON document, so it is all or nothing.
        try:
            with open_log(path) as fh:
                raw = fh.read(MAX_WHOLE + 1)
            if len(raw) > MAX_WHOLE:
                session.problems.append(f"{path.name} is larger than {MAX_WHOLE // 1_000_000} MB and was not read")
                return session
            data = json.loads(raw.removeprefix(b"\xef\xbb\xbf").decode("utf-8", errors="replace"))
        except OSError as exc:
            session.problems.append(read_problem(path, exc))
            return session
        except (ValueError, RecursionError):
            session.problems.append(f"could not read {path.name}: it is not the JSON a Gemini session is")
            return session
        if isinstance(data, dict) and isinstance(data.get("messages", []), list):
            meta, messages = data, data.get("messages", [])
        else:
            session.problems.append(f"could not read {path.name}: it is not the JSON a Gemini session is")
    if isinstance(meta.get("sessionId"), str) and meta["sessionId"].startswith(ref.id):
        session.id = meta["sessionId"]      # the full ID. The file name holds only its first characters
    elif isinstance(meta.get("sessionId"), str) and meta["sessionId"]:
        # 120 characters of the ID, redacted before they are cut, or a token cut short is not found
        session.notes.append(redact_start(meta["sessionId"], 120, "The log gives another session ID than its file name "
                                          "does. The one in the file name is used. Inside: "))
    session.cwd = _project_path(ref, str(meta.get("projectHash") or ""))
    for msg in messages:
        if not isinstance(msg, dict):
            session.skipped_lines += 1
            continue
        with tolerant(session):
            ts = parse_ts(msg.get("timestamp"))
            text = as_text(msg.get("content")).strip()
            if msg.get("type") == "user" and text:
                session.add(Event(PROMPT, ts=ts, text=text))
            elif msg.get("type") == "gemini":
                session.model = str(msg.get("model") or session.model)
                if text:
                    session.add(Event(REPLY, ts=ts, text=text))
                calls = msg.get("toolCalls")
                if calls is not None and not isinstance(calls, list):
                    session.skipped_lines += 1                  # a list of calls, or nothing; anything else is not read
                for call in calls if isinstance(calls, list) else []:
                    if not isinstance(call, dict):
                        session.skipped_lines += 1
                        continue
                    args = call.get("args") if isinstance(call.get("args"), dict) else {}
                    event = make_event(str(call.get("name", "")), args, ts=parse_ts(call.get("timestamp")) or ts)
                    event.error = call.get("status") == "error"
                    if event.kind != WRITE and call.get("result") is not None:
                        event.output = kept(session, as_text(call.get("result")))
                    session.add(event)
    return session


def _project_path(ref: SessionRef, project_hash: str) -> str:
    """Gemini names the folder by a hash of the project path, or by a short name listed in projects.json."""
    home, folder = ref.extra.get("home"), ref.extra.get("project", "")
    if not isinstance(home, Path):
        return ""
    try:
        with open_log(home / ".gemini" / "projects.json") as fh:
            projects = json.loads(fh.read(MAX_WHOLE).decode("utf-8", errors="replace")).get("projects", {})
    except (OSError, ValueError, AttributeError, RecursionError):
        projects = {}
    if isinstance(projects, dict):
        for path, name in projects.items():
            try:
                digest = hashlib.sha256(str(path).encode()).hexdigest()
            except UnicodeEncodeError:              # a lone surrogate: no folder is named that, so it is passed over
                continue
            if name == folder or digest in (folder, project_hash):
                return str(path)
    return ""
