"""Codex: one rollout JSONL per thread under ~/.codex/sessions/YYYY/MM/DD/.

A session is the thread a person started and every thread that grew out of it: sub-agents, and the reviewer
that Codex asks to approve commands. Each thread has its own rollout file, and names its parent in the first
line.

What the agent did is logged in up to three ways, and a rollout can hold any mix of them:

- `function_call` and `custom_tool_call` items: the call as the model wrote it.
- `custom_tool_call` named `exec`: code mode. The input is JavaScript that calls the tools. See codemode.py.
- `item_completed` events: what Codex itself ran, with the command line, the folder and the exit code. These
  do not depend on what the model wrote, so blackbox prefers them and uses the first two to fill the gaps.
"""

from __future__ import annotations

import filecmp
import hashlib
import json
import re
from collections import deque
from pathlib import Path

from ..model import COMMAND, FETCH, MCP, PROMPT, READ, REPLY, SUBAGENT, TOOL, WRITE, Event, Session, SessionRef
from ..util import find_secrets, parse_ts
from .claude_code import _mtime
from .codemode import UNKNOWN, Helpers, known, read_script
from .common import (MAX_RESULT, _compact, as_args, as_text, command_text, iter_jsonl, kept, make_event, open_log,
                     patch_paths, tolerant)

AGENT = "Codex"
_ID = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
_ITEM_TYPES = {"message", "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output",
               "local_shell_call", "web_search_call", "reasoning"}
_FIRST_LINE = 8_000_000   # bytes of a first line that are read to find a thread's parent
_CELL = re.compile(r"Script running with cell ID (\S+)")
_SCRIPT_HEAD = re.compile(r"Script (?:completed|failed)\n(?:Wall time [^\n]*\n)?(?:Output:\n?)?")   # Codex's own lines
_PARENT = re.compile(r'"(?:parent_thread_id|forked_from_id)"\s*:\s*"([0-9a-f-]{36})"')
_MARK = re.compile(r'"thread_source"\s*:\s*"[^"]|"source"\s*:\s*\{\s*"subagent"')
_AGENT_TOOLS = {"spawn_agent", "followup_task", "send_message"}
# Tools whose every call Codex records itself, as a CommandExecution, a FileChange, an McpToolCall, a web fetch or an
# ImageView. Input typed into a running command with write_stdin, among others, is not recorded.
_RECORDED = {"exec_command", "shell", "shell_command", "local_shell", "apply_patch", "view_image", "web__run"}
# The argument that holds the command, for the tools that run one. make_event() reads the first that is there.
_COMMAND_KEYS = ("command", "cmd", "script")
# Codex hands the project's AGENTS.md to the model as a user message. A file wrote it, not a person.
_INSTRUCTIONS = re.compile(r"# AGENTS\.md instructions for ([^\n]*)\n")


# Finding sessions

def _meta(path: Path) -> tuple[str, str, bool]:
    """(thread id, parent thread id, marked) from the first line of a rollout. Either ID may be ''.

    `marked` is true when the line says where the thread came from, as current Codex does: thread_source, or a
    source that names the sub-agent.
    """
    try:
        with open_log(path) as fh:
            line = fh.readline(_FIRST_LINE).removeprefix(b"\xef\xbb\xbf").decode("utf-8", errors="replace")
    except OSError:
        return "", "", False
    try:
        obj = json.loads(line)
        payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
        if obj.get("type") not in (None, "session_meta") or not isinstance(payload, dict):
            return "", "", False
        parent = payload.get("parent_thread_id") or payload.get("forked_from_id")
        source, thread = payload.get("source"), payload.get("thread_source")
        marked = (isinstance(thread, str) and bool(thread)) or (isinstance(source, dict) and "subagent" in source)
        return (str(payload.get("id") or ""), parent if isinstance(parent, str) else "", marked)
    except (ValueError, AttributeError, RecursionError):
        if not line.lstrip().startswith('{"timestamp"'):
            return "", "", False
        m = _PARENT.search(line)   # a first line too long to read whole still names the parent near its start
        return "", m.group(1) if m else "", bool(_MARK.search(line))


def discover(home: Path, environ: dict) -> list[SessionRef]:
    """One session per thread a person started, with the threads that Codex marks as grown out of it.

    A rollout is known by the ID in its file name, as Codex names it. What a file says about itself inside does not
    change which session it is: a file that claims another session's ID does not take that session's place, and
    two files under one ID are two sessions unless they are the same file twice. A thread joins the session it
    names as its parent only when its first line carries Codex's own mark of where it came from, and the session
    then says so in a note.
    """
    base = Path(environ["CODEX_HOME"]) if environ.get("CODEX_HOME") else home / ".codex"
    files: dict[str, list[tuple[Path, str, bool]]] = {}     # thread id -> (file, parent thread id, marked by Codex)
    for folder in ("sessions", "archived_sessions"):
        root = base / folder
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("rollout-*.jsonl")):
            m = _ID.search(path.stem)
            _, parent, marked = _meta(path)
            claims = files.setdefault(m.group(1) if m else path.stem, [])
            if not any(_same_file(path, other) for other, _, _ in claims):   # a copy in archived_sessions is read once
                claims.append((path, parent, marked))

    def root_of(tid: str) -> str:
        seen = set()
        while tid not in seen and len(files[tid]) == 1 and files[tid][0][2] and len(files.get(files[tid][0][1], ())) == 1:
            seen.add(tid)
            tid = files[tid][0][1]
        return tid

    refs: dict[tuple[str, int], SessionRef] = {}
    joined: dict[tuple[str, int], int] = {}
    for tid, claims in files.items():               # sorted by path, so in the order the threads began
        root = root_of(tid) if len(claims) == 1 else tid
        for n, (path, parent, marked) in enumerate(claims):
            key = (root, n)
            ref = refs.get(key)
            if ref is None:
                first = files[root][n][0]
                ref = refs[key] = SessionRef(AGENT, root, [first], _mtime(first), {"notes": []})
            if tid != root:
                ref.paths.append(path)
                joined[key] = joined.get(key, 0) + 1
            else:
                if len(claims) > 1:
                    ref.extra["notes"].append(f"{len(claims)} files with different content carry this session ID. "
                                              "Each is read as a session of its own")
                if parent and parent != tid:
                    known = parent[:8] if _ID.fullmatch(parent) else "another thread"
                    why = ("no rollout of that thread was found" if parent not in files
                           else "more than one file carries that ID" if len(files[parent]) > 1
                           else "more than one file carries this ID" if len(claims) > 1
                           else "it does not carry Codex's mark of where it came from" if not marked
                           else "the threads name each other")
                    ref.extra["notes"].append(f"This rollout names {known} as its parent thread. It is read on its own: {why}")
            ref.mtime = max(ref.mtime, _mtime(path))
    for key, count in joined.items():
        refs[key].extra["notes"].append(
            f"{count} other {'rollout names' if count == 1 else 'rollouts name'} this session as the parent thread and "
            f"{'is' if count == 1 else 'are'} read as part of it. The log list says which")
    return list(refs.values())


def _same_file(a: Path, b: Path) -> bool:
    try:
        return a.stat().st_size == b.stat().st_size and filecmp.cmp(a, b, shallow=False)
    except OSError:
        return False


# Reading one session

def parse(ref: SessionRef) -> Session:
    session = Session(AGENT, ref.id, list(ref.paths), notes=list(ref.extra.get("notes", [])))
    events: list[Event] = []
    seen: set[tuple] = set()                        # a forked thread starts with a copy of its parent's items
    for n, path in enumerate(ref.paths):
        thread = _Thread(session, events, seen, main=n == 0, alone=len(ref.paths) == 1)
        thread.read(path)
        seen |= thread.own
    if len(ref.paths) > 1 and all(e.ts for e in events):
        events.sort(key=lambda e: e.ts)             # stable: weaves each thread into one timeline
    for event in events:
        session.add(event)
    return session


class _Thread:
    """One rollout file."""

    def __init__(self, session: Session, events: list[Event], seen: set, main: bool, alone: bool = False):
        self.session, self.events, self.seen = session, events, seen
        self.alone = alone                          # the only file of its session: nothing can be a copy from another
        self.own: set[tuple] = set()                # items of this file. Only another file's items count as copies
        self.sub = not main
        self.pending: dict[str, Event] = {}         # call id -> event, for calls outside code mode
        self.scripts: dict[str, dict] = {}          # call id -> a code mode script that has not returned yet
        self.last: dict[str, Event] = {}            # call id -> the event a late result belongs to
        self.cells: dict[str, Event] = {}           # cell id -> the event of a script that is still running
        self.stored: dict = {}                      # store(key, value) made by earlier scripts
        self.helpers = Helpers()                   # what each stored helper was read as
        self.awaiting: dict[str, deque[Event]] = {}     # command text -> events written in a script, not yet run
        self.skipped = ""                           # a user message that was taken for Codex's own context
        self.echo = ("", "")                        # (where the last prompt came from, its text)
        self.first = True                           # no line of this file has been read yet

    def add(self, event: Event) -> Event:
        event.sub = self.sub
        if isinstance(event.output, str):
            event.output = kept(self.session, event.output)
        self.events.append(event)
        return event

    def read(self, path: Path) -> None:
        session, self.first = self.session, True
        for obj in iter_jsonl(path, session.problems):
            if obj is None:
                session.skipped_lines += 1
                continue
            with tolerant(session):
                ts = parse_ts(obj.get("timestamp"))
                kind, payload = obj.get("type"), obj.get("payload")
                if kind is not None and not isinstance(kind, str):
                    session.skipped_lines += 1          # a record with a type that is not a name is not read
                    continue
                if not isinstance(payload, dict):
                    # Early Codex versions wrote the item itself as the line, with no envelope.
                    if kind in _ITEM_TYPES:
                        kind, payload = "response_item", obj
                    elif "id" in obj and "timestamp" in obj and kind is None:
                        kind, payload = "session_meta", obj
                    else:
                        continue
                if kind == "session_meta":
                    if self.first:   # a forked thread repeats its parent's first line as its second
                        # A thread that joined another session is a helper's unless it says a person made it. A thread
                        # read on its own is a helper's only when it says so itself: naming a parent is not enough.
                        self.sub = _helper_thread(payload, self.sub)
                        if not self.sub or not session.cwd:
                            session.cwd = session.cwd or str(payload.get("cwd") or "")
                            session.version = session.version or str(payload.get("cli_version") or "")
                    self.first = False
                elif kind == "turn_context":
                    self.context(payload)
                elif kind == "response_item":
                    self.item(payload, ts)
                elif kind == "event_msg" and payload.get("type") == "item_completed":
                    if isinstance(payload.get("item"), dict):
                        self.completed(payload["item"], ts)
                    else:
                        session.skipped_lines += 1
                elif kind == "event_msg" and payload.get("type") == "mcp_tool_call_end":
                    self.mcp_end(payload, ts)
        for state in list(self.scripts.values()):   # the log stops before these scripts returned
            with tolerant(session):
                self.script_done(state, None)

    def context(self, payload: dict) -> None:
        """Settings of one turn. A sub-agent or the reviewer runs under its own, which say nothing about the session."""
        session = self.session
        if self.sub:
            return
        session.cwd = session.cwd or str(payload.get("cwd") or "")
        session.model = str(payload.get("model") or session.model)
        policy = payload.get("sandbox_policy")
        mode = policy.get("type") or policy.get("mode") if isinstance(policy, dict) else policy
        # Keeps the loosest setting the session ever ran with, as the Claude Code reader does.
        if payload.get("approval_policy") and session.approval != "never":
            session.approval = str(payload["approval_policy"])
        if mode and session.sandbox != "danger-full-access":
            session.sandbox = str(mode)

    # Items the model wrote

    def item(self, item: dict, ts) -> None:
        itype = item.get("type")
        if not isinstance(itype, str):
            self.session.skipped_lines += 1
            return
        call_id = str(item.get("call_id") or item.get("id") or "")
        # A forked thread starts with a copy of its parent's items. A copy has the same ID and the same content. A
        # file that only claims the ID of an item, with other content, is not a copy and is read.
        key = (itype, item.get("id") or item.get("call_id"), "" if self.alone else _digest(item))
        if not self.alone and isinstance(key[1], str) and key[1]:
            if key in self.seen:
                return
            self.own.add(key)
        if itype == "message":
            text = as_text(item.get("content")).strip()
            role = item.get("role")
            m = _INSTRUCTIONS.match(text) if role == "user" else None
            if m:
                where = m.group(1).strip().rstrip("\\/")
                path = where + ("\\" if "\\" in where else "/") + "AGENTS.md"
                self.add(Event(READ, ts=ts, tool="AGENTS.md", text=path, paths=[path], output=text[m.end():],
                               note="given to the model by Codex"))
            elif role == "user" and text and not self.sub:
                # Codex puts its own context into user messages, wrapped in tags. Those are not a person typing.
                if text.startswith("<"):
                    self.skipped = text
                elif self.echo[0] == "record" and _same_text(text, self.echo[1]):
                    self.echo = ("", "")            # Codex's own record of this prompt came first
                else:
                    self.prompt(text, ts, "message")
            elif role == "assistant" and text:
                self.add(Event(REPLY, ts=ts, text=text))
        elif itype == "function_call":
            name, namespace = str(item.get("name", "")), str(item.get("namespace") or "")
            args = as_args(item.get("arguments"))
            if name == "wait" and not namespace and str(args.get("cell_id")) in self.cells:
                self.pending[call_id] = self.cells[str(args["cell_id"])]    # more output from a running script
                return
            self.pending[call_id] = self.add(self.tool_event(name, args, namespace, ts))
        elif itype == "custom_tool_call":
            name = str(item.get("name", ""))
            raw = item.get("input")
            if name == "exec" and isinstance(raw, str):
                self.script(call_id, raw, ts)
                return
            args = {"input": raw} if name == "apply_patch" or not isinstance(raw, str) else as_args(raw)
            self.pending[call_id] = self.add(make_event(name, args, ts=ts))
        elif itype == "local_shell_call":
            action = item.get("action") if isinstance(item.get("action"), dict) else {}
            self.pending[call_id] = self.add(make_event("local_shell", {"command": action.get("command")}, ts=ts))
        elif itype == "web_search_call":
            action = item.get("action") if isinstance(item.get("action"), dict) else {}
            query = action.get("query") or action.get("url") or item.get("query") or ""
            self.add(Event(FETCH, ts=ts, tool="web_search", text=str(query)))
        elif itype in ("function_call_output", "custom_tool_call_output"):
            output, code = _output(item.get("output"))
            if call_id in self.scripts:
                self.script_done(self.scripts[call_id], output)
                return
            event = self.pending.get(call_id) or self.last.get(call_id)
            if event is None:
                return
            if code is not None:
                event.error = code != 0
            if event.kind != WRITE:
                self.more_output(event, _SCRIPT_HEAD.sub("", output, count=1) if _SCRIPT_HEAD.match(output) else output)

    def prompt(self, text: str, ts, origin: str) -> None:
        self.echo = (origin, text)
        self.add(Event(PROMPT, ts=ts, text=text))

    def tool_event(self, name: str, args: dict, namespace: str, ts) -> Event:
        """One tool call, named the way Codex names it outside or inside a script."""
        if not namespace and "__" in name and not name.startswith("mcp__"):
            namespace, name = name.split("__", 1)      # inside a script a namespace is part of the name: web__run
        if name in _AGENT_TOOLS and namespace in ("", "collaboration"):
            who = str(args.get("task_name") or args.get("target") or "")
            return Event(SUBAGENT, ts=ts, tool=name, text=": ".join(x for x in (who, str(args.get("message") or "")) if x),
                         args=args)
        if name == "write_stdin" and not namespace:
            if args.get("chars") in ("", None):         # only asks a running command for more of its output
                return Event(TOOL, ts=ts, tool=name, text=_compact(args), args=args)
            typed = args["chars"] if isinstance(args["chars"], str) else _compact({"chars": args["chars"]})
            return Event(COMMAND, ts=ts, tool=name, text=typed, args=args)
        if namespace == "web":
            return Event(FETCH, ts=ts, tool=f"web.{name}", text=_web_text(args), args=args)
        if name == "view_image" and not namespace:
            return Event(READ, ts=ts, tool=name, text=str(args.get("path") or ""),
                         paths=[args["path"]] if isinstance(args.get("path"), str) else [], args=args)
        event = make_event(name, args, namespace=namespace if namespace.startswith("mcp__") else "", ts=ts)
        if namespace and event.kind == TOOL:
            event.tool, event.server = f"{namespace}.{name}", namespace    # analyse() reads the hosts such a call names
        return event

    # Code mode

    def script(self, call_id: str, source: str, ts) -> None:
        script = read_script(source, self.stored, self.helpers)
        state = {"id": call_id, "source": source, "ts": ts, "opaque": script.opaque, "helpers": script.helpers,
                 "events": [], "held": [], "queue": deque(), "items": 0}
        for call in script.calls:
            args = call.args if isinstance(call.args, dict) else (
                as_args(call.args) if isinstance(call.args, str) and call.name != "apply_patch" else {"input": call.args})
            if not _readable(call.name, call.args, args):
                # Shown as written. A call to a tool that Codex records is left to the record, when there is one.
                shown = {k: v for k, v in args.items() if known(v) and k != "..."} | {"input": call.source}
                event = self.tool_event(call.name, shown, "", ts)
                event.text = event.text if event.kind in (MCP, TOOL) else call.source or f"{call.name}()"
                event.note = "computed, shown as written"
                state["held"].append((event, _recorded(call.name)))
                continue
            event = self.add(self.tool_event(call.name, _plain(args), "", ts))
            state["events"].append(event)
            if event.kind == COMMAND and event.tool == "exec_command":
                self.awaiting.setdefault(event.text, deque()).append(event)
            elif event.kind in (WRITE, MCP, FETCH, READ):
                state["queue"].append(event)
        self.scripts[call_id] = state

    def script_done(self, state: dict, output: str | None) -> None:
        """The script returned, or the log ended. `output` is what the model was given back.

        Codex's records show every command, file change, MCP call and fetch that ran, whatever the script did to
        reach them. They do not show input typed with write_stdin, or a call to any other tool. So a script is
        followed when its text reads in full, or when it reached only tools that Codex records and Codex recorded
        something while it ran. One record does not vouch for a script that hid how it used the tools.
        """
        self.scripts.pop(state["id"], None)
        recorded = state["items"] > 0
        held = [event for event, by_record in state["held"] if not (recorded and by_record)]
        for event in held:
            state["events"].append(self.add(event))
        helpers_left = {t for t in state["helpers"] if not (recorded and _recorded(t))}
        if state["opaque"] or helpers_left:
            state["events"].append(self.add(Event(
                TOOL, ts=state["ts"], tool="exec", text=state["source"], note="script not followed")))
        elif not state["events"] or _holds_new_secret(state["source"], state["events"]):
            # The script itself is the event, as it was before blackbox read scripts: one that reached no tool is
            # still something the agent ran, and a credential written in it is in the log whatever became of it.
            state["events"].append(self.add(Event(TOOL, ts=state["ts"], tool="exec", text=state["source"])))
        if state["opaque"] or held or helpers_left:
            self.session.unread_scripts += 1
        cell = _CELL.match(output or "")
        output = _SCRIPT_HEAD.sub("", output or "", count=1) if not cell else output
        readers = [e for e in state["events"] if e.kind != WRITE]
        if readers:
            self.last[state["id"]] = readers[-1]
            if cell:
                self.cells[cell.group(1)] = readers[-1]     # still running: `wait` will bring the rest
            elif output:
                self.more_output(readers[-1], output)
        for event in state["events"]:                   # what was written but never logged as run stays as written
            queue = self.awaiting.get(event.text)
            if queue and event in queue and not cell:
                queue.remove(event)

    def more_output(self, event: Event, text: str) -> None:
        # What the model was given back is often what Codex recorded for the command. The same text is kept once.
        # A result already cut was counted when it was cut.
        if text and len(event.output or "") < MAX_RESULT and not (event.output and text.strip() in event.output):
            event.output = kept(self.session, f"{event.output}\n{text}" if event.output else text)

    # What Codex itself recorded

    def completed(self, item: dict, ts) -> None:
        itype, iid = item.get("type"), item.get("id")
        if itype not in ("UserMessage", "CommandExecution", "FileChange", "McpToolCall", "WebSearch", "Extension",
                         "ImageView"):
            return
        if itype == "Extension" and not str(item.get("kind", "")).startswith("web."):
            return
        if not self.alone and isinstance(iid, str) and iid:
            key = ("item", iid, _digest(item))
            if key in self.seen:
                return                              # the same record in another file of the thread: a copy
            self.own.add(key)
        if itype == "UserMessage":
            self.user_message(item, ts)
            return
        state = next(reversed(self.scripts.values()), None)     # the script that is running, if one is
        if state:
            state["items"] += 1
        known_call = self.pending.get(iid) if isinstance(iid, str) else None
        failed = item.get("status") in ("failed", "declined")

        if itype == "CommandExecution":
            text = command_text(item.get("command"))
            code = item.get("exit_code")
            output = as_text(item.get("aggregated_output") or "")
            queue = self.awaiting.get(text)
            event = known_call if known_call is not None and known_call.kind == COMMAND else (
                queue.popleft() if queue else None)
            if event is None:
                event = self.add(Event(COMMAND, ts=ts, tool="exec_command", text=text,
                                       args={"cmd": text, "workdir": item.get("cwd")}))
            argv = item.get("command")
            if isinstance(argv, list) and argv and isinstance(event.args, dict):
                # Codex names the program it ran the command with. That settles how to read the command.
                event.shell = re.split(r"[\\/]", str(argv[0]))[-1].lower().removesuffix(".exe")
                if state:
                    state["events"].append(event)
            event.error = failed or (isinstance(code, int) and not isinstance(code, bool) and code != 0)
            if not event.output:
                self.more_output(event, output)
            return

        kind = {"FileChange": WRITE, "McpToolCall": MCP, "ImageView": READ}.get(itype, FETCH)
        event = known_call if known_call is not None and known_call.kind == kind else None
        if event is None and state:
            event = next((e for e in state["queue"] if e.kind == kind
                          and (kind != MCP or _same_tool(e.tool, str(item.get("tool"))))), None)
            if event is not None:
                state["queue"].remove(event)
        fresh = event is None
        if fresh:
            event = self.add(Event(kind, ts=ts))
            if state:
                state["events"].append(event)
        event.error = event.error or failed
        if itype == "FileChange":
            changes = item.get("changes") if isinstance(item.get("changes"), dict) else {}
            paths = [str(p) for p in changes]
            paths += [str(c["move_path"]) for c in changes.values() if isinstance(c, dict) and c.get("move_path")]
            event.tool = event.tool or "apply_patch"
            event.paths, event.text, event.args = paths, ", ".join(paths), {"changes": changes}
        elif itype == "McpToolCall":
            result = item.get("result") if isinstance(item.get("result"), dict) else {}
            args = item.get("arguments") if isinstance(item.get("arguments"), dict) else {}
            event.server, event.tool = str(item.get("server") or event.server), str(item.get("tool") or event.tool)
            event.text, event.args = _compact(args), args
            event.error = event.error or result.get("isError") is True
            if not event.output:
                self.more_output(event, as_text(result.get("content")))
        elif itype == "ImageView":
            path = str(item.get("path") or "")
            event.tool, event.text, event.paths = event.tool or "view_image", path, [path] if path else []
        else:
            action = item.get("action") if isinstance(item.get("action"), dict) else {}
            what = action.get("url") or action.get("query") or item.get("query") or action.get("pattern") or ""
            if not what and isinstance(action.get("queries"), list):
                what = "; ".join(str(q) for q in action["queries"])
            event.tool = event.tool or "web_search"
            event.text = str(what) or event.text
            if not event.output:
                self.more_output(event, _results_text(item.get("results")))

    def user_message(self, item: dict, ts) -> None:
        """What a person sent, as Codex recorded it. The same prompt is usually there as a message too.

        This record is how a prompt that begins with '<' is told from the context Codex adds in tags.
        """
        if self.sub:
            return
        parts = item.get("content") if isinstance(item.get("content"), list) else []
        text = "\n".join(p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)).strip()
        if not text:
            return
        if self.echo[0] == "message" and _same_text(text, self.echo[1]):
            self.echo = ("", "")                    # already added from the message
            return
        origin = "" if _same_text(text, self.skipped) else "record"     # the message was set aside: no echo follows
        self.skipped = ""
        self.prompt(text, ts, origin)

    def mcp_end(self, payload: dict, ts) -> None:
        """Some versions log MCP calls as events. Skip them when the same call is already there as an item."""
        call = payload.get("invocation") if isinstance(payload.get("invocation"), dict) else {}
        server, tool = str(call.get("server") or ""), str(call.get("tool") or "")
        recent = self.events[-6:]
        if not tool or any(e.kind == MCP and e.tool == tool and e.server == server and e.output is not None
                           for e in recent):
            return
        for event in reversed(recent):
            if event.kind == MCP and event.tool == tool and event.output is None:
                event.output = kept(self.session, as_text(payload.get("result")))
                return
        self.add(Event(MCP, ts=ts, tool=tool, server=server, args=as_args(call.get("arguments")),
                       text=json.dumps(call.get("arguments") or {}, ensure_ascii=False),
                       output=as_text(payload.get("result"))))


def _output(raw: object) -> tuple[str, int | None]:
    """Output is a string, a JSON string with metadata, or an object."""
    if isinstance(raw, str) and raw.startswith("{"):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            pass
    if isinstance(raw, dict):
        meta = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
        code = meta.get("exit_code")
        if "output" in raw or "content" in raw:
            return (as_text(raw.get("output") if "output" in raw else raw.get("content")),
                    code if isinstance(code, int) else None)
    text = as_text(raw)
    m = re.match(r"Exit code: (\d+)", text)
    return text, int(m.group(1)) if m else None


def _helper_thread(meta: dict, default: bool) -> bool:
    """Whether a thread is a sub-agent or a reviewer, as its first line says. A thread a person forked is theirs.

    Current rollouts say where a thread came from: thread_source "user", "subagent" or "guardian_review", and a
    source that names the sub-agent. Older ones say neither. Such a thread is read as a session of its own, with
    its prompts and its settings, as blackbox read every rollout before it knew about threads.
    """
    source, thread = meta.get("source"), meta.get("thread_source")
    if isinstance(source, dict) and "subagent" in source:
        return True
    if isinstance(thread, str) and thread:
        return thread != "user"
    return default


def _digest(item: dict) -> str:
    try:
        text = json.dumps(item, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return ""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _holds_new_secret(source: str, events: list[Event]) -> bool:
    """True when the script's text holds a credential that none of the events read from it shows."""
    found = {fingerprint for _, fingerprint in find_secrets(source)}
    return bool(found) and not found <= {fp for e in events for _, fp in find_secrets(e.text)}


def _recorded(tool: str) -> bool:
    return tool in _RECORDED or tool.startswith("mcp__")


def _readable(name: str, raw: object, args: dict) -> bool:
    """True when a call's arguments are written out far enough to say what it does.

    A command must be there as text. Other arguments, such as a computed max_output_tokens, may be computed. A
    variable, a spread ({...a}) or a computed key ({[k]: v}) could hold the command, so none of them is.
    """
    if raw is UNKNOWN or "..." in args:
        return False
    if name == "exec_command":
        command = next((args[k] for k in _COMMAND_KEYS if k in args), None)
        return isinstance(command, (str, list)) and known(command)
    if name == "write_stdin":
        return "chars" not in args or isinstance(args["chars"], str) or args["chars"] is None
    return known(raw)


def _plain(value: object) -> object:
    """A script's arguments with anything computed left out."""
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items() if v is not UNKNOWN}
    if isinstance(value, list):
        return [_plain(v) for v in value if v is not UNKNOWN]
    return value


def _web_text(args: dict) -> str:
    """web.run takes lists: search_query [{q}], open [{ref_id}], find [{pattern, ref_id}]."""
    bits = []
    for key, fields in (("search_query", ("q",)), ("image_query", ("q",)), ("open", ("ref_id",)),
                        ("click", ("ref_id",)), ("find", ("ref_id", "pattern"))):
        for entry in args.get(key) if isinstance(args.get(key), list) else []:
            if isinstance(entry, dict):
                bits.append(" ".join(str(entry[f]) for f in fields if entry.get(f) not in (None, "")))
    return "; ".join(b for b in bits if b) or _compact(args)


def _results_text(results: object) -> str:
    out = []
    for r in results if isinstance(results, list) else []:
        if isinstance(r, dict):
            out.append(" ".join(str(r[k]) for k in ("title", "url", "snippet", "text") if isinstance(r.get(k), str)))
    return "\n".join(o for o in out if o)


def _same_tool(written: str, logged: str) -> bool:
    """A script names a tool as a JavaScript identifier, so github.fetch_commit is written github_fetch_commit."""
    return re.sub(r"\W", "_", written) == re.sub(r"\W", "_", logged)


def _same_text(a: str, b: str) -> bool:
    return bool(a and b) and (a == b or a in b or b in a)
