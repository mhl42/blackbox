"""Claude Code: one JSONL transcript per session under ~/.claude/projects/<project>/."""

from __future__ import annotations

import hashlib
import os
import stat
import time
from fnmatch import fnmatch
from pathlib import Path

from ..model import PROMPT, REPLY, TOOL, WRITE, Event, Session, SessionRef
from ..util import parse_ts
from .common import MAX_FILE, as_args, as_text, iter_jsonl, kept, make_event, open_log, tolerant

AGENT = "Claude Code"


def roots(home: Path, environ: dict) -> list[Path]:
    custom = environ.get("CLAUDE_CONFIG_DIR")
    return [Path(custom) / "projects"] if custom else [home / ".claude" / "projects"]


def discover(home: Path, environ: dict) -> list[SessionRef]:
    """One session per transcript, with the files of its sub-agents.

    A session is known by the name of its file. A transcript does not take the place of another because it carries
    its name: two files with one name in two folders are two sessions, and each says so in a note, unless they are
    the same file twice. A folder that is a link is read when it leads to a folder inside the agent's own. A project
    folder that is a link out of it is not followed, and is listed as something that was not read.
    """
    named: dict[str, list[Path]] = {}           # file name -> the transcripts that carry it, in the order of paths
    side: list[tuple[str, Path, Path]] = []     # (session ID, sub-agent file, where the transcript of its session lies)
    unread: list[SessionRef] = []
    for root in roots(home, environ):
        if not root.is_dir():
            continue
        logs, links = _logs(root)
        for path in sorted(logs):
            parts = path.relative_to(root).parts
            if "subagents" in parts and len(parts) >= 4:
                # <project>/<session>/subagents/agent-x.jsonl
                side.append((parts[-3], path, path.parents[2] / f"{parts[-3]}.jsonl"))
            elif path.name.startswith("agent-"):
                sid = _first_session_id(path)     # older layout: beside the main transcript
                side.append((sid, path, path.parent / f"{sid}.jsonl"))
            else:
                named.setdefault(path.stem, []).append(path)
        for path in links:
            name = path.relative_to(root).as_posix()
            # When the transcripts behind it were last written cannot be known without reading them, so it is taken
            # to be new: a run with --since still says that it was not read.
            unread.append(SessionRef(AGENT, name, [path], time.time(), {
                "problem": f"{name} is a link that leads out of the agent's folders, and what lies there was not read",
            }))
    refs: dict[str, list[SessionRef]] = {}
    for name, paths in named.items():
        if len(paths) > 1:
            paths = _apart(paths)
        refs[name] = [SessionRef(AGENT, name, [path], _mtime(path)) for path in paths]
        if len(paths) > 1:
            for ref in refs[name]:
                ref.extra["notes"] = [f"{len(paths)} files with different content carry this session ID. "
                                      "Each is read as a session of its own"]
    owner = {ref.paths[0]: ref for claims in refs.values() for ref in claims}
    for parent, path, beside in side:
        claims = refs.get(parent) or refs.setdefault(path.stem, [SessionRef(AGENT, path.stem, [], 0.0)])
        # Where two transcripts share the name, the one where Claude Code puts the transcript of this sub-agent's
        # session. Else the last, as before.
        ref = owner.get(beside) or claims[-1]
        ref.paths.append(path)
        ref.mtime = max(ref.mtime, _mtime(path))
    return [ref for claims in refs.values() for ref in claims] + unread


def _logs(root: Path) -> tuple[list[Path], list[Path]]:
    """(every *.jsonl under root, every project folder that is a link out of the agent's folder).

    root.rglob("*.jsonl") named the same files, but it enters no folder that is a link and says nothing about it,
    so a project folder that was moved elsewhere and linked back was passed over. Here a folder that is a link is
    read when it leads to a folder inside the agent's own (~/.claude, or where the projects folder itself leads),
    and its files are named by their path through the link. A link that leads out of the agent's folder is not
    followed, as in collect: whoever can write a log folder can write a link, and behind it can lie the whole disk.
    Where the project folders lie, such a link, to a folder or to nothing that can be seen, is returned, so that a
    report says it was not read: it can hold transcripts. A link further down, such as a project's memory folder
    kept with a person's other notes, and a link to a file or a device, are passed over, as rglob() passed them.
    A junction on Windows is followed wherever it leads, as rglob() went through one and collect copies what lies
    behind one. Each folder is read once, whatever leads to it, so neither can make a loop.
    """
    own = [Path(_real(root.parent)), Path(_real(root))]
    logs: list[Path] = []
    links: list[Path] = []
    junctions: set[Path] = set()
    left: list[Path] = []
    done: set[str] = set()                      # the folders that were read, by their real paths

    def read(top: Path, real: str) -> None:
        folders = [(top, real)]
        while folders:
            folder, real = folders.pop()
            if os.path.normcase(real) in done:
                continue
            done.add(os.path.normcase(real))
            try:
                with os.scandir(folder) as found:
                    entries = list(found)
            except OSError:
                continue                        # as rglob(): a folder that cannot be listed
            for entry in entries:
                path = folder / entry.name
                if fnmatch(entry.name, "*.jsonl"):
                    logs.append(path)           # whatever it is. What is not a file is said when it is read
                if _true(entry.is_symlink):
                    if not _true(entry.is_file):
                        links.append(path)      # to a folder, or to nothing that can be seen from here
                elif _true(entry.is_dir):
                    if _junction(entry):
                        links.append(path)
                        junctions.add(path)
                    else:
                        folders.append((path, os.path.join(real, entry.name)))

    read(root, _real(root))
    while links:                                # after the folders themselves. One that is read can add its own
        batch, links[:] = sorted(links), []     # in the order of their paths, whatever order the system lists them in
        for path in batch:
            try:
                real = os.path.realpath(path)
            except (OSError, ValueError):
                real = ""                       # where it leads cannot be said, so it is not followed
            if os.path.normcase(real) in done:
                continue                        # what it leads to was read under its own name
            if path in junctions or any(Path(real).is_relative_to(folder) for folder in own):
                if os.path.isdir(path):
                    read(path, real)
            elif (len(path.relative_to(root).parts) == 1 and (os.path.isdir(path) or not os.path.exists(path))
                  and not fnmatch(path.name, "*.jsonl")):   # one named as a log is read as a log, and that says what it is
                left.append(path)
    return logs, left


def _real(path: Path) -> str:
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return os.path.abspath(path)


def _true(check) -> bool:
    """What a directory entry says of itself, and False when it cannot be asked."""
    try:
        return bool(check())
    except OSError:
        return False


def _junction(entry: os.DirEntry) -> bool:
    """True on Windows for a folder that leads elsewhere and is not a symbolic link: a junction, for one."""
    if os.name != "nt":
        return False
    return bool(_true(lambda: entry.stat(follow_symlinks=False).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT))


def _apart(paths: list[Path]) -> list[Path]:
    """Of files with one name, those that differ in content. Of the same file twice, the later path is kept.

    A copy of a project folder holds every transcript again, and it is read once, as it was before. Only files of
    the same size are read to tell them apart, each of them once, so the work grows with their size and not with
    the square of their number.
    """
    sized: dict[int, list[Path]] = {}
    for path in paths:
        sized.setdefault(_size(path), []).append(path)
    apart: list[Path] = []
    for size, same in sized.items():
        apart += same if len(same) == 1 or size < 0 else {_digest(path): path for path in same}.values()
    return sorted(apart)


def _size(path: Path) -> int:
    """The size of a regular file, or -1 for what is not one or cannot be looked at: that is a copy of nothing."""
    try:
        status = os.stat(path)
    except OSError:
        return -1
    return status.st_size if stat.S_ISREG(status.st_mode) else -1


def _digest(path: Path) -> object:
    """The hash of what a reader reads of the file: no more than MAX_FILE bytes, as iter_jsonl()."""
    digest, read = hashlib.sha256(), 0
    try:
        with open_log(path) as fh:
            while read <= MAX_FILE and (chunk := fh.read(1 << 20)):
                digest.update(chunk)
                read += len(chunk)
    except OSError:
        return path                             # it cannot be read, so it is a copy of nothing
    return digest.digest()


def parse(ref: SessionRef) -> Session:
    session = Session(AGENT, ref.id, list(ref.paths), notes=list(ref.extra.get("notes", [])))
    if ref.extra.get("problem"):                    # a link that was not followed
        session.problems.append(str(ref.extra["problem"]))
        return session
    seen: dict[str, bytes] = {}                     # uuid -> digest of the line that carried it first
    reused = 0
    events: list[Event] = []
    for path in ref.paths:
        pending: dict[str, Event] = {}
        for obj, digest in iter_jsonl(path, session.problems, digests=True):
            if obj is None:
                session.skipped_lines += 1
                continue
            with tolerant(session):
                uuid = obj.get("uuid")
                if isinstance(uuid, str):
                    # A resumed session repeats lines of the one before it, byte for byte. Such a copy is read once.
                    # A line that only carries the uuid of an earlier one is another line: it is read, and noted.
                    earlier = seen.get(uuid)
                    if earlier is None:
                        seen[uuid] = digest
                    elif earlier == digest:
                        continue
                    else:
                        reused += 1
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
                    session.skipped_lines += content is not None    # neither text nor a list of blocks
                    continue
                if kind == "assistant" and isinstance(message.get("model"), str) and not message["model"].startswith("<"):
                    session.model = message["model"]
                for block in blocks:
                    if not isinstance(block, dict):
                        session.skipped_lines += 1
                        continue
                    btype = block.get("type")
                    if btype == "text" and str(block.get("text", "")).strip():
                        text = str(block["text"]).strip()
                        if kind == "assistant":
                            events.append(Event(REPLY, ts=ts, text=text, sub=sub))
                        elif not sub and not obj.get("isMeta") and not obj.get("isCompactSummary"):
                            source = _not_typed(obj)
                            if source:      # Claude Code put this text there, for example when a background task ended
                                events.append(Event(TOOL, ts=ts, tool=source, text="", output=text))
                            else:
                                events.append(Event(PROMPT, ts=ts, text=text))
                    elif btype == "tool_use" and kind == "assistant":
                        event = make_event(str(block.get("name", "")), as_args(block.get("input")), ts=ts, sub=sub)
                        events.append(event)
                        if isinstance(block.get("id"), str):
                            pending[block["id"]] = event
                    elif btype == "tool_result" and kind == "user":
                        event = pending.get(str(block.get("tool_use_id")))
                        if event is not None:
                            event.error = bool(block.get("is_error"))
                            # What a write tool returns is the agent's own text, not something it read.
                            event.output = None if event.kind == WRITE else kept(session, as_text(block.get("content")))
    if reused:
        session.notes.append(f"{reused} line{'' if reused == 1 else 's'} carried the uuid of an earlier line with other "
                             "content. Each was read as a line of its own")
    if len(ref.paths) > 1 and all(e.ts for e in events):
        events.sort(key=lambda e: e.ts)  # stable: weaves sub-agent work into the main timeline
    for event in events:
        session.add(event)
    return session


def _not_typed(obj: dict) -> str:
    """Where a user-role text came from when a person did not type it, or ''.

    Recent versions say so on the line: "origin": {"kind": "human"} for a person, or another kind such as
    "task-notification", with "promptSource": "system". Older lines carry neither and are taken as typed.
    """
    origin = obj.get("origin")
    kind = origin.get("kind") if isinstance(origin, dict) else origin
    if isinstance(kind, str) and kind and kind != "human":
        return kind
    return "system" if obj.get("promptSource") == "system" else ""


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
