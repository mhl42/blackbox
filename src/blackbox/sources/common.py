"""Turn a tool name and its arguments into one kind of event, whichever agent logged it."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import stat
from pathlib import Path
from typing import BinaryIO, Iterator

from ..model import COMMAND, FETCH, MCP, READ, SEARCH, SUBAGENT, TOOL, WRITE, Event, Session

# A log is written by the agent, on a machine the agent controls, so its size and shape are not to be trusted.
MAX_LINE = 64_000_000       # bytes of one line that are held whole. A longer line is read with its long texts cut
MAX_TEXT = 1_000_000        # bytes kept of each text in a line longer than MAX_LINE
MAX_FILE = 16_000_000_000   # bytes read from one log
MAX_RESULT = 400_000        # characters of one tool result that are kept. The rules read no further than this
MAX_WHOLE = 256_000_000     # bytes of a log that is one JSON document and has to be read whole
_DEPTH = 60                 # lists inside lists in message content. Deeper than this is not a message

# Names are compared in lower case. Claude Code on Windows has a PowerShell tool beside Bash, and Monitor runs a
# command and watches its output. Cursor's agent writes ReadFile, rg, ApplyPatch and Subagent.
_SHELL = {"bash", "shell", "shell_command", "exec_command", "local_shell", "local_shell_call", "run_shell_command",
          "run_terminal_cmd", "run_terminal_command", "run_terminal_command_v2", "terminal", "unified_exec",
          "container.exec", "powershell", "monitor"}
_READ = {"read", "read_file", "read_file_v2", "read_many_files", "view", "view_image", "notebookread", "readfile"}
_WRITE = {"write", "edit", "multiedit", "notebookedit", "write_file", "replace", "edit_file", "edit_file_v2",
          "strreplace", "search_replace", "apply_patch", "applypatch", "delete", "delete_file", "create_file",
          "editnotebook"}
_SEARCH = {"glob", "grep", "ls", "list_directory", "list_dir", "search_file_content", "codebase_search",
           "grep_search", "file_search", "glob_file_search", "semanticsearch", "toolsearch", "rg",
           "ripgrep_raw_search", "semantic_search_full"}
_FETCH = {"webfetch", "web_fetch", "fetch", "websearch", "web_search", "google_web_search", "web_search_call"}
_SUBAGENT = {"task", "agent", "spawn_agent", "subagent", "task_v2"}
_PATCH = {"apply_patch", "applypatch"}

_PATH_KEYS = ("file_path", "path", "absolute_path", "notebook_path", "target_file", "targetFile",
              "relativeWorkspacePath", "filePath", "target_notebook")
_PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$", re.MULTILINE)


def open_log(path: Path) -> BinaryIO:
    """Open a log to read its bytes. Only a regular file is opened.

    Anything can sit where a log should be. Opening a FIFO waits until someone writes to it, and a link to
    /dev/zero never ends. Either would stop a scan without an error.
    """
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise OSError("not a regular file")     # checked before it is opened: opening a device can itself act
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        os.close(fd)
        raise
    if not regular:
        os.close(fd)
        raise OSError("not a regular file")
    return os.fdopen(fd, "rb")


def read_problem(path: Path, exc: BaseException) -> str:
    """One line for the report about a log that could not be read. The file is named without its folder."""
    reason = "it is not a regular file" if str(exc) == "not a regular file" else type(exc).__name__
    return f"could not read {path.name}: {reason}"


class _Shortener:
    """Copies a line that is too long to hold, with every text in it cut to MAX_TEXT bytes.

    What makes a line of a log that long is one text: a file that was read, a picture, or padding put there so
    that the line is passed over. The command on such a line is short. So the line is read piece by piece, the
    start of every text is kept and the rest is dropped, and what is left is read as the line. Memory stays
    bounded: at most MAX_LINE bytes are kept, and a line that still does not fit is given up.
    """

    # The inside of a JSON text, up to its closing quote. Possessive, so that nothing is kept to go back to: a text of
    # 32 million escapes took 3.7 GB.
    _BODY = re.compile(rb'(?:[^"\\]++|\\.)*+', re.DOTALL)
    _HALF_ESCAPE = re.compile(rb"u[0-9a-fA-F]{0,3}\Z")

    def __init__(self) -> None:
        self.out = bytearray()
        self.in_text, self.kept, self.carry = False, 0, b""
        self.cut = 0                # texts that were longer than MAX_TEXT
        self.failed = False

    def feed(self, piece: bytes) -> None:
        if self.failed:
            return
        data, self.carry = (self.carry + piece if self.carry else piece), b""
        pos, n = 0, len(data)
        while pos < n:
            if not self.in_text:
                quote = data.find(b'"', pos)
                self.out += data[pos:n if quote < 0 else quote + 1]
                if quote < 0:
                    break
                pos, self.in_text, self.kept = quote + 1, True, 0
                continue
            end = self._BODY.match(data, pos).end()
            if end == n or data[end] != 0x22:           # the text goes on in the next piece
                end = self._whole_escapes(data, pos, end)
                self.carry = data[end:]
                self._take(data, pos, end)
                break
            self._take(data, pos, end)
            self.out += b'"'
            pos, self.in_text = end + 1, False
        if len(self.out) > MAX_LINE or len(self.carry) > 16:
            self.failed = True
            self.out.clear()

    @classmethod
    def _whole_escapes(cls, data: bytes, start: int, end: int) -> int:
        """`end` moved back so that no escape (a backslash and what it takes) is split there."""
        m = cls._HALF_ESCAPE.search(data, max(start, end - 4), end)
        at = m.start() if m else end
        run = at
        while run > start and data[run - 1] == 0x5C:
            run -= 1
        if (at - run) % 2:                              # an odd run of backslashes: the last one starts an escape
            return at - 1
        return end

    def _take(self, data: bytes, start: int, end: int) -> None:
        room = MAX_TEXT - self.kept
        if end - start <= room:
            self.out += data[start:end]
            self.kept += end - start
            return
        if self.kept < MAX_TEXT:
            stop = self._whole_escapes(data, start, start + max(room, 0))
            self.out += data[start:stop]
        if self.kept <= MAX_TEXT:
            self.cut += 1
        self.kept = MAX_TEXT + 1

    def line(self) -> bytes | None:
        return None if self.failed or self.in_text or self.carry else bytes(self.out)


def iter_jsonl(path: Path, problems: list[str] | None = None, digests: bool = False) -> Iterator:
    """Each line as a dict. A line that cannot be read yields None so the caller can count it.

    A file that cannot be opened, or is larger than a log can be, is noted in `problems`, so that a session
    which seems empty is not taken for one where nothing happened. A line too long to hold is read with its long
    texts cut short, so that the command on it is still reported, and `problems` says which line that was.

    With `digests`, each item is (line, digest of the line's bytes), so that a caller can tell a copy of a line
    from another line under the same ID.
    """
    problems = [] if problems is None else problems
    try:
        with open_log(path) as fh:
            read, first, number = 0, True, 0
            while read <= MAX_FILE:
                line = fh.readline(MAX_LINE + 1)
                if not line:
                    return
                read += len(line)
                number += 1
                if len(line) > MAX_LINE and not line.endswith(b"\n"):
                    short = _Shortener()
                    while line and read <= MAX_FILE:
                        short.feed(line)
                        if line.endswith(b"\n"):
                            break
                        line = fh.readline(1 << 20)
                        read += len(line)
                    line = short.line()
                    where = f"line {number} of {path.name} is longer than {MAX_LINE // 1_000_000} MB"
                    try:
                        obj = json.loads(line.decode("utf-8", errors="replace")) if line else None
                    except (ValueError, RecursionError):
                        obj = None
                    if not isinstance(obj, dict):
                        problems.append(f"{where} and could not be read, so what it holds is missing")
                        yield (None, b"") if digests else None
                        continue
                    problems.append(f"{where}: {short.cut} of its texts {'was' if short.cut == 1 else 'were'} read only "
                                    f"to the first {MAX_TEXT:,} bytes")
                    yield (obj, hashlib.blake2b(line, digest_size=12).digest()) if digests else obj
                    continue
                if first:
                    line, first = line.removeprefix(b"\xef\xbb\xbf"), False    # a byte order mark is not content
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line.decode("utf-8", errors="replace"))
                except (ValueError, RecursionError):
                    obj = None
                obj = obj if isinstance(obj, dict) else None
                yield (obj, hashlib.blake2b(line, digest_size=12).digest()) if digests else obj
            problems.append(f"{path.name} is larger than {MAX_FILE // 1_000_000_000} GB: the rest was not read")
    except OSError as exc:
        problems.append(read_problem(path, exc))


def kept(session: Session, text: str | None) -> str | None:
    """A tool result as a reader keeps it: at most MAX_RESULT characters, and counted when it was longer.

    A log of large results would otherwise be held in memory whole. The rules never read past MAX_RESULT, and a
    report says how many results were cut, so that text past the cut is not taken for text that was checked.
    """
    if text is not None and len(text) > MAX_RESULT:
        session.cut_results += 1
        return text[:MAX_RESULT]
    return text


class tolerant:
    """Wraps the reading of one record. A record that breaks the reader is skipped and counted.

    One line written to crash a reader would otherwise hide every line after it, and every other session.
    """

    def __init__(self, session: Session):
        self.session = session

    def __enter__(self) -> "tolerant":
        return self

    def __exit__(self, kind, exc, tb) -> bool:
        if kind is None or not issubclass(kind, Exception):
            return False
        self.session.skipped_lines += 1
        return True


def as_text(value: object, depth: int = 0) -> str:
    """Flatten the shapes agents use for message and result content into plain text."""
    if value is None or depth > _DEPTH:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "\n".join(t for t in (as_text(v, depth + 1) for v in value) if t)
    if isinstance(value, dict):
        for key in ("text", "output", "content", "stdout", "result", "response", "functionResponse"):
            if key in value:
                text = as_text(value[key], depth + 1)
                if key == "stdout" and value.get("stderr"):
                    text += "\n" + as_text(value["stderr"], depth + 1)
                return text
        return _compact(value)
    return str(value)


def as_args(value: object) -> dict:
    """Arguments arrive as a dict or as a JSON string."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (ValueError, RecursionError):
            return {"input": value}
        return parsed if isinstance(parsed, dict) else {"input": parsed}
    return {}


_SHELL_FLAG = {"bash": {"-lc", "-c", "-ic"}, "sh": {"-lc", "-c", "-ic"}, "zsh": {"-lc", "-c", "-ic"},
               "powershell": {"-command", "-c"}, "pwsh": {"-command", "-c"}, "cmd": {"/c", "/k"}}


def command_text(value: object) -> str:
    """A command given as a string or as an argv list. Unwraps `bash -lc '...'` and `powershell.exe -Command '...'`."""
    if isinstance(value, str):
        return value
    if isinstance(value, list) and value:
        argv = [str(v) for v in value]
        shell = re.split(r"[\\/]", argv[0])[-1].lower().removesuffix(".exe")
        flags = _SHELL_FLAG.get(shell)
        if flags and len(argv) >= 3:
            # The script follows the flag. PowerShell and cmd take other switches first, such as -NoProfile.
            at = next((i for i, a in enumerate(argv[1:], 1) if a.lower() in flags), 0)
            if at and at + 1 < len(argv) and (shell not in ("bash", "sh", "zsh") or at == 1):
                return argv[at + 1] if at + 2 == len(argv) else " ".join(argv[at + 1:])
        return shlex.join(argv)
    return ""


def patch_paths(patch: str) -> list[str]:
    return [p.strip() for p in _PATCH_FILE.findall(patch)]


def split_mcp(name: str, namespace: str = "") -> tuple[str, str] | None:
    """(server, tool) when the name says this is an MCP tool."""
    if namespace.startswith("mcp__"):     # Codex has other namespaces too, such as collaboration and clock
        server = namespace.removeprefix("mcp__").strip("_")
        return (server or namespace, name)
    if name.startswith("mcp__"):
        server, _, tool = name[5:].partition("__")
        return (server, tool or server)
    if name.startswith("mcp_") and name.count("_") >= 2:
        server, _, tool = name[4:].partition("_")
        return (server, tool)
    return None


def make_event(name: str, args: dict, *, namespace: str = "", **extra) -> Event:
    """Classify one tool call."""
    # Cursor wraps some calls: {"namespace": "cursor", "toolName": "WebFetch", "arguments": {...}}.
    # Its own tools are in the namespace "cursor". Any other namespace is a server that offers the tool.
    # Unwrapped in a loop: a call wrapped thousands of times is still the call inside it.
    while name.lower() in {"calldynamictool", "call_dynamic_tool"} and (args.get("toolName") or args.get("tool_name")):
        space = str(args.get("namespace") or "")
        name, args = str(args.get("toolName") or args.get("tool_name")), as_args(args.get("arguments"))
        namespace = "" if space in ("", "cursor") else "mcp__" + space
    key = name.lower()
    mcp = split_mcp(name, namespace)
    if mcp is None and key in {"callmcptool", "call_mcp_tool"}:
        mcp = (str(args.get("server", "")), str(args.get("toolName") or args.get("tool") or ""))
    if mcp:
        server, tool = mcp
        return Event(MCP, tool=tool, server=server, text=_compact(args), args=args, **extra)

    if key in _SHELL:
        command = command_text(args.get("command") or args.get("cmd") or args.get("script") or "")
        if command.lstrip().startswith("apply_patch") or "*** Begin Patch" in command[:200]:
            paths = patch_paths(command)
            return Event(WRITE, tool="apply_patch", text=", ".join(paths), paths=paths, args=args, **extra)
        return Event(COMMAND, tool=name, text=command, args=args, **extra)
    if key in _WRITE:
        paths = _paths(args)
        if key in _PATCH:
            paths = patch_paths(str(args.get("input") or args.get("patch") or "")) or paths
        return Event(WRITE, tool=name, text=", ".join(paths), paths=paths, args=args, **extra)
    if key in _READ:
        paths = _paths(args)
        return Event(READ, tool=name, text=", ".join(paths), paths=paths, args=args, **extra)
    if key in _SEARCH:
        what = args.get("pattern") or args.get("query") or args.get("glob_pattern") or ""
        where = next((args[k] for k in ("path", "dir_path", "target_directory") if isinstance(args.get(k), str)), "")
        return Event(SEARCH, tool=name, text=" in ".join(str(x) for x in (what, where) if x), args=args, **extra)
    if key in _FETCH:
        target = next((args[k] for k in ("url", "query", "search_term", "searchTerm", "prompt")
                       if isinstance(args.get(k), str)), "")
        return Event(FETCH, tool=name, text=target, args=args, **extra)
    if key in _SUBAGENT:
        return Event(SUBAGENT, tool=name, text=str(args.get("description") or args.get("prompt") or ""),
                     args=args, **extra)
    return Event(TOOL, tool=name, text=_compact(args), args=args, **extra)


def _paths(args: dict) -> list[str]:
    for key in _PATH_KEYS:
        if isinstance(args.get(key), str) and args[key]:
            return [args[key]]
    for key in ("paths", "include", "file_paths"):
        if isinstance(args.get(key), list):
            return [str(p) for p in args[key]]
    return []


def _compact(args: dict) -> str:
    try:
        return json.dumps(args, ensure_ascii=False, separators=(",", ":")) if args else ""
    except (TypeError, ValueError, RecursionError):
        return "<arguments nested too deeply to show>"
