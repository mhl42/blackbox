"""Turn a tool name and its arguments into one kind of event, whichever agent logged it."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Iterator

from ..model import COMMAND, FETCH, MCP, READ, SEARCH, SUBAGENT, TOOL, WRITE, Event

_SHELL = {"bash", "shell", "shell_command", "exec_command", "local_shell", "local_shell_call", "run_shell_command",
          "run_terminal_cmd", "run_terminal_command", "run_terminal_command_v2", "terminal", "unified_exec",
          "container.exec"}
_READ = {"read", "read_file", "read_file_v2", "read_many_files", "view", "view_image", "notebookread"}
_WRITE = {"write", "edit", "multiedit", "notebookedit", "write_file", "replace", "edit_file", "edit_file_v2",
          "strreplace", "search_replace", "apply_patch", "delete", "delete_file", "create_file", "editnotebook"}
_SEARCH = {"glob", "grep", "ls", "list_directory", "list_dir", "search_file_content", "codebase_search",
           "grep_search", "file_search", "glob_file_search", "semanticsearch", "toolsearch"}
_FETCH = {"webfetch", "web_fetch", "fetch", "websearch", "web_search", "google_web_search", "web_search_call"}
_SUBAGENT = {"task", "agent", "spawn_agent"}

_PATH_KEYS = ("file_path", "path", "absolute_path", "notebook_path", "target_file", "targetFile",
              "relativeWorkspacePath", "filePath", "target_notebook")
_PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$", re.MULTILINE)


def iter_jsonl(path: Path) -> Iterator[dict | None]:
    """Each line as a dict. A line that cannot be read yields None so the caller can count it."""
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    yield None
                    continue
                yield obj if isinstance(obj, dict) else None
    except OSError:
        return


def as_text(value: object) -> str:
    """Flatten the shapes agents use for message and result content into plain text."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "\n".join(t for t in (as_text(v) for v in value) if t)
    if isinstance(value, dict):
        for key in ("text", "output", "content", "stdout", "result", "response", "functionResponse"):
            if key in value:
                text = as_text(value[key])
                if key == "stdout" and value.get("stderr"):
                    text += "\n" + as_text(value["stderr"])
                return text
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def as_args(value: object) -> dict:
    """Arguments arrive as a dict or as a JSON string."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except ValueError:
            return {"input": value}
        return parsed if isinstance(parsed, dict) else {"input": parsed}
    return {}


def command_text(value: object) -> str:
    """A command given as a string or as an argv list. Unwraps `bash -lc '...'`."""
    if isinstance(value, str):
        return value
    if isinstance(value, list) and value:
        argv = [str(v) for v in value]
        if len(argv) >= 3 and Path(argv[0]).name in {"bash", "sh", "zsh"} and argv[1] in {"-lc", "-c", "-ic"}:
            return argv[2]
        return shlex.join(argv)
    return ""


def patch_paths(patch: str) -> list[str]:
    return [p.strip() for p in _PATCH_FILE.findall(patch)]


def split_mcp(name: str, namespace: str = "") -> tuple[str, str] | None:
    """(server, tool) when the name says this is an MCP tool."""
    if namespace:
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
        if key == "apply_patch":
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
    except (TypeError, ValueError):
        return str(args)
