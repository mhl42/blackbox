"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, sources
from .analyse import analyse
from .collect import AGENT_FOLDERS, ArchiveError, collect, logged_home
from .model import Session, SessionRef, Severity
from .report import Clock, not_read, render_list, render_markdown, render_text, render_timeline, to_dict
from .util import PathDisplay, is_under, parse_since, redact, visible


def _filters(p: argparse.ArgumentParser, sessions: str = "*") -> None:
    if sessions:
        p.add_argument("sessions", nargs=sessions, metavar="SESSION",
                       help="session ID (or its first characters) or the path of a log file")
    p.add_argument("--since", default="7d", help="how far back to look: 36h, 7d, 2w, a date, or 'all' (default: 7d)")
    p.add_argument("--agent", action="append", choices=sorted(sources.READERS), help="only this agent (repeatable)")
    p.add_argument("--project", help="only sessions started in this folder or below it")
    p.add_argument("--home", type=Path, help="home folder to read (default: yours). Works on an unpacked `collect` archive")
    p.add_argument("--utc", action="store_true", help="show times in UTC instead of local time")


def _named(ref: SessionRef, start: str) -> bool:
    """True when a session's ID, or another name its reader knows it by, starts with what was asked for."""
    return any(isinstance(name, str) and name.startswith(start) for name in (ref.id, *ref.extra.get("names", ())))


def _stop(message: str) -> SystemExit:
    """Exit status 2: blackbox could not do what was asked. Status 1 is kept for findings under --fail-on."""
    print(f"blackbox: {message}", file=sys.stderr)
    return SystemExit(2)


class _Stopped(BaseException):
    """The process was told to end: SIGTERM from a supervisor, SIGHUP when the terminal closed."""

    def __init__(self, number: int):
        self.signal = number


class _stopped_by_signals:
    """While an archive is written, the signals that end a process raise instead, as Ctrl-C does, so that the half
    of an archive they would leave is taken away."""

    def __enter__(self):
        def stop(number, frame):
            raise _Stopped(number)
        self.before = {}
        for name in ("SIGTERM", "SIGHUP", "SIGBREAK"):
            number = getattr(signal, name, None)
            try:
                if number is not None and signal.getsignal(number) is signal.SIG_DFL:
                    self.before[number] = signal.signal(number, stop)
            except (ValueError, OSError):       # not the main thread: whoever started this one has the signals
                pass

    def __exit__(self, *exc) -> None:
        for number, handler in self.before.items():
            signal.signal(number, handler)


def _select(args) -> tuple[list[SessionRef], Path, str, float, list[str]]:
    home = (args.home or Path.home()).expanduser().resolve()
    wanted = list(getattr(args, "sessions", None) or [])
    paths = [Path(w).expanduser() for w in wanted if Path(w).expanduser().is_file()]
    ids = [w for w in wanted if not Path(w).expanduser().is_file()]
    refs = [sources.from_file(p.resolve()) for p in paths]
    scope, cutoff, problems = "named", 0.0, []
    if ids or not wanted:
        found, problems = sources.discover_all(home, dict(os.environ) if not args.home else {}, args.agent)
        if ids:
            matched = [r for r in found if any(_named(r, i) for i in ids)]
            missing = [i for i in ids if not any(_named(r, i) for r in found)]
            if missing:
                raise _stop(f"no session starts with {', '.join(missing)}. `blackbox list --since all` shows them.")
            refs += matched
        elif args.since == "all":
            refs, scope = found, "in total"
        else:
            try:
                since = parse_since(args.since, datetime.now(timezone.utc))
            except ValueError as exc:
                raise _stop(str(exc))
            cutoff = since.timestamp()
            refs = [r for r in found if r.mtime >= cutoff]
            scope = f"since {Clock(args.utc).day(since)}"
    return refs, home, scope, cutoff, problems


def _project_roots(value: str | None) -> list[str]:
    """The folder --project names, resolved on this machine and as it was typed.

    As typed, because logs copied from another machine name its folders: C:\\Users\\dev\\code on Linux, or
    /home/dev/code on Windows, where resolving would put a drive letter in front.
    """
    if not value:
        return []
    return list(dict.fromkeys([str(Path(value).expanduser().resolve()), value]))


def _parse_all(refs: list[SessionRef], project: str | None, cutoff: float = 0.0) -> tuple[list[Session], list[Session]]:
    """(sessions that were read, sessions of which nothing could be read)."""
    out, unread = [], []
    roots = _project_roots(project)
    for ref in refs:
        session = sources.read(ref)
        if not session.events:
            if session.problems or session.skipped_lines:
                unread.append(session)      # not an empty session: one blackbox could not read
            continue
        # Every chat in a Cursor database shares the database's file time, so check the chat's own time.
        if cutoff and ref.extra.get("db") and session.end and session.end.timestamp() < cutoff:
            continue
        if roots and not any(is_under(session.cwd, root) for root in roots):
            continue
        out.append(session)
    return sorted(out, key=lambda s: s.start.timestamp() if s.start else 0, reverse=True), unread


def _safe_streams() -> None:
    """Make sure a report can always be written to the screen, a pipe or a file.

    When output is piped or redirected, Python on Windows encodes it in the legacy code page and stops at the
    first character that is not in it. Session logs hold any text an agent read. So a stream that is not UTF-8
    is switched to UTF-8, unless PYTHONIOENCODING says the user chose otherwise, and a character that still
    cannot be encoded is written as an escape instead of raising.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            name = (getattr(stream, "encoding", None) or "").lower().replace("-", "").replace("_", "")
            if name != "utf8" and not os.environ.get("PYTHONIOENCODING"):
                stream.reconfigure(encoding="utf-8", errors="backslashreplace")
            else:
                stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass    # not a text stream that can be changed, such as one a test put in its place


def main(argv: list[str] | None = None) -> int:
    """Run a command. An error nobody foresaw ends with status 2, as anything that could not be read does: Python's own
    status for it is 1, which says that --fail-on found something."""
    _safe_streams()
    try:
        return _run(argv)
    except BrokenPipeError:         # `blackbox list | head`: the reader has gone, and nothing more can be written
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (AttributeError, OSError, ValueError):
            pass
        return 2
    except Exception:
        # The text of an error can hold text from a log.
        for line in traceback.format_exc().splitlines():
            print(visible(redact(line)), file=sys.stderr)
        print("blackbox: stopped by an error of its own. Nothing can be said about these logs.", file=sys.stderr)
        return 2


def _run(argv: list[str] | None) -> int:
    parser = argparse.ArgumentParser(
        prog="blackbox",
        description="Read the session logs of AI coding agents: what the agent ran, read and sent, and whether "
                    "something it read steered it.",
    )
    parser.add_argument("--version", action="version", version=f"blackbox {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="check sessions for signs of an incident")
    _filters(p)
    p.add_argument("-v", "--verbose", action="store_true", help="full Markdown report with evidence and activity")
    p.add_argument("--format", choices=["text", "md", "json"], default="text",
                   help="text: short summary (default); md: full report; json: everything")
    p.add_argument("-o", "--output", type=Path, help="write the report to a file")
    p.add_argument("--fail-on", choices=[s.value for s in Severity],
                   help="exit with status 1 if any finding is at or above this severity, and with status 2 if "
                        "any line of a log could not be read")

    p = sub.add_parser("list", help="list the sessions found")
    _filters(p, sessions="")

    p = sub.add_parser("timeline", help="show what one session did, in order")
    _filters(p, sessions="+")
    p.add_argument("-v", "--verbose", action="store_true", help="every event, with replies and the start of each result")

    p = sub.add_parser("collect", help="copy raw logs into one archive with a SHA-256 for every file")
    _filters(p)
    p.add_argument("-o", "--output", type=Path, required=True, help="archive to create, such as evidence.zip")

    args = parser.parse_args(argv)
    refs, home, scope, cutoff, problems = _select(args)
    # Logs unpacked from an archive name the home folder of the machine they were copied from.
    show, clock = PathDisplay(home, also=[logged_home(home)] if args.home else []), Clock(args.utc)

    if args.command == "collect":
        if args.output.exists():
            raise _stop(f"{args.output} already exists. Choose a new name so evidence is never overwritten.")
        folders = [home / name for name in AGENT_FOLDERS]
        if not args.home:       # as the readers do: the folders an agent was told to use are its own
            folders += [Path(os.environ[name]) for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME") if os.environ.get(name)]
        try:
            with _stopped_by_signals():
                manifest = collect(refs, home, args.output, folders)    # takes away its own half-written archive if it fails
        except FileExistsError:
            raise _stop(f"{args.output} already exists. Choose a new name so evidence is never overwritten.")
        except (KeyboardInterrupt, _Stopped) as exc:
            print(f"blackbox: stopped. {args.output} was not kept.", file=sys.stderr)
            raise SystemExit(128 + (exc.signal if isinstance(exc, _Stopped) else 2))
        except ArchiveError as exc:
            raise _stop(f"could not write {args.output}: {exc}. Nothing was kept.")
        except Exception as exc:
            raise _stop(f"could not write {args.output}: {type(exc).__name__}. Nothing was kept.")
        print(f"Wrote {args.output}: {len(manifest['files'])} files, sha256 {manifest['archive_sha256']}")
        links = sum(1 for entry in manifest["files"] if entry.get("link_to"))
        if links:
            print(f"{links} of them {'is a link' if links == 1 else 'are links'} to another file. manifest.json in the "
                  "archive says where each points.")
        twins = sum(1 for entry in manifest["files"] if entry.get("hard_links"))
        if twins:
            print(f"{twins} of them {'has' if twins == 1 else 'have'} another name on this disk (a hard link). "
                  "manifest.json in the archive marks each.")
        escaped = sum(1 for entry in manifest["skipped"] if entry.get("resolves_to"))
        if escaped:
            print(f"{escaped} {'is a link' if escaped == 1 else 'are links'} to a file outside the agent's folders or to "
                  "one that is not a log, and what such a link points to is not copied.")
        changed = sum(1 for entry in manifest["files"] if entry.get("changed_while_copied"))
        if changed:
            print(f"{changed} changed while {'it was' if changed == 1 else 'they were'} copied, so a session was still "
                  "running. Each sha256 is of the copy in the archive.")
        if manifest["skipped"]:
            print(f"{len(manifest['skipped'])} files were not copied. manifest.json in the archive says why.")
        for problem in problems:
            print(f"blackbox: {problem}", file=sys.stderr)
        print("The archive holds raw logs, with any secrets the agents saw. Store it as you would store those secrets.",
              file=sys.stderr)
        return 2 if manifest["skipped"] or problems else 0

    sessions, unread = _parse_all(refs, args.project, cutoff)
    if args.command == "list":
        sys.stdout.write(render_list(sessions, clock, show))
        return _status(not_read(sessions, unread, problems, show), [*sessions, *unread], problems)
    if args.command == "timeline":
        for session in sessions:
            sys.stdout.write(render_timeline(session, analyse(session), clock, show, args.verbose))
        return _status(not_read(sessions, unread, problems, show), [*sessions, *unread], problems)

    results = [(s, analyse(s)) for s in sessions]
    results.sort(key=lambda r: max((f.severity.rank for f in r[1]), default=-1), reverse=True)
    gaps = not_read(sessions, unread, problems, show)
    if args.format == "json":
        # ASCII only: json.dumps writes every other character as an escape, so the file is valid whatever a log holds.
        text = json.dumps(to_dict(results, clock, show, gaps), indent=2) + "\n"
    elif args.format == "md" or args.verbose:
        text = render_markdown(results, clock, show, scope, gaps)
    else:
        text = render_text(results, clock, show, scope, gaps)
    if args.output:
        args.output.write_text(text, encoding="utf-8", errors="backslashreplace")
        print(f"Wrote {args.output} ({sum(len(fs) for _, fs in results)} findings)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    status = _status(gaps if args.output else [], [*sessions, *unread], problems, strict=bool(args.fail_on))
    if status:
        return status
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for _, fs in results for f in fs):
            return 1
    return 0


def _status(gaps: list[str], sessions: list[Session], problems: list[str], strict: bool = False) -> int:
    """2 when a log, or an agent's folder, could not be read, so that a run which missed something never passes
    for a clean one. With `strict`, a single line that could not be read is enough. `gaps` are said on stderr,
    for the commands whose output does not already carry them.
    """
    if gaps:
        print("blackbox: not everything could be read.", *(f"  {line}" for line in gaps), sep="\n", file=sys.stderr)
    whole = bool(problems) or any(s.problems or not s.events for s in sessions)
    return 2 if whole or (strict and any(s.skipped_lines or s.cut_results for s in sessions)) else 0


if __name__ == "__main__":
    raise SystemExit(main())
