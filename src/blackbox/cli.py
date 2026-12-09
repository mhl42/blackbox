"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, sources
from .analyse import analyse
from .collect import collect
from .model import Session, SessionRef, Severity
from .report import Clock, render_list, render_markdown, render_text, render_timeline, to_dict
from .util import PathDisplay, parse_since


def _filters(p: argparse.ArgumentParser, sessions: str = "*") -> None:
    if sessions:
        p.add_argument("sessions", nargs=sessions, metavar="SESSION",
                       help="session ID (or its first characters) or the path of a log file")
    p.add_argument("--since", default="7d", help="how far back to look: 36h, 7d, 2w, a date, or 'all' (default: 7d)")
    p.add_argument("--agent", action="append", choices=sorted(sources.READERS), help="only this agent (repeatable)")
    p.add_argument("--project", type=Path, help="only sessions started in this folder")
    p.add_argument("--home", type=Path, help="home folder to read (default: yours). Works on an unpacked `collect` archive")
    p.add_argument("--utc", action="store_true", help="show times in UTC instead of local time")


def _select(args) -> tuple[list[SessionRef], Path, str, float]:
    home = (args.home or Path.home()).expanduser().resolve()
    wanted = list(getattr(args, "sessions", None) or [])
    paths = [Path(w).expanduser() for w in wanted if Path(w).expanduser().is_file()]
    ids = [w for w in wanted if not Path(w).expanduser().is_file()]
    refs = [sources.from_file(p.resolve()) for p in paths]
    scope, cutoff = "named", 0.0
    if ids or not wanted:
        found = sources.discover(home, dict(os.environ) if not args.home else {}, args.agent)
        if ids:
            matched = [r for r in found if any(r.id.startswith(i) for i in ids)]
            missing = [i for i in ids if not any(r.id.startswith(i) for r in found)]
            if missing:
                raise SystemExit(f"blackbox: no session starts with {', '.join(missing)}. `blackbox list --since all` shows them.")
            refs += matched
        elif args.since == "all":
            refs, scope = found, "in total"
        else:
            try:
                since = parse_since(args.since, datetime.now(timezone.utc))
            except ValueError as exc:
                raise SystemExit(f"blackbox: {exc}")
            cutoff = since.timestamp()
            refs = [r for r in found if r.mtime >= cutoff]
            scope = f"since {since.astimezone(timezone.utc if args.utc else None).strftime('%Y-%m-%d %H:%M')}"
    return refs, home, scope, cutoff


def _parse_all(refs: list[SessionRef], project: Path | None, cutoff: float = 0.0) -> list[Session]:
    out = []
    root = str(project.expanduser().resolve()) if project else ""
    for ref in refs:
        session = sources.parse(ref)
        if not session.events:
            continue
        # Every chat in a Cursor database shares the database's file time, so check the chat's own time.
        if cutoff and ref.extra.get("db") and session.end and session.end.timestamp() < cutoff:
            continue
        if root and not (session.cwd == root or session.cwd.startswith(root + "/")):
            continue
        out.append(session)
    return sorted(out, key=lambda s: s.start.timestamp() if s.start else 0, reverse=True)


def main(argv: list[str] | None = None) -> int:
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
                   help="exit with status 1 if any finding is at or above this severity")

    p = sub.add_parser("list", help="list the sessions found")
    _filters(p, sessions="")

    p = sub.add_parser("timeline", help="show what one session did, in order")
    _filters(p, sessions="+")
    p.add_argument("-v", "--verbose", action="store_true", help="every event, with replies and the start of each result")

    p = sub.add_parser("collect", help="copy raw logs into one archive with a SHA-256 for every file")
    _filters(p)
    p.add_argument("-o", "--output", type=Path, required=True, help="archive to create, such as evidence.zip")

    args = parser.parse_args(argv)
    refs, home, scope, cutoff = _select(args)
    show, clock = PathDisplay(home), Clock(args.utc)

    if args.command == "collect":
        if args.output.exists():
            raise SystemExit(f"blackbox: {args.output} already exists. Choose a new name so evidence is never overwritten.")
        manifest = collect(refs, home, args.output)
        print(f"Wrote {args.output}: {len(manifest['files'])} files, sha256 {manifest['archive_sha256']}")
        if manifest["skipped"]:
            print(f"{len(manifest['skipped'])} files were not copied. manifest.json in the archive says why.")
        print("The archive holds raw logs, with any secrets the agents saw. Store it as you would store those secrets.",
              file=sys.stderr)
        return 0

    sessions = _parse_all(refs, args.project, cutoff)
    if args.command == "list":
        sys.stdout.write(render_list(sessions, clock, show))
        return 0
    if args.command == "timeline":
        for session in sessions:
            sys.stdout.write(render_timeline(session, analyse(session), clock, show, args.verbose))
        return 0

    results = [(s, analyse(s)) for s in sessions]
    results.sort(key=lambda r: max((f.severity.rank for f in r[1]), default=-1), reverse=True)
    if args.format == "json":
        text = json.dumps(to_dict(results, clock, show), indent=2, ensure_ascii=False) + "\n"
    elif args.format == "md" or args.verbose:
        text = render_markdown(results, clock, show, scope)
    else:
        text = render_text(results, clock, show, scope)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(f"Wrote {args.output} ({sum(len(fs) for _, fs in results)} findings)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for _, fs in results for f in fs):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
