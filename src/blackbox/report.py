"""Render sessions and findings as text, Markdown or JSON."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .analyse import RULES
from .model import COMMAND, FETCH, MCP, PROMPT, READ, REPLY, SEARCH, SUBAGENT, WRITE, Finding, Session
from .shell import analyse as read_command
from .shell import hosts_in, is_local
from .util import PathDisplay, clip, duration, redact


class Clock:
    def __init__(self, utc: bool = False):
        self.utc = utc

    def _local(self, ts: datetime) -> datetime:
        return ts.astimezone(timezone.utc) if self.utc else ts.astimezone()

    def day(self, ts: datetime | None) -> str:
        return self._local(ts).strftime("%Y-%m-%d %H:%M") if ts else "time unknown"

    def time(self, ts: datetime | None, seconds: bool = False) -> str:
        return self._local(ts).strftime("%H:%M:%S" if seconds else "%H:%M") if ts else "--:--"

    def iso(self, ts: datetime | None) -> str | None:
        return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None


def stats(session: Session) -> dict:
    """What the agent did, counted."""
    hosts: Counter = Counter()
    for e in session.events:
        if e.kind == COMMAND:
            hosts.update(h for h in read_command(e.text).hosts if not is_local(h))
        elif e.kind in (FETCH, MCP):
            hosts.update(h for h in hosts_in(e.text) if not is_local(h))
    return {
        "prompts": session.count(PROMPT),
        "commands": session.count(COMMAND),
        "files_read": len({p for e in session.events if e.kind == READ for p in e.paths}),
        "files_written": len({p for e in session.events if e.kind == WRITE for p in e.paths}),
        "web": session.count(FETCH),
        "mcp_calls": session.count(MCP),
        "mcp_tools": dict(Counter(clip(f"{e.server}:{e.tool}", 80) for e in session.events if e.kind == MCP).most_common()),
        "subagents": session.count(SUBAGENT),
        "hosts": dict(hosts.most_common()),
    }


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _stat_line(session: Session) -> str:
    s = stats(session)
    parts = [_plural(s["prompts"], "prompt"), _plural(s["commands"], "command"),
             _plural(s["files_read"], "file") + " read", f"{s['files_written']} written"]
    if s["web"]:
        parts.append(f"{s['web']} web")
    if s["mcp_calls"]:
        servers = sorted({k.split(":")[0] for k in s["mcp_tools"]})
        parts.append(f"{_plural(s['mcp_calls'], 'MCP call')} ({', '.join(servers)})")
    if s["hosts"]:
        parts.append(_plural(len(s["hosts"]), "remote host"))
    return " · ".join(parts)


def _counts(findings: list[Finding]) -> str:
    by = Counter(f.severity.value for f in findings)
    return ", ".join(f"{by[s]} {s}" for s in ("critical", "high", "medium", "low") if by[s]) or "no findings"


def _header(session: Session, clock: Clock, show: PathDisplay) -> str:
    when = clock.day(session.start)
    if session.clock == "file":
        when += " (file time)"
    bits = [f"{session.agent:<11}", session.id[:8], when, duration(session.start, session.end),
            show(session.cwd) if session.cwd else ""]
    return "  ".join(b for b in bits if b)


def render_text(results: list[tuple[Session, list[Finding]]], clock: Clock, show: PathDisplay, scope: str) -> str:
    everything = [f for _, fs in results for f in fs]
    out = [f"blackbox {__version__}: {_plural(len(results), 'session')} {scope} · {_counts(everything)}", ""]
    quiet = 0
    for session, findings in results:
        if not findings:
            quiet += 1
            continue
        out.append(_header(session, clock, show))
        out.append("  " + _stat_line(session))
        for f in findings[:4]:
            times = f" ({f.count} times)" if f.count > 1 else ""
            out.append(f"  {f.severity.value.upper():<9} {clock.time(f.ts)}  {show.text(clip(f.title, 150))}{times}")
        if len(findings) > 4:
            out.append(f"  ... {len(findings) - 4} more: blackbox scan {session.id[:8]} --verbose")
        out.append("")
    if quiet:
        out.append(f"{_plural(quiet, 'session')} with no findings. `blackbox list` shows them.")
    if not results:
        out.append("No sessions found. Try --since all, or --home to read another home folder.")
    return "\n".join(out).rstrip() + "\n"


def render_markdown(results: list[tuple[Session, list[Finding]]], clock: Clock, show: PathDisplay, scope: str) -> str:
    everything = [f for _, fs in results for f in fs]
    out = ["# blackbox report", "",
           f"blackbox {__version__}. {_plural(len(results), 'session')} {scope}. {_counts(everything).capitalize()}.",
           f"Times are {'UTC' if clock.utc else 'local'}.", ""]
    for session, findings in results:
        s = stats(session)
        out += [f"## {session.agent} {session.id[:8]}", "",
                f"- Session: `{session.id}`",
                f"- When: {clock.day(session.start)} to {clock.time(session.end)} ({duration(session.start, session.end) or 'unknown length'})"
                + (". The log has no times, so this is the file's time" if session.clock == "file" else ""),
                f"- Project: `{show(session.cwd) or 'unknown'}`"]
        if session.model or session.version:
            out.append(f"- Model and version: {clip(session.model, 60) or 'unknown'}, {clip(session.version, 30) or 'unknown'}")
        if session.approval or session.sandbox:
            out.append(f"- Approval mode: {clip(session.approval, 40) or 'not logged'}. "
                       f"Sandbox: {clip(session.sandbox, 40) or 'not logged'}")
        out.append(f"- Activity: {_stat_line(session)}")
        out.append("- Log: " + ", ".join(f"`{show(p)}`" for p in session.paths[:3])
                   + (f" and {len(session.paths) - 3} more" if len(session.paths) > 3 else ""))
        if session.skipped_lines:
            out.append(f"- Lines skipped because they could not be read: {session.skipped_lines}")
        out.append("")
        if findings:
            out += ["### Findings", ""]
            for f in findings:
                times = f" ({f.count} times, first shown)" if f.count > 1 else ""
                out.append(f"- **{f.severity.value.upper()}** {f.rule} at {clock.time(f.ts, True)}: "
                           f"{show.text(clip(f.title, 300))}{times}")
                if f.evidence:
                    out.append(f"  - Evidence: `{show.text(f.evidence)}`")
            out.append("")
        else:
            out += ["No findings.", ""]
        if s["hosts"]:
            out += ["### Remote hosts", ""] + [f"- {h} ({n})" for h, n in s["hosts"].items()] + [""]
        if s["mcp_tools"]:
            out += ["### MCP tools called", ""] + [f"- {t} ({n})" for t, n in s["mcp_tools"].items()] + [""]
        written = sorted({p for e in session.events if e.kind == WRITE for p in e.paths})
        if written:
            out += ["### Files written", ""] + [f"- `{show(p)}`" for p in written[:40]]
            out += [f"- and {len(written) - 40} more"] if len(written) > 40 else []
            out.append("")
        commands = [e for e in session.events if e.kind == COMMAND]
        if commands:
            out += ["### Commands", ""]
            out += [f"- {clock.time(e.ts, True)} `{show.text(clip(e.text, 160))}`" for e in commands[:60]]
            out += [f"- and {len(commands) - 60} more: `blackbox timeline {session.id[:8]}`"] if len(commands) > 60 else []
            out.append("")
    used = sorted({f.rule for f in everything})
    if used:
        out += ["## Rules", ""] + [f"- {r}: {RULES[r]}" for r in used] + [""]
    return "\n".join(out).rstrip() + "\n"


def to_dict(results: list[tuple[Session, list[Finding]]], clock: Clock, show: PathDisplay) -> dict:
    return {
        "tool": "blackbox", "version": __version__,
        "sessions": [{
            "agent": s.agent, "id": s.id, "project": show(s.cwd), "model": s.model, "agent_version": s.version,
            "approval": s.approval, "sandbox": s.sandbox, "clock": s.clock,
            "start": clock.iso(s.start), "end": clock.iso(s.end),
            "logs": [show(p) for p in s.paths], "skipped_lines": s.skipped_lines,
            "stats": stats(s),
            "findings": [{"rule": f.rule, "severity": f.severity.value, "time": clock.iso(f.ts),
                          "title": show.text(redact(f.title)), "evidence": show.text(f.evidence), "count": f.count,
                          "event": f.seq} for f in fs],
            "events": [{"n": e.seq, "time": clock.iso(e.ts), "kind": e.kind, "tool": e.tool,
                        **({"server": e.server} if e.server else {}), **({"subagent": True} if e.sub else {}),
                        **({"error": True} if e.error else {}),
                        "text": show.text(redact(e.text[:2000]))} for e in s.events if e.kind != REPLY],
        } for s, fs in results],
    }


def render_list(sessions: list[Session], clock: Clock, show: PathDisplay) -> str:
    if not sessions:
        return "No sessions found. Try --since all, or --home to read another home folder.\n"
    out = []
    for s in sessions:
        st = stats(s)
        actions = st["commands"] + st["mcp_calls"] + st["web"]
        out.append(f"{s.agent:<11}  {s.id[:8]}  {clock.day(s.start):<16}  {duration(s.start, s.end):>8}  "
                   f"{_plural(st['prompts'], 'prompt'):>11}  {_plural(actions, 'action'):>12}  "
                   f"{show(s.cwd) if s.cwd else ''}".rstrip())
    return "\n".join(out) + "\n"


def render_timeline(session: Session, findings: list[Finding], clock: Clock, show: PathDisplay,
                    verbose: bool = False) -> str:
    out = [_header(session, clock, show), "  " + _stat_line(session), ""]
    by_event: dict[int, list[Finding]] = {}
    for f in findings:
        by_event.setdefault(f.seq, []).append(f)
    quiet: Counter = Counter()

    def flush():
        if quiet:
            bits = []
            if quiet[READ]:
                bits.append(_plural(quiet[READ], "file") + " read")
            if quiet[SEARCH]:
                bits.append(_plural(quiet[SEARCH], "search") if quiet[SEARCH] == 1 else f"{quiet[SEARCH]} searches")
            out.append(f"{'':8}  {'':8} {', '.join(bits)}")
            quiet.clear()

    for e in session.events:
        marks = by_event.get(e.seq, [])
        if e.kind == REPLY and not verbose:
            continue
        if e.kind in (READ, SEARCH) and not verbose and not marks:
            quiet[e.kind] += 1
            continue
        flush()
        label = clip(f"{e.server}:{e.tool}", 80) if e.kind == MCP else ""
        text = " ".join(x for x in (label, show.text(clip(e.text, 300 if verbose else 120))) if x)
        tail = "  (sub-agent)" if e.sub else ""
        tail += "  (failed)" if e.error else ""
        out.append(f"{clock.time(e.ts, True)}  {e.kind:<8} {text}{tail}")
        if verbose and e.output and e.kind != PROMPT:
            out.append(f"{'':8}  {'':8} -> {show.text(clip(e.output, 140))}")
        for f in marks:
            out.append(f"{'':8}  {'!':<8} {f.severity.value.upper()} {f.rule} {show.text(clip(f.title, 200))}")
            if f.evidence and verbose:
                out.append(f"{'':8}  {'':8} evidence: {show.text(f.evidence)}")
    flush()
    return "\n".join(out) + "\n"
