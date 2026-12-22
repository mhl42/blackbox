"""Render sessions and findings as text, Markdown or JSON."""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .analyse import RULES
from .model import COMMAND, FETCH, MCP, PROMPT, READ, REPLY, SEARCH, SUBAGENT, TOOL, WRITE, Finding, Session
from .shell import analyse as read_command
from .shell import hosts_in, is_local
from .sources.common import MAX_RESULT
from .util import PathDisplay, clip, duration, redact, visible


class Clock:
    def __init__(self, utc: bool = False):
        self.utc = utc

    def _local(self, ts: datetime) -> tuple[datetime, str]:
        """The time as the report shows it, and the zone to write after it when that is not the report's own.

        A log can carry a time that has no local time: one at the edge of what a date can hold, where the local
        time lies a day past the edge, and on Windows any time before 1970. Such a time is shown in UTC and says so.
        """
        if not self.utc:
            try:
                return ts.astimezone(), ""
            except (OverflowError, OSError, ValueError):
                return ts.astimezone(timezone.utc), " UTC"
        return ts.astimezone(timezone.utc), ""

    def _show(self, ts: datetime, form: str) -> str:
        local, zone = self._local(ts)
        return local.strftime(form) + zone

    def day(self, ts: datetime | None) -> str:
        return self._show(ts, "%Y-%m-%d %H:%M") if ts else "time unknown"

    def time(self, ts: datetime | None, seconds: bool = False) -> str:
        return self._show(ts, "%H:%M:%S" if seconds else "%H:%M") if ts else "--:--"

    def until(self, start: datetime | None, end: datetime | None) -> str:
        """The end of a span. A session can be picked up again days later, and then the day matters."""
        same_day = start and end and self._local(start)[0].date() == self._local(end)[0].date()
        return self.time(end) if same_day or not end else self.day(end)

    def iso(self, ts: datetime | None) -> str | None:
        return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None


def stats(session: Session) -> dict:
    """What the agent did, counted."""
    hosts: Counter = Counter()
    for e in session.events:
        if e.kind == COMMAND:
            named = e.hosts if e.hosts is not None else read_command(e.text, e.shell).hosts     # read once, by the rules
            hosts.update(redact(h) for h in named if not is_local(h))
        elif e.kind in (FETCH, MCP):
            hosts.update(redact(h) for h in hosts_in(e.text) if not is_local(h))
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


def _id(session: Session, width: int = 8) -> str:
    """A session ID comes from a file name or from inside the log, so it is shown like any other log text."""
    return visible(redact("".join(session.id.split()))[:width])    # cut first, so that no <U+XXXX> is left half shown


def _typed_id(session: Session) -> str:
    """The short ID for a command the reader is told to run, or nothing when the ID could not be typed as shown."""
    short = _id(session)
    return short if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", short) and session.id.startswith(short) else ""


def code(text: str) -> str:
    """A Markdown code span that the text cannot close.

    Everything a report quotes from a log goes inside one. Nothing in a code span is read as Markdown or HTML,
    so a command cannot add a link, an image, a mention or a heading to the report. The fence is one backtick
    longer than the longest run of backticks in the text.
    """
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") or (text.startswith(" ") and text.strip()) else ""
    return f"{fence}{pad}{text}{pad}{fence}" if text else "``"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _stat_line(session: Session, quote=str) -> str:
    """`quote` wraps the one part that is log text, the MCP server names. The Markdown report passes code()."""
    s = stats(session)
    parts = [_plural(s["prompts"], "prompt"), _plural(s["commands"], "command"),
             _plural(s["files_read"], "file") + " read", f"{s['files_written']} written"]
    if s["web"]:
        parts.append(f"{s['web']} web")
    if s["mcp_calls"]:
        servers = sorted({k.split(":")[0] for k in s["mcp_tools"]})
        parts.append(f"{_plural(s['mcp_calls'], 'MCP call')} ({', '.join(quote(name) for name in servers)})")
    if s["hosts"]:
        parts.append(_plural(len(s["hosts"]), "remote host"))
    if session.unread_scripts:
        parts.append(_plural(session.unread_scripts, "script") + " not followed")
    if session.skipped_lines:
        parts.append(_plural(session.skipped_lines, "line") + " not read")
    if session.cut_results:
        parts.append(_plural(session.cut_results, "result") + " cut")
    return " · ".join(parts)


def not_read(sessions: list[Session], unread: list[Session], problems: list[str], show: PathDisplay) -> list[str]:
    """One line for each thing that could not be read: an agent's folder, a whole log, or lines of a log.

    An empty list means every log that was found was read to its end. Anything else means the report has a
    gap, and a gap is where an incident can hide.
    """
    out = [clip(p, 160) for p in problems]
    for s in [*unread, *sessions]:
        name = f"{s.agent} {_id(s)}"
        out += [f"{name}: {show.text(clip(p, 160))}" for p in s.problems]
        if s.skipped_lines:
            out.append(f"{name}: {_plural(s.skipped_lines, 'line')} could not be read")
        if s.cut_results:
            out.append(f"{name}: {_plural(s.cut_results, 'tool result')} longer than {MAX_RESULT:,} characters, "
                       "read only that far")
    return out


def _gap_note(gaps: list[str]) -> str:
    one = len(gaps) == 1
    return (f"Not all of the logs could be read. {_plural(len(gaps), 'gap')} {'is' if one else 'are'} listed at the "
            f"end, and this report says nothing about what is in {'it' if one else 'them'}.")


def _counts(findings: list[Finding]) -> str:
    by = Counter(f.severity.value for f in findings)
    return ", ".join(f"{by[s]} {s}" for s in ("critical", "high", "medium", "low") if by[s]) or "no findings"


def _header(session: Session, clock: Clock, show: PathDisplay) -> str:
    when = clock.day(session.start)
    if session.clock == "file":
        when += " (file time)"
    bits = [f"{session.agent:<11}", _id(session), when, duration(session.start, session.end),
            show(session.cwd) if session.cwd else ""]
    return "  ".join(b for b in bits if b)


def render_text(results: list[tuple[Session, list[Finding]]], clock: Clock, show: PathDisplay, scope: str,
                gaps: list[str] | tuple = ()) -> str:
    everything = [f for _, fs in results for f in fs]
    out = [f"blackbox {__version__}: {_plural(len(results), 'session')} {scope} · {_counts(everything)}"]
    out += [_gap_note(list(gaps)), ""] if gaps else [""]
    quiet = 0
    for session, findings in results:
        if not findings:
            quiet += 1
            continue
        out.append(_header(session, clock, show))
        out.append("  " + _stat_line(session))
        out += [f"  note: {clip(note, 300)}" for note in session.notes]
        for f in findings[:4]:
            times = f" ({f.count} times)" if f.count > 1 else ""
            out.append(f"  {f.severity.value.upper():<9} {clock.time(f.ts)}  {show.text(clip(f.title, 150))}{times}")
        if len(findings) > 4:
            out.append(f"  ... {len(findings) - 4} more: blackbox scan {_typed_id(session)} --verbose".replace("  --", " --"))
        out.append("")
    if quiet:
        out.append(f"{_plural(quiet, 'session')} with no findings. `blackbox list` shows them.")
    unread = [s for s, findings in results if s.unread_scripts and not findings]
    if unread:
        out.append(f"{_plural(len(unread), 'session')} with no findings ran scripts blackbox could not follow, so "
                   f"commands may be missing there: {', '.join(_id(s) for s in unread[:6])}"
                   + (f" and {len(unread) - 6} more" if len(unread) > 6 else ""))
    noted = [s for s, findings in results if s.notes and not findings]
    if noted:
        out.append(f"{_plural(len(noted), 'session')} with no findings {'has' if len(noted) == 1 else 'have'} a note about "
                   f"how the logs were read. `blackbox timeline` shows it: {', '.join(_id(s) for s in noted[:6])}"
                   + (f" and {len(noted) - 6} more" if len(noted) > 6 else ""))
    if not results and not gaps:
        out.append("No sessions found. Try --since all, or --home to read another home folder.")
    if gaps:
        out += ["", "Could not be read:"] + [f"  {line}" for line in gaps[:20]]
        out += [f"  and {len(gaps) - 20} more: --format json lists them all"] if len(gaps) > 20 else []
    return "\n".join(out).rstrip() + "\n"


def render_markdown(results: list[tuple[Session, list[Finding]]], clock: Clock, show: PathDisplay, scope: str,
                    gaps: list[str] | tuple = ()) -> str:
    everything = [f for _, fs in results for f in fs]
    out = ["# blackbox report", "",
           f"blackbox {__version__}. {_plural(len(results), 'session')} {scope}. {_counts(everything).capitalize()}.",
           f"Times are {'UTC' if clock.utc else 'local'}.", ""]
    if gaps:
        out += [f"**{_gap_note(list(gaps))}**", ""]
    for session, findings in results:
        s = stats(session)
        out += [f"## {session.agent} {code(_id(session))}", "",
                f"- Session: {code(_id(session, 80))}",
                f"- When: {clock.day(session.start)} to {clock.until(session.start, session.end)} "
                f"({duration(session.start, session.end) or 'unknown length'})"
                + (". The log has no times, so this is the file's time" if session.clock == "file" else "")
                + (". The log times each prompt, not each action, so an action shows the time of its prompt"
                   if session.clock == "turn" else ""),
                f"- Project: {code(show(session.cwd)) if session.cwd else 'unknown'}"]
        if session.model or session.version:
            out.append(f"- Model and version: {code(clip(session.model, 60)) if session.model else 'unknown'}, "
                       f"{code(clip(session.version, 30)) if session.version else 'unknown'}")
        if session.approval or session.sandbox:
            out.append(f"- Approval mode: {code(clip(session.approval, 40)) if session.approval else 'not logged'}. "
                       f"Sandbox: {code(clip(session.sandbox, 40)) if session.sandbox else 'not logged'}")
        out.append(f"- Activity: {_stat_line(session, code)}")
        out.append("- Log: " + ", ".join(code(show(p)) for p in session.paths[:3])
                   + (f" and {len(session.paths) - 3} more" if len(session.paths) > 3 else ""))
        if session.skipped_lines:
            out.append(f"- Lines skipped because they could not be read: {session.skipped_lines}")
        out += [f"- Note: {code(clip(note, 300))}" for note in session.notes]     # a note can quote the log
        if session.cut_results:
            out.append(f"- Tool results read only to their first {MAX_RESULT:,} characters: {session.cut_results}")
        out += [f"- Not read: {code(show.text(clip(p, 160)))}" for p in session.problems]
        if session.unread_scripts:
            short = _typed_id(session)
            out.append(f"- Scripts not followed: {session.unread_scripts}. Each ran tools in a way blackbox cannot read "
                       f"from its text, so commands may be missing here"
                       + (f". {code('blackbox timeline ' + short)} shows them" if short else ""))
        out.append("")
        if findings:
            out += ["### Findings", ""]
            for f in findings:
                times = f" ({f.count} times, first shown)" if f.count > 1 else ""
                out.append(f"- **{f.severity.value.upper()}** {f.rule} at {clock.time(f.ts, True)}: "
                           f"{code(show.text(clip(f.title, 300)))}{times}")
                if f.evidence:
                    out.append(f"  - Evidence: {code(show.text(clip(f.evidence, 200)))}")
            out.append("")
        else:
            out += ["No findings.", ""]
        if s["hosts"]:
            out += ["### Remote hosts", ""] + [f"- {code(clip(h, 120))} ({n})" for h, n in s["hosts"].items()] + [""]
        if s["mcp_tools"]:
            out += ["### MCP tools called", ""] + [f"- {code(t)} ({n})" for t, n in s["mcp_tools"].items()] + [""]
        written = sorted({p for e in session.events if e.kind == WRITE for p in e.paths})
        if written:
            out += ["### Files written", ""] + [f"- {code(show(p))}" for p in written[:40]]
            out += [f"- and {len(written) - 40} more"] if len(written) > 40 else []
            out.append("")
        commands = [e for e in session.events if e.kind == COMMAND]
        if commands:
            out += ["### Commands", ""]
            out += [f"- {clock.time(e.ts, True)} {code(show.text(clip(e.text, 160)))}" for e in commands[:60]]
            if len(commands) > 60:
                short = _typed_id(session)
                out.append(f"- and {len(commands) - 60} more" + (f": {code('blackbox timeline ' + short)}" if short else ""))
            out.append("")
    used = sorted({f.rule for f in everything})
    if used:
        out += ["## Rules", ""] + [f"- {r}: {RULES[r]}" for r in used] + [""]
    if gaps:
        out += ["## Could not be read", ""] + [f"- {code(line)}" for line in gaps] + [""]
    return "\n".join(out).rstrip() + "\n"


def to_dict(results: list[tuple[Session, list[Finding]]], clock: Clock, show: PathDisplay,
            gaps: list[str] | tuple = ()) -> dict:
    return {
        "tool": "blackbox", "version": __version__,
        # False when a log, or part of one, could not be read. `not_read` says which.
        "complete": not gaps, "not_read": list(gaps),
        "sessions": [{
            "agent": s.agent, "id": redact(s.id), "project": show(s.cwd), "model": redact(s.model),
            "agent_version": redact(s.version), "approval": redact(s.approval), "sandbox": redact(s.sandbox), "clock": s.clock,
            "start": clock.iso(s.start), "end": clock.iso(s.end),
            "logs": [show(p) for p in s.paths], "skipped_lines": s.skipped_lines, "unread_scripts": s.unread_scripts,
            "notes": [redact(note) for note in s.notes],
            "cut_results": s.cut_results,
            "problems": [show.text(redact(p)) for p in s.problems],
            "stats": stats(s),
            "findings": [{"rule": f.rule, "severity": f.severity.value, "time": clock.iso(f.ts),
                          "title": show.text(redact(f.title)), "evidence": show.text(redact(f.evidence)),
                          "count": f.count,
                          "event": f.seq, "again": f.again} for f in fs],
            "events": [{"n": e.seq, "time": clock.iso(e.ts), "kind": e.kind, "tool": redact(e.tool),
                        **({"server": redact(e.server)} if e.server else {}), **({"subagent": True} if e.sub else {}),
                        **({"error": True} if e.error else {}), **({"note": e.note} if e.note else {}),
                        # Redact the whole text, then cut: a token that crosses a cut is not left half shown, and a
                        # long key replaced by its label cannot pull text from past an earlier cut into view. The
                        # home folder is replaced before the cut too: cut in two, it would not be found.
                        "text": show.text(redact(e.text))[:2000]} for e in s.events if e.kind != REPLY],
        } for s, fs in results],
    }


def render_list(sessions: list[Session], clock: Clock, show: PathDisplay) -> str:
    if not sessions:
        return "No sessions found. Try --since all, or --home to read another home folder.\n"
    out = []
    for s in sessions:
        st = stats(s)
        actions = st["commands"] + st["mcp_calls"] + st["web"]
        out.append(f"{s.agent:<11}  {_id(s):<8}  {clock.day(s.start):<16}  {duration(s.start, s.end):>8}  "
                   f"{_plural(st['prompts'], 'prompt'):>11}  {_plural(actions, 'action'):>12}  "
                   f"{show(s.cwd) if s.cwd else ''}".rstrip())
    return "\n".join(out) + "\n"


def render_timeline(session: Session, findings: list[Finding], clock: Clock, show: PathDisplay,
                    verbose: bool = False) -> str:
    out = [_header(session, clock, show), "  " + _stat_line(session), *(f"  note: {clip(n, 300)}" for n in session.notes), ""]
    by_event: dict[int, list[Finding]] = {}
    repeats: dict[int, list[Finding]] = {}          # a finding counted more than once is marked at each event
    for f in findings:
        by_event.setdefault(f.seq, []).append(f)
        for seq in f.again:
            repeats.setdefault(seq, []).append(f)
    quiet: Counter = Counter()

    def flush():
        if quiet:
            bits = []
            if quiet[READ]:
                bits.append(_plural(quiet[READ], "file") + " read")
            if quiet[SEARCH]:
                bits.append(_plural(quiet[SEARCH], "search") if quiet[SEARCH] == 1 else f"{quiet[SEARCH]} searches")
            if quiet[TOOL]:
                bits.append(_plural(quiet[TOOL], "other tool call"))
            out.append(f"{'':8}  {'':8} {', '.join(bits)}")
            quiet.clear()

    for e in session.events:
        marks, again = by_event.get(e.seq, []), repeats.get(e.seq, [])
        if e.kind == REPLY and not verbose:
            continue
        if e.kind in (READ, SEARCH, TOOL) and not verbose and not marks and not again and not e.note:
            quiet[e.kind] += 1
            continue
        flush()
        label = clip(f"{e.server}:{e.tool}", 80) if e.kind == MCP else clip(e.tool, 40) if e.kind == TOOL else ""
        text = " ".join(x for x in (label, show.text(clip(e.text, 300 if verbose else 120))) if x)
        tail = "  (sub-agent)" if e.sub else ""
        tail += "  (failed)" if e.error else ""
        tail += f"  ({e.note})" if e.note else ""
        out.append(f"{clock.time(e.ts, True)}  {e.kind:<8} {text}{tail}")
        if verbose and e.output and e.kind != PROMPT:
            out.append(f"{'':8}  {'':8} -> {show.text(clip(e.output, 140))}")
        for f in marks:
            out.append(f"{'':8}  {'!':<8} {f.severity.value.upper()} {f.rule} {show.text(clip(f.title, 200))}")
            if f.evidence and verbose:
                out.append(f"{'':8}  {'':8} evidence: {show.text(clip(f.evidence, 200))}")
        for f in again:
            out.append(f"{'':8}  {'!':<8} {f.severity.value.upper()} {f.rule} again, as at {clock.time(f.ts, True)}")
    flush()
    return "\n".join(out) + "\n"
