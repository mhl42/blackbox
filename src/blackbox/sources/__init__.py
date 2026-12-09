"""One reader per agent. Each has discover(home, environ) and parse(ref)."""

from __future__ import annotations

from pathlib import Path

from ..model import Session, SessionRef
from . import claude_code, codex, cursor, gemini

READERS = {
    "claude": claude_code,
    "codex": codex,
    "gemini": gemini,
    "cursor": cursor,
}
_BY_AGENT = {module.AGENT: module for module in READERS.values()}


def discover(home: Path, environ: dict, agents: list[str] | None = None) -> list[SessionRef]:
    refs: list[SessionRef] = []
    for name, module in READERS.items():
        if not agents or name in agents:
            refs.extend(module.discover(home, environ))
    return sorted(refs, key=lambda r: r.mtime, reverse=True)


def parse(ref: SessionRef) -> Session:
    return _BY_AGENT[ref.agent].parse(ref)


def from_file(path: Path) -> SessionRef:
    """A log file given by path. The agent is worked out from the name and first line."""
    name = path.name
    if name.startswith("rollout-"):
        agent = codex.AGENT
    elif name.startswith("session-") and path.suffix in (".json", ".jsonl"):
        agent = gemini.AGENT
    elif "agent-transcripts" in path.parts:
        agent = cursor.AGENT
    else:
        agent = claude_code.AGENT
    return SessionRef(agent, path.stem, [path], claude_code._mtime(path))
