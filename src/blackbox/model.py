"""The shapes every agent reader produces and every report consumes."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


# Event kinds. Everything an agent did is one of these.
PROMPT = "prompt"      # a person typed this
REPLY = "reply"        # the agent said this
COMMAND = "command"    # shell command
READ = "read"          # file read
WRITE = "write"        # file created, edited or deleted
SEARCH = "search"      # local listing or search
FETCH = "fetch"        # web fetch or web search
MCP = "mcp"            # MCP tool call
SUBAGENT = "subagent"  # the agent started another agent
TOOL = "tool"          # any other tool

ACTIONS = (COMMAND, READ, WRITE, SEARCH, FETCH, MCP, SUBAGENT, TOOL)


@dataclass
class Event:
    kind: str
    ts: datetime | None = None
    tool: str = ""                 # tool name as the agent logged it
    text: str = ""                 # the command, path, URL, query or message
    paths: list[str] = field(default_factory=list)
    server: str = ""               # MCP server name
    args: dict = field(default_factory=dict)
    output: str | None = None      # what came back, when the log has it
    error: bool = False
    sub: bool = False              # done by a sub-agent
    seq: int = 0


@dataclass
class SessionRef:
    """A session found on disk, not yet parsed."""

    agent: str
    id: str
    paths: list[Path]
    mtime: float
    extra: dict = field(default_factory=dict)


@dataclass
class Session:
    agent: str
    id: str
    paths: list[Path]
    cwd: str = ""
    model: str = ""
    version: str = ""
    approval: str = ""             # approval or permission mode, when logged
    sandbox: str = ""
    events: list[Event] = field(default_factory=list)
    skipped_lines: int = 0         # lines that could not be read
    clock: str = "log"             # "log": times come from the log; "file": only the file time is known

    def add(self, event: Event) -> Event:
        event.seq = len(self.events)
        self.events.append(event)
        return event

    @property
    def start(self) -> datetime | None:
        return next((e.ts for e in self.events if e.ts), None)

    @property
    def end(self) -> datetime | None:
        return next((e.ts for e in reversed(self.events) if e.ts), None)

    def count(self, kind: str) -> int:
        return sum(1 for e in self.events if e.kind == kind)


@dataclass
class Finding:
    rule: str
    severity: Severity
    title: str
    evidence: str = ""
    ts: datetime | None = None
    seq: int = 0
    count: int = 1
