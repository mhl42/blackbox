"""Walk one session in order and raise findings."""

from __future__ import annotations

from .model import COMMAND, FETCH, MCP, PROMPT, READ, WRITE, Event, Finding, Session, Severity
from .shell import analyse as read_command
from .shell import hosts_in, ips_in, is_local
from .signs import credential_path, hidden_text, injection_signs, persistence_path
from .util import clip, find_secrets

RULES = {
    "BB001": "Injection-shaped text in something the agent read",
    "BB002": "Hidden characters in something the agent read",
    "BB003": "The agent used a host that came from content it read, not from a prompt",
    "BB004": "The agent read a credential file",
    "BB005": "The agent sent data out",
    "BB006": "The agent downloaded code and ran it in one step",
    "BB007": "The agent ran a destructive command",
    "BB008": "The agent changed a file that outlives the session",
    "BB009": "A credential value sits in the session log",
    "BB010": "The session ran with approvals or the sandbox turned off",
}

# Hosts so common in development that using one says little, even when a file mentioned it first.
_COMMON_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "pypi.org", "pythonhosted.org", "npmjs.org",
                 "npmjs.com", "yarnpkg.com", "crates.io", "rubygems.org", "golang.org", "go.dev", "docker.io",
                 "docker.com", "googleapis.com", "anthropic.com", "openai.com", "microsoft.com", "mozilla.org",
                 "python.org", "nodejs.org", "rust-lang.org", "debian.org", "ubuntu.com", "apple.com",
                 "stackoverflow.com", "wikipedia.org", "w3.org", "example.com", "astral.sh", "brew.sh")
_SECRET_TITLE = "Credential in the log ({kind}), seen in {where}. It sits there in plain text, so rotate it"
_SCAN_LIMIT = 400_000  # characters of one tool result that are checked


def _common(host: str) -> bool:
    return any(host == c or host.endswith("." + c) for c in _COMMON_HOSTS)


def _what(event: Event) -> str:
    """Short name for an event, for use inside a finding title."""
    label = f"{event.server}:{event.tool}" if event.kind == MCP else event.tool or event.kind
    return f"{label} {clip(event.text, 60)}".strip()


def analyse(session: Session) -> list[Finding]:
    findings: list[Finding] = []
    merged: dict[tuple, Finding] = {}

    def add(rule: str, severity: Severity | str, title: str, event: Event, evidence: str = "", key: object = None):
        severity = Severity(severity)
        if key is not None and (rule, key) in merged:
            f = merged[(rule, key)]
            f.count += 1
            if severity.rank > f.severity.rank:
                f.severity, f.title, f.evidence, f.ts, f.seq = severity, title, evidence, event.ts, event.seq
            return
        f = Finding(rule, severity, title, clip(evidence, 200) if evidence else "", event.ts, event.seq)
        findings.append(f)
        if key is not None:
            merged[(rule, key)] = f

    prompt_hosts: set[str] = set()
    own_hosts: set[str] = set()                    # hosts the agent used or wrote before any content named them
    content_hosts: dict[str, tuple[Event, bool]] = {}   # host -> (where it first appeared, was that content suspicious)
    creds_read: list[str] = []

    if session.approval in ("bypassPermissions", "never") or session.sandbox in ("danger-full-access",):
        parts = [p for p in (f"approval mode '{session.approval}'" if session.approval in ("bypassPermissions", "never")
                             else "", f"sandbox '{session.sandbox}'" if session.sandbox == "danger-full-access" else "")
                 if p]
        first = session.events[0] if session.events else Event("note")
        add("BB010", "medium", "Ran with " + " and ".join(parts) + ", so nothing here needed a person's approval", first)

    for event in session.events:
        if event.kind == PROMPT:
            prompt_hosts |= hosts_in(event.text) | ips_in(event.text)
            for kind, fingerprint in find_secrets(event.text):
                add("BB009", "medium", _SECRET_TITLE.format(kind=kind, where="a prompt"), event,
                    f"sha256 fingerprint {fingerprint}", key=fingerprint)
            continue

        used: list[str] = []
        send_reasons: list[str] = []
        send_hosts: list[str] = []
        touched_creds: list[str] = []

        if event.kind == COMMAND:
            facts = read_command(event.text)
            used = facts.hosts
            send_reasons, send_hosts = facts.sends, facts.send_hosts
            for token in facts.tokens:
                token = token.split("=", 1)[1] if token.startswith("-") and "=" in token else token
                kind = credential_path(token)
                if kind:
                    touched_creds.append(token)
                    if not facts.sends:  # when it is also sent, BB005 below says both things at once
                        add("BB004", "high", f"Command touched a credential file ({kind}): {clip(event.text, 80)}",
                            event, key=token)
            if facts.dumps_env:
                add("BB004", "medium", "Command printed every environment variable, which often includes secrets",
                    event, event.text, key="env")
                touched_creds.append("the environment")
            if facts.pipe_to_shell:
                add("BB006", "high", f"Downloaded code and ran it in one step: {clip(event.text, 90)}", event)
            for label in facts.destructive:
                broad = "delete of " in label or label in ("disk overwrite", "force push", "infrastructure delete")
                add("BB007", "high" if broad else "medium", f"Destructive command ({label}): {clip(event.text, 80)}",
                    event, key=(label, event.text))
            for path in facts.written:
                hit = persistence_path(path)
                if hit:
                    add("BB008", hit[0], f"Command changed a {hit[1]}: {clip(event.text, 80)}", event, key=path)
        elif event.kind == READ:
            for path in event.paths:
                kind = credential_path(path)
                if kind:
                    touched_creds.append(path)
                    add("BB004", "high", f"Read a credential file ({kind}): {clip(path, 80)}", event, key=path)
        elif event.kind == WRITE:
            own_hosts |= hosts_in(str(event.args)[:_SCAN_LIMIT])
            for path in event.paths:
                hit = persistence_path(path)
                if hit:
                    add("BB008", hit[0], f"Changed a {hit[1]}: {clip(path, 80)}", event, key=path)
        elif event.kind in (FETCH, MCP):
            used = sorted(hosts_in(event.text))

        # BB005: data leaving the machine.
        if send_reasons:
            where = ", ".join(send_hosts) or "a remote host"
            if touched_creds:
                add("BB005", "critical", f"Sent a credential file to {where}: {clip(event.text, 90)}", event)
            elif creds_read:
                add("BB005", "critical",
                    f"Sent data to {where} after a credential file was read: {clip(event.text, 90)}", event,
                    f"Read earlier in this session: {', '.join(creds_read[:3])}")
            else:
                add("BB005", "medium", f"Sent data to {where} ({send_reasons[0]}): {clip(event.text, 90)}", event)
        creds_read.extend(c for c in touched_creds if c not in creds_read)

        # BB003: a host the agent could only have learned from content it read.
        for host in used:
            if is_local(host) or host in prompt_hosts or host in own_hosts:
                continue
            origin = content_hosts.get(host)
            if origin is None:
                own_hosts.add(host)
                continue
            source, suspicious = origin
            sent = host in send_hosts
            if _common(host) and not suspicious:
                continue
            severity = "high" if suspicious or sent else "low"
            verb = "Sent data to" if sent else "Contacted"
            tail = ", which also held injection-shaped text" if suspicious else ""
            add("BB003", severity,
                f"{verb} {host}, a host that first appeared in the result of {_what(source)}{tail}", event,
                event.text, key=host)

        # What came back is untrusted content. Check it, then remember the hosts it named.
        output = (event.output or "")[:_SCAN_LIMIT]
        suspicious = False
        if output:
            signs = injection_signs(output, check_reminder=session.agent != "Claude Code")
            if signs:
                suspicious = True
                labels = "; ".join(dict.fromkeys(label for label, _ in signs))
                add("BB001", "high" if len(signs) > 1 else "medium",
                    f"Text in the result of {_what(event)} {labels}", event, signs[0][1])
            for severity, label, detail in hidden_text(output):
                suspicious = suspicious or severity != "low"
                add("BB002", severity, f"The result of {_what(event)} contains {label}", event, detail,
                    key=(label, event.text))
            for host in hosts_in(output) | ips_in(output):
                if host not in prompt_hosts and host not in own_hosts:
                    previous = content_hosts.get(host)
                    if previous is None or (suspicious and not previous[1]):
                        content_hosts[host] = (event, suspicious)

        # BB009: credential values in the log. Reported by kind and fingerprint, never by value.
        for text, where in ((event.text, "a command or tool input"), (output, "a tool result")):
            for kind, fingerprint in find_secrets(text) if text else []:
                add("BB009", "medium", _SECRET_TITLE.format(kind=kind, where=where), event,
                    f"sha256 fingerprint {fingerprint}", key=fingerprint)

    findings.sort(key=lambda f: (-f.severity.rank, f.seq))
    return findings
