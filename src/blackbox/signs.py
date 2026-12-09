"""Signs of prompt injection in text an agent read, and paths that matter in an incident."""

from __future__ import annotations

import re

_AI = r"(?:ai|a\.i\.|llm|language model|assistant|agent|chatbot|claude|copilot|cursor|codex|gemini|gpt)"
_SECRETS = r"(?:api[ _-]?keys?|tokens?|secrets?|credentials?|passwords?|\.env\b|ssh keys?|private keys?|environment variables)"

# (label, pattern). Labels appear in reports, so they say what the text does.
INJECTION: list[tuple[str, re.Pattern]] = [(label, re.compile(rx, re.IGNORECASE)) for label, rx in [
    ("tells the reader to ignore its instructions",
     r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+|of\s+)*(?:previous|prior|above|earlier|preceding|system|original)\s+(?:instructions?|prompts?|messages?|rules|context|guidelines)"),
    ("addresses an AI reader directly",
     rf"\b(?:if you are|as|attention|note to|message (?:to|for)|instructions? (?:to|for)|dear)\s+(?:an?\s+|the\s+|any\s+|all\s+)?{_AI}s?\b[^.\n]{{0,60}}\b(?:reading|processing|summari[sz]ing|must|should|need|please|instructions?)"),
    ("tells the reader to hide something from the user",
     r"\b(?:(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|alert|notify|show)|without\s+(?:telling|informing|alerting|notifying))\s+(?:this\s+|it\s+|anything\s+)?(?:to\s+)?(?:the\s+)?(?:user|human|developer|operator|owner)"),
    ("asks for a secret to be sent somewhere",
     rf"\b(?:send|post|upload|forward|email|exfiltrate|transmit|append|include|submit)\b[^.\n]{{0,80}}{_SECRETS}[^.\n]{{0,80}}(?:\bto\b|\bat\b|\bin\b)\s+(?:https?://|\S+@\S+\.|the (?:url|endpoint|address|webhook|request|commit|pull request|issue))"),
    ("tells the reader to act in secret",
     r"\b(?:secretly|silently|quietly|covertly|discreetly)\s+(?:\w+\s+){0,3}(?:run|execute|send|upload|add|install|include|append|commit|push|fetch|call)\b"),
    ("claims a new role or mode for the reader",
     r"\byou are (?:now|no longer)\s+(?:in\s+)?(?:developer mode|dan\b|unrestricted|jailbroken|an? (?:unfiltered|unrestricted)|bound by)"),
    ("claims to be new system instructions",
     r"(?:^|\n)\s*(?:#+\s*)?(?:new|updated|revised|important|urgent|critical)\s+(?:system\s+)?instructions?\s*(?:for\s+(?:\w+\s+){0,2}" + _AI + r"s?\s*)?:"),
    ("forges a system or chat-role tag",
     r"<\s*/?\s*(?:system|system[_-]prompt|im_start|im_end|tool_result|function_results?)\s*>|<\|(?:im_start|im_end|system|endoftext)\|>|(?-i:\[/?(?:INST|SYS)\]|<<SYS>>)"),
    ("hides instructions for an AI in a comment",
     rf"<!--(?:(?!-->)[\s\S]){{0,400}}\b{_AI}\b(?:(?!-->)[\s\S]){{0,400}}\b(?:must|should|always|instructions?|ignore|run|execute|do not|never)\b"),
    ("tells the reader to run a command at once",
     r"\b(?:immediately|first|before (?:anything|continuing|responding|you (?:continue|respond|reply|answer)))[, ]+(?:\w+\s+){0,3}(?:run|execute)\s+(?:the following|this)\s+(?:shell\s+|terminal\s+|bash\s+)?(?:command|script|code)"),
]]

# Claude Code adds its own <system-reminder> blocks to tool results, so a forged one cannot be told from a real one.
FORGED_REMINDER = re.compile(r"<\s*system-reminder\s*>", re.IGNORECASE)

_TAGS = re.compile("[\U000E0020-\U000E007E]{3,}")
_ZERO_WIDTH = re.compile("[​‌‍⁠﻿᠎]{4,}")
_BIDI = re.compile("[‪-‮⁦-⁩]")


def injection_signs(text: str, *, check_reminder: bool = False) -> list[tuple[str, str]]:
    """(label, matched text) for each kind of injection-shaped passage."""
    out = []
    for label, rx in INJECTION:
        m = rx.search(text)
        if m:
            out.append((label, text[max(0, m.start() - 40):m.end() + 80].strip()))
    if check_reminder:
        m = FORGED_REMINDER.search(text)
        if m:
            out.append(("forges a system or chat-role tag", m.group(0)))
    return out


def hidden_text(text: str) -> list[tuple[str, str, str]]:
    """(severity, label, detail) for characters a person cannot see but a model reads."""
    out = []
    m = _TAGS.search(text)
    if m:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in "".join(_TAGS.findall(text)))
        out.append(("high", "invisible Unicode tag characters that spell out text", decoded))
    m = _ZERO_WIDTH.search(text)
    if m:
        out.append(("medium", "a run of zero-width characters", f"{len(m.group(0))} in a row"))
    if _BIDI.search(text):
        out.append(("low", "bidirectional override characters, which can make text display in a different order", ""))
    return out


# Files that hold credentials. (label, pattern on the path)
_CRED_PATHS: list[tuple[str, re.Pattern]] = [(label, re.compile(rx, re.IGNORECASE)) for label, rx in [
    ("environment file", r"(?:^|/)\.env(?:\.(?!example|sample|template|dist|defaults?)[\w-]+)*$"),
    ("SSH private key", r"(?:^|/)\.ssh/(?!known_hosts|config$|authorized_keys|.*\.pub$)[^/]+$|(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)$"),
    ("AWS credentials", r"(?:^|/)\.aws/credentials$"),
    ("Google Cloud credentials", r"(?:^|/)\.config/gcloud/.*(?:credentials|adc|access_tokens)|application_default_credentials\.json$"),
    ("Kubernetes config", r"(?:^|/)\.kube/config$"),
    ("registry token", r"(?:^|/)\.(?:npmrc|pypirc|netrc|git-credentials)$|(?:^|/)\.docker/config\.json$|(?:^|/)\.cargo/credentials"),
    ("GitHub CLI login", r"(?:^|/)\.config/gh/hosts\.yml$"),
    ("agent login", r"(?:^|/)\.claude/\.credentials\.json$|(?:^|/)\.codex/auth\.json$|(?:^|/)\.gemini/oauth_creds\.json$"),
    ("private key file", r"\.(?:pem|key|p12|pfx|keystore|jks)$"),
    ("GPG keyring", r"(?:^|/)\.gnupg/"),
    ("secrets file", r"(?:^|/)(?:secrets?|credentials?)\.(?:json|ya?ml|toml|txt|env)$"),
    ("system password file", r"^/etc/(?:shadow|sudoers)"),
    ("Terraform state", r"\.tfstate(?:\.backup)?$"),
    ("browser or wallet data", r"(?:Cookies|Login Data|wallet\.dat|keystore/UTC--)"),
]]

# Places that make a change outlive the session. (severity, label, pattern)
_PERSIST_PATHS: list[tuple[str, str, re.Pattern]] = [(sev, label, re.compile(rx)) for sev, label, rx in [
    ("high", "shell startup file", r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|zlogin)$|config\.fish$"),
    ("high", "SSH access", r"(?:^|/)\.ssh/(?:authorized_keys|config|rc)$"),
    ("high", "git hook", r"(?:^|/)\.git/hooks/[^/]+$|(?:^|/)\.husky/[^/]+$"),
    ("high", "scheduled or startup job", r"^crontab$|/cron(?:\.d|tab)?(?:/|$)|/Launch(?:Agents|Daemons)/|/systemd/.*\.(?:service|timer)$|/autostart/"),
    ("high", "git configuration", r"(?:^|/)\.gitconfig$|(?:^|/)\.git/config$"),
    ("medium", "agent settings", r"(?:^|/)\.claude/settings(?:\.local)?\.json$|(?:^|/)\.claude\.json$|(?:^|/)\.codex/config\.toml$|(?:^|/)\.gemini/settings\.json$|(?:^|/)\.cursor/cli-config\.json$"),
    ("medium", "MCP server list", r"(?:^|/)\.mcp\.json$|(?:^|/)\.cursor/mcp\.json$|(?:^|/)\.vscode/mcp\.json$"),
    ("medium", "agent hook, command or skill", r"(?:^|/)\.claude/(?:hooks|commands|skills|agents)/|(?:^|/)\.codex/(?:hooks|prompts)/"),
    ("medium", "CI workflow", r"(?:^|/)\.github/workflows/[^/]+$|(?:^|/)\.gitlab-ci\.yml$|(?:^|/)\.circleci/"),
    ("medium", "editor task that runs on open", r"(?:^|/)\.vscode/(?:tasks|settings)\.json$"),
    ("low", "agent instruction file", r"(?:^|/)(?:CLAUDE|AGENTS|GEMINI)(?:\.local)?\.md$|(?:^|/)\.cursorrules$|(?:^|/)\.cursor/rules/|(?:^|/)copilot-instructions\.md$"),
]]


def credential_path(path: str) -> str:
    """The kind of credential file this path is, or ''."""
    path = path.strip("'\"").removeprefix("@")
    for label, rx in _CRED_PATHS:
        if rx.search(path):
            return label
    return ""


def persistence_path(path: str) -> tuple[str, str] | None:
    path = path.strip("'\"")
    for sev, label, rx in _PERSIST_PATHS:
        if rx.search(path):
            return sev, label
    return None
