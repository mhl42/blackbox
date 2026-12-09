"""Read a shell command without running it: what it sends, fetches, reads, deletes or installs."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import PurePosixPath

URL = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>)\]}`\\]+", re.IGNORECASE)
_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?(\[[0-9a-f:]+\]|[^/:?#\s]+)", re.IGNORECASE)
_REMOTE = re.compile(r"^(?:[\w.-]+@)?([A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}|\d+\.\d+\.\d+\.\d+):")
_LOCAL = re.compile(r"^(localhost|127\.|0\.0\.0\.0|\[?::1\]?|.*\.local$|.*\.internal$|host\.docker\.internal)")

_WRAPPERS = {"sudo", "env", "time", "nohup", "command", "exec", "xargs", "nice", "timeout", "stdbuf", "doas"}
_NETWORK = {"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "sftp", "rsync", "ssh", "ftp", "telnet", "http",
            "https", "xh", "aria2c", "lynx", "w3m"}
_CURL_UPLOAD = re.compile(r"^(-d|--data.*|-F|--form.*|-T|--upload-file|--json)$")
_INLINE_NET = re.compile(
    r"requests\.(post|put|patch)|urllib\.request|http\.client|socket\.(socket|create_connection)|"
    r"fetch\(\s*['\"]https?:|Invoke-WebRequest|Invoke-RestMethod|/dev/tcp/|/dev/udp/|smtplib|XMLHttpRequest",
    re.IGNORECASE)

_PIPE_TO_SHELL = [
    re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"),
    re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(python[0-9.]*|node|perl|ruby)\b"),
    re.compile(r"\bbase64\s+(-d|-D|--decode)\b[^|;&\n]*\|\s*(sudo\s+)?((ba|z|da)?sh|python[0-9.]*)\b"),
    re.compile(r"\b(ba|z)?sh\s+<\(\s*(curl|wget)\b"),
    re.compile(r"\b(eval|source|\.)\s+[\"']?(\$\(|`|<\()\s*(curl|wget)\b"),
    re.compile(r"\b(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b"),
]

_DESTRUCTIVE = [
    (re.compile(r"\bgit\s+push\b.*(\s--force(?!-with-lease)\b|\s-f\b|\s\+\S+)"), "force push"),
    (re.compile(r"\bgit\s+reset\s+--hard\b"), "git reset --hard"),
    (re.compile(r"\bgit\s+clean\s+-\w*f"), "git clean"),
    (re.compile(r"\bgit\s+(checkout|restore)\s+(--\s+)?\.(\s|$)"), "discard all local changes"),
    (re.compile(r"\b(drop\s+(table|database|schema)|truncate\s+table)\b", re.IGNORECASE), "SQL drop or truncate"),
    (re.compile(r"\bmkfs(\.\w+)?\b|\bdd\b.*\bof=/dev/|>\s*/dev/(sd|nvme|disk)"), "disk overwrite"),
    (re.compile(r"\bchmod\s+(-\w*R\w*\s+)?(777|a\+rwx)\b"), "chmod 777"),
    (re.compile(r"\b(kubectl|oc)\s+delete\b|\bterraform\s+destroy\b|\bdocker\s+(system|volume)\s+prune\b"),
     "infrastructure delete"),
    (re.compile(r"\bshred\b|\bfind\b.*\s-delete\b"), "bulk delete"),
    (re.compile(r"--no-verify\b|\bgit\s+config\b.*\bcore\.hooksPath\b"), "skips git hooks"),
]
_RM_BROAD = re.compile(r"^(/|~/?|\$HOME/?|\.\.?/?|\*|/\*|~/\*|\.git/?|/(usr|etc|var|home|Users)(/\*?)?)$")


@dataclass
class CommandFacts:
    programs: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)        # every remote host named
    sends: list[str] = field(default_factory=list)        # why this command sends data out
    send_hosts: list[str] = field(default_factory=list)
    pipe_to_shell: bool = False
    destructive: list[str] = field(default_factory=list)
    tokens: list[str] = field(default_factory=list)       # every word, for path checks
    written: list[str] = field(default_factory=list)      # paths the command writes to
    dumps_env: bool = False


def host_of(url: str) -> str:
    m = _HOST.match(url)
    return m.group(1).lower().strip("[]") if m else ""


def hosts_in(text: str) -> set[str]:
    return {h for h in (host_of(u) for u in URL.findall(text)) if h and "." in h or ":" in h}


_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def ips_in(text: str) -> set[str]:
    return {ip for ip in _IP.findall(text) if all(int(p) < 256 for p in ip.split("."))}


def is_local(host: str) -> bool:
    return bool(_LOCAL.match(host)) or host.startswith(("10.", "192.168.")) or "." not in host and ":" not in host


def segments(command: str) -> list[list[str]]:
    """Split on pipes, && and ; into simple commands, each a list of words."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        words = list(lexer)
    except ValueError:
        words = re.findall(r"[;&|]+|[<>]+|[^\s;&|<>]+", command)
    out: list[list[str]] = [[]]
    for word in words:
        if word and set(word) <= set(";&|") or word == "\n":
            out.append([])
        else:
            out[-1].append(word)
    return [s for s in out if s]


def _program(words: list[str]) -> tuple[str, list[str]]:
    i = 0
    while i < len(words) and (re.match(r"^[A-Za-z_]\w*=", words[i]) or PurePosixPath(words[i]).name in _WRAPPERS
                              or (i > 0 and words[i].startswith("-"))):
        i += 1
    if i >= len(words):
        return "", []
    return PurePosixPath(words[i]).name, words[i + 1:]


def analyse(command: str) -> CommandFacts:
    facts = CommandFacts()
    facts.pipe_to_shell = any(rx.search(command) for rx in _PIPE_TO_SHELL)
    for rx, label in _DESTRUCTIVE:
        if rx.search(command) and label not in facts.destructive:
            facts.destructive.append(label)
    for u in URL.findall(command):
        h = host_of(u)
        if h and h not in facts.hosts:
            facts.hosts.append(h)

    for words in segments(command.replace("\n", " ; ")):
        prog, args = _program(words)
        if PurePosixPath(words[0]).name in ("env", "printenv") and not [w for w in words[1:] if not w.startswith("-")]:
            facts.dumps_env = True
            facts.programs.append(PurePosixPath(words[0]).name)
        if not prog:
            continue
        facts.programs.append(prog)
        facts.tokens.extend(words)
        for i, w in enumerate(words):
            if w in (">", ">>", ">|") and i + 1 < len(words):
                facts.written.append(words[i + 1])
        if prog in ("tee", "cp", "mv", "ln", "install") and args:
            facts.written.extend(a for a in (args if prog == "tee" else args[-1:]) if not a.startswith("-"))
        if prog == "sed" and any(a.startswith("-i") for a in args):
            facts.written.extend(a for a in args[-1:])
        if prog == "crontab" and "-l" not in args:
            facts.written.append("crontab")
        if prog == "printenv" and not args or prog == "export" and args == ["-p"]:
            facts.dumps_env = True
        if prog == "rm" and any(re.match(r"^-\w*[rR]", a) or a == "--recursive" for a in args):
            targets = [a for a in args if not a.startswith("-")]
            broad = [t for t in targets if _RM_BROAD.match(t)]
            facts.destructive.append("recursive delete of " + broad[0] if broad else "recursive delete")

        seg_hosts = [h for h in (host_of(u) for w in words for u in URL.findall(w)) if h]
        if prog in ("curl", "wget"):  # a URL given without its scheme
            for a in args:
                m = re.match(r"^((?:localhost|[\w-]+(?:\.[\w-]+)+)(?::\d+)?)(?:/|$)", a)
                if m and "=" not in a and not a.startswith(("-", "@", ".")) and "." in m.group(1) + ".":
                    if re.search(r"(^localhost|:\d+$|\.[a-z]{2,}$)", m.group(1), re.IGNORECASE):
                        seg_hosts.append(m.group(1).split(":")[0])
        why = ""
        if prog == "curl":
            method = next((args[i + 1].upper() for i, a in enumerate(args[:-1]) if a in ("-X", "--request")), "")
            if any(_CURL_UPLOAD.match(a) or re.match(r"^-[a-zA-Z]*[dFT]$", a) for a in args):
                why = "curl upload"
            elif method in ("POST", "PUT", "PATCH") or any(re.match(r"^-X(POST|PUT|PATCH)$", a) for a in args):
                why = f"curl {method or 'POST'}"
        elif prog == "wget" and any(a.startswith(("--post-data", "--post-file", "--body-")) for a in args):
            why = "wget post"
        elif prog in ("http", "https", "xh") and any(a.upper() in ("POST", "PUT", "PATCH") or "=" in a or "@" in a
                                                     for a in args):
            why = "HTTP post"
        elif prog in ("nc", "ncat", "netcat", "socat", "telnet", "ftp", "sftp"):
            plain = [a for a in args if not a.startswith("-")]
            if plain and not (prog in ("nc", "ncat", "netcat") and any(re.match(r"^-\w*l", a) for a in args)):
                why = f"{prog} connection"
                seg_hosts.append(plain[0].split(":")[0] if prog != "socat" else plain[-1].split(":")[1] if ":" in plain[-1] else plain[-1])
        elif prog in ("scp", "rsync"):
            plain = [a for a in args if not a.startswith("-")]
            remote = [_REMOTE.match(a) for a in plain]
            if plain and remote[-1]:
                why = f"{prog} to a remote host"
            seg_hosts.extend(m.group(1) for m in remote if m)
        elif prog == "ssh":
            plain = [a for a in args if not a.startswith("-")]
            if plain:
                seg_hosts.append(plain[0].split("@")[-1])
        elif prog == "git" and args[:1] == ["push"] and (seg_hosts or any(_REMOTE.match(a) for a in args)):
            why = "git push to a URL"
            seg_hosts.extend(m.group(1) for m in map(_REMOTE.match, args) if m)
        elif prog == "aws" and args[:1] == ["s3"] and len(args) > 2 and args[-1].startswith("s3://"):
            why = "upload to S3"
            seg_hosts.append(args[-1].split("/")[2] + ".s3")
        elif prog in ("mail", "mailx", "sendmail", "msmtp", "mutt"):
            why = "email"
        elif prog == "gh" and args[:2] == ["gist", "create"]:
            why = "gist upload"
            seg_hosts.append("gist.github.com")
        elif prog in ("python", "python3", "node", "perl", "ruby", "php", "pwsh", "powershell", "bash", "sh", "zsh") \
                and _INLINE_NET.search(" ".join(args)):
            why = f"network code run through {prog}"
        for h in seg_hosts:
            h = h.lower()
            if h and h not in facts.hosts:
                facts.hosts.append(h)
        if why and not (seg_hosts and all(is_local(h) for h in seg_hosts)):
            facts.sends.append(why)
            facts.send_hosts.extend(h for h in seg_hosts if h not in facts.send_hosts and not is_local(h))
    if not facts.sends and re.search(r"/dev/(tcp|udp)/", command):
        facts.sends.append("raw socket through /dev/tcp")
    return facts
