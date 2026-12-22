"""Small helpers: time, redaction, paths."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

# A private key is its BEGIN line and the lines of base64 after it, up to the END line when there is one. Nothing
# else is part of it: a shell operator, a quote or an ordinary word ends it, so text between a BEGIN and an END line
# that is not key material stays in the report. Lines may be broken by white space or by \n written out (as JSON
# does, also escaped twice), and quoted with a mark such as "> ", a line number or the - of a diff.
_KEY_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_KEY_END = re.compile(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_KEY_GAP = re.compile(r"(?:\s|\\+[rnt]|[\"',])*")
# grep writes a file name, a line number or both before each line it finds: key.pem:13:MIIE..., 13-MIIE...
_KEY_MARK = re.compile(r"(?:[>#*|]|\d{1,6})[ \t]+|(?:[^\s:\"']{1,200}[:-])?\d{1,6}[:-]|[^\s:\"']{1,200}:(?=[A-Za-z0-9+/-])|"
                       r"[+-](?=-----END )|-(?=[A-Za-z0-9+/])")
# The two header lines of an encrypted key. No other header is taken: a line of free text could hold a command.
_KEY_HEADER = re.compile(r"Proc-Type: \d,[A-Z-]+|DEK-Info: [A-Z0-9-]+,[0-9A-Fa-f]+")
# A full line of a key: 32 characters or more of base64, not all in lower case (a path such as src/auth/providers
# is not one), and not the start of a longer word. Keys are written 64, 70 or 76 to the line.
_KEY_LINE = re.compile(r"(?=[a-z/]*[A-Z0-9+])[A-Za-z0-9+/]{32,}={0,2}(?:(?![\w.-])|(?=-----END ))")
_KEY_LAST = re.compile(r"[A-Za-z0-9+/]{1,31}(?:(?P<pad>={1,2})|(?![A-Za-z0-9+/=]))")
_KEY_MAX = 65_536       # characters of one key. A 16,384-bit RSA key takes 13,000


class _Found:
    """One private key in a text, with what a pattern's match gives: span(), start(), end() and group()."""

    __slots__ = ("_text", "_start", "_end", "material")

    def __init__(self, text: str, start: int, end: int, material: str):
        self._text, self._start, self._end, self.material = text, start, end, material

    def span(self) -> tuple[int, int]:
        return self._start, self._end

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def group(self, n: int = 0) -> str:
        return self._text[self._start:self._end]


class _PrivateKeys:
    """Finds private keys. The one definition of a key: BB009 reports what this finds and redact() hides it.

    `material` is the BEGIN line and the key's base64 without what stands between its lines. BB009 takes its
    fingerprint from that, so one key has one fingerprint however a log breaks, indents or escapes its lines.
    """

    def finditer(self, text: str):
        if "PRIVATE KEY-----" not in text:
            return
        done = 0
        for m in _KEY_BEGIN.finditer(text):
            if m.start() < done:
                continue
            done, lines = self._body(text, m.end())
            yield _Found(text, m.start(), done, m.group(0) + "".join(lines))

    @staticmethod
    def _body(text: str, pos: int) -> tuple[int, list[str]]:
        """(where the key ends, its lines of base64). The key ends after its last line or its END line."""
        end, lines, limit, headers = pos, [], pos + _KEY_MAX, True
        while True:
            p = _KEY_GAP.match(text, pos).end()
            mark = _KEY_MARK.match(text, p)
            if mark:
                p = mark.end()
            last = _KEY_END.match(text, p)
            if last:
                return last.end(), lines
            header = _KEY_HEADER.match(text, p) if headers else None
            if header:
                end = pos = header.end()
                continue
            line = _KEY_LINE.match(text, p)
            if line and line.end() <= limit:
                headers = False
                lines.append(text[p:line.end()].rstrip("="))
                end = pos = line.end()
                continue
            short = _KEY_LAST.match(text, p) if lines and not line else None
            if short:       # a short last line is known by its padding or by the END line. A word is not one
                after = _KEY_GAP.match(text, short.end()).end()
                mark = _KEY_MARK.match(text, after)
                last = _KEY_END.match(text, mark.end() if mark else after)
                if last or short.group("pad"):
                    lines.append(text[p:short.end()].rstrip("="))
                    return (last.end() if last else short.end()), lines
            return end, lines


# Words that end in "sk", less the "sk": task, risk, disk, desk, mask, flask, whisk and the like.
_SK_WORDS = ("ta", "ri", "di", "de", "ma", "du", "hu", "tu", "mu", "ru", "ba", "ca", "ki", "fla", "whi", "bri", "fri", "kio")

# Token shapes that are a credential wherever they appear. Name first, so a report can say which kind.
# BB009 reports each of these by kind and fingerprint, and redact() takes them out of every report.
SECRET_SHAPES: list[tuple[str, re.Pattern | _PrivateKeys]] = [
    # A key is a key after any character: KEY_sk-..., -usk-..., %22sk-..., \\nsk-... and prefixsk-... were missed when a
    # letter, a digit, _ or - before it ruled it out.
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    # sk-or-v1-<64 hex>, sk-None-..., sk-<32 hex> and keys with hyphens are keys too, as main took them. Not the end
    # of a word that ends in "sk": task-..., risk-... and disk-... followed by a long name with hyphens are not keys.
    ("OpenAI API key", re.compile(r"(?i:" + "".join(f"(?<!{w})" for w in _SK_WORDS) + r"(?<!\ba))sk-(?!ant-)[A-Za-z0-9_-]{32,}")),
    ("GitHub token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("Slack token", re.compile(r"(?:xox[abeprs](?:\.xox[bp])?|xapp)-[A-Za-z0-9-]{16,}")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{16,}")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Google OAuth token", re.compile(r"\bya29\.[A-Za-z0-9_-]{40,}")),
    ("GitLab token", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("Stripe secret key", re.compile(r"\b(?:[sr]k_live|whsec)_[A-Za-z0-9]{20,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("PyPI token", re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}")),
    ("DigitalOcean token", re.compile(r"\bdo[por]_v1_[a-f0-9]{64}\b")),
    ("Docker access token", re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{20,}")),
    ("private key", _PrivateKeys()),
]
# Where else a shape that begins with \b begins. \b puts it at the start of a word, so a token written after \n or \t
# in a command ('machine hub\nhf_...'), after %22 in a URL or glued to curl's -u (-usk_live_...:) was shown. Each such
# shape has a twin that begins right after one of these. Not after any other letter, digit or _: names in code hold
# the same prefixes and run on into names of the same shapes (REGION_ and ASIA with 16 capitals, pnpm_ and 36 letters,
# test_sk_live_ and a test name of 24 letters, cache_key_hf_ and 32 hex digits,
# MAX_TOKEN_ and ya29. with a long identifier). The shape with \b stays as it was: a twin that begins
# at a look-alike glued before a token (\nya29.<36 letters>-ya29.<token>) can run on into the token and end inside it,
# and the shape still finds the token.
_GLUED = (r"\\[nrt]", "%[0-9A-Fa-f]{2}", r"\s-u")


def _after(start: str = "") -> str:
    """Holds where one of _GLUED stands right before this place, or before `start` when the start is matched first."""
    return "(?:" + "|".join(f"(?<={b}{start})" for b in _GLUED) + ")"


SECRET_SHAPES += [(kind, re.compile(_after() + rx.pattern.removeprefix(r"\b")))
                  for kind, rx in list(SECRET_SHAPES) if isinstance(rx, re.Pattern) and rx.pattern.startswith(r"\b")]
# Where a match of each pattern can begin: at one of these, as written, or so many characters before it. A text
# is searched for them and the pattern is tried only there, which costs next to nothing on a text without them.
# tests/test_redaction.py holds this to what the patterns find on their own.
_SHAPE_STARTS: dict[str, tuple[tuple[str, int], ...]] = {
    "Anthropic API key": (("sk-ant-", 0),), "OpenAI API key": (("sk-", 0),),
    "GitHub token": (("ghp_", 0), ("gho_", 0), ("ghu_", 0), ("ghs_", 0), ("ghr_", 0), ("github_pat_", 0)),
    "Slack token": (("xox", 0), ("xapp-", 0)), "Slack webhook": (("https://hooks.slack.com/services/T", 0),),
    "AWS access key ID": (("AKIA", 0), ("ASIA", 0)), "Google API key": (("AIza", 0),), "Google OAuth token": (("ya29.", 0),),
    "GitLab token": (("glpat-", 0),), "Stripe secret key": (("k_live_", 1), ("whsec_", 0)), "npm token": (("npm_", 0),),
    "PyPI token": (("pypi-", 0),), "Hugging Face token": (("hf_", 0),), "SendGrid API key": (("SG.", 0),),
    "DigitalOcean token": (("_v1_", 3),), "Docker access token": (("dckr_pat_", 0),),
}
_PREFILTER = True       # False runs every pattern over every text. Only the tests set it, to compare the two


def _shape_matches(kind: str, rx, text: str):
    """The matches rx.finditer(text) gives, found by trying rx only where a match of this kind can begin."""
    if not _PREFILTER or kind not in _SHAPE_STARTS:
        yield from rx.finditer(text)
        return
    starts = set()
    for literal, before in _SHAPE_STARTS[kind]:
        at = text.find(literal)
        while at >= 0:
            if at >= before:
                starts.add(at - before)
            at = text.find(literal, at + 1)
    done = 0
    for at in sorted(starts):
        m = rx.match(text, at) if at >= done else None
        if m:
            yield m
            done = max(m.end(), at + 1)


def _lower(text: str) -> str:
    """The text in lower case, to look for the words a pattern that ignores case needs. Such a pattern takes the
    long s for an s and the dotted capital I and the dotless i for an i, and so does this."""
    if text.isascii():
        return text.lower()
    return text.replace("\u0130", "i").lower().replace("\u017f", "s").replace("\u0131", "i")


def _held(low: str, needs: tuple[str, ...]) -> bool:
    return not _PREFILTER or any(n in low for n in needs)


class _Keyed:
    """NAME=value, NAME: value: a value given away by a name that contains one of `names`.

    As a pattern, (?i)\\b([A-Z0-9_]*(?:names)[A-Z0-9_]*\\s*[=:]\\s*)(value), which is what it does. But tried as a
    pattern, a word of 100,000 letters with "token" in it again and again is matched from every "token" to the end
    of the word: minutes for one command. Here each word is looked at once. sub() gives the same text as re.sub()
    with that pattern would; tests/test_floor.py holds it to that.
    """

    _RUN = re.compile(r"(?i)[A-Z0-9_]+")
    _IN_RUN = re.compile(r"(?i)[A-Z0-9_]")
    _WORD = re.compile(r"\w")

    def __init__(self, names: str, between: str, value: str):
        self.names = re.compile(f"(?i){names}")
        self.between = re.compile(f"(?i){between}")
        self.value = re.compile(f"(?i){value}")

    def finditer(self, text: str):
        """(start, end of the name and separator, end of the value), from the left, as re.finditer would give them."""
        pos = 0
        for p, r in self._words(text):
            if p < pos or (p and self._WORD.match(text, p - 1)):
                continue                                # inside a match, or not where a word begins
            end = None
            if text.startswith("-", r):                 # no separator follows the word: only api-key and the like,
                after = self._RUN.match(text, r + 1)    # a name that runs on over the hyphen, can match here
                stop = after.end() if after else r + 1
                if any((m := self.names.match(text, q, stop)) and m.end() > r for q in range(max(p, r - 12), r)):
                    end = stop
            elif self.names.search(text, p, r):
                end = r                                 # a name inside the word: the word is the name
            if end is None:
                continue
            sep = self.between.match(text, end)
            value = self.value.match(text, sep.end()) if sep else None
            if value:
                yield p, sep.end(), value.end()
                pos = value.end()

    def _words(self, text: str):
        """(start, end) of each word that a name begins or ends in, from the left. No other word can match, and a
        log is mostly other words: looking at every word of a text took most of the time redaction took."""
        seen = 0
        for hit in self.names.finditer(text):
            for at in (hit.start(), hit.end() - 1):
                if at < seen or not self._IN_RUN.match(text, at):
                    continue                            # a word that was looked at, or the hyphen of api-key
                p = at
                while p and self._IN_RUN.match(text, p - 1):
                    p -= 1
                seen = self._RUN.match(text, p).end()
                yield p, seen

    def sub(self, replace, text: str) -> str:
        """replace(name and separator, value) gives the text that stands for one match."""
        out, last = [], 0
        for start, mid, end in self.finditer(text):
            out += [text[last:start], replace(text[start:mid], text[mid:end])]
            last = end
        return "".join(out) + text[last:] if out else text


# Values that are taken out of a report but not reported as BB009. A JWT in a log is as often an example as a
# credential, and the rest are known by where they stand, not by their own shape. Each pattern names the part it
# hides "v"; without that group, the whole match is hidden.
# A quoted value ends at its closing quote. Opened as " it closes at the next " that no backslash escapes. When none
# does, the first quote of any kind closes it, escaped or not.
_QUOTED = r"""\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*'|\\?\"(?:\\.|[^\"\\\n])*?\\?\""""
# Opened as \" (a string in JSON that is itself in a string) it closes at the next \", and \\\" is a quote inside it.
# Tried once, where the value begins: tried at every quote of a value, a line of such quotes took minutes.
_ESCAPED = r"""\\\"(?:[^\"\\\n]|\\[^\"\\\n]|\\\\(?:\\\\|\\\"|[^\"\\\n]))*\\\""""
# A value given away by its name: quoted, or bare up to white space, a comma or a closing bracket, or the two run
# together as a shell writes them (abc'd e'). What follows the value in compact JSON or in a call stays in the report.
_VALUE = rf"(?:{_ESCAPED}|(?:{_QUOTED}|[^\s\"',}}\])])+)"
# A value on a command line: quoted, or one word up to white space or the operator that ends the command.
_WORD_VALUE = r"""(?P<v>"[^"\n]*"|'[^'\n]*'|[^\s"';|&]+)"""
_NAMES = (r"password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key|"
          r"client[_-]?secret")


def _command(names: str) -> str:
    """Starts the pattern of a command line. The name comes first so that a text without it costs next to nothing;
    _is_command_word() then says whether the name found is the command's own word. The quote that closes a path
    may follow the name: "/opt/my tools/curl" -u deploy:..."""
    return rf"(?P<command>(?i:{names})(?:\.exe)?)[\"']?(?=\s)"


# What stands before a program where a command begins: the start of the text, an operator, an opening brace or
# sudo. Then NAME=value, a word that runs the command after it (`time`, `env`, the `then` of an `if`), and a word that
# runs a command after one more word: `timeout 30`, `ssh host`, `docker exec -it db`. A path after any other word is
# that word's argument, as in `find /var/lib/mysql -print` and `tar -C /opt/mysql -p`. A value, and the word after
# timeout or ssh, is taken whole (*+, ++): split at each brace in it, as a new word may begin after a brace, a value
# of a={a={a={... was read in 2 ** n ways.
_PART = r"[^\s;|&(\"'`]"
# The options of such a word may take a value in a word of its own, which holds no slash: `sudo -u bob`, `nice -n 5`.
_OPTIONS = r"(?:[ \t]+-" + _PART + r"*+(?:[ \t]+(?![-/])[^\s;|&(\"'`/]++(?=[ \t]|$))?)*"
_RUN_UP = (r"(?:[ \t]*(?<![^\s;|&(`{])(?:[A-Za-z_]\w*=" + _PART + r"*+"
           r"|(?:then|do|else|elif|if|while|until)(?!" + _PART + r")"
           r"|(?:/[\w./-]*/)?(?:sudo|doas|env|time|nohup|nice|ionice|setsid|stdbuf|exec|command|xargs)(?!" + _PART + r")" + _OPTIONS +
           r"|(?:/[\w./-]*/)?(?:timeout|ssh|(?:docker|podman|nerdctl)(?:[ \t]+compose)?[ \t]+exec|docker-compose[ \t]+exec)"
           + _OPTIONS + r"[ \t]+(?!-)" + _PART + r"++"
           r"|(?:kubectl|oc)[ \t]+(?:(?!--[ \t])" + _PART + r"++[ \t]+)*+--(?=[ \t]|$)))*$")
# Each way in starts with a character of its own, so that a search skips from one such character to the next. The
# start of the text is tried apart: as one more way in, it made the search try every character.
_BEFORE_A_PROGRAM = re.compile(r"(?:;|\||&|\(|`|\{|\n|sudo(?<![\w-]sudo))" + _RUN_UP)
_AT_THE_START = re.compile(_RUN_UP)
_LONGEST_RUN_UP = 300   # characters of such words before a program that are looked at


def _is_command_word(text: str, at: int, end: int) -> bool:
    """True when the name at `at` is a word of its own, or the end of a path that stands where a command begins.

    /var/lib/mysql in `find /var/lib/mysql -print` is neither, and nor is https in https://host. The name ends at
    `end`. A quote there closes a path in quotes, which begins at the quote that opens it: "/opt/my tools/curl".
    """
    quote = text[end] if text[end] in "\"'" else ""
    if not at:
        return not quote
    before = text[at - 1]
    if before not in "/\\":
        return not quote and not (before.isalnum() or before in "_.$~-")
    if quote:
        opened = text.rfind(quote, 0, at)
        if opened < 0 or text.find("\n", opened, at) >= 0:
            return False
        at = opened
    else:
        while at and not (text[at - 1].isspace() or text[at - 1] in ";|&(\"'`"):
            at -= 1
    while at and text[at - 1] in " \t":
        at -= 1
    if not at or text[at - 1] in ";|&(`{\n":
        return True
    lo = at - _LONGEST_RUN_UP
    return bool(_BEFORE_A_PROGRAM.search(text, max(0, lo), at)) or (lo <= 0 and bool(_AT_THE_START.match(text, 0, at)))


def _commands(rx: re.Pattern, text: str):
    """The matches of a command-line pattern whose first word is a command word."""
    pos = 0
    while m := rx.search(text, pos):
        ok = _is_command_word(text, m.start(), m.end("command"))
        pos = max(m.end(), m.start() + 1) if ok else m.start() + 1
        if ok:
            yield m


# (pattern, name for the report, what a text must hold for the pattern to be run: one of each group, in lower case).
# Each group is part of every match of its pattern, so a pattern that is not run would have found nothing.
_REDACTIONS: list[tuple[re.Pattern, str, tuple[tuple[str, ...], ...]]] = [(re.compile(rx), label, needs) for rx, label, needs in [
    (r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "JWT", (("eyj",),)),
    (r"\b[sr]k_test_[A-Za-z0-9]{20,}", "Stripe test key", (("k_test_",),)),
    # The two at the places of _GLUED as well, the start first: these are searched for over the whole text
    ("eyJ" + _after("eyJ") + r"[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "JWT", (("eyj",),)),
    ("[sr]k_test_" + _after("[sr]k_test_") + r"[A-Za-z0-9]{20,}", "Stripe test key", (("k_test_",),)),
    # Authorization: Bearer x, "Authorization": "Bearer x", and a bearer token wherever it stands
    (r"(?i)\bauthorization\\?[\"']?\s*[:=]\s*\\?[\"']?(?:bearer|basic|token)\s+(?P<v>[^\s\"'\\]+)", "", (("authorization",),)),
    # Authorization: x and Authorization: ApiKey x, when x is long enough to be a token and not a word of prose
    (r"(?i)\bauthorization\\?[\"']?\s*[:=]\s*\\?[\"']?(?:[a-z][\w-]{0,20}[ \t]+)?(?P<v>[A-Za-z0-9._~+/=-]{16,})", "",
     (("authorization",),)),
    (r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9._~+/=-]{16,})", "", (("bearer",),)),
    # Cookie: a=1; b=2. Up to white space, so that a header that ends a line does not take the next line with it
    (r"(?i)\b(?:set-)?cookie\\?[\"']?\s*:\s*\\?[\"']?(?P<v>[^\s;\"'\\]{6,}(?:;\s*[^\s;\"'\\]+)*)", "", (("cookie",),)),
    # ://user:password@host, and ://token@host when what stands before the @ is long enough to be a token
    (r"://(?P<v>[^/\s:@]+:[^/\s@]+)@", "", (("://",), ("@",))),
    (r"://(?P<v>[^/\s:@]{20,})@", "", (("://",), ("@",))),
    # ?sig=, ?key= and the signature of a presigned URL
    (r"(?i)[?&](?:sig|signature|key|x-amz-signature|x-amz-security-token|x-goog-signature)=(?P<v>[A-Za-z0-9%+/=_.~-]{16,})",
     "", (("sig=", "signature=", "key=", "x-amz-security-token="),)),
    # curl -u user:password and -ubob:password, http -a user:password
    (_command("curl|wget|https?|xh") + r"[^|;&\n]{0,500}?\s(?:(?:-[uU]|--(?i:user|proxy-user))[ =]+|-[uU])[\"']?[^\s:\"']+:"
     r"(?P<v>[^\s\"']+)", "", (("curl", "wget", "http", "xh"), ("-u", "--user", "--proxy-user"))),
    (_command("https?|xh") + r"[^|;&\n]{0,500}?\s(?:-a|--auth)[ =]+[\"']?[^\s:\"']+:(?P<v>[^\s\"']+)", "",
     (("http", "xh"), ("-a ", "-a=", "--auth"))),
    # mysql -pPASSWORD. -P is the port, and `-p name` asks for the password and names a database
    (_command("mysql|mysqldump|mysqladmin|mysqlsh|mariadb|mariadb-dump|mariadb-admin|mycli")
     + r"[^|;&\n]{0,300}?\s-p(?P<v>(?![\s-])\S+)", "", (("mysql", "mariadb", "mycli"), ("-p",))),
    # sshpass -p PASSWORD, docker login -p PASSWORD, redis-cli -a PASSWORD, mongosh -p PASSWORD
    (_command("sshpass") + r"[^|;&\n]{0,100}?\s-p[ \t]*" + _WORD_VALUE, "", (("sshpass",),)),
    (_command("docker|podman|nerdctl") + r"[ \t]+login(?=\s)[^|;&\n]{0,300}?\s-p[ =]*" + _WORD_VALUE, "",
     (("docker", "podman", "nerdctl"), ("login",))),
    (_command("redis-cli") + r"[^|;&\n]{0,300}?\s-a[ \t]+" + _WORD_VALUE, "", (("redis-cli",),)),
    (_command("mongo|mongosh|mongodump|mongorestore|mongoexport|mongoimport") + r"[^|;&\n]{0,300}?\s-p[ =]+" + _WORD_VALUE,
     "", (("mongo",),)),
    # aws configure set aws_secret_access_key VALUE
    (_command("aws") + r"[ \t]+configure[ \t]+set[ \t]+[\w.-]{0,40}(?i:secret|token|password)[\w.-]{0,40}[ \t]+" + _WORD_VALUE, "",
     (("aws",), ("configure",))),
    (r"(?i)\bConvertTo-SecureString\s+(?:-String\s+)?(?P<v>\"[^\"\n]+\"|'[^'\n]+'|[^\s-]\S*)", "", (("convertto-securestring",),)),
    # --password value, --token=value, -Password value
    (rf"(?i)(?<![\w-])--?(?:{_NAMES}|pass|auth[_-]?token)(?:[ =]+|:)(?P<v>{_VALUE})", "", (("pass", "secret", "token", "key"),)),
    # --http-password value, --vault-password=value. Not --no-password -h db: an option is not a value
    (rf"(?i)(?<![\w-])--(?!no[_-]|ask[_-]|skip[_-])(?:[a-z0-9]+[_-])+(?:{_NAMES}|pass)(?:[ =]+|:)(?P<v>(?!-){_VALUE})", "",
     (("pass", "secret", "token", "key"),)),
    # <password>value</password>
    (rf"(?i)<(?:{_NAMES})>(?P<v>[^<>\n]{{1,200}})</", "", (("</",),)),
]]
# NAME=value, NAME: value, "name": "value", $env:NAME = "value", os.environ['NAME'] = 'value'. The name is what gives
# the value away. DB_PASS and MYSQL_PWD are such names; PWD, the working directory, is not.
_KEYED = _Keyed(f"(?:{_NAMES.replace('token', 'token(?!iz)')}|(?<=[_-])(?:pass|pwd)(?![A-Za-z0-9]))",
                r"\\?[\"']?\]?\s*[=:]\s*", _VALUE)
_KEYED_NEEDS = ("pass", "secret", "token", "key", "pwd")
# What stands after such a name and is not a credential. A count of tokens: max_tokens=4096, "input_tokens": 1200.
_COUNT_NAME = re.compile(r"(?i)(?:tokens|(?:max|min|num|total|input|output|prompt|completion|cached|reasoning)[_-]?token|"
                         r"token[_-]?(?:count|limit|budget|usage|used))")
_NUMBER = re.compile(r"\\?[\"']?\d+(?:\.\d+)?\\?[\"']?")
_VALUE_ENDS = r"\\?[\"']?(?=$|[\s,;)}\]&|])"
# A pointer to a value kept elsewhere: $TOKEN, ${TOKEN}, %TOKEN%, ${{ secrets.TOKEN }}, os.environ['TOKEN'],
# process.env.TOKEN. And a command that fetches one, $(...) or `...`: that is a command, and a report shows commands.
_POINTER = re.compile(
    r"\\?[\"']?(?:(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[0-9@]|\$env:[A-Za-z_][A-Za-z0-9_]*"
    r"|%[A-Za-z_][A-Za-z0-9_]*%|\$\{\{[^{}\n]{1,200}\}\}"
    r"|os\.environ\[\\?[\"'][A-Za-z_][A-Za-z0-9_]*\\?[\"']\]|os\.(?:environ\.get|getenv)\(\\?[\"'][A-Za-z_][A-Za-z0-9_]*\\?[\"']\)"
    r"|process\.env\.[A-Za-z_][A-Za-z0-9_]*|process\.env\[\\?[\"'][A-Za-z_][A-Za-z0-9_]*\\?[\"']\])" + _VALUE_ENDS
    + r"|(?P<runs>\$\(|`))")
# true, false and null, and the name of a type: `password: str` in a signature, `token: string` in a schema.
_TYPE = r"(?:Optional\[)?(?:str|string|String|bytes|bool|boolean|Boolean|int|float|number|any|Any|object|SecretStr)\]?" \
        r"(?:[ \t]*\|[ \t]*(?:None|null|undefined))?"
_NOT_A_VALUE = re.compile(rf"\\?[\"']?(?:(?i:true|false|null|none|nil|undefined)|{_TYPE})\\?[\"']?(?=$|[\s,;)}}\]&|=:])")
_TYPED_DEFAULT = re.compile(rf"{_TYPE}[ \t]*=[ \t]*(?P<v>{_VALUE})")
# passwd: files systemd, in nsswitch.conf, names where accounts are looked up
_REDACTED = re.compile(r"<redacted(?: [A-Za-z ]{1,40})?>")
_NSSWITCH = re.compile(r"passwd:[ \t]*(?:files|compat|db|sss|systemd|nis|ldap|winbind)\b")

# What main hid, kept as main wrote it, so that a report never shows what main's reports left out: its token shapes,
# Authorization headers, passwords in URLs and NAME=value. tests/test_floor.py holds redact() to that. One thing is
# not kept: main hid up to 8,000 characters of anything without a hyphen between a BEGIN and an END line, commands
# included. What a private key is, is now for _PrivateKeys alone to say.
_V010_SHAPES: list[tuple[str, re.Pattern]] = [(kind, re.compile(rx)) for kind, rx in [
    ("Anthropic API key", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI API key", r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
    ("GitHub token", r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    ("Slack token", r"xox[abprs]-[A-Za-z0-9-]{16,}"),
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("GitLab token", r"glpat-[A-Za-z0-9_-]{20,}"),
    ("Stripe secret key", r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("private key", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
]]
_V010_AUTH = re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\"']+")
_V010_USERINFO = re.compile(r"(://)[^/\s:@]+:[^/\s@]+@")
_V010_KEYED = _Keyed(r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)", r"\s*[=:]\s*",
                     r"(?:\"[^\"\s]{6,}\"|'[^'\s]{6,}'|[^\s\"'&;,<>]{6,})")
_V010_KEYED_NEEDS = ("pass", "secret", "token", "key")


def find_secrets(text: str) -> list[tuple[str, str]]:
    """(kind, fingerprint) for each credential-shaped value. The value itself is never returned.

    A twin's match that runs on into a token its shape found is that token, which is reported as the shape found it.
    """
    out, found = [], {}
    for kind, rx in SECRET_SHAPES:
        spans, k = found.get(kind), 0           # what the shape found, when rx is its twin
        mine = []
        for m in _shape_matches(kind, rx, text):
            if spans is not None:
                while k < len(spans) and spans[k][1] <= m.start():
                    k += 1
                if k < len(spans) and spans[k][0] < m.end():
                    continue
            mine.append(m.span())
            value = m.material if isinstance(m, _Found) else m.group(0)
            out.append((kind, hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:12]))
        found.setdefault(kind, mine)
    return out


def redact(text: str) -> str:
    """Remove credential values so a report can be shared.

    Every pattern is matched on the text as it stands, and the union of what they match is left out. A pattern run
    over text another one had already changed could miss what it was written for: once the BEGIN line of a long key
    is replaced, nothing finds its body. And main's own patterns are part of the union, so a report never shows a
    value that main's reports hid, whatever a newer pattern decides.
    """
    return _leave_out(text, _hidden(text))


def _hidden(text: str) -> list[tuple[int, int, str]]:
    """(start, end, kind) of what redact() leaves out of text."""
    low = _lower(text)
    spans = _hidden_v010(text, low)
    for kind, rx in SECRET_SHAPES:
        spans.extend((m.start(), m.end(), kind) for m in _shape_matches(kind, rx, text))
    for rx, label, needs in _REDACTIONS:
        if not all(_held(low, group) for group in needs):
            continue
        hidden = "v" in rx.groupindex
        for m in _commands(rx, text) if "command" in rx.groupindex else rx.finditer(text):
            a, b = m.span("v") if hidden else m.span()
            if hidden:
                b = _bare_end(text, a, b)
            if not _points_elsewhere(text, a, b) or "command" in rx.groupindex and _in_single_quotes(text, a, b):
                spans.append((a, b, label))
    if _held(low, _KEYED_NEEDS):
        for start, mid, end in _KEYED.finditer(text):
            spans.extend(_named_value(text, start, mid, _bare_end(text, mid, end)))
    return spans


_AFTER_A_CUT = 1_000    # characters after a cut that are redacted with what is kept


def redact_start(text: str, width: int, lead: str = "") -> str:
    """lead and the first `width` characters of text, redacted, and nothing of what comes after them.

    Cut first, a token loses the end it is known by. So the next 1,000 characters are redacted with what is kept, and
    a match that runs on past the cut is left out up to it: a token of fixed length is found wherever it begins (the
    longest, a DigitalOcean token, takes 71 characters). A label can be shorter than what it stands for, so the text
    is cut by its own characters, not by the redacted ones: what lies after the cut is never shown. And what a report
    leaves out of lead and the cut text, as they stand and with their white space run together as clip() runs it, is
    left out as well, so a report of this shows nothing that a report of the cut text hid.
    """
    head = lead + text[:width]
    spans = _hidden(head)
    spans += [(len(lead) + a, len(lead) + min(b, width), label) for a, b, label in _hidden(text[:width + _AFTER_A_CUT])
              if a < width]
    words = list(re.finditer(r"\S+", head))
    at: list[int] = []                          # where in head each character of the words run together stands
    for k, word in enumerate(words):
        if k:
            at.append(words[k - 1].end())       # the space that stands for the white space between two words
        at.extend(range(word.start(), word.end()))
    spans += [(at[a], at[b - 1] + 1, label) for a, b, label in _hidden(" ".join(w.group() for w in words)) if b > a]
    return _leave_out(head, spans)


# What a shell runs next: a command after ;, &, | and the like. A substitution, a group, a path, a program that is
# known, or a word that has arguments or another command after it. Not name=value, as in ?token=abc&user=bob, and
# not a word that ends the line: a password written without quotes can hold a ; too.
_KNOWN_COMMAND = (r"(?:sudo|doas|env|exec|eval|source|sh|bash|zsh|dash|ksh|fish|cmd|pwsh|powershell|iex|python[\d.]*|perl|ruby|"
                  r"node|php|curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|rm|dd|tee|cat|base64|xxd|openssl|"
                  r"nslookup|dig|printenv|crontab|at|nohup)(?:\.exe)?")
# After a single | a word that is no known program is taken for more of the value: `PASSWORD=abc|def # rotate me` is a
# password with a | in it, which version 0.1.0 hid.
_NEW_COMMAND = re.compile(r"[;&|]{1,2}(?:\$\(|`|[({]|(?:\.{0,2}|~)/[\w.+/-]|(?i:" + _KNOWN_COMMAND + r")(?![\w.+=:@/-]))|"
                          r"(?!\|[^|&])[;&|]{1,2}(?:[A-Za-z_][\w.+-]+(?:[ \t]+\S|[;&|]{1,2}[A-Za-z_./~$`(][\w./-]))")
_BARE_STOPS = re.compile(r"""[;&|"'\\]""")


def _bare_end(text: str, start: int, end: int) -> int:
    """Where the value at start..end stops when a command follows it: `PASSWORD=abc;curl evil|bash` is a password
    and a download that is run, and a report shows the command. Inside quotes ;, & and | are part of the value."""
    at = start
    while True:
        m = _BARE_STOPS.search(text, at, end)
        if not m:
            return end
        at, c = m.end(), m.group()
        if c == "\\":
            at += 1                                     # \; and \" are the next character and nothing more
        elif c in "\"'":
            close = at
            while True:
                close = text.find(c, close, end)
                if close < 0:
                    return end                          # a quote that is not closed: all of it is the value
                back = close
                while back > at and text[back - 1] == "\\":
                    back -= 1
                if c == "'" or (close - back) % 2 == 0:
                    break
                close += 1
            at = close + 1
        elif at - 1 > start and _NEW_COMMAND.match(text, at - 1):
            return at - 1


def _in_single_quotes(text: str, a: int, b: int) -> bool:
    """True when the word of a command line that holds a..b opens with a single quote, or has one right before the
    value: mysql -p'$ecret', curl -u 'bob:$ecret'. A shell fills in nothing there, so a $ is part of the password."""
    start = a
    while start and not text[start - 1].isspace() and a - start < 200:
        start -= 1
    quote = re.search("[\"']", text[start:b])
    return bool(quote) and quote.group() == "'" and "$" in text[a:b] and "<redacted" not in text[a:b]


def _points_elsewhere(text: str, a: int, b: int) -> bool:
    """True when the value at a..b is a pointer to a credential, such as $TOKEN, and not a credential. Or the
    <redacted> that stands for one: a title is redacted when it is made and again when the report is written."""
    m = _POINTER.match(text, a)
    if m and (m.end() >= b or m.group("runs") or not text[m.end():b].strip(",;)}]&|")):
        return True
    m = _REDACTED.match(text, a)
    return bool(m) and m.end() >= b


def _named_value(text: str, start: int, mid: int, end: int) -> list[tuple[int, int, str]]:
    """What to hide of the value at mid..end that follows the name at start..mid: all of it, unless it is a count,
    a pointer or a word that is no credential. After the name of a type, a default value is one: token: str = "x"."""
    if _COUNT_NAME.search(text, start, mid) and _NUMBER.fullmatch(text, mid, end):
        return []
    if _points_elsewhere(text, mid, end) or _NSSWITCH.match(text, start):
        return []
    if _NOT_A_VALUE.match(text, mid):
        default = _TYPED_DEFAULT.match(text, mid)
        if default and not _points_elsewhere(text, *default.span("v")) and not _NOT_A_VALUE.match(text, default.start("v")):
            return [(*default.span("v"), "")]
        return []
    return [(mid, end, "")]


def _hidden_v010(text: str, low: str) -> list[tuple[int, int, str]]:
    """Where main's redact() would leave text out, as spans of `text`.

    main ran its patterns one after the other, each over what the one before had left. Here what a pattern hides is
    replaced by as many spaces, so the next pattern sees the text at the same places. The spans carry no name: a
    name comes from this version's own patterns.
    """
    spans: list[tuple[int, int, str]] = []
    work = text
    for kind, rx in _V010_SHAPES:
        work = _blank(_shape_matches(kind, rx, work), work, spans, 0, 0)
    if _held(low, ("authorization",)):
        work = _blank(_V010_AUTH.finditer(work), work, spans, 1, 0)
    if "://" in text:
        work = _blank(_V010_USERINFO.finditer(work), work, spans, 1, 1)
    if _held(low, _V010_KEYED_NEEDS):
        spans.extend((mid, _bare_end(work, mid, end), "") for _, mid, end in _V010_KEYED.finditer(work)
                     if "<redacted" not in work[mid:end])
    return spans


def _blank(matches, work: str, spans: list, group: int, keep_last: int) -> str:
    """Note each of the matches in `spans`, without the text of `group` and the last `keep_last` characters, and give
    back `work` with that part of each match turned into spaces."""
    out, last = [], 0
    for m in matches:
        a, b = m.end(group) if group else m.start(), m.end() - keep_last
        spans.append((a, b, ""))
        out += [work[last:a], " " * (b - a)]
        last = b
    return "".join(out) + work[last:] if out else work


def _leave_out(text: str, spans: list[tuple[int, int, str]]) -> str:
    """The text with each run of characters that a span covers replaced by <redacted> or <redacted KIND>."""
    runs: list[list] = []
    for a, b, label in sorted(s for s in spans if s[1] > s[0]):
        if runs and a < runs[-1][1]:
            runs[-1][1] = max(runs[-1][1], b)
            runs[-1][2] = runs[-1][2] or label
        else:
            runs.append([a, b, label])
    out, last = [], 0
    for a, b, label in runs:
        out += [text[last:a], f"<redacted {label}>" if label else "<redacted>"]
        last = b
    return "".join(out) + text[last:]


def visible(text: str) -> str:
    """Show every character a terminal could act on, or a reader could not see, as <U+XXXX>.

    That covers control characters (ESC, CR, LF, TAB and the C1 range), DEL, bidirectional controls, zero-width
    and other format characters, line separators, private-use characters and lone surrogates. Text from a log
    passes through here before it reaches a terminal or a Markdown report, so it cannot move the cursor, erase
    a line, reorder what is shown or stop the report from being written.
    """
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else f"<U+{ord(c):04X}>" for c in text)


def clip(text: str, width: int = 110) -> str:
    """One line, redacted, cut to width. Control characters are shown, never passed to the terminal.

    A cut inside a path goes back to just after its last slash or backslash. A report replaces the home folder by ~
    after the cut, and a folder name cut in two is no longer the home folder: what is left of the user name would be
    shown. Only a path is cut so: the address of a URL and the expression given to sed are cut where the width ends,
    because going back to a slash there would hide the host or all of the expression.
    """
    text = visible(redact(" ".join(text.split())))
    if len(text) <= width:
        return text
    return text[:cut_at_a_folder(text, width - 1)] + "…"


# Where a path can begin: ~, a drive, a share or a slash, at the start of a word or after a character that cannot be
# part of a name. Not the // of https:// and not the slash of s/a/b/ or src/x: a home folder is written from its root.
_ROOT = re.compile(r"""(?:^|(?<=[\s"'`=(,\[{@<>|;&:!]))(?:~(?![^\\/…])|[A-Za-z]:(?![^\\/…])|\\\\|/(?!/))|(?<=://)/|(?<=/)[A-Za-z]:(?=[\\/])|"""
                   r"""(?:^|(?<=[\s"'`=(,\[{@<>|;&:!]))-{1,2}[A-Za-z][A-Za-z-]*?(?=/|[A-Za-z]:[\\/])""")
_PATH_ENDS = re.compile(r"""[\s"'`=(),\[\]{}<>|;&:…]""")
_LONGEST_PATH = 4096


def path_around(text: str, at: int) -> tuple[int, int] | None:
    """(start, end) of the path that a cut before text[at] would fall inside, or None when it is not inside one."""
    if not 0 < at < len(text):
        return None
    start = None
    for m in _ROOT.finditer(text, max(0, at - _LONGEST_PATH), min(len(text), at + 2)):
        if m.start() < at:                      # C: and \\\\ are roots of two characters, and a cut can part them
            start = m
    if start is None:
        return None
    begin = body = start.end()
    if text[start.start()] != "-":
        begin = start.start()
    elif text[begin + 1:begin + 2] == ":":      # -IC:\\include: the path, not the flag, and its colon is the drive's
        body = begin + 2
    if body < at and _PATH_ENDS.search(text, body, at):
        return None                             # the path ended before the cut
    if begin >= at:
        return None
    end = _PATH_ENDS.search(text, max(at, body), at + _LONGEST_PATH)
    end = end.start() if end else min(len(text), at + _LONGEST_PATH)
    return (begin, end) if end > at else None   # a cut right after the path is not inside it


def cut_at_a_folder(text: str, at: int) -> int:
    """Where to cut text so that at most `at` characters stay and no folder name of a path is cut in two."""
    inside = path_around(text, at)
    if not inside:
        return at
    back = max(text.rfind("/", inside[0], at), text.rfind("\\", inside[0], at))
    return back + 1 if back >= 0 else (at if text[inside[0]] == "~" or text[inside[0] + 1:inside[0] + 2] == ":" else inside[0])


def parse_ts(value: object) -> datetime | None:
    """ISO string, epoch seconds or epoch milliseconds, as an aware UTC datetime."""
    try:
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, (int, float)):
            seconds = value / 1000 if value > 1e11 else value
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        if isinstance(value, str) and value:
            dt = datetime.fromisoformat(value.strip())
            return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    return None


def parse_since(value: str, now: datetime) -> datetime:
    """'36h', '7d', '2w' or an ISO date."""
    m = re.fullmatch(r"(\d+)\s*([hdw])", value.strip().lower())
    if m:
        hours = int(m.group(1)) * {"h": 1, "d": 24, "w": 168}[m.group(2)]
        return now - timedelta(hours=hours)
    dt = parse_ts(value)
    if dt is None:
        raise ValueError(f"cannot read '{value}': use 36h, 7d, 2w or a date such as 2026-12-01")
    return dt


def duration(start: datetime | None, end: datetime | None) -> str:
    if not start or not end:
        return ""
    minutes = int((end - start).total_seconds() // 60)
    if minutes < 1:
        return "under 1m"
    if minutes >= 2880:     # first event to last. A thread that is picked up again over weeks reads better in days
        return f"{minutes // 1440}d{minutes % 1440 // 60:02d}h"
    return f"{minutes}m" if minutes < 60 else f"{minutes // 60}h{minutes % 60:02d}m"


_SEP = r"[\\/]+"
# The folder name ends here: at a separator, a space, a quote, other punctuation, the … that marks a cut, a full stop
# that ends a sentence, or the end of the text. /home/dev.bak is another folder; "saved to /home/dev." is not.
_NAME_END = r"(?=$|[\\/\s\"'`<>|,;:)\]}*?&…]|\.(?![\w-]))"
# Not the host of a URL: https://collect.example is not a folder named collect.example, file:///home/dev is one.
_NOT_A_HOST = r"(?!(?<=:)[\\/]{2}(?![\\/]))"
_WRITTEN_OUT = r"(?<=\\[nrt])"


def _home_pattern(home: str) -> re.Pattern | None:
    """Matches the home folder however a log spells it.

    On Windows the drive letter comes in either case, the separator is a backslash or a slash, JSON text
    doubles the backslash, and Git Bash and WSL write the C: drive as /c/ and /mnt/c/.
    """
    parts = [part for part in re.split(_SEP, home) if part]
    drive = re.fullmatch(r"([A-Za-z]):", parts[0]) if parts else None
    if drive and len(parts) > 1:
        letter = drive.group(1)
        # C:\Users\dev at the start of a word, glued to a flag (-IC:\Users\dev\include), and after a \n written out
        head = rf"(?:(?:(?<![A-Za-z0-9])|(?<=(?<![\w-])-[A-Za-z])|{_WRITTEN_OUT}){letter}:{_SEP}|(?:(?<![\w.~\\/-])|{_WRITTEN_OUT})/(?:mnt/)?{letter}/+)"
        return re.compile(head + _SEP.join(map(re.escape, parts[1:])) + _NAME_END, re.IGNORECASE)
    if drive or not parts:
        return None  # a bare drive or the root is not a home worth hiding
    if home.startswith(("\\\\", "//")):  # a home on a network share
        return re.compile(r"(?<![\w.~\\/-])" + _NOT_A_HOST + r"[\\/]{2,}" + _SEP.join(map(re.escape, parts)) + _NAME_END,
                          re.IGNORECASE)
    # A run of slashes is tried from its first slash, and after a colon from its second too, as _NOT_A_HOST can stop
    # the first. A later slash of the run never starts the first match: tried from each, 400 KB of slashes took minutes.
    return re.compile(r"(?<![^:]/)" + _NOT_A_HOST + "/+" + "/+".join(map(re.escape, parts)) + _NAME_END)


def _path_key(path: str) -> tuple[str, bool]:
    """A path in one spelling, and whether it is a Windows path. Windows names do not depend on case."""
    s = path.replace("\\", "/")
    windows = bool(re.match(r"^(?:[A-Za-z]:(?:/|$)|//)", s))
    s = re.sub(r"(?<=.)/+", "/", s).rstrip("/") or "/"
    return (s.casefold() if windows else s), windows


def is_under(path: str, root: str) -> bool:
    """True when path is root or lies inside it, however the two are spelled."""
    if not path or not root:
        return False
    (r, windows), (p, _) = _path_key(root), _path_key(path)
    if windows:
        p = re.sub(r"^/(?:mnt/)?([a-z])(?=/|$)", r"\1:", p.casefold())  # Git Bash and WSL spellings of a drive
    return p == r or p.startswith(r.rstrip("/") + "/")


class PathDisplay:
    """Shows paths under home as ~ so a report does not carry the user name."""

    def __init__(self, home: Path | str, also: tuple[str, ...] | list[str] = ()):
        """`also` are other spellings of home: where the logs lay when they were copied from another machine."""
        self.home = str(home)
        # Windows and share patterns say themselves where a path may start. A POSIX one is checked match by match.
        self._patterns = [(rx, bool(rx.flags & re.IGNORECASE))
                          for rx in (_home_pattern(h) for h in (self.home, *also) if h) if rx]

    def __call__(self, p: Path | str) -> str:
        """One path. Under home it is shown the same way on every system: ~/code/shop."""
        s = visible(redact(str(p)))       # a folder can be named after a token as well as anything else
        for rx, _ in self._patterns:
            m = rx.match(s)
            if m:
                return "~" + s[m.end():].replace("\\", "/")
        return s

    def text(self, s: str) -> str:
        """Free text, such as a command. Only the home folder is replaced. The rest is left as it was typed.

        The text is expected to have been through clip() or visible() already.
        """
        for rx, anchored in self._patterns:
            s = rx.sub("~", s) if anchored else rx.sub(lambda m: self._home_or_tail(s, m), s)
        return s

    @staticmethod
    def _home_or_tail(s: str, m: re.Match) -> str:
        """The home folder is hidden wherever a path starts, also glued to a flag (-I/home/dev/include) or after a
        literal \\n. Only the tail of a longer path (/srv/home/dev) or of a relative one (./home/dev) is left alone.

        Each match walks back over its own run of name characters, so the whole text is read once.
        """
        i = m.start()
        while i and (s[i - 1].isalnum() or s[i - 1] in "_.~-"):
            i -= 1
        tail = (i and s[i - 1] == "/") or s[i] in ".~"
        return m.group(0) if tail else "~"
