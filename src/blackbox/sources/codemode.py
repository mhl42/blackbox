"""Codex code mode: the model writes JavaScript, and the JavaScript calls the tools.

A rollout then holds one `exec` call whose input is a script such as

    text(await tools.exec_command({cmd: "git status", max_output_tokens: 2000}))

blackbox never runs a script. It reads the calls whose arguments are written out in full, and it says so when
a script reaches the tools in a way that cannot be read from its text: through `eval`, through a helper that an
earlier script stored, or by handing `tools` to something else.

This is a reader, not a JavaScript parser. A script written to hide what it does can hide it from this file.
The commands Codex itself records beside the script do not depend on the script, and the Codex reader prefers
them whenever the rollout has them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

UNKNOWN = type("Unknown", (), {"__repr__": lambda self: "<computed>", "__bool__": lambda self: False})()
"""Stands for a value the script works out when it runs."""

_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_NUMBER = re.compile(r"-?(?:0[xX][0-9a-fA-F]+|\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+)")
_WORDS = {"true": True, "false": False, "null": None, "undefined": None}
# Using one of these can run code, or reach a tool, that the script text does not show.
_DYNAMIC = {"eval", "Function", "import", "require", "Reflect", "Proxy", "globalThis", "constructor", "ALL_TOOLS"}
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
# JavaScript ends a line, and with it a // comment, at LF, CR, U+2028 and U+2029. A quoted string may hold the last two.
_LINE_END = re.compile(r"[\n\r\u2028\u2029]")
_LINE_ENDS = "\n\r\u2028\u2029"
_SPACE = " \t\n\v\f\r\u00a0\u2028\u2029\ufeff"
_PLAIN = {'"': re.compile(r'[^"\\\n\r]+'), "'": re.compile(r"[^'\\\n\r]+"), "`": re.compile(r"[^`\\$]+")}
# After one of these words a "/" starts a regular expression. After any other name it divides.
_BEFORE_REGEX = {"return", "typeof", "void", "delete", "in", "of", "instanceof", "new", "throw", "case", "do", "else",
                 "yield", "await"}
_HEADS = {"if", "while", "for", "with"}     # if (x) /re/.test(s): after the bracket of one of these a statement begins
_MAX_HELPERS = 64         # stored helpers whose reading is remembered
_MAX_HELPER_TEXT = 8_000_000  # characters of stored helpers that are read in one session, each reading counted
_MAX_DEPTH = 40           # brackets inside brackets in one argument. Deeper than this was not written to be read.
_MAX_SCRIPT = 2_000_000   # characters
_PAIRS = {"(": ")", "[": "]", "{": "}"}
# eval(load("run")): a helper that an earlier script stored. Its source is known, so the tools it calls are too.
_HELPER = re.compile(r"\s*\(\s*load\(\s*(['\"`])([\w$.-]+)\1\s*\)\s*\)")
# Code written in a string, to be run by something else: F("return tools")(), where F is Function reached some other way.
_CODE_IN_STRING = re.compile(r"\breturn\s+tools\b")
# A member whose name is put together from strings: x["constr" + "uctor"].
_JOINED_NAME = re.compile(r"""\[\s*(?:"[^"\n]*"|'[^'\n]*'|`[^`]*`)\s*\+""")


@dataclass
class Call:
    name: str                 # the tool as the script names it: exec_command, apply_patch, mcp__github__create_issue
    args: object              # str, dict, list or number, with UNKNOWN wherever a value is computed
    source: str = ""          # the argument as written


@dataclass
class Script:
    calls: list[Call] = field(default_factory=list)
    opaque: bool = False      # the script may have used a tool in a way its text does not show
    helpers: set[str] = field(default_factory=set)      # tools reached through a stored helper whose source is known


class Helpers(dict):
    """What each stored helper of a session was read as, and how many characters of helpers may still be read.

    More helpers than are remembered, called in turn, are each read again at every call: 65 of them in 2.3 MB of log
    took 223 s. Past the room, a helper that is not remembered is not read, and its script is "not followed".
    """

    def __init__(self) -> None:
        super().__init__()
        self.room = _MAX_HELPER_TEXT


class _Stop(Exception):
    """The text does not read as JavaScript, as far as this file reads JavaScript."""


def read_script(source: str, stored: dict | None = None, helpers: Helpers | None = None) -> Script:
    """The tool calls a script makes. `stored` carries store(key, value) from one script of a session to the next.

    `helpers` remembers what each stored helper was read as, so a helper is read once however often it is run.
    """
    script = Script()
    if len(source) > _MAX_SCRIPT:
        script.opaque = True
        return script
    try:
        _Reader(source, script, {} if stored is None else stored, Helpers() if helpers is None else helpers).scan(0, len(source), 0)
    except (_Stop, RecursionError):
        script.opaque = True
    return script


def known(value: object) -> bool:
    """True when nothing inside the value is computed."""
    if value is UNKNOWN:
        return False
    if isinstance(value, dict):
        return all(known(v) for v in value.values())
    if isinstance(value, list):
        return all(known(v) for v in value)
    return True


class _Reader:
    def __init__(self, source: str, script: Script, stored: dict, helpers: Helpers):
        self.s, self.script, self.stored, self.helpers = source, script, stored, helpers
        self.pairs = _pairs(source)

    # Moving through the text

    def comment(self, i: int, end: int) -> int:
        """The index after the comment that starts at i, or i when there is none."""
        s = self.s
        if s.startswith("//", i):
            m = _LINE_END.search(s, i, end)
            return m.end() if m else end
        if s.startswith("/*", i):
            j = s.find("*/", i, end)
            return end if j < 0 else j + 2
        return i

    def space(self, i: int, end: int, semicolons: bool = True) -> int:
        """Skip white space and comments, and the semicolons between statements unless told not to."""
        s = self.s
        skip = _SPACE + ";" if semicolons else _SPACE
        while i < end:
            if s[i] in skip:
                i += 1
                continue
            j = self.comment(i, end)
            if j == i:
                break
            i = j
        return i

    def string(self, i: int, end: int, quiet: bool = False, depth: int = 0) -> tuple[object, int]:
        """A quoted string or a template. Returns its value, or UNKNOWN for a template with ${...} in it.

        `quiet` only finds where the string ends. It is used when looking ahead, so that a tool call inside
        ${...} is noted once, when the text is read in order.
        """
        s, quote = self.s, self.s[i]
        plain = _PLAIN[quote]
        out, j, computed = [], i + 1, False
        while j < end:
            m = plain.match(s, j, end)
            if m:
                if not quiet:
                    out.append(m.group(0))
                j = m.end()
                continue
            c = s[j]
            if c == quote:
                if not quiet and _CODE_IN_STRING.search(s, i, j):
                    self.script.opaque = True               # code in a string, for Function() or the like to run
                return (UNKNOWN if computed else "".join(out)), j + 1
            if c == "\\" and j + 1 < end:
                e = s[j + 1]
                j += 2
                if e == "u" and s.startswith("{", j):
                    k = s.find("}", j, min(end, j + 10))
                    if k < 0:
                        raise _Stop
                    out.append(_char(s[j + 1:k]))
                    j = k + 1
                elif e == "u":
                    out.append(_char(s[j:j + 4]))
                    j += 4
                elif e == "x":
                    out.append(_char(s[j:j + 2]))
                    j += 2
                elif e == "\r" and s.startswith("\n", j):
                    j += 1                                  # a line continuation
                elif e in "1234567" or (e == "0" and j < end and s[j].isdigit()):
                    raise _Stop                             # an octal escape: what it means depends on the mode
                elif e not in _LINE_ENDS:                   # a backslash before a line end continues the line
                    out.append(_ESCAPES.get(e, e))
            elif c == "$" and s.startswith("{", j + 1):
                close = self.closing(j + 1, end)
                if not quiet:
                    self.scan(j + 2, close, depth + 1)      # a tool call inside ${...} still counts
                computed = True
                j = close + 1
            elif c == "$":
                out.append(c)
                j += 1
            else:
                raise _Stop                                 # a line break inside quotes, or a lone backslash
        raise _Stop

    def closing(self, i: int, end: int) -> int:
        """The index of the bracket that closes the one at i. Looked up: the whole script was matched once."""
        close = self.pairs.get(i, -1)
        if close < 0 or close >= end:
            raise _Stop
        return close

    def expression_end(self, i: int, end: int) -> int:
        """Where the expression that starts at i stops: at a comma, a semicolon or its parent's closing bracket."""
        s = self.s
        while i < end:
            c = s[i]
            if c in "\"'`":
                _, i = self.string(i, end, quiet=True)
            elif c in "([{":
                i = self.closing(i, end) + 1
            elif c in ",;)]}":
                return i
            else:
                j = self.comment(i, end)
                i = j if j > i else i + 1
        return end

    # Values

    def value(self, i: int, end: int, depth: int) -> tuple[object, int]:
        """The value written at i, or UNKNOWN when it is computed. Returns the index after it."""
        if depth > _MAX_DEPTH:
            raise _Stop
        i = self.space(i, end)
        first, i = self.primary(i, end, depth)
        parts = [first]
        while True:
            j = self.space(i, end, semicolons=False)
            if j < end and self.s[j] == "+" and not self.s.startswith(("++", "+="), j):
                other, i = self.primary(self.space(j + 1, end), end, depth)
                parts.append(other)
                continue
            # Joined once at the end: adding them up one by one copies the text again for every piece.
            result = "".join(parts) if all(isinstance(p, str) for p in parts) else first if len(parts) == 1 else UNKNOWN
            if j >= end or self.s[j] in ",;)]}":
                return result, j
            # Something follows that changes the value: a method call, an operator, an index.
            stop = self.expression_end(i, end)
            self.scan(i, stop, depth + 1)                   # what came before i has been read already
            return UNKNOWN, stop

    def primary(self, i: int, end: int, depth: int) -> tuple[object, int]:
        s = self.s
        if i >= end:
            raise _Stop
        c = s[i]
        if c in "\"'`":
            return self.string(i, end, depth=depth)
        if c == "{":
            return self.object(i, end, depth)
        if c == "[":
            close = self.closing(i, end)
            items, j = [], self.space(i + 1, close)
            while j < close:
                item, k = self.value(j, close, depth + 1)
                items.append(item)
                k = self.space(k, close)
                if k < close and s[k] == ",":
                    k = self.space(k + 1, close)
                if k <= j:
                    raise _Stop
                j = k
            return items, close + 1
        m = _NUMBER.match(s, i, end)
        if m and (c.isdigit() or c in "-."):
            text = m.group(0)
            try:
                return (int(text, 0) if re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|\d+)", text) else float(text)), m.end()
            except ValueError:
                return UNKNOWN, m.end()
        m = _IDENT.match(s, i, end)
        if m and m.group(0) in _WORDS:
            return _WORDS[m.group(0)], m.end()
        if m and m.group(0) == "load":
            j = self.space(m.end(), end, semicolons=False)
            if j < end and s[j] == "(":
                close = self.closing(j, end)
                key, k = self.value(j + 1, close, depth + 1)
                if isinstance(key, str) and self.space(k, close) == close:
                    return self.stored.get(key, UNKNOWN), close + 1
        stop = self.expression_end(i, end)
        if stop == i:
            raise _Stop
        self.scan(i, stop, depth + 1)
        return UNKNOWN, stop

    def object(self, i: int, end: int, depth: int) -> tuple[object, int]:
        s, close = self.s, self.closing(i, end)
        out: dict = {}
        j = self.space(i + 1, close)
        while j < close:
            if s.startswith("...", j):                      # a spread: keys that cannot be read
                stop = self.expression_end(j + 3, close)
                self.scan(j + 3, stop, depth + 1)
                out["..."] = UNKNOWN
                j = stop
            else:
                key: object
                if s[j] in "\"'`":
                    key, j = self.string(j, close, depth=depth)
                elif s[j] == "[":
                    k = self.closing(j, close)
                    self.scan(j + 1, k, depth + 1)
                    key, j = UNKNOWN, k + 1
                else:
                    m = _IDENT.match(s, j, close) or _NUMBER.match(s, j, close)
                    if not m:
                        raise _Stop
                    key, j = m.group(0), m.end()
                j = self.space(j, close, semicolons=False)
                if j < close and s[j] == ":":
                    val, j = self.value(j + 1, close, depth + 1)
                elif j < close and s[j] == "(":             # a method written inside the object
                    stop = self.expression_end(j, close)
                    self.scan(j, stop, depth + 1)
                    val, j = UNKNOWN, stop
                else:
                    val = UNKNOWN                           # shorthand {cmd}: the value is a variable
                out[key if isinstance(key, str) else "..."] = val
            j = self.space(j, close, semicolons=False)
            if j < close and s[j] == ",":
                j = self.space(j + 1, close)
            elif j < close:
                raise _Stop
        return out, close + 1

    # The script

    def scan(self, i: int, end: int, depth: int) -> None:
        """Walk a piece of the script and note every use of `tools`."""
        if depth > _MAX_DEPTH:
            raise _Stop
        s, previous, owner = self.s, "", ""
        opened: list[str] = []      # what stood before each "(" that is still open in this piece
        head = ""                   # what stood before the "(" that the last ")" closed. "?" when it is not known
        while True:
            i = self.space(i, end)
            if i >= end:
                return
            c = s[i]
            if c in "\"'`":
                _, i = self.string(i, end, depth=depth)
                previous = "string"
                continue
            m = _IDENT.match(s, i, end)
            if not m:
                if c == "\\":
                    self.script.opaque = True               # a name can be spelled with Unicode escapes
                elif c == "/" and not _divides(previous, head):
                    self.script.opaque = True               # a regular expression: its end cannot be told for sure
                elif c == "(" and previous == "]":
                    self.script.opaque = True               # a call through a computed name, such as x["a" + "b"]()
                if c == ".":
                    owner = previous                        # what the next name is a property of
                elif c == "[" and _JOINED_NAME.match(s, i):
                    self.script.opaque = True               # a name put together from strings, such as "constr"+"uctor"
                if c == "(":
                    opened.append(previous)
                elif c == ")":
                    head = opened.pop() if opened else "?"
                previous = c
                i += 1
                continue
            word, i = m.group(0), m.end()
            if word == "eval" and previous != "." and self.helper(i):
                i = _HELPER.match(s, i).end()
            elif word in _DYNAMIC:
                self.script.opaque = True
            elif previous == "." and word == "tools" and owner == "this":
                i = self.tool_use(i, end, depth)            # this.tools is tools
            elif previous == "." and word == "tools":
                self.script.opaque = True                   # tools kept on another object
            elif previous == ".":
                pass                                        # a property of something else, such as result.output
            elif word == "tools":
                i = self.tool_use(i, end, depth)
            elif word == "store":
                i = self.store(i, end, depth)
            previous = word

    def helper(self, i: int) -> bool:
        """eval(load("key")) at i, where an earlier script stored a helper under that key whose source reads in full.

        The helper's own calls say which tools it reaches. Their arguments are what the script passes in, so they are
        not known, and Codex's records are what show the commands.
        """
        m = _HELPER.match(self.s, i)
        source = self.stored.get(m.group(2)) if m else None
        if not isinstance(source, str):
            return False
        # Read once. A script can run one helper thousands of times, and a session can run it from every script.
        if source not in self.helpers:
            if len(source) > self.helpers.room:
                return False                                # eval is then what it always is: a script not followed
            self.helpers.room -= len(source)
            if len(self.helpers) >= _MAX_HELPERS:
                del self.helpers[next(iter(self.helpers))]  # the one read first
            inner = read_script(source, {})
            followed = not (inner.opaque or inner.helpers or not inner.calls)
            self.helpers[source] = frozenset(call.name for call in inner.calls) if followed else None
        tools = self.helpers[source]
        if tools is None:
            return False
        self.script.helpers.update(tools)
        return True

    def tool_use(self, i: int, end: int, depth: int) -> int:
        """`tools` was just read. Anything but tools.name(argument) is a use that cannot be followed."""
        s = self.s
        j = self.space(i, end, semicolons=False)
        if j < end and s[j] == ".":
            m = _IDENT.match(s, self.space(j + 1, end, semicolons=False), end)
            if m:
                k = self.space(m.end(), end, semicolons=False)
                if k < end and s[k] == "(":
                    close = self.closing(k, end)
                    first = self.space(k + 1, close)
                    args: object = {}
                    if first < close:
                        args, after = self.value(first, close, depth + 1)
                        after = self.space(after, close)
                        if after < close:                   # more arguments than a tool takes
                            self.scan(after, close, depth + 1)
                    self.script.calls.append(Call(m.group(0), args, s[first:close].strip()))
                    return close + 1
        self.script.opaque = True
        return i

    def store(self, i: int, end: int, depth: int) -> int:
        """store("key", value): remember what a later load("key") returns."""
        s = self.s
        j = self.space(i, end, semicolons=False)
        if j >= end or s[j] != "(":
            return i
        close = self.closing(j, end)
        key, k = self.value(j + 1, close, depth + 1)
        k = self.space(k, close)
        val: object = UNKNOWN
        if k < close and s[k] == ",":
            val, _ = self.value(k + 1, close, depth + 1)
        if isinstance(key, str):
            self.stored[key] = val
        else:
            self.stored.clear()                             # any key may have changed
        return close + 1


def _pairs(s: str) -> dict[int, int]:
    """Where each bracket closes, for the whole script, in one pass. -1 for a bracket that is closed by the wrong one.

    Strings, templates with ${...} inside them, and comments are passed over the way string() and comment() read
    them. Reading the script then never looks for a closing bracket twice, however deep the brackets go.
    """
    pairs: dict[int, int] = {}
    stack: list[tuple[str, int]] = []           # (what closes it, where it opened); "`" is a template being read
    i, n = 0, len(s)
    while i < n:
        top = stack[-1][0] if stack else ""
        if top == "`":
            m = _PLAIN["`"].match(s, i)
            if m:
                i = m.end()
            elif s[i] == "`":
                stack.pop()
                i += 1
            elif s[i] == "\\":
                i += 2
            elif s.startswith("${", i):
                stack.append(("$", i + 1))
                i += 2
            else:
                i += 1
            continue
        c = s[i]
        if c in "\"'":
            j = i + 1
            while j < n:
                m = _PLAIN[c].match(s, j)
                j = m.end() if m else j
                if j >= n or s[j] == c:
                    break
                if s[j] != "\\":
                    break                               # a line break inside quotes: the string is not one
                j += 3 if s.startswith("\r\n", j + 1) else 2
            if j >= n or s[j] != c:
                break                                   # nothing after this point can be matched
            i = j + 1
        elif c == "`":
            stack.append(("`", i))
            i += 1
        elif c == "/" and s.startswith("//", i):
            m = _LINE_END.search(s, i)
            i = m.end() if m else n
        elif c == "/" and s.startswith("/*", i):
            j = s.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c in _PAIRS:
            stack.append((_PAIRS[c], i))
            i += 1
        elif c in ")]}":
            want = "}" if top == "$" else top
            if stack and want == c:
                pairs[stack.pop()[1]] = i
            elif stack:
                for _, at in stack:                     # every bracket still open meets this one before its own
                    if at >= 0:
                        pairs[at] = -1
                stack.clear()
            i += 1
        else:
            i += 1
    return pairs


def _divides(previous: str, head: str) -> bool:
    """Whether a "/" after `previous` is certainly a division. If it may start a regular expression, the script is not followed.

    A regular expression can hold a quote or a comment mark that is neither, so reading on as if it were a division
    could take the code after it for a string: void /"/; tools.exec_command(...); //"
    """
    if previous in ("]", "string"):
        return True
    if previous == ")":
        return head != "?" and head not in _HEADS           # (a + b) / 2 and f(x) / 2 divide. if (x) /re/ does not
    if previous[-1:].isalnum() or previous[-1:] in "_$":
        return previous not in _BEFORE_REGEX
    return False


def _char(digits: str) -> str:
    try:
        return chr(int(digits, 16))
    except (ValueError, OverflowError):
        raise _Stop from None
