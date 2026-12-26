"""Did each command of a line run? (`deus-witness deleted`)

Exit code 0 belongs to the line, not to each command in it: `[ -f .env ] || cp .env.example .env` ends with 0 when nothing was copied. This module reads how the line
is built (`;`, `&&`, `||`, `( )`, `{ }`, if, for, while, case, functions) and answers for each of its parts:

  "sure"    it ran in every way the line can have gone, given its exit code and what it printed;
  "maybe"   it ran in some of them;
  "never"   it ran in none: `rm -f x && mv a b || rm c`, and mv said nothing of an error.

What is taken from the output: programs that say so when they fail (cp, mv, rm, mkdir, cd ...) and said nothing did not fail, unless their errors were sent away.
A test (`[`, grep, diff) says nothing either way. A line this module cannot follow is "maybe" behind its first condition. No program is started. Stdlib only."""
from __future__ import annotations

import os
import re

from . import reviewdeeds as rd
from .auditjudge import _redirs, _segments_ops, _without_reads, _without_writes, _words
from .bounded import Ahead

T, F = True, False
BOTH = frozenset((T, F))
_ALWAYS = {"true", ":", "echo", "printf", "export", "local", "readonly", "declare", "typeset", "set", "shopt", "setopt", "trap", "unset", "sleep", "umask", "alias", "wait", "disown", "jobs", "date", "pwd",
           "hash", "history", "clear", "sync"}
_LOUD = {"cp", "mv", "rm", "rmdir", "mkdir", "cd", "pushd", "popd", "touch", "ln", "chmod", "chown", "ls", "cat", "tar", "unzip", "rsync", "install", "ditto", "unlink", "source", "."}
_NO_MATCH = re.compile(r"(?m)^(?:\S{1,200}:[ \t]*)?(?:line )?(?:\d+: )?no match(es found)?: (\S[^\n]{0,1000})$")      # zsh:1: no matches found: *.o; bash: line 1: no match: *.o
_NAMES_IT = {"cp", "mv", "rm", "rmdir", "mkdir", "cd", "pushd", "touch", "ln", "ls", "cat", "unlink"}
_WORKS = {"cp", "mv", "ditto", "install"}
_SPELLED = {"mv": "mv|Move-Item|move", "cp": "cp|Copy-Item|copy", "rm": "rm|Remove-Item|del", "mkdir": "mkdir|New-Item|md", "cd": "cd|Set-Location"}
_AFTER = (":", ".exe") + tuple(x + ":" for x in " \t\n\r\f\v\x1c\x1d\x1e\x1f")      # what may stand after a program's name in its error
_CMD_SAYS_NO = re.compile(r"(?i)^(?:The system cannot find|Access is denied|The process cannot access|A duplicate file name|Could Not Find|The syntax of the command)", re.M)      # cmd.exe names no program
_ENDS = {"exit", "return", "break", "continue", "logout"}
_QUIET = re.compile(r"2>|&>|>&|\|&")
_WORD = re.compile(r"\s*(if|then|else|elif|do|while|until|time|coproc|fi|done|esac|\{|\}|!)(?=[\s;)<>|&]|$)")
_FUNC = re.compile(r"\s*(?:function\s+([\w.:-]+)\s*(?:\(\s*\))?|([\w.:-]+)\s*\(\s*\))\s*")
_LOOP = re.compile(r"\s*(?:for|select)\s+(?:[A-Za-z_]\w*(?:\s+in(?:\s+(.*))?)?|\(\(.*)$", re.S)
_CASE = re.compile(r"\s*case\s")
_STOP = {"then", "else", "elif", "fi", "do", "done", "}", ")", "esac"}


def _tokens(parts):
    """[(kind, value)]: ("cmd", (number, text)), ("op", sign), ("for", words or None), ("func", name), ("case", [numbers]), or a word or bracket of the grammar"""
    out, case, nums = [], 0, []
    for num, (seg, sign) in enumerate(parts):
        if seg == "|":
            out.append(("|", None))
            continue
        rest = seg
        if case:                                         # inside a case: which of its branches ran is not known, what is in it is not taken apart
            nums.append(num)
            case += len(re.findall(r"(?:^|[\s;(])case\s", seg))
            m = re.search(r"(?:^|\s)esac(?=[\s;)<>|&]|$)", seg)
            case -= bool(m)
            if case:
                continue
            out.append(("case", nums))
            nums, rest = [], seg[m.end():]
        go = Ahead()
        for _ in range(12):
            go(0)
            if m := _CASE.match(rest):
                nums = [num]
                case = len(re.findall(r"(?:^|[\s;(])case\s", rest))
                e = re.search(r"(?:^|\s)esac(?=[\s;)<>|&]|$)", rest)
                case -= bool(e)
                if case:
                    rest = ""
                    break
                out.append(("case", nums))
                nums, rest = [], rest[e.end():]
                continue
            if m := _LOOP.match(rest):
                out.append(("for", m.group(1)))
                rest = ""
                break
            if m := _WORD.match(rest):
                w = m.group(1)
                out.append((w, None))
                rest = rest[m.end():]
                if w in ("fi", "done", "}", "esac"):     # behind it only `> file` or a bracket
                    out += [(")", None)] * rd.brackets(rest)[1]
                    rest = ""
                    break
                continue
            if m := _FUNC.match(rest):
                out.append(("func", m.group(1) or m.group(2)))
                rest = rest[m.end():]
                continue
            if re.match(r"\s*\((?!\()", rest):
                out.append(("(", None))
                rest = rest.lstrip()[1:]
                continue
            break
        if case:
            continue
        opened, closed = rd.brackets(rest)
        text = rest.strip()
        if text.strip(") ;"):
            out.append(("cmd", (num, text)))
            out += [("sub", None)] * opened
        out += [(")", None)] * closed
        if sign not in ("|", ""):
            out.append(("op", sign))
    if case or nums:
        out.append(("case", nums))
    return out


class _Lost(Exception):
    """The line is not built the way this module reads"""


class _Tree:
    """list = [and-or, ...]; and-or = [(sign before it, pipe), ...]; pipe = (turned over by `!`, [node, ...]); node = (kind, ...)"""

    def __init__(self, tokens):
        self.t, self.i = tokens, 0
        self.root = self.list()
        if self.i < len(self.t):
            raise _Lost

    def see(self):
        return self.t[self.i][0] if self.i < len(self.t) else ""

    def take(self, want=None):
        if self.i >= len(self.t) or want and self.t[self.i][0] != want:
            raise _Lost
        self.i += 1
        return self.t[self.i - 1]

    def list(self):
        out = []
        while self.i < len(self.t) and self.see() not in _STOP:
            if self.see() == "op":
                if self.take()[1] in ("&&", "||"):
                    raise _Lost
                continue
            one = [("", self.pipe())]
            while self.see() == "op" and self.t[self.i][1] in ("&&", "||"):
                sign = self.take()[1]
                while self.see() == "op":                # `a &&` and a new line
                    if self.take()[1] != ";":
                        raise _Lost
                one.append((sign, self.pipe()))
            out.append(one)
        return out

    def pipe(self):
        turned, nodes = False, []
        while self.see() in ("!", "time", "coproc"):
            turned ^= self.take()[0] == "!"
        nodes.append(self.node())
        while self.see() == "|":
            self.take()
            nodes.append(self.node())
        return turned, nodes

    def node(self):
        kind, value = self.take()
        if kind == "cmd":
            inner = []
            while self.see() == "sub":
                self.take()
                inner.append(self.list())
                if self.see() == ")":
                    self.take()
            return "cmd", value, inner
        if kind == "case":
            return "case", value
        if kind in ("(", "{"):
            body = self.list()
            self.take(")" if kind == "(" else "}")
            return "group", body, kind
        if kind == "func":
            return "func", value, self.node()
        if kind == "for":
            while self.see() == "op":
                self.take()
            self.take("do")
            body = self.list()
            self.take("done")
            return "for", value, body
        if kind in ("while", "until"):
            cond = self.list()
            self.take("do")
            body = self.list()
            self.take("done")
            return "while", cond, body
        if kind == "if":
            arms = [(self.list(), self._then())]
            other = None
            while self.see() == "elif":
                self.take()
                arms.append((self.list(), self._then()))
            if self.see() == "else":
                self.take()
                other = self.list()
            self.take("fi")
            return "if", arms, other
        raise _Lost

    def _then(self):
        self.take("then")
        return self.list()


def _both(a, b):
    return "never" if "never" in (a, b) else "sure" if a == b == "sure" else "maybe"


class _Run:
    def __init__(self, parts, out, status, strict=False):
        self.said, self.known, self.strict = out or "", status in ("ran", "failed", "inner"), strict
        self.v = ["maybe"] * len(parts)
        found = _NO_MATCH.findall(self.said[:200000]) if "no match" in self.said else []
        self.unmatched = {x[1].strip() for x in found}   # the shell did not start a command with such a word in it
        self.over = False
        self.cut = any(not x[0] for x in found)          # bash with failglob also leaves the rest of the line
        self.loop = 0                                    # inside a loop one error is of one turn of it
        self.count = {}
        self.calls, self.progs, self.low, self.no = set(), {}, None, None
        tokens = _tokens(parts)
        for k, x in tokens:
            if k == "cmd":
                p = self._prog(x[1])[0]
                self.count[p] = self.count.get(p, 0) + 1
                self.calls.add(p)
        self.whole = "pipefail" in " ".join(x for x, _ in parts) and not any(re.search(r"\+o\s+pipefail", x) for x, _ in parts)
        want = {"ran": frozenset((T,)), "failed": frozenset((F,)) if re.match(r"\s*(?:Error: )?Exit code \d", self.said) and "timed out" not in self.said[:200] else BOTH}.get(status, BOTH)
        self.ran = status == "ran"
        self.strict = strict or bool(re.search(r"(?:^|[\s;&(])set\s+-[a-zA-Z]*e", " ".join(x for x, _ in parts)))
        self.list(_Tree(tokens).root, "sure", want, top=True)

    # ---------------------------------------------------------------- what one command can have answered
    def _prog(self, text):
        if text not in self.progs:
            self.progs[text] = self._prog_of(text)
        return self.progs[text]

    @staticmethod
    def _prog_of(text):
        text = re.sub(r"\$\([^()]*\)", "_", text).rstrip()
        while text.endswith(")") and text.count(")") > text.count("("):
            text = text[:-1].rstrip()
        words = _words(_without_reads(_without_writes(text)))
        while words and words[-1] in (")", "}"):
            words = words[:-1]
        name, args, _ = rd._program(words) if words else ("", [], False)
        return name, args

    def _errors_of(self, prog):
        if self.low is None:                             # letters of one alphabet, where to compare without capitals is to compare the small ones; "" for any other text
            self.low = self.said[:200000].lower() if self.said.isascii() else ""
        if ": " not in self.said or self.low and not any(x + y in self.low for x in _SPELLED.get(prog, prog).lower().split("|") for y in _AFTER):
            return []                                    # most of what is printed names no such program: no need to look line by line
        return re.findall(r"(?mi)^(?:.*[\s/:])?(?:%s)(?:\.exe)?(?::\d+)?\s?: \S.*$" % _SPELLED.get(prog, re.escape(prog)), self.said[:200000])

    def _cmd_says_no(self):
        if self.no is None:
            self.no = bool(_CMD_SAYS_NO.search(self.said[:200000]))
        return self.no

    def can(self, node):
        """The answers this node can have given by itself"""
        kind = node[0]
        if kind == "cmd" and self._no_match(node[1][1]):
            return frozenset((F,))
        if kind == "cmd" and ">" in node[1][1] and ": " in self.said and any(re.search(r"(?m): %s: (?:No such file|Is a directory|Permission denied|not a directory)" % re.escape(w), self.said[:200000]) for w in _redirs(node[1][1]) if "$" not in w):
            return frozenset((F,))                       # `echo x > missing/a`: the shell could not open it, and started nothing
        if kind == "cmd":
            text = node[1][1]
            prog, args = self._prog(text)
            if prog == "" or prog in _ALWAYS:
                return BOTH if "$(" in text and prog == "" else frozenset((T,))
            if prog == "false":
                return frozenset((F,))
            if prog in _LOUD and self.known and not _QUIET.search(text) and not any(re.fullmatch(r"-[a-zA-Z]*[ni][a-zA-Z]*|--no-clobber|--interactive\S*|--update=none\S*", a) for a in args):
                said = self._errors_of(prog)
                if not said and self._cmd_says_no():
                    return BOTH
                if not said:
                    return frozenset((T,))
                if prog not in _NAMES_IT or self.loop:   # tar, unzip name what lies in the archive
                    return BOTH
                if prog in ("cp", "mv") and not any(a.startswith(("-t", "--target")) for a in args):      # the error is of what it takes, not of where to
                    args = [a for a in args if not a.startswith("-")][:-1]
                    said = [re.sub(r"['\"]? to .*", "", x) for x in said]
                names = [os.path.basename(a.rstrip("/")) or a for a in args if not a.startswith("-") and not re.search(r"[*?$`{]", a)]
                if self.count.get(prog) == 1 or any(n in x for n in names for x in said):      # the error is about this one
                    return frozenset((F,)) if self.count.get(prog) == 1 or len(names) == len([a for a in args if not a.startswith("-")]) else BOTH
                return frozenset((T,)) if len(names) == len([a for a in args if not a.startswith("-")]) else BOTH
            return BOTH
        if kind == "group":
            return self.can_list(node[1])
        return BOTH

    def _no_match(self, text):
        return bool(self.unmatched) and not self.unmatched.isdisjoint(x.strip("'\"") for x in re.split(r"[\s;()]+", text))

    def can_pipe(self, pipe):
        got = self.can(pipe[1][-1])
        if self.whole and len(pipe[1]) > 1:              # `set -o pipefail`: it fails when any of them does
            all_ = [self.can(n) for n in pipe[1]]
            got = frozenset((F,)) if {F} in all_ else frozenset((T,)) if all(x == {T} for x in all_) else BOTH
        return frozenset(not x for x in got) if pipe[0] else got

    def can_list(self, items):
        if not items:
            return frozenset((T,))
        return frozenset(p[-1][1] for p in self.ways(items[-1], BOTH)) or BOTH

    def _end(self, pipe):
        """`exit 1` -> its code; None for every other pipe"""
        if len(pipe[1]) == 1 and pipe[1][0][0] == "cmd":
            prog, args = self._prog(pipe[1][0][1][1])
            if prog in _ENDS:
                return prog, (args or [""])[0]
        return None

    def ways(self, one, want, top=False):
        """Every way an and-or list can have gone: [((ran, answer of the list so far), ...)]. Cut to those that end as wanted."""
        paths = [((), None, False)]
        for sign, pipe in one:
            can, end, nxt = self.can_pipe(pipe), self._end(pipe), []
            for steps, cur, over in paths:
                if over or sign == "&&" and not cur or sign == "||" and cur:
                    nxt.append((steps + ((False, cur),), cur, over))
                elif end:
                    code = end[1]
                    bad = code not in ("", "0")
                    if top and self.ran and end[0] == "exit" and bad:
                        continue                         # the line ended with 0: this exit was not reached
                    nxt.append((steps + ((True, not bad),), not bad, True))
                else:
                    nxt += [(steps + ((True, x),), x, False) for x in can]
            paths = nxt[:4096]
            if len(nxt) > 4096:
                raise _Lost
        got = [p[0] for p in paths if p[1] in want or p[2]]
        return got or [p[0] for p in paths] or [tuple((True, T) for _ in one)]

    # ---------------------------------------------------------------- what ran
    def list(self, items, ctx, want, top=False):
        for n, one in enumerate(items):
            last = n == len(items) - 1
            w = want if last else frozenset((T,)) if self.strict and self.ran and top else BOTH
            paths = self.ways(one, w, top)
            ended = False
            for i, (_, pipe) in enumerate(one):
                here = [p[i] for p in paths]
                how = "sure" if all(r for r, _ in here) else "maybe" if any(r for r, _ in here) else "never"
                if self._end(pipe) and how != "never":
                    ended = how if ended != "sure" else ended
                self.pipe(pipe, _both(ctx, how), frozenset(a for r, a in here if r) or BOTH)
            if ended:
                ctx = _both(ctx, "never" if ended == "sure" else "maybe")
            elif self.strict and not self.ran and not last:      # `set -e`: the first command that fails ends it
                ends = {p[-1][1] for p in paths}
                ctx = ctx if ends == {T} else _both(ctx, "never" if ends == {F} and len(one) == 1 else "maybe")

    def pipe(self, pipe, ctx, want):
        turned, nodes = pipe
        for n in nodes[:-1]:
            self.node(n, ctx, BOTH)
        self.node(nodes[-1], ctx, frozenset(not x for x in want) if turned else want)

    def _turns(self, body, ctx):
        self.loop += 1
        self.list(body, ctx, BOTH)
        self.loop -= 1

    def node(self, node, ctx, want):
        kind = node[0]
        if kind == "cmd":                                # a copy that ran and failed put nothing there: sure only when it surely worked
            prog, args = self._prog(node[1][1])
            several = len([a for a in args if not a.startswith("-")]) > 2      # `mv a missing dir/`: the error names the one that stayed (deletedfind._not_done)
            if ctx == "sure" and prog in _WORKS and F in self.can(node) & want and self.known and not (several and self._errors_of(prog)):
                ctx = "maybe" if T in self.can(node) & want else "never"
            if self._no_match(node[1][1]):
                self.v[node[1][0]] = "never"
                self.over |= self.cut
                return
            if self.over:
                ctx = _both(ctx, "maybe")
            self.v[node[1][0]] = ctx
            for x in node[2]:
                self.list(x, ctx, BOTH)
        elif kind == "group":
            self.list(node[1], ctx, want)
        elif kind == "case":
            for n in node[1]:
                self.v[n] = _both(ctx, "maybe")
        elif kind == "func":
            self.node(node[2], _both(ctx, "maybe" if node[1] in self.calls else "never"), BOTH)
        elif kind == "for":                              # over names that stand there it runs; over what a variable or a program gives, who knows
            words = node[1]
            if words and self._no_match(words):
                self.over |= self.cut
                self._turns(node[2], "never")
                return
            sure = words is not None and words.strip() and not re.search(r"[$`]", words)
            self._turns(node[2], ctx if sure else _both(ctx, "maybe"))
        elif kind == "while":
            self.list(node[1], ctx, BOTH)
            self._turns(node[2], _both(ctx, "maybe"))
        elif kind == "if":
            for cond, body in node[1]:
                self.list(cond, ctx, BOTH)
                can = self.can_list(cond)
                self.list(body, ctx if can == {T} else _both(ctx, "never" if can == {F} else "maybe"), BOTH)
                ctx = _both(ctx, "never") if can == {T} else ctx if can == {F} else _both(ctx, "maybe")
            if node[2] is not None:
                self.list(node[2], ctx, BOTH)


_BUILT = re.compile(r"&&|\|\||[()]|(?:^|[\s;&|])(?:if|for|while|until|case|function|exit|return|set)\s|\{")


def verdicts(text, out="", status="ran", strict=False):
    """-> ["sure" | "maybe" | "never", ...], one for each part of the text (auditjudge._segments_ops). status: ran | failed | unknown | inner (a text given to another
    shell, or inside $( ): how it ended is not written down, what its programs said is). strict: `bash -e`"""
    parts = _segments_ops(text)
    if len(parts) < 2 and status != "failed" and not _BUILT.search(text) and "no match" not in (out or ""):
        return ["sure"] * len(parts)
    try:
        return _Run(parts, out, status, strict).v
    except (_Lost, RecursionError):
        first = next((i for i, (seg, sign) in enumerate(parts) if sign in ("&&", "||") or re.match(r"\s*[({!]*\s*(?:if|for|while|until|case)\s", seg)), len(parts))
        return ["sure" if i <= first and not re.match(r"\s*(?:if|for|while|until|case)\s", s) else "maybe" for i, (s, _) in enumerate(parts)]


def of(place, out, status, memo):
    """The answer for one program (reviewdeeds.Cmd.place): of the text it stands in, and of every text around that"""
    v = "sure"
    while place is not None:
        text, num, up = place
        k = text, up is None
        part = up and ("part", up[0], up[1])
        if up is not None and part not in memo:
            memo[part] = _segments_ops(up[0])[up[1]][0]      # what this text stands in: the same for each of its programs
        above = memo[part] if up is not None else ""
        if k not in memo:
            strict = up is not None and bool(re.search(r"\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-\w*e", above))
            memo[k] = verdicts(text, out, status if up is None or status not in ("ran", "failed") else "inner", strict)
        got = memo[k]
        v = _both(v, got[num] if num < len(got) else "maybe")
        if up is not None and re.match(r"[\s({!]*trap\s", above):
            v = _both(v, "maybe")
        place = up
    return v
