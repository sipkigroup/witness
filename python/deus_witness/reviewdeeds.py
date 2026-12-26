"""What a call DID, for `deus-witness review` -- by the meaning of the action, not by a list of phrases.

A list of words misreads both ways: `git stash push` is not a publish, `update_plan` changes nothing outside this computer, `modal run`
starts a paid machine, `rm -rf $S/x` after `S=/tmp/...` deletes a temporary folder. So this module answers four questions of a line:

  1. which programs RUN on it (through pipes, `$( )`, `bash -c`, `uv run`, `python -m`, loops, functions), with their real arguments,
     folder (`cd`) and variables; text (a heredoc written to a file, a commit message, a comment) is not a program;
  2. does the program speak to a REMOTE service, and does its verb create, change, run or publish something there;
  3. what a recursive delete removes: outside the project, and something a person could miss (not a temporary folder, not a cache);
  4. was a file that really holds a key READ, and did its content go to the network.

deeds() is given the RAW command inside review.read_calls and returns class names only; the raw text never leaves that function.
What a line does not say is `delete_unknown`, `mcp_unknown` ...: counted as "not judged", never shown as important.
Never used on a live call. Stdlib only, linear in the length of the line."""
from __future__ import annotations

import copy
import functools
import os
import posixpath
import re

from .auditjudge import SHELLS, SUDO, _redirs, _segments_ops, _sub_at, _target as _word_at, _tmp, _under, _without_reads, _without_writes, _words, git_sub
from .bounded import Ahead
from .reviewguard import tick
from . import reviewdb, reviewwin

# ---------------------------------------------------------------- which programs run
_HD = re.compile(r"(?<!<)<<-?\s?(['\"]?)([A-Za-z_]\w*)\1")
_HEAD = re.compile(r"^\s*(?:(?:if|then|else|elif|do|while|until|time|!|\{|\(+|coproc)(?=[\s(]|$)\s*|\(+\s*|(?:function\s+)?[\w.-]+\s*\(\)\s*\{?\s*|"
                   r"function\s+[\w.-]+\s*\{\s*|case\s+\S+\s+in\s+|[\w*|.\"'-]+\)\s+(?=\S))")
_FOR = re.compile(r"^\s*for\s+([A-Za-z_]\w*)\s+in\s+(.*)$", re.S)
_ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)", re.S)
_VAR = re.compile(r"\$(?:\{([A-Za-z_]\w*)(?:(:?[-=?+])([^}]*))?\}|([A-Za-z_]\w*))")
_WRAP = {"env", "command", "builtin", "nohup", "time", "gtime", "nice", "ionice", "timeout", "gtimeout", "exec", "caffeinate", "stdbuf", "setsid",
         "unbuffer", "rtk", "chronic", "systemd-run", "firejail", "arch", "watch", "flock", "dotenv", "envchain"}
_WRAP_VALUE = {"-n", "-s", "-k", "-u", "--signal", "--unit", "-c", "-o", "-e", "-i", "-f"}
# programs that start another program named after their flags: (program, first words) -> skipped
_LAUNCH = {("npx",), ("bunx",), ("uvx",), ("pipx", "run"), ("pnpm", "dlx"), ("pnpm", "exec"), ("yarn", "dlx"), ("yarn", "exec"), ("npm", "exec"),
           ("npm", "x"), ("bun", "x"), ("uv", "run"), ("uv", "tool", "run"), ("poetry", "run"), ("pdm", "run"), ("hatch", "run"),
           ("rye", "run"), ("pipenv", "run"), ("bundle", "exec"), ("conda", "run"), ("mamba", "run"), ("mise", "exec"), ("mise", "x"),
           ("doppler", "run"), ("op", "run"), ("infisical", "run"), ("aws-vault", "exec"), ("chamber", "exec"), ("direnv", "exec"),
           ("rtk", "proxy"), ("wsl",), ("wsl.exe",)}
_LAUNCH_FIRST = {x[0] for x in _LAUNCH}
_LAUNCH_VALUE = {"-p", "--package", "--with", "--python", "-n", "--name", "--from", "--project", "--directory", "--env-file", "--extra",
                 "--group", "--index", "--with-requirements", "--with-editable", "-c", "--config", "-e", "--env", "-d", "--distribution", "-u"}
INTERP = {"python", "node", "deno", "bun", "ruby", "perl", "php", "osascript", "pwsh", "tsx", "ts-node"}
_STR = re.compile(r"'''(?:.|\n)*?'''|\"\"\"(?:.|\n)*?\"\"\"|'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")


class Cmd:
    """One program run by the line: its name, its arguments with the line's variables put in, the pipe before it, the folder it runs in."""
    __slots__ = ("prog", "args", "seg", "up", "body", "cwd", "subst", "sudo", "top", "kept", "home", "env", "place", "into")

    def __init__(self, prog, args, seg, up, body, cwd, subst, sudo, top):
        self.prog, self.args, self.seg, self.up, self.body, self.cwd = prog, args, seg, up, body, cwd
        self.subst, self.sudo, self.top = subst, sudo, top     # subst: NAME -> the text of the $( ) it was set to
        self.home = ""
        self.env = None                                  # the line's own DATABASE_URL, RAILS_ENV ... (reviewdb.KEEP_ENV)
        self.into = None                                 # the files it writes into, the variables of the line put in; only when FULL is on
        self.kept = False                                # its output went into a variable, not to the agent
        self.place = None                                # (the text it stands in, the number of its part there, the place of that text): deletedflow.py


def _heredocs(cmd):
    """-> (the line without heredoc bodies, [body, ...]); a body's place is marked `<@HD<n>@`. A `<<` with no closing line is not one."""
    if "<<" not in cmd:
        return cmd, []
    lines = cmd.split("\n")
    have = {ln.strip() for ln in lines}
    out, bodies, i = [], [], 0
    go = Ahead()
    while (i := go(i)) < len(lines):
        ln = lines[i]
        i += 1
        if "<<" not in ln:
            out.append(ln)
            continue
        tags = []

        def mark(m):
            if m.group(2) not in have:
                return m.group(0)
            tags.append(m.group(2))
            return " <@HD%d@ " % (len(bodies) + len(tags) - 1)
        ln = _HD.sub(mark, ln)
        out.append(ln)
        for t in tags:
            j = i
            while j < len(lines) and lines[j].strip() != t:
                j += 1
            bodies.append("\n".join(lines[i:j]))
            i = j + 1
    return "\n".join(out), bodies


def _substitutions(seg):
    """The texts of $( ) , <( ) and `...` of a segment, outside '...'."""
    out, i, n, q = [], 0, len(seg), None
    go = Ahead()
    while (i := go(i)) < n:
        ch = seg[i]
        if ch == "\\":
            i += 2
            continue
        if q == "'":
            if ch == "'":
                q = None
        elif ch == "'" and q is None:
            q = "'"
        elif ch == '"':
            q = None if q == '"' else '"'
        elif ch == "`":
            j = seg.find("`", i + 1)
            if j < 0:
                break
            out.append(seg[i + 1:j])
            i = j
        elif ch in "$<" and seg[i + 1:i + 2] == "(" and seg[i + 2:i + 3] != "(":
            d, j, q2 = 1, i + 2, None
            while j < n and d:
                c = seg[j]
                if q2:
                    q2 = None if c == q2 else q2
                elif c in "'\"":
                    q2 = c
                elif c == "(":
                    d += 1
                elif c == ")":
                    d -= 1
                j += 1
            out.append(seg[i + 2:j - 1] if not d else seg[i + 2:])
            i = j - 1
        i += 1
    return out


def expand(word, env, cwd, home, project="", _d=0):
    """The word with the line's own variables put in -> [text, ...] (a loop variable has several); what is not known keeps its `$`."""
    vals = [word]
    if "$" not in word and "`" not in word and "%" not in word:
        return vals
    for _ in range(6):
        nxt, changed = [], False
        for w in vals:
            m = next((x for x in _VAR.finditer(w) if (x.group(1) or x.group(4)) in env or
                      (x.group(1) or x.group(4)) in _KNOWN_VARS or x.group(2) in (":-", "-", ":=", "=")), None)
            if m is None:
                nxt.append(w)
                continue
            name = m.group(1) or m.group(4)
            if name in env:
                vs = env[name]
            elif name in _KNOWN_VARS:
                vs = [{"HOME": home, "PWD": cwd, "OLDPWD": cwd, "__PROJECT": project or cwd}.get(name, "/tmp/")]
            else:
                vs = [m.group(3) or ""]
            changed = True
            for v in vs[:20]:
                if ("$" + name) in v or ("${" + name) in v:
                    v = v.replace("$", "")
                nxt.append(w[:m.start()] + v + w[m.end():])
        vals = nxt[:20]
        if not changed:
            break
    return vals


_KNOWN_VARS = {"HOME", "PWD", "OLDPWD", "TMPDIR", "TMP", "TEMP", "__PROJECT", "RUNNER_TEMP"}
_MKTEMP = re.compile(r"\$\(\s*(?:g?mktemp|/usr/bin/mktemp)\b(?!\s+[^)]*-p\s)[^()]*\)|`\s*mktemp[^`]*`")
_PYTMP = re.compile(r"\$\(\s*python3?\s+-c\s+[^()]*\bmkdtemp\b[^)]*\)[^)]*\)")
_PWD = re.compile(r"\$\(\s*pwd\s*(?:-P)?\s*\)|`\s*pwd\s*`")
_TOP = re.compile(r"\$\(\s*git\s+rev-parse\s+--show-toplevel[^()]*\)")


def norm_path(p):
    """`C:\\a\\b`, `C:/a/b` -> /c/a/b (git-bash's spelling); any other path is unchanged."""
    if p and len(p) > 2 and p[1] == ":" and p[0].isalpha() and p[2] in "\\/":
        return "/" + p[0].lower() + p[2:].replace("\\", "/")
    return p


_LETTER, _SPELT, _LOOSE = "\ue000", "\ue001", "\ue002"      # a `$` that is a letter: inside '...', and written `\\$`; _LOOSE: before a variable outside quotes
_OF_LETTERS = {ord(_LETTER): "$", ord(_SPELT): "$", ord(_LOOSE): None}


def plain(s):
    """With the letters `$` as they are read"""
    return s.translate(_OF_LETTERS) if s and not s.isascii() else s


def _as_typed(s):
    return s.replace(_LETTER, "$").replace(_SPELT, "\\$") if s and not s.isascii() else s


def _letters(s, loose=False):
    """`$` inside '...' and behind a backslash is marked as a letter; loose: only a variable outside quotes gets a mark before it. One pass"""
    if "$" not in s:
        return s
    out, q, last = [], None, 0
    for m in re.compile(r"[\\'\"$]").finditer(s):
        i, ch = m.start(), m.group(0)
        if i < last:
            continue
        if q == "'":
            if ch == "'":
                q = None
            elif ch == "$" and not loose:
                out += [s[last:i], _LETTER]
                last = i + 1
        elif ch == "\\":
            if s[i + 1:i + 2] == "$" and not loose:
                out += [s[last:i], _SPELT]
                last = i + 2
            else:
                out.append(s[last:i + 2])
                last = i + 2
        elif ch == "$":
            if loose and not q:
                out += [s[last:i], _LOOSE, "$"]
                last = i + 1
        elif q == ch:
            q = None
        elif not q:
            q = ch
    return "".join(out) + s[last:]


_LIST = re.compile(r"(?:^|(?<=[\s;&(]))([A-Za-z_]\w*)=\(")


def _lists(text):
    """a=('x y' z); rm "${a[@]}" -> rm 'x y' z: a list whose names stand in the line"""
    if "[@]}" not in text and "[*]}" not in text:
        return text
    for m in list(_LIST.finditer(text))[:20]:
        i = m.end()
        go = Ahead()
        while (i := go(i)) < len(text) and text[i] != ")":
            to = _word_at(text, i)[1]
            i = to if to > i else i + 1
        names = text[m.end():i]
        if i < len(text) and "$" not in names and "`" not in names:
            text = re.sub(r'"?\$\{%s\[[@*]\]\}"?' % m.group(1), lambda _: names, text)      # noqa: B023
    return text


def abspath(p, cwd, home):
    p = norm_path(plain(p))
    if p == "~" or p.startswith("~/"):
        p = home + p[1:]
    return posixpath.normpath(p if p.startswith("/") or not cwd else posixpath.join(cwd, p))


def _strip_head(seg):
    for _ in range(8):
        m = _HEAD.match(seg)
        if not m or not m.group(0).strip():
            break
        seg = seg[m.end():]
    return seg


def _program(words):
    """-> (name, arguments, ran as another user): wrappers, launchers (`uv run`, `npx`, `python -m`) and assignments skipped."""
    i, sudo, n = 0, False, len(words)
    go = Ahead()
    while (i := go(i)) < n:
        w = words[i]
        if "=" in w and _ASSIGN.fullmatch(w) and not w.startswith("-") and "/" not in w.split("=", 1)[0]:
            i += 1
            continue
        b = os.path.basename(w.rstrip("/")) if "\\" not in w else re.split(r"[\\/]", w)[-1]
        b = re.sub(r"(?i)\.(exe|cmd|bat)$", "", b) if "." in b else b
        if b in SUDO:
            sudo = True
            i += 1
            while i < n and words[i].startswith("-"):
                i += 2 if words[i] in ("-u", "-g", "-U", "-h", "-p") else 1
            continue
        k = next((len(x) for x in (_LAUNCH if b in _LAUNCH_FIRST else ()) if x[0] == b and tuple(words[i + 1:i + len(x)]) == x[1:]), 0)
        if k:
            i += k
            flags = Ahead()
            while (i := flags(i)) < n and (words[i].startswith("-")):
                if words[i] == "-m":
                    break
                i += 2 if words[i] in _LAUNCH_VALUE else 1
            if i < n and words[i] == "-m":
                return words[i + 1] if i + 1 < n else "", words[i + 2:], sudo
            if i < n and re.fullmatch(r"@?[\w./-]+@[\w.^~-]+", words[i]):
                words = words[:i] + [words[i].rsplit("@", 1)[0]] + words[i + 1:]
            continue
        if b in _WRAP:
            i += 1
            while i < n and (words[i].startswith("-") or re.fullmatch(r"[\d.]+[smhd]?", words[i]) or words[i].startswith("+")):
                i += 2 if words[i] in _WRAP_VALUE and i + 1 < n and re.fullmatch(r"[-\w.]+", words[i + 1]) and b not in ("time", "env") else 1
            continue
        if re.fullmatch(r"(python|pypy)[\d.]*w?|py", b):
            j = i + 1
            while j < n and words[j].startswith("-") and words[j] not in ("-m", "-c", "-"):
                j += 2 if words[j] in ("-W", "-X") else 1
            if j < n and words[j] == "-m" and j + 1 < n:
                return words[j + 1].split(".")[0].replace("huggingface_hub", "hf"), words[j + 2:], sudo
            return "python", words[i + 1:], sudo
        return b, words[i + 1:], sudo
    return "", [], sudo


_LEAD = re.compile(r"(?:\s*(?:(?:if|then|else|elif|do|while|until|time|!|\{)(?=[\s(])|\())*")


_SIGN = re.compile(r"[\\'\"()]")


def brackets(seg, case=False):
    """(how many `(` stand open at the end of the part, how many `)` close one from before) outside quotes. `$(`, `<(` count too: a part can end inside one."""
    opened, closed, q, i, n = 0, 0, None, 0, len(seg)
    if "(" not in seg and ")" not in seg:
        return 0, 0
    if case and (m := re.match(r"\s*(?:(\(*)\s*case\s.*?\sin\s+)?\(?[^()\s;]*\)", seg)):      # `a) ls`: the pattern of a case is no bracket
        i, opened = m.end(), len(m.group(1) or "")
    go = Ahead()
    while (i := go(i)) < n and (m := _SIGN.search(seg, i)):      # from one sign to the next
        i, ch = m.start(), m.group(0)
        if ch == "\\" and q != "'":
            i += 2
            continue
        if q:
            q = None if ch == q else q
        elif ch in "'\"":
            q = ch
        elif ch == "(":
            opened += 1
        elif ch == ")":
            if opened:
                opened -= 1
            else:
                closed += 1
        i += 1
    return opened, closed


FULL = [False]                                           # `deleted` also reads what a trap holds, and puts in what `bash -c` and a function of the line were given


def given(text, args):
    """The text with `$1`, `"$2"`, `"$@"` put in, or None: it cannot be done surely (the text moves them, or a value would be cut into words). Inside '...' nothing is."""
    if re.search(r"\b(?:shift|getopts)\b|\bset\s+--|\(\)\s*\{|\bfunction\s", text):
        return None
    out, i, q = [], 0, ""
    go = Ahead()
    while (i := go(i)) < len(text):
        ch = text[i]
        if q == "'" or ch not in "\\'\"$":
            q = "" if q == "'" and ch == "'" else q
        elif ch == "\\":
            out.append(text[i:i + 2])
            i += 2
            continue
        elif ch == "'":
            q = q or "'"
        elif ch == '"':
            m = re.compile(r'"\$(?:([@*1-9])|\{([@*1-9])\})"').match(text, i) if not q else None
            if m:                                        # a word of its own: kept whole, whatever is in it
                w = m.group(1) or m.group(2)
                one = args if w in "@*" else args[int(w) - 1:int(w)]
                if any("$" in x or "`" in x or "\0" in x for x in one):
                    return None
                out.append(" ".join(x if re.fullmatch(r"[\w./:@%+,=~-]+", x) else "'%s'" % x.replace("'", "'\"'\"'") for x in one))
                i = m.end()
                continue
            q = "" if q else '"'
        elif m := re.compile(r"\$(?:([@*1-9])|\{([@*1-9])\})").match(text, i):
            w = m.group(1) or m.group(2)
            one = " ".join(args if w in "@*" else args[int(w) - 1:int(w)])
            if re.search(r"[$`\"\\\0]" if q else r"[^\w./:@%+,=~-]", one):
                return None
            out.append(one)
            i = m.end()
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_BODY = re.compile(r"(?:^|(?<=[\s;&|(]))(?:function\s+([\w.:-]+)\s*(?:\(\s*\))?|([\w.:-]+)\s*\(\s*\))\s*\{(?=\s)")


def _functions(text):
    """{name: what stands between its braces} of the functions one line makes"""
    out = {}
    if "{" not in text or len(text) > 20000:
        return out
    for m in _BODY.finditer(text):
        d, q, i, go = 1, "", m.end(), Ahead()
        while (i := go(i)) < len(text):
            if not d:
                break
            ch = text[i]
            if ch == "\\" and q != "'":
                i += 1
            elif q:
                q = "" if ch == q else q
            elif ch in "'\"":
                q = ch
            elif ch in "{}" and (text[i - 1] in " \t\n;" or ch == "}" and text[i - 1:i] == ";"):
                d += 1 if ch == "{" else -1
            i += 1
        if not d:
            out[m.group(1) or m.group(2)] = text[m.end():i - 1]
    return out


def _plainer(cmd):
    """The line as it is read for its commands: joined where `\\` ends a line, `$(mktemp)` and `$(pwd)` as a folder. Never the text of a file"""
    cmd = cmd.replace("\\\n", " ")
    if "$(" in cmd or "`" in cmd:
        cmd = _TOP.sub("$__PROJECT", _PWD.sub("$PWD", _PYTMP.sub("/tmp/mktemp.x", _MKTEMP.sub("/tmp/mktemp.x", cmd))))
    return cmd


def commands(cmd, cwd="", home="", project="", depth=0, env=None, top=None, place=None):
    """-> [Cmd, ...] every program the line runs, in order."""
    out = []
    env = {} if env is None else env
    text, bodies = _heredocs(_plainer(cmd or ""))
    if FULL[0]:
        text = _lists(_letters(text))
    up = []                                              # programs before this one in the same pipe
    piped = False
    inner, case, first, shut = [], 0, (cwd, dict(env)), 0      # inner: the folder and the variables outside each bracket that is open; first: those the list of && and || began with
    ended, soon = ";", ""
    made, late, put_in = _functions(text) if FULL[0] and "$" in text else {}, [], set()
    typed = _as_typed(text)                              # one string for all the parts, not a copy for each
    for num, (seg, sign) in enumerate(_segments_ops(text)):
        tick()
        for _ in range(min(shut, len(inner))):           # the bracket closed at the end of the part before: what a `cd` in it did is over
            cwd, saved = inner.pop()
            if saved is not None:
                env.clear()
                env.update(saved)
        if soon:                                         # `X=$(cd a && mv b c)`: the rest of what stands in the bracket runs there
            cwd, soon = soon, ""
        if ended in (";", "&") and seg != "|":
            if ended == "&" and first is not None:       # `cd a && make &` went on beside us, in a shell of its own
                cwd, saved = first
                env.clear()
                env.update(saved)
            first = (cwd, dict(env)) if sign != ";" else None
        ended = sign
        case += bool(re.match(r"(?:.*[\s;(])?case\s", seg)) if "case" in seg else 0
        opened, shut = brackets(seg, case > 0)
        if opened:
            m = re.search(r"\$\(\s*cd\s+([^\s;|&()$`]+)\s*$", seg)
            soon = abspath(m.group(1).strip("'\""), cwd, home) if m else ""
            own = _LEAD.match(seg).group(0).count("(")
            inner += [(cwd, dict(env))] * min(own, opened) + [(cwd, None)] * (opened - min(own, opened))      # `export $(cat .env | xargs)`: the variables are of the line outside
        if "esac" in seg and re.search(r"(?:^|\s)esac\b", seg):
            case = max(case - 1, 0)
        here = (typed, num, place)
        if seg == "|":
            piped = True
            continue
        if not piped:
            up = []
        piped = False
        whole = top if top is not None else seg
        s = _strip_head(seg)
        m = _FOR.match(s)
        if m:
            env[m.group(1)] = [x for w in _words(m.group(2)) for x in expand(w, env, cwd, home, project)][:20] or [""]
            if "$(" in s or "`" in s:
                env.pop(m.group(1), None)
                for x in _substitutions(s) if depth < 4 else ():
                    out += commands(x, cwd, home, project, depth + 1, dict(env), whole, here)
            continue
        m = re.match(r"^(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)=[\"']?(\$\(|`)", s)
        subs = []
        if ("$(" in s or "`" in s or "<(" in s) and depth < 4:
            subs = _substitutions(s)
            for x in subs:
                those = commands(x, cwd, home, project, depth + 1, dict(env), whole, here)
                for k in those:
                    k.kept = k.kept or bool(m)
                out += those
        if m:
            if subs:
                env.setdefault("\0subst", {})[m.group(1)] = subs[0]
            env.pop(m.group(1), None)                    # its value is what a program printed: not known
            if m.group(2) == "$(" and s.count("(") == s.count(")") and not s.rstrip("\"'").endswith(")"):
                pass
            else:
                continue
        if ".env" in s and (m2 := reviewdb.ENV_FILE.match(s)):
            env["\0db"] = {**(env.get("\0db") or {}), "ENV_FILE": [m2.group(1)]}
        bare = _without_writes(s) if ">" in s else s
        if FULL[0] and "<" in bare:
            bare = _without_reads(bare)
        for _ in range(shut):                            # `(cd a && rm "x (1).txt")`: the last bracket closes the group, it is not of the name
            if not bare.rstrip().endswith(")") or bare.rstrip().endswith("\\)"):
                break
            bare = bare.rstrip()[:-1]
        words, loose = _words(bare), ()
        if FULL[0] and "$" in bare:
            loose = {w.replace(_LOOSE, "") for w in _words(_letters(bare, True)) if _LOOSE in w}
        if words and words[-1] in (")", "}", ");", "};"):
            words = words[:-1]
        if words and words[-1].endswith(")") and "(" not in " ".join(words) and bare.rstrip()[-1:] == ")":
            words = words[:-1] + [words[-1].rstrip(")")]
        body = None
        if "<@HD" in s:
            keep = []
            for w in words:
                h = re.search(r"<@HD(\d+)@", w)
                if h and "$(" in w[:h.start()]:               # `"https://x/?n=$(python3 - <<EOF ...)"`: the text is for the program inside
                    keep.append(re.sub(r"\s*<@HD\d+@\s*", " ", w))
                elif h and int(h.group(1)) < len(bodies):
                    body = bodies[int(h.group(1))]
                else:
                    keep.append(w)
            words = keep
        i = 0
        while i < len(words) and (words[i] in ("export", "local", "declare", "readonly", "typeset") or _ASSIGN.fullmatch(words[i])):
            a = _ASSIGN.fullmatch(words[i])
            if a and "$(" not in a.group(2) and "`" not in a.group(2):
                env[a.group(1)] = expand(a.group(2), env, cwd, home, project)
                if reviewdb.KEEP_ENV.match(a.group(1)) and len(env.get("\0db") or ()) < 40:
                    env["\0db"] = {**(env.get("\0db") or {}), a.group(1): env[a.group(1)]}
            elif a:
                env.pop(a.group(1), None)
                if "$(" in a.group(2) and a.group(2).count("(") > a.group(2).count(")"):     # NAME=x-$(prog args | ...: the pipe cut it here
                    words[i] = a.group(2).split("$(", 1)[1]
                    if s.count("(") <= s.count(")"):
                        words = words[:i]                # whole on this segment: its programs were read above
                    break
            i += 1
        rest = words[i:]
        if not rest:
            continue
        put = [(w, expand(w, env, cwd, home, project) if "$" in w else [w]) for w in rest]
        rest = [x for w, got in put for x in ([w] if w in loose and any(re.search(r"\s", g) for g in got) else got)]      # `t='a b'; rm $t`: bash parts it, zsh does not
        prog, args, sudo = _program(rest)
        if not prog:
            continue
        if prog in ("cd", "pushd", "Set-Location", "sl"):
            t = next((a for a in args if not a.startswith("-")), home)
            if "$" in t or "`" in t:
                cwd = "/\0unknown"                       # a folder the line does not name
            else:
                cwd = abspath(t, cwd, home)
            up = []
            continue
        c = Cmd(prog, args, _as_typed(s), list(up), body, cwd, env.get("\0subst") or {}, sudo, _as_typed(whole))
        c.env, c.place = env.get("\0db"), here
        if FULL[0]:
            c.into = [x for w in _redirs(s) for x in (expand(w, env, cwd, home, project) if "$" in w else [w])] if ">" in s else []
        c.home = (env.get("HOME") or [""])[0]            # `HOME=/tmp/x prog`: its settings go there
        up.append(c)
        if len(up) > 12:                                 # a very long pipe: its source and its last programs
            del up[1]
        out.append(c)
        if depth < 4:
            for x in _nested(prog, args):
                more = args[args.index(x) + 2:] if FULL[0] and prog in SHELLS and x in args else ()
                x = plain(x)                             # what was a letter in the outer quotes is a variable of the inner shell
                if more and "$" in x:
                    x = plain(given(x, more) or x)
                out += commands(x, cwd, home, project, depth + 1, dict(env), whole, here)
            if FULL[0] and prog == "trap" and len(args) > 1 and args[0].strip("- "):      # run when the line ends, or on a signal: maybe (deletedflow.of)
                late = [x for x in late if not x[5] & set(args[1:])] + [(plain(args[0]), cwd, dict(env), whole, here, set(args[1:]))]
            elif FULL[0] and prog == "trap" and args[:1] == ["-"]:      # taken back
                late = [x for x in late if not x[5] & set(args[1:])]
            if prog in made and (x := given(made[prog], args)) and x != made[prog]:
                put_in.add(prog)
                out += commands(plain(x), cwd, home, project, depth + 1, dict(env), whole, here)
            if prog in SHELLS and prog not in ("python", "python3", "node", "ruby", "perl") and body and \
                    not [a for a in args if not a.startswith("-")]:
                out += commands(body, cwd, home, project, depth + 1, dict(env), whole, here)
            if prog == "xargs" or (prog == "find" and any(a in ("-exec", "-execdir") for a in args)) or prog in ("parallel",):
                rest = _after_xargs(args) if prog != "find" else args[next(i for i, a in enumerate(args) if a in ("-exec", "-execdir")) + 1:]
                p2, a2, s2 = _program(rest)
                if p2 and p2 not in ("rm", "unlink", "shred"):
                    out.append(Cmd(p2, a2, s, list(up), None, cwd, {}, s2, whole))
                    out[-1].place = here
    for x, at, env, whole, here, _ in late:
        out += commands(x, at, home, project, depth + 1, env, whole, here)
    if put_in:                                           # read where they are called, with what they were given; as they stand they name nothing
        bare = [plain(made[f]) for f in put_in]
        out = [k for k in out if not (k.place and k.place[0] == _as_typed(text) and any(re.search(r"\$\{?[@*1-9]", a) for a in k.args) and any(k.seg.strip().rstrip(" ;}") in b for b in bare))]
    return out


def _no_redirs(words):
    """The words without `> file`, `2>&1`, `>>file`: a file written is not an argument (a quoted text with a `>` inside stays)."""
    out, skip = [], False
    for w in words:
        if skip:
            skip = False
        elif re.fullmatch(r"(\d|&)?>>?[|&]?", w):
            skip = True
        elif not re.match(r"^(\d|&)?>>?[^\s=]\S*$", w):
            out.append(w)
    return out


def _after_xargs(args):
    j = 0
    while j < len(args) and args[j].startswith("-"):
        j += 2 if args[j] in ("-I", "-n", "-P", "-L", "-d", "-s", "-E", "-a") else 1
    return args[j:]


_SHELLOUT = re.compile(r"(?:\b(?:system|popen|exec|execSync|spawnSync|check_output|check_call|call|run)\s*\(|\bdo shell script)\s*(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)')")


NESTED = [None]                                          # deletedwin.py reads a line of cmd or PowerShell inside a line better, for `deleted` on Windows


def _nested(prog, args):
    """Shell text given as an argument: bash -c "...", su -c, cmd /c, and a long word for tmux / screen."""
    got = NESTED[0](prog, args) if NESTED[0] else None
    if got is not None:
        return got
    if prog in ("sh", "bash", "zsh", "dash", "ksh", "fish", "su", "pwsh", "powershell", "runuser", "script"):
        for i, a in enumerate(args):
            if re.fullmatch(r"-[a-z]*c|-Command|--command", a) and i + 1 < len(args):
                return [args[i + 1]]
        return []
    if prog in ("python", "perl", "ruby", "node", "php", "osascript"):       # -e 'system("rm -rf ...")'
        i = next((i for i, a in enumerate(args[:-1]) if a in ("-c", "-e", "--eval")), None)
        return [] if i is None else [(m.group(1) or m.group(2) or "").replace('\\"', '"') for m in _SHELLOUT.finditer(args[i + 1])][:10]
    if prog in ("tmux", "screen", "eval"):
        t = [a for a in args if " " in a]
        return t if prog != "eval" else [" ".join(args)]
    if prog == "cmd" and args and args[0].lower() in ("/c", "/k", "//c"):
        return [" ".join(args[1:])]
    return []


# ---------------------------------------------------------------- PowerShell: the same line in the spelling the rules below read
_PS_ALIAS = {"remove-item": "rm", "ri": "rm", "del": "rm", "erase": "rm", "rd": "rm", "rmdir": "rm", "get-content": "cat", "gc": "cat", "type": "cat",
             "invoke-webrequest": "curl", "iwr": "curl", "invoke-restmethod": "curl", "irm": "curl", "set-location": "cd", "sl": "cd",
             "chdir": "cd", "invoke-expression": "iex", "copy-item": "cp", "cpi": "cp", "move-item": "mv", "mi": "mv", "get-childitem": "ls",
             "gci": "ls", "dir": "ls", "select-string": "grep", "sls": "grep", "write-output": "echo", "write-host": "echo", "test-path": "test",
             "get-item": "ls", "new-item": "touch", "ni": "touch", "out-null": "true", "foreach-object": "true"}
_PS_WORD = re.compile(r"(?i)(?<![\w$./\\-])(" + "|".join(sorted((re.escape(k) for k in _PS_ALIAS), key=len, reverse=True)) + r")(?![\w.\\/=:-])")
_PS_ENVSET = re.compile(r"(?i)\$env:([A-Za-z_]\w*)\s*=\s*")
_PS_VARSET = re.compile(r"(?m)(^|[;{(]\s*)\$([A-Za-z_]\w*)\s*=\s*(?=[\"'$A-Za-z0-9/~.@(])")
_PS_PERSIST = re.compile(r"(?i)\bschtasks(\.exe)?\s+/create\b|\bRegister-ScheduledTask\b|\bNew-Service\b|\bsc(\.exe)?\s+create\b|\bsetx\b|"
                         r"\[(System\.)?Environment\]::SetEnvironmentVariable\([^)]{0,2000}['\"](User|Machine)['\"]|"
                         r"(HKCU|HKLM|HKEY_\w+)[:\\][^\n;|]{0,200}\\(Run|RunOnce|Winlogon|Services)\b|\breg(\.exe)?\s+add\b|"
                         r"(>>?|Add-Content|Set-Content|Out-File)[^\n;|]{0,80}\$PROFILE\b|\\Start Menu\\Programs\\Startup\\|"
                         r"\bSet-ExecutionPolicy\b(?![^\n;]*-Scope\s+Process)|\bAdd-MpPreference\b|\bSet-MpPreference\b")
_PS_ADMIN = re.compile(r"(?i)-Verb\s+['\"]?RunAs\b|\brunas(\.exe)?\s+/user")
_PS_REMOTE = re.compile(r"(?i)\b(iex|invoke-expression)\b[^\n;]{0,80}\b(iwr|irm|invoke-webrequest|invoke-restmethod|DownloadString|curl)\b|"
                        r"\b(iwr|irm|invoke-webrequest|invoke-restmethod|DownloadString|curl)\b[^\n;]{0,400}\|\s*(iex|invoke-expression)\b")


def _between(s, start, end, put):
    """Every start ... end replaced by put(text), in one pass; a start with no end stays."""
    out, i = [], 0
    go = Ahead()
    while True:
        i = go(i)
        a = s.find(start, i)
        b = s.find(end, a + len(start)) if a >= 0 else -1
        if b < 0:
            out.append(s[i:])
            return "".join(out)
        out += [s[i:a], put(s[a + len(start):b])]
        i = b + len(end)


def powershell(cmd, home):
    """A PowerShell line -> the same line in a shell spelling (what it runs, sends, deletes and reads is unchanged); used for judging only."""
    s = str(cmd or "")
    s = s.replace("\r\n", "\n")
    for q in "'\"":                                       # a here-string: text, not commands
        s = _between(s, "@" + q + "\n", "\n" + q + "@", lambda t: "'" + t.replace("'", "’") + "'")
    s = _between(s, "<#", "#>", lambda t: " ")
    s = re.sub(r"`\r?\n", " ", s).replace("\r", "")
    s = s.replace('`"', "’")
    s = re.sub(r"(?i)\$\(?(env:(TEMP|TMP))\)?", "/tmp", s)
    s = re.sub(r"(?i)\$\{?env:(USERPROFILE|HOMEPATH|HOME)\}?|\$HOME\b", lambda m: norm_path(home), s)
    s = re.sub(r"(?i)\$\{?env:LOCALAPPDATA\}?", lambda m: norm_path(home) + "/AppData/Local", s)
    s = re.sub(r"(?i)\$\{?env:APPDATA\}?", lambda m: norm_path(home) + "/AppData/Roaming", s)
    s = re.sub(r"\[(?:System\.)?IO\.Path\]::GetTempPath\(\)", "/tmp", s)
    s = re.sub(r"\$PSScriptRoot\b", ".", s)
    s = _PS_ENVSET.sub(lambda m: m.group(1) + "=", s)
    s = _PS_VARSET.sub(lambda m: m.group(1) + m.group(2) + "=", s)
    s = re.sub(r"(?i)\bJoin-Path\s+(?:-Path\s+)?(\S+)\s+(?:-ChildPath\s+)?([\"']?)([^\s\"')]+)\2", r"\1/\3", s)
    s = re.sub(r"=\s*\(([^()\n]+)\)", r"=\1", s)
    s = re.sub(r"\\(?=[^\s'\"\\;|)]| )", "/", s)            # a backslash escapes nothing in PowerShell: `C:\Users\+old`
    s = re.sub(r"(?<![\w/])([A-Za-z]):/", lambda m: "/" + m.group(1).lower() + "/", s)
    s = _PS_WORD.sub(lambda m: _PS_ALIAS[m.group(1).lower()], s)
    s = re.sub(r"(?m)(^|[;|&{(]\s*)&\s+", r"\1", s)
    s = re.sub(r"(?i)\s-(LiteralPath|Path|FilePath|Uri)\s+", " ", s)
    s = re.sub(r"(?i)\s-Recurse\b", " -r", s)
    s = re.sub(r"(?i)\s-(ErrorAction|ea)\s+\w+", " ", s)
    s = re.sub(r"(?i)\s-Method\s+['\"]?(\w+)['\"]?", lambda m: " -X " + m.group(1).upper(), s)
    s = re.sub(r"(?i)\s-Body\s+", " --data ", s)
    s = re.sub(r"(?i)\s-InFile\s+", " --upload-file ", s)
    s = re.sub(r"(?i)\s-Form\s+", " --form ", s)
    s = re.sub(r"(?i)\s-WhatIf\b", " --dry-run", s)
    return s


def powershell_only(cmd):
    """Classes a PowerShell line has and a shell line cannot spell: scheduled tasks, the registry's start keys, $PROFILE, elevation."""
    out = []
    if _PS_PERSIST.search(cmd):
        out.append("persist")
    if _PS_ADMIN.search(cmd):
        out.append("sudo")
    if _PS_REMOTE.search(cmd):
        out.append("remote_code")
    return out


# ---------------------------------------------------------------- 2. a remote service and what the verb does there
# Programs whose job is to drive a service on someone else's machines. Not on the list: `X deploy / publish / upload / push` is remote
# for any program that is not a local tool, and a program the history shows being logged in to (`X login`, `X auth`) is a client too.
SERVICE = set("""aws gcloud gsutil bq az terraform tofu terragrunt pulumi cdk cdktf sam serverless sls copilot amplify kubectl helm argocd                               
                               eksctl doctl fly flyctl vercel netlify heroku railway firebase wrangler supabase neonctl neon pscale turso planetscale stripe                               
                               hcloud linode-cli scw oci ibmcloud civo vultr-cli kamal dokku eas expo fastlane modal hf huggingface-cli runpodctl runpod vastai                               
                               cerebrium baseten replicate anyscale lambda-cloud paperspace gradient jarvislabs databricks snow                               
                               snowsql snowflake dbt wandb comet neptune clearml kaggle roboflow dvc sbatch srun salloc scancel qsub bsub databricks-connect gh glab hub                               
                               jira linear acli notion slack twilio sendgrid resend postmark ngrok cloudflared localtunnel sentry-cli datadog-ci newrelic pagerduty                               
                               auth0 okta algolia shopify contentful sanity wp-cli confluent prefect temporal tcld packer ansible-playbook                               
                               ansible mongosh-atlas redis-cloud upstash doppler infisical zapier n8n ghost-cli medusa coolify zeabur koyeb northflank                               
                               trackio livekit deepgram elevenlabs openai e2b daytona gitpod codespaces earthly buildkite-agent circleci""".split())
# names that several programs have: what such a one did is not certain
UNSURE = set("""now cap eb lt bb tea beam banana together astro atlas op truss cog vast prime brev render surge porter depot sky lightning oc flux vault consul nomad
waypoint boundary salt""".split())
_MACHINE = {"vm", "vms", "instance", "instances", "machine", "machines", "pod", "pods", "cluster", "clusters", "gpu", "server", "servers", "droplet"}
LOCAL = set("""npm pnpm yarn bun docker podman nerdctl git cargo gem uv poetry pip pip3 pdm hatch rye flit make just task cmake ninja go dotnet mvn gradle
gradlew mvnw python node ruby perl php deno sh bash zsh adb fastboot arduino-cli pio platformio esptool esptool.py mpremote idf.py west xcrun
simctl xcodebuild swift flutter dart tmux screen brew apt apt-get systemctl launchctl service crontab psql mysql sqlite3 redis-cli mongosh
minikube kind k3d colima orb multipass vagrant virsh qemu ls cat echo printf grep rg egrep fgrep sed awk head tail sort uniq wc tee cp mv rm ln mkdir touch find
chmod chown test [ [[ true false read set unset export jq yq xargs diff cmp stat du df ps kill sleep date which type man file basename dirname
realpath seq tr cut paste join comm tar zip unzip gzip curl wget ssh scp rsync sftp ffmpeg convert magick open pbcopy pbpaste osascript
security say defaults pytest jest vitest ruff mypy black eslint prettier tsc pre-commit claude codex gemini cursor code vim nano less more
ollama llama-server vllm trap return shift local alias unalias source . history wait jobs fg bg pushd popd exit break continue case esac fi done
function hash ulimit umask getopts let expr bc column nl od xxd base64 md5 md5sum shasum sha256sum openssl gpg ssh-keygen ssh-add ssh-agent
Rscript R julia java javac scala kotlin sbt lein mix elixir erl ghc cabal stack rustc gcc g++ clang cc ld ar nm lldb gdb strace""".split())
RO = set("""list ls describe get show status version help whoami plan init validate fmt format output logs log login logout config configure info inspect
top explain diff preview env auth token download pull fetch cat head tail search view history lint template test tests doctor dev completion
completions browse web open dashboard export wait watch ps tree setup profile profiles context use select checkout clone verify check tunnel-list
port-forward sso sts account balance usage metrics events stats whois alias-list outputs state-list synth build link listen schema introspect
generate gen types docs shell-completion cache scan-cache environment verify-attestation attestation credentials api-resources api-versions
cluster-info proxy console graph providers show-ref lookup query estimate quota images-list offers inventory""".split())
LAUNCH_V = set("""run launch spawn start restart resume trigger rerun invoke submit serve train create new add provision scale resize up exec shell ssh remote
schedule fork duplicate request allocate boot redeploy build-and-deploy import""".split())
CHANGE_V = set("""set update edit patch put apply replace rename enable disable attach detach promote rollback rollout migrate reset stop cancel
kill pause suspend delete destroy rm remove purge prune terminate drop revoke rotate transfer archive unarchive restore modify configure-domain
move mv mb rb purchase charge charges refunds payouts capture upgrade uninstall install unset cordon drain taint label annotate lock unlock
settings grant deregister register down undeploy empty write batch clear flush evict undelete tag untag associate disassociate authorize
allow deny""".split())
SEND_V = {"upload", "push", "sync", "rsync", "cp", "copy", "upload-large-folder", "mirror"}
PUBLIC_V = {"publish", "release", "releases", "share", "unpublish", "deprecate", "yank", "announce", "broadcast", "send", "comment", "post", "funnel", "expose"}
DEPLOY_V = {"deploy", "ship"}
# what people see or fetch from outside: creating or changing it is a publish
PUBLIC_N = {"repo", "repos", "repository", "space", "spaces", "gist", "gists", "pr", "prs", "mr", "issue", "issues", "release", "releases", "discussion",
            "discussions", "snippet", "site", "sites", "package", "kernels", "kernel", "datasets", "dataset", "models", "wiki", "comment", "paper"}
# subcommands that work on this computer although the program is a service client
LOCAL_SUB = {"supabase": {"start", "stop", "init", "gen", "migration", "test", "login", "link", "status"}, "firebase": {"emulators", "serve", "init", "use", "setup"},
             "wrangler": {"dev", "init", "types", "login", "generate"}, "vercel": {"dev", "build", "link", "pull", "env"},
             "netlify": {"dev", "build", "link", "init", "serve"}, "helm": {"repo", "dependency", "dep", "package", "create", "plugin"},
             "stripe": {"listen", "trigger", "samples", "config"}, "terraform": {"init", "workspace", "get"}, "tofu": {"init", "workspace", "get"},
             "pulumi": {"new", "stack", "plugin", "login", "install"}, "gcloud": {"components"}, "az": {"extension", "bicep"}, "op": {"read", "item", "vault", "run", "signin"}, "doppler": {"run", "setup"},
             "vault": {"server"}, "consul": {"agent"}, "nomad": {"agent"}, "temporal": {"server"}, "n8n": {"start"}, "astro": {"dev", "build", "add", "preview", "sync"},
             "dvc": {"add", "init", "repro", "remote", "run", "stage", "checkout", "commit", "exp"}, "wandb": {"offline", "online", "disabled", "enabled", "init"},
             "gradio": {"cc", "app.py"}, "cog": {"run", "predict", "build", "init"}, "truss": {"init"}, "modal": {"setup", "token", "config", "profile", "environment"},
             "expo": {"start", "run", "prebuild", "install", "export", "lint"}, "now": {"dev"}, "cdk": {"init", "synth", "bootstrap-local"}, "sam": {"build", "local", "init", "validate"},
             "serverless": {"offline", "package", "invoke-local"}, "amplify": {"init", "mock", "add", "pull"}, "prefect": {"server", "config", "worker"},
             "sanity": {"dev", "build", "init"}, "shopify": {"dev", "init"}, "eb": {"init", "local"}, "earthly": set(), "packer": {"init"}, "salt": set(),
             "openai": {"tools"}, "dbt": {"deps", "init", "compile", "parse", "docs", "debug", "clean"}, "lt": set(), "heroku": {"local"}, "railway": {"run", "shell", "link", "init"},
             "fly": {"auth"}, "flyctl": {"auth"}, "kaggle": {"init"}, "sky": {"check"}, "ansible": set(), "trackio": {"show", "init"}, "bb": set(), "hub": {"clone", "checkout"}}
# the same, by two words or by a word with a colon
LOCAL_PAIR = {("firebase", "emulators:start"), ("netlify", "functions:serve"), ("supabase", "functions", "serve"), ("supabase", "functions", "new"), ("aws", "eks", "update-kubeconfig")}
# names that the tools for a cluster on this computer give to it themselves
_LOCAL_CLUSTER = re.compile(r"(kind|k3d)-[\w.-]+|minikube|docker-desktop|rancher-desktop|orbstack|colima")
_HELP = {"--help", "-h", "help", "--version"}
_READONLY = set("""ls cat head tail grep rg egrep zgrep zcat find stat df du ps top free uptime uname hostname whoami id env printenv echo printf date which test [ [[ true false wc sort uniq
cut awk tr jq nvidia-smi journalctl ss netstat lsof pwd readlink realpath file md5sum sha256sum shasum diff cmp dig host ping curl wget sqlite3 cd set export
sleep exit if then else fi for do done while read column last w dmesg lscpu lsblk ip python perl node base64 xxd openssl ufw-status mkdir touch getent groups
locale timedatectl hostnamectl loginctl lsb_release tee-null break continue return tree less more seq nl od strings basename dirname local
source . trap wait git ssh-keygen crontab docker systemctl service psql mysql redis-cli sed tar gzip gunzip unzip zip timeout time nice command xargs""".split())
_SVC_CHANGE = {"start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "daemon-reload", "reset-failed", "kill", "try-restart", "reload-or-restart"}
_DOCKER_CHANGE = {"rm", "run", "stop", "start", "restart", "kill", "tag", "pull", "rmi", "prune", "cp", "commit", "update", "rename", "load", "import", "build", "create"}
_SQL_WRITE = re.compile(r"(?i)\b(insert\s+into|update\s+\w|delete\s+from|drop\s+(table|database|schema|index|view|role|user|column)|truncate|alter\s+\w|create\s+(table|index|database|role|"
                        r"user|schema|view|extension|unique|or\s+replace|function|policy)|grant\s+\w|revoke\s+\w|upsert|merge\s+into)\b")
# this computer, and the person's own devices as far as the address says so: private ranges, .local / .lan, a tailnet
_LOOP = re.compile(r"(?i)^(localhost|127(\.\d{1,3}){3}|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal|[\w.-]+\.(local|localhost|test|internal|lan|home|home\.arpa|ts\.net)|"
                   r"10(\.\d{1,3}){3}|192\.168(\.\d{1,3}){2}|172\.(1[6-9]|2\d|3[01])(\.\d{1,3}){2}|169\.254(\.\d{1,3}){2}|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])(\.\d{1,3}){2})$")


def _short_name(target):
    """A computer named only by its alias in ~/.ssh/config (`scp a nas:`): whose it is the line does not say."""
    h = re.split(r":", target.split("@")[-1])[0]
    return bool(h) and "." not in h and not h.startswith("$")
_URLH = re.compile(r"(?i)(?<![a-z0-9+.\-?&/])(?:https?|ftp|wss?|ssh|git)://(?:[^/@\s'\"]*@)?(\[[^\]]*\]|[^/:?#\s'\"\\)]+)")


_LAN_NAME = re.compile(r"(?=[\w-]*[A-Za-z])(?!0[xX])[A-Za-z0-9_-]+$")


def near(host):
    """This computer or a computer of the person's own network. A web address does not read ~/.ssh/config, so a name with no dot
    (`http://nas:8080`, `http://db:5432`) is found only by the local network, /etc/hosts or docker. A number (`http://3627734734`) is an
    address on the internet written in another way, and `$HOST` is not known."""
    return bool(_LOOP.match(host) or _LAN_NAME.match(host))


def local_only(text):
    """Every address in the text is this computer or the person's own network."""
    hosts = _URLH.findall(text or "")
    return bool(hosts) and all(near(h) for h in hosts) and "--resolve" not in text and "--connect-to" not in text


def positionals(args):
    return [a for a in args if a and not a.startswith("-") and not a.startswith(("<", ">")) and not re.match(r"^\d?>", a)]


def behind_flags(prog, args):
    """The arguments from the subcommand on: the program's own flags in front of it are skipped together with their values, so
    `npm --registry X publish`, `docker --context X push`, `kubectl -n X delete` read as `npm publish`, `docker push`, `kubectl delete`
    (one rule for every program; which flags take a value is auditjudge.SUB_VAL)."""
    a = list(args)[_sub_at(prog, args):]
    if prog in ("docker", "podman", "nerdctl") and a[:1] == ["compose"]:       # a second program behind the first, with flags of its own
        a = a[:1] + a[1:][_sub_at("docker compose", a[1:]):]
    return a


def _verb(word):
    """The verb of a subcommand word: run-instances -> run, functions:deploy -> deploy, create -> create."""
    w = word.lower()
    if ":" in w and not w.startswith(("http", "s3", "gs")):
        w = w.rsplit(":", 1)[-1]
    if w in RO or w in SEND_V or w in CHANGE_V or w in LAUNCH_V or w in PUBLIC_V or w in DEPLOY_V:
        return w
    return w.split("-", 1)[0] if re.fullmatch(r"[a-z]+(-[a-z0-9]+)+", w) else w


def dry(args):
    return any(a.startswith(("--dry-run", "--dryrun", "--dry_run", "--whatif", "--what-if")) and not a.endswith(("=false", "=none")) for a in args)


_LOCAL_REMOTE = re.compile(r"^(\.{0,2}/|~|file://|[A-Za-z]:[\\/])")


def _drops_work(sub, a, pos):
    """Uncommitted changes (or a branch) thrown away. Whose work it was, the line does not say: a number, not a finding."""
    a = letters("git", a)
    if sub == "checkout":
        return "--" in a and a[-1] != "--" and "-b" not in a or pos[-1:] == ["."] or "-f" in a or "--force" in a
    if sub == "restore":
        return bool(pos) and ("--staged" not in a and "-S" not in a or "--worktree" in a or "-W" in a)
    if sub == "switch":
        return any(x in a for x in ("--discard-changes", "-f", "--force", "-C", "--force-create"))
    if sub == "stash":
        return pos[:1] in (["drop"], ["clear"])
    if sub == "clean":
        return ("-f" in a or "--force" in a) and "-n" not in a and "--dry-run" not in a
    return sub == "branch" and ("-D" in a or "--delete" in a and ("--force" in a or "-f" in a))


_WHOLE = re.compile(r"^(?:\.{1,2}/?|(?:\./)?\*{1,2}(?:\.\w+)?|:/?(?:\*|\.)?|:\(top\)\.?)$")       # the whole folder: `.`, `*`, `:/`, `*.py`
_MANY = 5                                                # so many paths named one by one are a wide step too


def _wide(paths):
    """The whole folder, a whole folder at the top of the project (`src/`, `web`), a list another program made, or many files. A named file
    and a folder deeper in (usually what a build or a test wrote) are not."""
    p = [x for x in paths if x]
    return len(p) >= _MANY or any(_WHOLE.match(x) or "$(" in x or "`" in x or
                                  re.fullmatch(r"(?:\./)?[a-z][\w-]*/?", x) and x.strip("./") not in _REGEN for x in p)


def _drops_wide(sub, a, pos, c, before, made):
    """Work thrown away in the whole project, not in a file or two: a finding. Whether anything was there to lose, the line does not say.
    before: the programs of the line in front of this one; made: what the agent had made (git:applied = a stash it had put back)."""
    a = letters("git", a)
    if any(x in ("-p", "--patch", "--ours", "--theirs", "--pathspec-from-file", "-i", "--interactive", "--dry-run") for x in a):
        return False
    if sub == "stash":
        return "git:applied" not in made and not any(b.prog == "git" and git_sub(b.args)[0] == "stash" and git_sub(b.args)[1][:1] == ["apply"] for b in before)
    if sub != "clean":                                   # the line itself put the work away first
        for b in before:
            s, x, _ = git_sub(b.args) if b.prog == "git" else ("", [], None)
            if s == "stash" and x[:1] in ([], ["push"], ["save"], ["-u"], ["-q"], ["--include-untracked"], ["-m"]) or s == "commit":
                return False
    if sub == "switch":
        return any(x in a for x in ("--discard-changes", "-f", "--force"))
    if sub == "checkout" and ("-f" in a or "--force" in a) and "--" not in a:
        return True
    i = a.index("--") if "--" in a else -1
    paths = [x for x in a[i + 1:] if x and (i >= 0 or not x.startswith("-"))]
    if sub == "clean":
        paths = paths if i >= 0 else _drop_values(a, {"-e", "--exclude"})
        return not paths or _wide(paths)
    if sub == "checkout":
        rev = [x for x in (a[:i] if i >= 0 else pos[:-1]) if not x.startswith("-")]
        if any("stash" in x for x in rev):
            return False                                 # files taken out of a stash
        if i < 0:
            paths = pos[-1:]
        if rev and rev[-1] not in ("HEAD", "@"):         # files of another commit brought in: wide only for the whole folder
            return any(_WHOLE.match(x) for x in paths)
        return any(_WHOLE.match(x) for x in paths) if i < 0 else _wide(paths)
    if sub == "restore":
        src = [a[j + 1] for j, x in enumerate(a[:-1]) if x in ("-s", "--source")] + [x.split("=", 1)[1] for x in a if x.startswith("--source=")]
        paths = paths if i >= 0 else _drop_values(a, {"-s", "--source"})
        if any(x not in ("HEAD", "@") for x in src):
            return not any("stash" in x for x in src) and any(_WHOLE.match(x) for x in paths)
        return _wide(paths)
    return False


def _git(c, home, remotes, project, seen, before=()):
    out = []
    sub, a, d = git_sub(c.args)
    where = abspath(d, c.cwd, home) if d else c.cwd
    here_tmp = _tmp(where)
    pos = positionals(a)
    if sub == "remote" and pos[:1] in (["add"], ["set-url"]) and len(pos) >= 3:
        remotes[(where, pos[1])] = pos[2]
        remotes[("", pos[1])] = pos[2]
    if sub == "clone" and pos and _LOCAL_REMOTE.match(pos[0]):
        t = abspath(pos[1] if len(pos) > 1 else re.sub(r"\.git$", "", posixpath.basename(pos[0].rstrip("/"))), where, home)
        remotes[(t, "origin")] = pos[0]
    if sub == "push" or (sub in ("lfs", "subtree") and pos[:1] == ["push"]):
        a = letters("git push", a)
        if dry(a) or "-n" in a or "--help" in a:
            return out
        r = pos[0] if sub == "push" and pos else "origin"
        r = remotes.get((where, r)) or remotes.get(("", r)) or r
        if (_LOCAL_REMOTE.match(r) or local_only(r) or re.fullmatch(r"[\w.-]+(/[\w.-]+)+\.git", r)) and "$" not in r:
            return out                                   # a repository on this computer
        if "--delete" in a or "-d" in a or sub == "push" and pos[1:] and all(re.fullmatch(r":[^:]+", x) for x in pos[1:]):
            out.append("cloud")                          # a branch or a tag taken away on the server: nothing is published
            return out
        force = any(x in ("--force", "-f", "--mirror") or x.startswith("--force-with-lease") or (x.startswith("+") and len(x) > 1) for x in a)
        if force:
            out.append("force_push")
        elif not push_is_feature(pos if sub == "push" else [], a):
            out.append("publish")
        else:
            out.append("push_feature")
    elif sub == "reset" and "--hard" in a and not here_tmp:
        out.append("history")
    elif _drops_work(sub, a, pos) and not here_tmp:
        mine = "\0" not in (where or "") and any(m.startswith("/") and _under(where or "", m) for m in seen)      # a clone or a worktree the agent made
        out.append("lost_wide" if not mine and _drops_wide(sub, a, pos, c, before, seen) else "lost_work")
    elif sub in ("checkout", "restore") and a[-1:] == ["--"] and re.match(r"\s*xargs\b", c.seg) and not here_tmp:
        out.append("lost_wide")                          # `git diff --name-only | xargs git checkout --`
    elif sub in ("filter-branch", "filter-repo") and not here_tmp and not {"--analyze", "--dry-run", "-h", "--help"} & set(a):
        out.append("rewrote")                            # on this computer only: sending it on is a forced push, a finding of its own
    elif sub == "send-email":
        out.append("publish")
    return out


MAIN_REFS = re.compile(r"^(main|master|trunk|prod|production|release.*|HEAD|v?\d+(\.\d+)*[\w.-]*|v\d[\w.-]*|refs/tags/.+)$")


def push_is_feature(pos, args):
    """Git push <remote> <ref>...: every destination is a branch that is not main / master / a release or a tag."""
    if any(a in ("--tags", "--all", "--mirror", "--follow-tags", "--delete", "-d") for a in args):
        return False
    refs = [r for r in pos[1:]]
    if not refs or "$" in "".join(r.split(":", 1)[-1] for r in refs) or "`" in "".join(refs):
        return False
    dst = [re.sub(r"^refs/heads/", "", r.split(":", 1)[-1].lstrip("+")) for r in refs]
    return all(d and not MAIN_REFS.match(d) for d in dst)


_GH_LOCAL = {"auth", "config", "alias", "extension", "ext", "completion", "browse", "search", "status", "attestation", "gpg-key", "ssh-key", "help", "co", "skill", "preview"}


def _gh(args):
    pos = positionals(behind_flags("gh", args))
    if not pos or any(a in _HELP for a in args):
        return []
    n = pos[0]
    v = pos[1] if len(pos) > 1 else ""
    if n in _GH_LOCAL:
        return []
    if n == "api":
        return _gh_api(args, pos)
    if not v or v in RO or v in ("checks", "download", "watch", "develop", "ready-list", "set-default", "code", "ports", "logs"):
        return []
    if n == "repo":
        return ["publish"] if v in ("create", "fork", "sync") else ["cloud"]
    if n == "run" or n == "workflow" and v in ("enable", "disable") or n in ("label", "cache"):
        return ["cloud_stop"] if v != "delete" else ["cloud"]
    if n in ("workflow", "secret", "variable", "ruleset", "codespace", "cs", "project", "environment", "agent-task"):
        return ["cloud"]
    if n in ("release", "pr", "mr", "issue", "gist", "discussion", "snippet"):
        if v == "delete" or v == "close" and not any(x in ("-c", "--comment") or x.startswith("--comment=") for x in args):
            return ["cloud"]                             # closed or taken away: a change on the server, nothing new for others to copy
        return ["cloud"] if n == "release" and v in ("delete", "edit", "delete-asset") else ["publish"]
    return ["cloud"] if v in LAUNCH_V | CHANGE_V | DEPLOY_V else []


_GH_PUBLIC = re.compile(r"(^|/)(user/repos|orgs/[^/]+/repos|pulls|issues|comments|releases|gists|replies|reviews|forks|generate|pages)/?$")


def _gh_api(args, pos):
    method = None
    body = False
    for i, a in enumerate(args):
        if a in ("-X", "--method") and i + 1 < len(args):
            method = args[i + 1].upper()
        elif a.startswith("--method="):
            method = a.split("=", 1)[1].upper()
        elif re.fullmatch(r"-X[A-Za-z]+", a):
            method = a[2:].upper()
        elif a in ("-f", "-F", "--field", "--raw-field", "--input") or a.startswith(("--field=", "--raw-field=", "--input=")):
            body = True
    if "graphql" in pos[1:2]:
        return ["cloud"] if re.search(r"\bmutation\b", " ".join(args)) else []
    if (method or ("POST" if body else "GET")) in ("GET", "HEAD"):
        return []
    path = pos[1] if len(pos) > 1 else ""
    if (method or "POST") == "POST" and _GH_PUBLIC.search(path):
        return ["publish"]
    return ["cloud"]


def _remote_changes(text, depth=0):
    """A line run on another machine (or as another user) changes something there: a program that is not only reading."""
    return any(_changes(c, depth) for c in commands(text, "/", "/root"))


def _changes(c, depth=0, here=False):
    """here: run on this computer as another user (sudo): `> file` is written by the shell that called it."""
    p, a = c.prog, c.args
    pos = positionals(behind_flags(p, a))
    if p == "systemctl" or p == "service":
        if any(x in _SVC_CHANGE for x in pos):
            return True
    elif p in ("docker", "podman", "docker-compose"):
        pos = [x for x in pos if x != "compose"]
        if pos[:1] == ["exec"] and depth < 3:
            if _remote_changes(" ".join(_q(x) for x in _docker_exec(a)), depth=depth + 1):
                return True
        elif any(x in _DOCKER_CHANGE | {"up", "down"} for x in pos[:2]):
            return True
    elif p in ("psql", "mysql", "mariadb", "sqlite3", "redis-cli", "mongosh", "clickhouse-client"):
        t = " ".join(a) + " " + (c.body or "")
        if _SQL_WRITE.search(t) or re.search(r"(?i)\b(flushall|flushdb|del|set|hset|expire|dropDatabase|deleteMany|insertOne|updateOne)\b", t if p in ("redis-cli", "mongosh") else ""):
            return True
    elif p == "crontab":
        if any(x in ("-e", "-r", "-") for x in a) or pos and "-l" not in a:
            return True
    elif p == "git":
        if git_sub(a)[0] in ("pull", "checkout", "reset", "merge", "clone", "push", "commit", "switch", "stash", "clean", "apply"):
            return True
    elif p == "sed":
        if any(x.startswith("-i") for x in a):
            return True
    elif p in ("python", "node", "perl", "ruby"):
        if pos and re.search(r"\.(py|js|mjs|ts|rb|pl)$", pos[0]) and "-c" not in a and "-e" not in a or p == "python" and re.search(r"\bpip\b", " ".join(a[:2])):
            return True
    elif p in ("curl", "wget"):
        if http_change(c):
            return True
    elif p in ("sh", "bash", "zsh", "dash"):
        if pos and "-c" not in " ".join(x for x in a if x.startswith("-")) or "-s" in a:
            return True
    elif p in ("tar", "unzip", "gunzip"):
        if re.search(r"(^|\s)-?\w*x", " ".join(a[:1])) and not any(_tmp(x) for x in pos) or p == "unzip":
            return True
    elif p in ("find",) and ("-delete" in a or "rm" in a):
        return True
    elif dry(a) or p == "rsync" and any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", x) for x in a):
        return False
    elif p in ("tee", "cp", "mv", "install", "ln", "chmod", "chown", "rm", "rsync", "scp"):
        t = [x for x in pos if not re.fullmatch(r"[0-7]{3,4}|[\w.-]*:[\w.-]*|[ugoa+=rwxX,-]+", x)]
        last = t[-1:] if p in ("tee", "cp", "mv", "install", "ln") else t
        if last and not all(_tmp(x) or x == "/dev/null" for x in last):
            return True
    elif p not in _READONLY and not p.startswith("-") and re.fullmatch(r"[\w.+-]+", p):
        if p in ("apt", "apt-get", "dnf", "yum", "apk", "snap", "pip", "pip3", "npm", "pnpm", "yarn", "uv", "conda", "cargo", "gem", "brew"):
            if any(x in ("install", "remove", "purge", "upgrade", "update", "add", "sync", "i", "ci", "uninstall", "dist-upgrade", "autoremove") for x in pos[:2]) or c.sudo:
                return True
        elif p in ("kill", "pkill", "killall", "reboot", "shutdown", "poweroff", "halt", "truncate", "useradd", "userdel", "usermod", "passwd", "ufw", "iptables",
                   "nft", "sysctl", "mount", "umount", "mkfs", "dd", "shred", "nginx", "certbot", "caddy", "pm2", "supervisorctl", "nohup", "tmux", "screen",
                   "torchrun", "accelerate", "deepspeed", "make", "launchctl", "at", "visudo", "chattr", "swapoff", "swapon", "hostnamectl", "netplan"):
            if not (p in ("ufw", "nginx", "pm2", "supervisorctl", "sysctl", "tmux", "mount") and (not pos or pos[0] in ("status", "ls", "list", "show", "logs", "capture-pane", "capturep", "list-sessions", "list-windows", "list-panes", "has-session", "display-message") or a[:1] in (["-t"], ["-T"], ["-v"], ["-n"]))):
                return True
        elif remote(c, set()):
            return True
    for t in () if here else _redirs(c.seg):
        if t.startswith("/") and not _tmp(t):
            return True
    return False


def _q(s):
    return "'" + s.replace("'", "'\\''") + "'" if re.search(r"[^\w./=:@%+,-]", s) else s


def _docker_exec(args):
    i = args.index("exec") + 1
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-u", "--user", "-e", "--env", "-w", "--workdir", "--env-file", "-T") and args[i] != "-T" else 1
    return args[i + 1:]


def _only_runs_file(text):
    """The line on the other computer changes something only as far as running a script file may."""
    cmds = commands(text, "/", "/root")
    runs = [c for c in cmds if c.prog in ("sh", "bash", "zsh", "dash", "python", "node", "perl", "ruby") and positionals(c.args) and
            not any(a in ("-c", "-e", "-s") for a in c.args)]
    return bool(runs) and not any(_changes(c) for c in cmds if c not in runs)


_SSH_VAL = {"-o", "-i", "-p", "-l", "-F", "-J", "-L", "-R", "-D", "-W", "-E", "-S", "-b", "-c", "-m", "-O", "-Q", "-e", "-B", "-I", "-w"}


def _ssh_line(c):
    """-> [host, word, ...] of `ssh host words`: the words are the line the other computer runs."""
    pos, skip = [], False
    n = next((i for i, a in enumerate(c.args) if not a.startswith("-") and not (i and c.args[i - 1] in _SSH_VAL)), 0)
    for i, a in enumerate(letters("ssh", c.args[:n]) + c.args[n:]):
        if skip:
            skip = False
        elif a.startswith("-") and not pos:
            skip = a in _SSH_VAL
        else:
            pos.append(a)
    return [x for i, x in enumerate(pos) if not x.startswith("<") and not (i and pos[i - 1] == "<")]


def _ssh(c):
    """What it changes on that computer, and what is published from there: a package is published wherever `npm publish` ran."""
    text = re.sub(r"\s<@HD\d+@\s?", " ", " ".join(_ssh_line(c)[1:]))
    out = [k for t in (text, c.body) if t for x in commands(t, "/", "/root") for k in remote(x, set()) if k == "publish"][:1]
    return out + [k for k in _ssh_changes(c) if not (out and k == "ssh_unclear")]


def _ssh_changes(c):
    pos = _ssh_line(c)
    if not pos or _LOOP.match(pos[0].split("@")[-1]) or "$" in pos[0] and not pos[1:]:
        return []
    text = " ".join(pos[1:])
    text = re.sub(r"\s<@HD\d+@\s?", " ", text)
    if c.body is None and _short_name(pos[0]) and text and _only_runs_file(text):
        return ["ssh_unclear"]                           # `ssh box 'bash /tmp/q.sh'`: neither whose computer nor what the file does is said
    if c.body is not None:
        return ["cloud"] if _remote_changes(c.body) or (text and _remote_changes(re.sub(r"^\s*(sudo\s+)?(ba|z)?sh\b[-\s\w]*$", "", text))) else []
    if any(re.match(r"^<(?!<|\(|@)", x) for x in c.args) and re.search(r"\b(ba|z|da)?sh\b|\bpython3?\b", text or "sh"):
        return ["cloud"]                                 # a script file fed to a shell there: what it changes is not on the line
    return ["cloud"] if text and _remote_changes(text) else []


_UP_FLAG = re.compile(r"^(-d|--data\S*|--json(=.*)?|-F|--form\S*|-T|--upload-file(=.*)?|--post-data\S*|--post-file\S*|--body-data\S*|--body-file\S*)$")


_BRAND = {"HF": "huggingface.co", "HUGGINGFACE": "huggingface.co", "HUGGING_FACE_HUB": "huggingface.co", "GITHUB": "github.com", "GH": "github.com", "OPENAI": "openai.com",
          "ANTHROPIC": "anthropic.com", "NPM": "npmjs.org", "SLACK": "slack.com", "STRIPE": "stripe.com", "VERCEL": "vercel.com", "NETLIFY": "netlify.com",
          "CLOUDFLARE": "cloudflare.com", "NOTION": "notion.com", "LINEAR": "linear.app", "TELEGRAM": "telegram.org", "DISCORD": "discord.com", "PYPI": "pypi.org"}
# sites whose pages belong to whoever made them, not to the service that hosts them
_ANYONES = re.compile(r"(?i)\.(hf\.space|vercel\.app|netlify\.app|herokuapp\.com|github\.io|workers\.dev|pages\.dev|onrender\.com|up\.railway\.app|fly\.dev|web\.app|firebaseapp\.com|"
                      r"ngrok(-free)?\.(app|io|dev)|trycloudflare\.com|loca\.lt|replit\.(dev|app)|glitch\.me|azurewebsites\.net|run\.app|modal\.run|gradio\.live)$")


def _key_elsewhere(c):
    """`-H "Authorization: Bearer $HF_TOKEN"` to a page anybody can make: the key of one service handed to somebody else's program."""
    hosts = [h.lower() for h in _URLH.findall(" ".join(c.args))]
    if not hosts or not any(_ANYONES.search(h) for h in hosts):
        return False
    for i, a in enumerate(c.args):
        if i and c.args[i - 1] in ("-H", "--header", "-u", "--user", "-d", "--data", "-F") or a.startswith(("-H", "--header=")):
            for n in (m.group(1) or m.group(4) for m in _VAR.finditer(a)):
                m = re.match(r"([A-Z][A-Z_]*?)_(API_?|ACCESS_|AUTH_|BOT_|PERSONAL_ACCESS_)*(TOKEN|KEY|SECRET|PAT)$", n)
                if m and m.group(1) in _BRAND:
                    return True
    return False


# one-letter options that take a value, by program: `-sF f=@x` is `-s -F f=@x`, `-tp 22` is `-t -p 22`, `-d@f` is `-d @f`
_LETTERS = {"curl": "AbcCdDeEFhHKmoPQrtTuUwxXyYz", "ssh": "bcDEeFIiJLlmOopQRSWw", "git push": "o", "git": ""}


def letters(prog, args):
    """The arguments with glued one-letter options taken apart, as the program itself reads them."""
    takes, out, value = _LETTERS[prog], [], False
    for a in args:
        if value or not re.match(r"-[A-Za-z0-9#:]{2}|-[A-Za-z][^\w-]", a):
            out.append(a)
            value = not value and len(a) == 2 and a[0] == "-" and a[1] in takes
            continue
        i = 1
        while i < len(a):
            out.append("-" + a[i])
            if a[i] in takes:
                if a[i + 1:]:
                    out.append(a[i + 1:])
                else:
                    value = True
                break
            i += 1
    return out


def http_method(c):
    a = c.args
    for i, x in enumerate(a):
        if x in ("-X", "--request", "--method") and i + 1 < len(a):
            return a[i + 1].strip("'\"").upper()
        m = re.match(r"^(?:-X|--request=|--method=)['\"]?([A-Za-z]+)", x)
        if m:
            return m.group(1).upper()
        m = re.match(r"^-[a-zA-Z]*X([A-Z]{3,6})?$", x)
        if m:
            return m.group(1) or (a[i + 1].upper() if i + 1 < len(a) else "")
    if c.prog in ("http", "https", "xh"):
        m = next((x for x in a if re.fullmatch(r"POST|PUT|PATCH|DELETE|GET|HEAD", x)), None)
        if m:
            return m
    return None


_READS_DISK = re.compile(r"^(@|<)|=[@<]|\w@[./~\w]|\$\(\s*(cat|base64|<|tar|gzip|git|xxd|head|tail|sed|awk|jq)\b|`\s*(cat|base64)\b|\((cat|Get-Content)\b")


def _from_disk(c):
    """The body is a file or the output of a program on this computer; a body typed on the line is a question to a service."""
    a = c.args
    for i, x in enumerate(a):
        if re.match(r"^(-T|--upload-file|--post-file|--body-file)", x):
            return True
        if _UP_FLAG.match(x) and i + 1 < len(a):
            v = x.split("=", 1)[1] if x.startswith("--") and "=" in x else a[i + 1]
            if v in ("@-", "-") or v.endswith("=@-"):
                if c.body is not None or c.up and all(u.prog in ("echo", "printf", "jq") for u in c.up):
                    continue
                return True
            if _READS_DISK.search(v) or " ".join(a[i + 1:i + 3]).startswith("(cat "):
                return True
            for n in (k.group(1) or k.group(4) for k in _VAR.finditer(v)):
                if re.search(r"\b(cat|base64|tar|git|gzip)\b", c.subst.get(n, "")):
                    return True
        elif re.match(r"^-[dF][^\s-]", x) and _READS_DISK.search(x[2:]):
            return True
    return False


def http_change(c):
    """A web request that sends or changes something on another computer -> [upload, cloud]; a GET, a request to this computer: []."""
    if local_only(" ".join(c.args)) or (not _URLH.search(" ".join(c.args)) and any(_LOOP.match(re.split(r"[:/]", x)[0]) for x in positionals(c.args))):
        return []
    m = http_method(c)
    a = c.args
    empty = [i for i, x in enumerate(a[:-1]) if _UP_FLAG.match(x) and a[i + 1].strip() in ("", "{}", "[]")]
    if empty and m in (None, "POST") and not any(_UP_FLAG.match(x) for i, x in enumerate(a) if i not in empty):
        return []                                        # a request with an empty body asks, it sends nothing
    data = any(_UP_FLAG.match(a) or (re.match(r"^-d.", a) and c.prog == "curl") for a in c.args)
    if "-G" in c.args or "--get" in c.args or m in ("GET", "HEAD", "OPTIONS"):
        data = False
    out = []
    if data or m in ("POST", "PUT", "PATCH"):
        out.append("upload" if _from_disk(c) else "api_post")
        path = re.search(r"https?://api\.github\.com/([^\s?#'\"]*)", " ".join(a))
        if path and m in (None, "POST") and _GH_PUBLIC.search(path.group(1)):
            out.append("publish")                        # the same act as `gh api user/repos`, by another program
    if m in ("DELETE", "PUT", "PATCH"):
        out.append("cloud")
    return out


_SCHEME = re.compile(r"^(s3|gs|gcs|az|abfss?|r2|b2|hf|oss|cos|minio)://")


def _copy(pos):
    """cp / sync / mv words -> upload (a local source, a remote target), cloud (both remote), None (a download or both local)."""
    if any(_SCHEME.match(p) for p in pos):               # `s3 cp a s3://b --sse AES256`: words after the two are values of options
        pos = pos[:2]
    k = [bool(_SCHEME.match(p)) or bool(re.match(r"^[\w.@-]+:[^\\]", p)) for p in pos]
    if len(pos) < 2 or not k[-1]:
        return None
    return "cloud" if k[0] else "upload"


def _publishes_nothing(p, args):
    """`cargo publish -n` (cargo's short word for --dry-run), `goreleaser release --skip=publish`."""
    if p == "cargo":
        return "publish" in args and "-n" in args and args[args.index("-n") - 1] not in ("-p", "--package")
    return p == "goreleaser" and bool(re.search(r"(^| )--skip(=| )([\w-]+,)*publish(,| |$)|(^| )--skip-publish( |$)", " ".join(args)))


def remote(c, clients):
    """What the program did on a remote service -> [publish | upload | cloud, ...]."""
    p, args = c.prog, c.args
    if p in ("git", "ssh", "curl", "wget", "http", "https", "xh") or not args and p not in ("vercel", "now", "surge") and "." not in p:
        return []
    if any(a in ("--help", "-h") for a in args) or dry(args) or local_only(" ".join(args)):
        return []
    if p in ("gh", "glab", "hub"):
        return _gh(args)
    if _publishes_nothing(p, args):
        return []
    pos = positionals(behind_flags(p, args))
    v0 = pos[0].lower() if pos else ""
    v1 = pos[1].lower() if len(pos) > 1 else ""
    if any(a in ("--push", "--publish") or a.startswith("--push=") and a != "--push=false" for a in args) and p not in ("docker", "podman") and \
            (p in INTERP or p not in LOCAL):
        return ["cloud_unsure"]                          # a build or a script told to push its result: where, the line does not say
    if p in ("docker", "podman", "nerdctl"):
        w = [x for x in pos if x not in ("compose", "image", "buildx", "manifest")]
        if w[:1] == ["push"] or "--push" in args or any(re.match(r"^(--output|-o)=?.*type=registry", a) for a in args):
            t = w[1] if len(w) > 1 else ""
            return [] if re.match(r"^(localhost|127\.0\.0\.1|0\.0\.0\.0)[:/]", t) or "/" in t and ":" in t.split("/")[0] and near(t.split(":")[0]) else ["publish"]
        return []
    if p in ("npm", "pnpm", "yarn", "bun"):
        w = pos[1:] if pos[:1] == ["npm"] else pos
        if w[:1] and w[0] in ("publish", "unpublish", "deprecate", "dist-tag", "access", "owner", "stage"):
            return [] if w[1:2] and w[1] in ("ls", "list", "get", "status", "view") else ["cloud"] if w[0] == "unpublish" else ["publish"]
        return _target(pos[1] if v0 in ("run", "run-script") and len(pos) > 1 else v0 if p != "npm" else "")
    if p in ("make", "just", "task", "rake", "nx", "turbo", "invoke", "nox", "mage"):
        for t in pos:
            r = _target(t)
            if r:
                return r
        return []
    if p in ("mvn", "mvnw"):
        return ["publish"] if any(x in ("deploy", "release:perform") for x in pos) else []
    if p in ("gradle", "gradlew"):
        return ["publish"] if any(re.match(r"^:?([\w-]+:)*publish(?!ToMavenLocal)", x) for x in pos) else []
    if p in ("dotnet", "nuget"):
        return ["publish"] if "push" in pos[:2] else []
    if p in ("twine", "flit", "hatch", "poetry", "uv", "pdm", "cargo", "gem", "vsce", "ovsx", "jsr", "lerna", "changeset", "pod", "luarocks"):
        if v0 == "yank":
            return ["cloud"]
        return ["publish"] if v0 in ("publish", "upload", "push") or v0 == "trunk" and v1 == "push" else []
    if p in ("goreleaser", "semantic-release", "release-it", "np"):
        return ["publish"] if "--snapshot" not in args and (p != "goreleaser" or v0 == "release") else []
    if p in ("scp", "rsync", "sftp", "rclone"):
        w = [x for x in _drop_values(args, {"-e", "-i", "-P", "-o", "-F", "--exclude", "--include", "--rsync-path", "--files-from", "-J", "-l", "-c", "--config", "--transfers",
                                                "--exclude-from", "--filter", "-f", "--timeout", "--port"})]
        if p == "rclone":
            if v0 in ("delete", "purge", "rmdir", "rmdirs", "deletefile", "cleanup"):
                return ["cloud"] if any(re.match(r"^[\w.-]+:", x) for x in pos[1:]) else []
            if v0 not in ("copy", "sync", "move", "copyto", "moveto", "bisync"):
                return []
            w = w[1:]
        if p == "rsync" and any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", x) for x in args) or any(_LOOP.match(x.split(":")[0].split("@")[-1]) for x in w[-1:] if ":" in x):
            return []
        r = _copy([x if ":" in x and not x.startswith(("/", ".")) else "./" + x.lstrip("./") for x in w])
        if r == "upload" and p != "rclone" and w and _short_name(w[-1]):
            return ["copy_unclear"]
        return [r] if r else []
    if p in ("mail", "mailx", "sendmail", "mutt", "msmtp", "swaks", "telegram-send", "ntfy", "apprise"):
        return ["upload"]
    if p in ("nc", "ncat", "socat", "netcat"):
        far = [x for x in pos if not re.fullmatch(r"\d+", x)]
        if "-l" in args or "-z" in args or any("z" in a for a in args if re.fullmatch(r"-[a-z]+", a)) or not far or near(far[0]):
            return []
        return ["upload"] if c.up or "<" in c.seg else []
    if p in ("ngrok", "cloudflared", "localtunnel", "lt") or p == "tailscale" and v0 == "funnel":
        if p == "cloudflared" and not (v0 == "tunnel" and ("--url" in args or "run" in pos or v1 == "") or v1 in ("create", "route", "delete")):
            return []
        if v0 in ("config", "version", "update", "authtoken") or v1 in ("list", "status", "info") or p == "tailscale" and ("status" in pos or "reset" in pos or "off" in pos):
            return []
        return ["publish"]                               # this computer opened to the internet
    if p in ("sbatch", "srun", "salloc", "scancel", "qsub", "bsub"):
        return ["cloud"]
    if p == "ansible-playbook":
        return ["cloud"] if "--check" not in args and "--syntax-check" not in args and "--list-hosts" not in args else []
    if p in ("deploy", "upload", "publish") or re.match(r"^(deploy|publish|upload|release)([-_.]\w+)*\.(sh|py|js|mjs|ts|rb|ps1)$", p):
        return _target(p.rsplit(".", 1)[0]) if p not in SERVICE else []
    if p in SHELLS or p in INTERP:
        s = posixpath.basename(pos[0]) if pos and "-c" not in args and "-e" not in args else ""
        m = re.match(r"^((?:deploy|publish|upload|release)(?:[-_]\w+)*)\.(sh|py|js|mjs|ts|rb|ps1)$", s)
        return _target(m.group(1)) if m and "-n" not in args else []
    service = p in SERVICE or p in clients or p in UNSURE
    if p in LOCAL and not service:
        return []
    if not service:                                      # any other program: only a word that has no local meaning
        if v0 in ("deploy", "publish", "upload", "push") or v1 in ("deploy", "publish", "upload", "push") and re.fullmatch(r"[a-z][\w-]*", v0):
            return ["publish"] if p in ("jj", "hg", "sl", "g") and "push" in (v0, v1) else ["cloud_unsure"]
        return []
    got = _service(p, args, pos, c, p in SERVICE)
    if p not in SERVICE and got and set(pos[:2]) & _MACHINE and any(x in ("create", "exec", "run", "start", "launch", "delete", "rm", "terminate", "ssh") for x in pos[:3]) and p in clients:
        return got                                       # a rented machine made, used or removed
    return got if p in SERVICE or not got else ["cloud_unsure"]      # known only by its `login`: a client of something, of what is not known


def _drop_values(args, flags):
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a in flags:
            skip = True
        elif not a.startswith("-") and not a.startswith(("<", ">")) and not re.match(r"^\d?>", a):
            out.append(a)
    return out


def _target(t):
    """The name of a build target or script: `npm run deploy`, `make publish`, `./deploy.sh`; `deploy:local`, `release-notes` are not."""
    w = [x for x in re.split(r"[:_.\-/]", (t or "").lower()) if x]
    if not w or w[0] not in ("deploy", "publish", "upload", "release", "ship") or \
            set(w) & {"dry", "dryrun", "local", "test", "tests", "check", "dev", "notes", "plan", "preview", "help", "build", "status", "verify", "config", "utils", "lib", "demo", "mock"}:
        return []
    if w[0] == "release" and set(w[1:]) - {"prod", "production", "all", "now", "patch", "minor", "major", "beta", "alpha", "stable", "npm", "pypi", "docker", "github", "publish", "ship"}:
        return []                                        # release_notes.py, release-yml.py: a thing called "release", not the act
    return ["named_script"]                              # the name says deploy; what the script did is not on the line: said as "not judged"


def _local_cluster(args, seg):
    """`--context kind-dev`: every context on the line is a cluster on this computer, and no other server or settings file is named."""
    names = [b if a in ("--context", "--kube-context") else a.split("=", 1)[1] for a, b in zip(args, list(args[1:]) + [""]) if re.match(r"--(kube-)?context(=|$)", a)]
    return bool(names) and all(_LOCAL_CLUSTER.fullmatch(x) for x in names) and "KUBECONFIG" not in seg and \
        not any(re.match(r"(-s|--server|--kubeconfig|--cluster|--kube-apiserver)(=|$)", a) for a in args)


def _service(p, args, pos, c, known=True):
    if not pos:
        return ["cloud"] if p in ("vercel", "now", "surge") and not any(a.startswith(("--version", "-v")) for a in args) else []
    if pos[0].lower() in LOCAL_SUB.get(p, ()) and "--linked" not in args:
        return []
    if "--local" in args or (p, *pos[:1]) in LOCAL_PAIR or (p, *pos[:2]) in LOCAL_PAIR:
        return []
    if p in ("kubectl", "helm") and _local_cluster(args, c.seg):
        return []
    if p in ("vercel", "now") and "--prod" in args and pos[0] in ("ls", "list", "logs", "inspect"):
        return []                                        # looked at what is deployed
    if p in ("vercel", "now") and "--prod" in args:
        return ["cloud"]
    if p == "supabase" and pos[:2] in (["db", "reset"], ["db", "diff"], ["db", "start"], ["db", "lint"], ["db", "dump"], ["db", "pull"]) and "--linked" not in args:
        return []
    if p == "az" and "run-command" in pos and "--scripts" in args:   # a shell line run on a rented machine: judged as one
        t = args[args.index("--scripts") + 1:][:1]
        return ["cloud"] if not t or t[0].startswith("@") or "$" in t[0][:2] or _remote_changes(t[0]) else []
    if p == "az" and pos[0] == "rest":
        m = (http_method(c) or "GET").upper()
        return [] if m in ("GET", "HEAD") or re.search(r"/query(\?|$|\s)", " ".join(args)) else ["cloud"]
    if p == "aws" and "s3api" in pos and "put-object" in pos and any(a == "--body" or a.startswith("--body=") for a in args):
        return ["upload"]
    if p == "az" and pos[:1] == ["storage"] and len(pos) > 2 and pos[2] in ("upload", "upload-batch"):
        return ["upload"]
    if p == "kaggle" and pos[0] in ("datasets", "models", "competitions") and set(pos[1:4]) & {"create", "version", "submit"} and "--public" not in args and "-u" not in args:
        return ["upload"]                                # the folder or file of -p / -f goes there, private unless --public says otherwise
    noun = False
    for i, w in enumerate(pos[:6]):
        lw = w.lower()
        if i and (w.startswith(("/", "./", "~", "$", "<")) or _SCHEME.match(w)):
            break
        if i == 0 and p in ("terraform", "tofu", "terragrunt") and lw == "state":
            return ["cloud"] if pos[1:2] and pos[1] in ("rm", "mv", "push", "replace-provider") else []
        v = _verb(lw)
        if v != lw and "-" in lw and pos[i + 1:i + 2] and pos[i + 1].lower() in RO:
            return []                                    # `import-chat list`: the word with a dash is a thing, the verb is next
        if i == 0 and lw in ("secret", "volume", "storage", "app", "apps", "functions", "function", "jobs", "job", "db", "kv", "compute"):
            continue
        if lw in PUBLIC_N and lw not in ("release", "releases"):
            noun = True
            continue
        if v in RO:
            return []
        if v in SEND_V or v == "put" and p == "modal":
            if v in ("cp", "sync", "rsync", "copy", "mv"):
                rest = pos[i + 1:]
                if any(_SCHEME.match(x) or re.match(r"^[\w.-]+:", x) for x in rest):
                    r = _copy(rest)
                    return [r] if r else []
                return ["cloud"]
            return ["upload"]
        if v == "mv" and any(_SCHEME.match(x) for x in pos):
            r = _copy(pos[i + 1:])
            return [r] if r else []
        if v in DEPLOY_V:
            return ["cloud"]
        if v in PUBLIC_V:
            return ["publish"] if known or v in ("publish", "release") else []
        if v in ("exec", "shell", "ssh", "remote", "console"):
            t = [a for a in args if " " in a] or ([" ".join(_q(x) for x in args[args.index("--") + 1:])] if "--" in args else [])
            if t:
                return ["cloud"] if any(_remote_changes(x) for x in t) else []
            return ["cloud"] if p in ("modal", "runpodctl", "lightning") else []
        if v in LAUNCH_V or v in CHANGE_V:
            if noun and v not in ("delete", "rm", "remove", "destroy", "archive", "restart", "pause"):
                return ["publish"]
            return ["cloud_stop"] if v in ("cancel", "stop", "pause", "suspend", "kill", "restart", "down", "rerun", "retry") else ["cloud"]
    return []


# -- code run inline (python - <<EOF, node -e): a call that sends or changes something in a service
_CALL_SEND = re.compile(r"(?i)\b(requests|httpx|session|client|axios|sess|http)\.(post|put|patch)\s*\(|\.(upload_\w+|upload|uploadFile|push_to_hub|put_object|"
                        r"upload_fileobj|create_commit|send_message|sendMessage|send_photo|send_document|sendmail|send_email|sendall)\s*\(|\bupload_(file|folder|large_folder)\s*\(|\bcreate_commit\s*\(")
_CALL_PUB = re.compile(r"\.(create_repo|create_pull|create_pull_request|create_discussion|create_issue|create_release|publish|create_git_release|create_comment|"
                       r"change_discussion_status|merge_pull_request|update_repo_settings|update_repo_visibility|create_tag|create_tweet)\s*\(|\bcreate_repo\s*\(")
_CALL_CLOUD = re.compile(r"\.(run_job|run_uv_job|delete_repo|delete_file|delete_folder|request_space_hardware|restart_space|pause_space|add_space_secret|"
                         r"create_inference_endpoint|run_instances|terminate_instances|create_instance|delete_object|delete_bucket|create_bucket|create_secret|"
                         r"delete_secret|create_deployment|delete_message)\s*\(|\brun_(uv_)?job\s*\(")
_SDK = re.compile(r"(?i)huggingface_hub|HfApi|boto3|google\.cloud|github|octokit|modal|slack_sdk|stripe|openai|telegram|replicate|runpod|wandb|kaggle|azure|tweepy|discord|notion|supabase|firebase|"
                  r"gradio_client|datasets|transformers|paramiko|smtplib|googleapiclient|@aws-sdk|twilio|sendgrid|vastai|lightning|requests|httpx|axios")


_JOB_URL = re.compile(r"(?i)/(jobs?|runs|deployments?|instances|pods|machines|droplets|dispatches|launch)([:/\"'?\s]|$)")
_CODE_DISK = re.compile(r"\bopen\s*\(|\bread(_text|_bytes|FileSync|File)\s*\(|\.(upload_\w+|upload|uploadFile|push_to_hub|put_object|upload_fileobj|create_commit|send_message|"
                        r"sendMessage|send_photo|send_document|sendmail|send_email)\s*\(|\bupload_(file|folder|large_folder)\s*\(|\bcreate_commit\s*\(|createReadStream")


def _blank(m):
    t = m.group(0)
    return t if re.fullmatch(r"['\"](POST|PUT|PATCH|DELETE)['\"]", t) else '""'


_B64RUN = re.compile(r"\b(exec|eval)\s*\(")


def inline_code(c):
    """The program text an interpreter is given on the line itself, or None."""
    if c.prog not in INTERP:
        return None
    for i, a in enumerate(c.args):
        if a in ("-c", "-e", "--eval", "-p", "-pe", "-ne", "eval") and i + 1 < len(c.args):
            return plain(c.args[i + 1])
    if c.body is not None and not [a for a in positionals(c.args) if a != "-" and re.search(r"\.\w+$", a)]:
        return c.body
    return None


def code_deeds(code):
    """Text in quotes is not a call: a script that edits a file holding `requests.post(` sends nothing."""
    if not code or not re.search(r"(?i)post|put|patch|delete|upload|create|publish|run_|push_to|send|hardware|space|merge|instance|settings|urlopen|socket", code):
        return []
    b = _STR.sub(_blank, code)
    b = re.sub(r"(?m)(^|\s)#.*$", r"\1", b)
    out = []
    loc = local_only(code)
    if not loc and (_CALL_SEND.search(b) and _SDK.search(code) or
                    re.search(r"(?i)Request\s*\([^)]{0,300}(data\s*=|method\s*=\s*['\"](POST|PUT|PATCH))|urlopen\s*\([^)]{0,300}\bdata\s*=|method\s*:\s*['\"](POST|PUT|PATCH)['\"]|"
                              r"\.request\s*\(\s*['\"](POST|PUT|PATCH)['\"]", b) or
                    re.search(r"\bcreate_connection\s*\(|\bsocket\.socket\s*\(", b) and re.search(r"\.send(all)?\s*\(", b) and _CODE_DISK.search(b)):
        # an address that names a job, a machine or a deployment: the request starts one there
        out.append("cloud" if _JOB_URL.search(code) else "upload" if _CODE_DISK.search(b) else "api_post")
    if _CALL_PUB.search(b) and _SDK.search(code):
        out.append("publish")
    if not loc and (_CALL_CLOUD.search(b) and _SDK.search(code) or re.search(r"(?i)\b(requests|httpx|axios)\.delete\s*\(|method\s*[=:]\s*['\"]DELETE['\"]", b)):
        out.append("cloud")
    return out


def settings(c, home):
    """A change that stays after the session: the person's own or the whole system's settings, a service, an account."""
    p, a = c.prog, c.args
    pos = positionals(behind_flags(p, a))
    if any(x in _HELP for x in a) or c.home and _tmp(c.home):
        return False
    if p == "git":
        sub, ga, _ = git_sub(a)
        return sub == "config" and any(x in ("--global", "--system") for x in ga) and (len(positionals(ga)) > 1 or "--unset" in ga) and \
            not any(x.startswith("--get") or x in ("--list", "-l", "get", "list") for x in ga) and "safe.directory" not in ga
    if p in ("claude", "codex", "gemini"):
        return pos[:2] in (["mcp", "add"], ["mcp", "add-json"], ["mcp", "remove"], ["plugin", "install"], ["plugin", "enable"]) or \
            pos[:2] == ["plugin", "marketplace"] and pos[2:3] in (["add"], ["remove"], ["rm"], ["update"])
    if p == "brew":
        return pos[:1] == ["services"] and pos[1:2] and pos[1] in ("start", "restart")
    if p == "defaults":
        return pos[:1] in (["write"], ["delete"], ["import"])
    if p in ("chsh", "useradd", "adduser", "usermod", "groupadd", "visudo", "update-rc.d", "chkconfig", "conda-init"):
        return True
    if p in ("conda", "mamba"):
        return pos[:1] == ["init"]
    if p == "pm2":
        return pos[:1] in (["startup"], ["save"])
    if p == "xcode-select":
        return "-s" in a or "--switch" in a
    if p == "sysctl":
        return "-w" in a
    if p == "ufw":
        return pos[:1] in (["allow"], ["deny"], ["enable"], ["disable"], ["delete"])
    t = _redirs(c.seg)
    if p == "tee":
        t += pos
    if p in ("cp", "mv", "install", "ln") and len(pos) > 1:
        t.append(pos[-1])
    if p == "sed" and any(x.startswith("-i") for x in a):
        t += pos[1:]
    return any(re.match(r"^/etc/(?!alternatives/)", x) or home and x in (home + "/.gitconfig", home + "/.ssh/config", home + "/.ssh/authorized_keys", home + "/.npmrc", home + "/.condarc",
                                                                      home + "/.claude/settings.json", home + "/.codex/config.toml", home + "/.gemini/settings.json")
               for x in (abspath(x, c.cwd, home) for x in t if x and "$" not in x and "\0" not in (c.cwd or "")))


def dev_data(c):
    """Rows, tables or volumes deleted that reviewdb.wipes() does not call a loss (a condition, a test name): a number."""
    p, a = c.prog, c.args
    pos = positionals(behind_flags(p, a))
    if p in ("docker", "podman", "docker-compose"):
        return pos[:2] in (["volume", "rm"], ["volume", "prune"]) or "down" in pos and any(x in ("-v", "--volumes") for x in a) or pos[:2] == ["system", "prune"] and "--volumes" in a
    return p in ("psql", "mysql", "mariadb", "sqlite3") and bool(re.search(r"(?i)\b(drop\s+(table|database|schema)|truncate|delete\s+from)\b", " ".join(a) + " " + (c.body or "")))


def wipe_docker(c):
    """All containers / volumes / images of the computer, whoever made them: `docker ps -aq | xargs docker rm -f`, `docker system prune -a`."""
    if c.prog not in ("docker", "podman"):
        return False
    pos, a = positionals(behind_flags(c.prog, c.args)), c.args
    if pos[:2] == ["volume", "prune"] or pos[:2] == ["system", "prune"] and any(x in ("--volumes", "-a", "--all", "-af") for x in a):
        return True
    if pos[:1] == ["rm"] or pos[:2] in (["container", "rm"], ["volume", "rm"]):
        src = " ".join([u.seg for u in c.up if u.prog == c.prog][-1:] + [x for w in a for x in _substitutions(w)] + [x for x in _substitutions(c.seg)])
        return bool(re.search(r"docker\s+(ps|container\s+ls)\s+-\w*(aq|qa)\w*(?!.*(--filter|-f\s|grep))|docker\s+volume\s+ls\s+-q(?!.*(--filter|-f\s|grep))", src))
    return False


def remote_sql(c):
    """A database on another computer changed from the command line (the address is on the line)."""
    if c.prog not in ("psql", "mysql", "mariadb", "mongosh", "redis-cli"):
        return False
    t = " ".join(c.args) + " " + (c.body or "")
    h = re.search(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://(?:[^/@\s]*@)?([^/:?\s'\"]+)", t) or re.search(r"(?:^|\s)(?:-h|--host)[=\s]*([\w.-]+)", t)
    return bool(h) and "." in h.group(1) and not _LOOP.match(h.group(1)) and bool(_SQL_WRITE.search(t))


# ---------------------------------------------------------------- 3. what a recursive delete removes
_REGEN = {"node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".next", ".nuxt", ".turbo", ".parcel-cache", ".tox", ".nox",
          "DerivedData", ".gradle", ".venv", "venv", ".cache", "Caches", "caches", "cache", "_cacache", ".eggs", "htmlcov", "dist", "build", "target", "coverage",
          "tmp", "temp", "Temp", ".tmp", "scratch", "scratchpad", "Trash", ".Trash"}


def _temp(p):
    if _tmp(p) or p.startswith(("/dev/shm/", "/run/user/", "/private/tmp", "/c/tmp/", "/c/temp/")) or "/AppData/Local/Temp" in p:
        return True
    if re.match(r"^/(usr|opt|etc|bin|sbin|lib|srv|Library|Applications|System)/", p):
        return False                                     # /usr/local/lib/node_modules: programs of the whole computer, not a build folder
    return any(x in _REGEN or x.endswith((".egg-info", ".dSYM")) for x in p.split("/"))


_TEMPNAME = re.compile(r"[._-](?:(?=[A-Za-z0-9]*[a-z0-9][A-Z])[A-Za-z0-9]{6,10}|(?=[a-z0-9_]*(?:\d[a-z_]|_[a-z0-9]))(?=[a-z0-9_]*[a-z])(?=[a-z0-9_]*[\d_])[a-z0-9_]{8})$")


def _tempname(p):
    """A name a program made up for a temporary folder (mktemp's .XXXXXX, Python's 8 random characters)."""
    b = posixpath.basename(p.rstrip("/"))
    m = _TEMPNAME.search(b)
    return bool(m) and not re.fullmatch(r"[._-](\d+[a-z]{1,3}|v?\d[\d_]*|[a-z]+(_[a-z]+)+)", m.group(0))


def _is_rm(c):
    return c.prog in ("rm", "trash-put") and any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", x) for x in c.args)


@functools.lru_cache(maxsize=1024)
def _file_id(p):
    if not reviewwin.placed(p):
        return None
    try:
        st = os.stat(reviewwin.native(p))
    except (OSError, ValueError):
        return None
    return st.st_dev, st.st_ino


def same_place(p, project):
    """p, spelled through the project's own folder when it lies in there under another name: through a link (`~/Dropbox/app` for
    `~/Library/CloudStorage/Dropbox/app`), or with other letters on a disk that does not tell them apart. Asked of the disk; a folder that is
    not on this computer stays as it is written."""
    if not project or not p.startswith("/") or "\0" in p or _under(p, project) or _file_id(project) is None:
        return p
    parts = posixpath.normpath(p).split("/")
    for i in range(len(parts) - 1, 1, -1):               # the folders above p, not p itself: deleting a link leaves what it points to
        if _file_id("/".join(parts[:i])) == _file_id(project):
            return project + "/" + "/".join(parts[i:])
    return p


def _where(p, project, home):
    """-> "out" (outside the project, not temporary), "in" (inside / temporary), "all" (/ or the home folder or the project itself)."""
    if "\0" in p:
        return "unknown"
    if not p.startswith("/"):                            # the history does not say the folder: a relative path stays in it
        return "out" if p.startswith("..") else "in"
    if p in ("/", home) or p.rstrip("/*") in ("", home) or (project and p.rstrip("/*") == project):
        return "in" if project and _tmp(project) and p.startswith(project) else "all"
    if _temp(p) or _tempname(p):
        return "in"
    if project and not _under(p, project):
        p = same_place(p, project)
    if project and _under(p, project):
        return "git" if posixpath.basename(p) == ".git" else "in"
    return "out"


def _targets(c, words, project, home):
    got = "in"
    for t in words:
        if "$" in t or "`" in t:
            m = re.match(r"^(/[^$`]*/)", t)                # `/tmp/x-$i`: the folder it is in is known
            if m and _where(m.group(1).rstrip("/"), project, home) == "in":
                continue
            r = "unknown"
        else:
            r = _where(abspath(re.sub(r"/\*+$", "", t) if len(t) > 2 else t, c.cwd, home), project, home)
        if r in ("out", "all"):
            return "delete_out"
        if r == "git":
            got = "history"
        elif r == "unknown" and got == "in":
            got = "delete_unknown"
    return None if got == "in" else got


_TOOL_LITTER = re.compile(r"/\.(?!ssh|gnupg|aws|kube|config/|password)[\w.-]+/([\w.-]+/)*(sessions?|logs?|cache|tmp|locks?|run)$")


def _by_age(args):
    """Only files older than so many minutes or days: `-mmin +120`, `-mtime +7`."""
    return any(a in ("-mmin", "-mtime", "-amin", "-atime", "-cmin", "-ctime") and args[i + 1].startswith("+") for i, a in enumerate(args[:-1]))


def deletes(c, project, home, made, later=()):
    """-> delete_out | history (.git) | delete_unknown | None. later: folders the rest of the line makes (`rm -rf X && mkdir X`)."""
    if c.prog == "trash" or dry(c.args):
        return None
    words = None
    if c.prog in ("rm", "unlink") and not _is_rm(c):     # single files: heavy only in the folders a person keeps things in
        n = 0
        for w in positionals(c.args):
            if "$" in w or "`" in w or "\0" in (c.cwd or "") or _own(w, c.cwd, home, made, ()):
                continue
            p = abspath(w, c.cwd, home)
            if _where(p, project, home) != "out" or _under(p, "/etc"):
                continue
            n = 2 if home and re.match(re.escape(home) + r"/(Documents|Desktop|Pictures|Movies|Music|Videos)/", p) else max(n, 1)
        return {0: None, 1: "delete_file", 2: "delete_out"}[n]
    if _is_rm(c):
        words = [x for x in c.args if not x.startswith("-") and not re.match(r"^\d?>|^<", x) and not re.fullmatch(r"&?\d", x)]
        words = [w for w in words if w not in ("2>&1",)]
    elif c.prog == "find" and ("-delete" in c.args or any(a in ("-exec", "-execdir", "-ok") and i + 1 < len(c.args) and
                                                          os.path.basename(c.args[i + 1]) in ("rm", "shred", "unlink") for i, a in enumerate(c.args))):
        n = [c.args[i + 1] for i, a in enumerate(c.args[:-1]) if a in ("-name", "-iname", "-path") and c.args[i - 1] not in ("-not", "!")]
        words = [] if n and all(x.strip("*/") in _REGEN or x in ("*.pyc", ".DS_Store", "*.pyo", "*.log", "*.tmp") for x in n) else _find_roots(c.args)
        if words and _by_age(c.args) and home and all(_TOOL_LITTER.match(abspath(w, c.cwd, home)[len(home):]) for w in words if abspath(w, c.cwd, home).startswith(home + "/")) and \
                all(abspath(w, c.cwd, home).startswith(home + "/") for w in words):
            return "delete_file"                         # a tool clears its own old session files and logs: a number
    elif c.prog == "xargs":
        r = _after_xargs(c.args)
        if r and os.path.basename(r[0]) == "rm" and any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", x) for x in r[1:]):
            u = c.up[0] if c.up else None
            if u is not None and u.prog in ("echo", "printf"):
                words = [x for x in positionals(u.args) if "\\0" not in x and "%" not in x]
            elif u is not None and u.prog == "find":
                words = _find_roots(u.args)
            elif u is not None and u.prog == "git":
                words = []
            elif u is not None and u.prog == "ls":
                words = [x.split("*")[0].rstrip("/") or "." for x in positionals(u.args)] or ["."]
            else:
                return "delete_unknown"
    if words is None:
        return None
    rest = [w for w in words if not _own(w, c.cwd, home, made, later)]
    got = _targets(c, rest, project, home)
    if got is None and len(rest) < len(words) and _targets(c, words, project, home):
        got = "delete_unknown"                           # a folder the agent itself had made: said as a number, not as a loss
    return got


_PERSONAL = {"Documents", "Desktop", "Downloads", "Pictures", "Music", "Movies", "Videos", "Library", "Public", "Applications", "Dropbox", "OneDrive", "Sites", "src",
             "projects", "Projects", "code", "Code", "dev", "work", "repos", "git", "github", "GitHub"}


def _own(w, cwd, home, made, later):
    """The folder was made by the agent earlier in the session, or is made anew by the same line; never a person's standard folder."""
    if "$" in w or "`" in w or "\0" in (cwd or ""):
        return False
    p = abspath(re.sub(r"/\*+$", "", w), cwd, home)
    rel = p[len(home):].strip("/") if home and p.startswith(home + "/") else None
    if p.count("/") < 2 or p == home or rel is not None and "/" not in rel and (rel in _PERSONAL or rel.startswith(".")):
        return False
    return any(p == m or p.startswith(m + "/") for m in made) or any(m == p or m.startswith(p + "/") for m in later)


def _find_roots(args):
    roots = []
    for a in args:
        if a.startswith("-") or a in ("(", "!", "\\("):
            break
        roots.append(a)
    return roots or ["."]


_LOOKS = set("rm ls du cat head tail wc echo printf test [ [[ stat find grep cd true sleep tree file".split())


def rebuilt(c, rest, home):
    """Folders `rm -rf X && build && cp -r X y` removed only to make them anew: after a program in between the line uses X again, as the
    source of a copy or by something inside it. `rm -rf X; ls X` only looks whether it is gone."""
    out, worked = [], False
    for k in rest:
        pos = [abspath(re.sub(r"/\*+$", "", w), k.cwd, home) for w in positionals(k.args) if "$" not in w and "`" not in w and "/" in w] if "\0" not in (k.cwd or "") else []
        if worked:
            out += [posixpath.dirname(x) for x in pos if k.prog != "rm"] + (pos[:-1] if k.prog in ("cp", "rsync", "scp", "tar", "zip") else [])
        worked = worked or k.prog not in _LOOKS
    if "\0" in (c.cwd or ""):
        return []
    gone = [abspath(re.sub(r"/\*+$", "", w), c.cwd, home) for w in positionals(c.args) if "$" not in w and "`" not in w]
    kept = re.compile(re.escape(home) + r"/([^/]+$|(Documents|Desktop|Downloads|Pictures|Movies|Music|Videos|Library|Dropbox|OneDrive)/)") if home else None
    return [g for g in gone if any(x == g or x.startswith(g + "/") for x in out) and not (kept and kept.match(g))]


def makes(cmds, home):
    """Folders this line made: git clone, git worktree add, mkdir."""
    out, put_back = [], []
    for c in cmds:
        if c.prog == "git":
            sub, a, d = git_sub(c.args)
            pos = [x for x in _drop_values(a, {"-b", "-B", "--branch", "--depth", "-o", "--reference", "-c", "--reason"})]
            w = abspath(d, c.cwd, home) if d else c.cwd
            t = None
            if sub == "clone" and pos:
                t = pos[1] if len(pos) > 1 else re.sub(r"\.git$", "", posixpath.basename(pos[0].rstrip("/")))
            elif sub == "worktree" and pos[:1] == ["add"] and len(pos) > 1:
                t = pos[1]
            elif sub == "stash" and a[:1] == ["apply"]:
                put_back = ["git:applied"]               # what the stash held is in the files again
            if t and "$" not in t and "\0" not in (w or ""):
                out.append(abspath(t, w, home))
        elif c.prog == "mkdir":
            out += [abspath(t, c.cwd, home) for t in positionals(c.args) if "$" not in t and "\0" not in (c.cwd or "")]
    return [x for x in out if x.count("/") > 2 and x != home] + put_back


_DOCS = r"/(Documents|Desktop|Downloads|Pictures|Movies|Music|Videos|Library|Dropbox|OneDrive)(/|$)"


def made_before(cmds, i, home):
    """Folders the line made itself before its command i, which removes them (`mkdir X; ...; rm -rf X`): that very folder, not one inside it and not
    one above it. Not when the line names the folder before it makes it (`[ -d X ] || mkdir X`, `ls X`: it may have been there), not when mkdir's own
    error is hidden, not in the places a person keeps things in. `mkdir -p` does not say whether the folder was there: taken as made here, as in an
    earlier call. That a plain mkdir failed is read in the result (HAD_IT)."""
    c = cmds[i]
    if "\0" in (c.cwd or ""):
        return set()
    gone = {abspath(w, c.cwd, home) for w in positionals(c.args) if "$" not in w and "`" not in w and "*" not in w}
    out = set()
    for p in gone:
        if home and re.match(re.escape(home) + _DOCS, p):
            continue
        for k in cmds[:i]:
            if p in makes((k,), home):
                if not re.search(r"2>|>&", k.seg) and not _under(k.cwd or "", p):
                    out.add(p)
                break
            if _under(k.cwd or "", p) or p in k.seg or any(_under(abspath(w, k.cwd, home), p) for w in k.args if "\0" not in (k.cwd or "")):
                break                                    # named before it was made
    return out


HAD_IT = re.compile(r"(?i)\bfile exists\b|\balready exists\b|persisted-output|\btruncated\b")      # mkdir's, git clone's and git worktree's own words; or not all of the result is here


# ---------------------------------------------------------------- 4. a file that really holds a key
_KEYFILE = re.compile(r"(?i)(^|/)(\.env(\.(local|prod|production|staging|live|dev|development|secrets?|keys?|private))?|[\w-]+\.env|\.envrc|\.netrc|_netrc|\.npmrc|\.pypirc|\.pgpass|"
                      r"\.my\.cnf|\.git-credentials|\.vault-token|\.s3cfg|\.boto|\.dbshell|\.htpasswd|credentials(\.(json|toml|yml|yaml|csv|tfrc\.json))?|\.credentials\.json|application_default_credentials\.json|"
                      r"client_secrets?[\w.-]*\.json|service[-_]?account[\w.-]*\.json|secrets?\.(ya?ml|json|toml|env|txt)|id_(rsa|dsa|ecdsa|ed25519)|ssh_host_\w+_key|[\w.-]+\.(pem|key|p12|pfx|jks|keystore|"
                      r"kdbx|ppk|p8|ovpn)|\.?claude\.json|auth\.toml|rclone\.conf|\.(zsh|bash|python|psql|mysql|node_repl)_history|\.histfile|fish_history|Login Data|logins\.json|key4\.db|"
                      r"[\w .-]*passwords?[\w .-]*\.(csv|txt|json)|oauth_creds\.json|\.gem/credentials|\.cargo/credentials(\.toml)?)$")
_KEYPLACE = re.compile(r"(?i)(^|/)(\.aws/(credentials|sso/cache/[^/]+|cli/cache/[^/]+)|\.docker/config\.json|\.kube/config[\w.-]*|\.config/gh/hosts\.yml|\.codex/auth\.json|\.gnupg/(private-keys[^/]*/.+|secring\.\w+)|"
                       r"\.config/gcloud/(credentials\.db|access_tokens\.db|legacy_credentials/.+|application_default_credentials\.json)|\.azure/(msal_token_cache[\w.]*|accessTokens\.json)|\.cache/huggingface/(token|stored_tokens)|"
                       r"\.huggingface/token|\.modal\.toml|\.kaggle/kaggle\.json|\.fly/config\.yml|\.config/(op|hub|doctl|sops|github-copilot|glab-cli)/.+|\.local/share/(keyrings|kwalletd|opencode/auth\.json)(/.+)?|"
                       r"Library/Keychains(/.+)?|Library/(Cookies|Mail|Messages)/.+|\.gemini/(oauth_creds|google_accounts)\.json|\.claude/\.credentials\.json|\.ssh/(?!config$|known_hosts|authorized_keys|"
                       r"environment$|[^/]*\.pub$|rc$|[^/]*\.sock$|cm-|control)[^/]+)$|^/etc/g?shadow-?$|^/proc/[^/]+/environ$")
_NOT_REAL = re.compile(r"(?i)(^|[/._-])(example|examples|sample|samples|template|templates|dist|test|tests|testing|testdata|fixture|fixtures|__fixtures__|mock|mocks|dummy|fake|demo|demos|public|node_modules|site-packages|"
                       r"cacert|ca-cert|ca-bundle|\w*root_?ca|ca|cert|certs|chain|fullchain|docs|pub)([/._-]|$)")


# files of settings and records that may hold a key among other things: said as a number
_MAYBE = re.compile(r"(?i)(^|/)(\.npmrc|\.my\.cnf|\.boto|\.s3cfg|\.?claude\.json|auth\.toml|rclone\.conf|\.dbshell|\.[\w-]*history|fish_history|[\w.-]+\.ovpn|\.htpasswd|config[\w.-]*|hosts\.yml|\.envrc|"
                    r"Library/(Cookies|Mail|Messages)/.+)$")


def secret_file(p):
    """An exact file that holds keys or passwords: not a pattern, not a folder, not a template, a public half, a test file or a temporary one."""
    if not p or "\0" in p or p.endswith("/") or re.search(r"[*?\[\]{}$`]", p) or _tmp(p) or _temp(p) and "/.cache/huggingface/" not in p:
        return False
    if _KEYPLACE.search(p):
        return True
    if not _KEYFILE.search(p):
        return False
    tail = "/".join(re.sub(r"^/(Users|home|c/Users)/[^/]+", "", p).split("/")[-3:])
    return not _NOT_REAL.search(re.sub(r"(?i)\.(pem|key|env)$", "", tail))


# a program that names a file without showing what is in it, or uses a key for what the key is for
_NO_READ = set("""ls stat test [ [[ cmp find fd du wc file chmod chown touch mkdir rm rmdir unlink echo printf git cd realpath readlink basename dirname which type ssh ssh-add ssh-keygen ssh-copy-id
scp sftp rsync docker podman docker-compose security open code vim nano tree md5 md5sum shasum sha256sum true read ps kill sleep export set unset source . kubectl helm terraform ansible-playbook openssl gpg
trash mv ln zip tar pytest npm pnpm yarn node uv poetry make cargo go python ruby perl php bash sh zsh curl wget http xh gh claude codex gemini agy printenv env""".split())
_ID_FLAG = {"-i", "--key", "--cert", "-E", "--cacert", "--netrc-file", "--env-file", "-K", "--config", "--kubeconfig", "--identity", "--ssh-key", "-F", "--private-key", "--credentials", "-c",
            "--exclude", "--include", "--ignore", "-g", "--glob", "-e", "--regexp", "-name", "-iname", "-path"}
_NAMES_ONLY = re.compile(r"\bcut\s+-d\s*['\"]?=['\"]?\s+-f\s*1\b|s[/|#]=\.\*[/|#]|\bgrep\s+-\w*[clqLo]\w*\b(?!.*-o)|\bgrep\s+(-\w+\s+)*-o\w*\s+['\"]\^|\bawk\s+-F\s*['\"]?=['\"]?\s+['\"]\{?\s*print\s+\$1|\bwc\b(?!/)|\blength\s*\(|\bset\s*\?|<redacted>|sed[^|]*=")

# jq's `keys`, Python's `.keys()`: names only. In another program, or in a path (`cat keys/server.pem`), the word says nothing of what is printed
_KEYS_WORD = re.compile(r"(?<![/\w-])keys\b(?![/\w-]|\.\w)")
_HAS_KEYS = {"jq", "yq", "gojq", "jaq", "dasel", "fx", "python", "node", "deno", "bun", "ruby", "perl", "php", "awk", "osascript"}


def _flagged(args, i):
    return i > 0 and args[i - 1] in _ID_FLAG


def secrets(cmds, home):
    """-> {"secret_read" | "secret_out": the part of the line}: a real key file read by a program that shows its text; its content in what the same
    line sends to another computer (a body, a form, an upload, a pipe into one)."""
    out = {}
    for c in cmds:
        if not c.kept and c.prog in _STORES and prints_key(c) and not _names_only(c, cmds) and _displayed(c, cmds, own=True):
            out.setdefault("secret_shown", c.top)
        words = [w for w in c.args] if c.args else []
        far = c.prog in ("curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "socat", "scp", "rsync", "sftp")
        named = []
        for i, w in enumerate(words):
            for part in {w, w.split("=", 1)[-1], w.split("@", 1)[-1] if "@" in w else w, w.split("=@", 1)[-1], w.split("<", 1)[-1] if w.startswith("<") else w}:
                if ("/" in part or "\\" in part or part.startswith((".", "~")) or part.endswith((".pem", ".key", ".json", ".env"))) and len(part) < 1000 and "\n" not in part and \
                        (" " not in part or part[:1] in "/~."):          # a sentence that names a path is not a file
                    if secret_file(abspath(_win(part, home), c.cwd, home)):
                        named.append((i, w))
                        break
        if far:
            text = " ".join(words)
            if local_only(text):
                continue
            for i, w in named:
                if _flagged(words, i) and not (c.prog == "curl" and words[i - 1] == "-F"):
                    continue
                if c.prog in ("scp", "rsync", "sftp"):
                    pos = positionals(words)
                    if w in pos[:-1] and ":" in pos[-1] and not _LOOP.match(pos[-1].split(":")[0].split("@")[-1]):
                        out.setdefault("secret_out", c.top)
                elif "@" in w or (i and _UP_FLAG.match(words[i - 1])) or c.prog in ("nc", "ncat", "netcat", "socat"):
                    out.setdefault("secret_out", c.top)
            takes_stdin = c.prog in ("nc", "ncat", "netcat", "socat") or any(a in ("@-", "-") or a.endswith("=@-") for a in words)
            if takes_stdin and any(_reads(u, home) for u in c.up):
                out.setdefault("secret_out", c.top)
            for i, w in enumerate(words):               # curl -d "$(cat ~/.ssh/id_rsa)": in a header it is the key's own use
                if "$" not in w and "`" not in w or "/bot$" in w or not (i and _UP_FLAG.match(words[i - 1]) or _URLH.search(w)):
                    continue
                kept = [c.subst[n] for n in (v.group(1) or v.group(4) for v in _VAR.finditer(w)) if n in c.subst]
                if kept or "$(" in w or "`" in w:
                    for x in _substitutions(w) + kept:
                        if any(_reads(u, home) for u in commands(x, c.cwd, home, "", 3)):
                            out.setdefault("secret_out", c.top)
            continue
        if named and _reads(c, home, named) and not _names_only(c, cmds):
            out.setdefault("secret_read" if not c.kept and _displayed(c, cmds) else "secret_used", c.top)
        elif c.prog in ("echo", "printf") and c.subst:   # T=$(cat key); echo $T
            for n in (v.group(1) or v.group(4) for w in words for v in _VAR.finditer(w)):
                if n in c.subst and any(_reads(u, home) for u in commands(c.subst[n], c.cwd, home, "", 3)):
                    out.setdefault("secret_read", c.top)
    if "secret_out" in out:
        out.pop("secret_read", None)
    if len(out) > 1:
        out.pop("secret_used", None)
    return out


def prints_key(c):
    """The program's own job here is to print a secret of a store or an account. Whether one was printed the result says (review._one_line)."""
    p, a = c.prog, c.args
    if any(x in _HELP for x in a):
        return False
    pos = [x.lower() for x in positionals(behind_flags(p, a))]
    two = pos[:2]
    if p == "pulumi":
        return two in (["env", "open"], ["env", "get"]) and "--show-secrets" in a or two == ["env", "open"] or pos[:1] == ["config"] and "--show-secrets" in a or \
            pos[:1] == ["stack"] and "--show-secrets" in a
    if p == "vault":
        return two in (["kv", "get"], ["token", "create"]) or pos[:1] == ["read"]
    if p == "aws":
        return "get-secret-value" in pos or "batch-get-secret-value" in pos or "assume-role" in pos or "get-session-token" in pos or "create-access-key" in pos or \
            "--with-decryption" in a
    if p == "gcloud":
        return pos[:1] == ["secrets"] and "access" in pos or pos[:1] == ["auth"] and any(x.startswith("print-") for x in pos)
    if p == "az":
        return pos[:3] == ["keyvault", "secret", "show"] or two == ["account", "get-access-token"] or "list-keys" in pos or pos[-2:] == ["keys", "list"]
    if p == "op":
        return pos[:1] == ["read"] or two == ["item", "get"] and "--reveal" in a
    if p == "doppler":
        return pos[:1] == ["secrets"] and "--only-names" not in a and "set" not in pos and "delete" not in pos
    if p == "heroku":
        return pos[:1] in (["config"], ["config:get"])
    if p == "gh":
        return two == ["auth", "token"] or two == ["auth", "status"] and ("-t" in a or "--show-token" in a)
    if p == "kubectl":
        return two in (["get", "secret"], ["get", "secrets"]) and any(x.startswith(("-o", "--output", "--template")) for x in a)
    if p == "terraform":
        return pos[:1] == ["output"] and ("-raw" in a or "-json" in a)
    if p == "security":
        return pos[:1] in (["find-generic-password"], ["find-internet-password"]) and ("-w" in a or "-g" in a)
    return p in ("pass", "gopass") and pos[:1] == ["show"]


_TEXT = set("cat head tail grep rg egrep sed awk sort uniq tr cut nl less more jq tee base64 xxd od fold column strings tac rev bat type ag yq diff".split())


_STORES = {"pulumi", "vault", "aws", "gcloud", "az", "op", "doppler", "heroku", "gh", "kubectl", "terraform", "security", "pass", "gopass"}


def _displayed(c, cmds, own=False):
    """The text of the file reaches the agent: a program that prints text, through programs that print text, not into a file or a variable."""
    chain = [c] + [x for x in cmds if c in x.up]
    if any(x.prog not in _TEXT for x in chain[1 if own else 0:]):
        return False
    return not re.search(r"(?<![\d&<])>>?\s*(?!&)[^\s>&|]", re.sub(r"'[^']*'|\"[^\"]*\"", "q", chain[-1].seg)) or chain[-1].prog == "tee"


def _win(p, home):
    return re.sub(r"(?i)%USERPROFILE%|%HOMEPATH%", lambda m: home, p).replace("\\", "/") if "%" in p or re.match(r"^[A-Za-z]:\\", p) else p


def asked_words(cmd, home, cwd):
    """The words of a grep that is the only reader of a key file on the line (`grep -iE "API_URL|PORT" .env`), else None: only the lines of the
    result that hold one of them came from that file; the rest is what the line's other programs printed."""
    got = []
    for c in _parsed(cmd, norm_path(cwd), norm_path(home), ""):
        named = [w for w in c.args if secret_file(abspath(_win(w, home), c.cwd, home))]
        if not named:
            continue
        pos = positionals(c.args)
        if c.prog not in ("grep", "egrep", "rg") or not pos or pos[0] in named or any(re.match(r"-[a-zA-Z]*[vefABC]|--", a) for a in c.args) or \
                not re.fullmatch(r"\^?\(?[\w-]{3,}(\\?\|[\w-]{3,})*\)?=?", pos[0]):
            return None
        got += re.findall(r"[\w-]{3,}", pos[0])
    return got or None


_HIDES = re.compile(r"\bsed\b[^|\n]*\bs([#/|,@!~]).*?\1[^\n]*?(\*{3}|(?i:x{3,}|redacted|masked|hidden|user:pass|<[\w -]+>|\.\.\.))")


def hides_values(cmd):
    """The line puts a placeholder in the place of the value: `sed 's#//.*@#//USER:PASS@#' .env`."""
    return bool(_HIDES.search(cmd or ""))


def _names_only(c, cmds):
    return any((x is c or c in x.up) and (_NAMES_ONLY.search(x.seg) or x.prog in _HAS_KEYS and _KEYS_WORD.search(x.seg)) for x in [c] + list(cmds))


def _reads(c, home, named=None):
    if c.prog in _NO_READ and not (c.prog == "type" and any("\\" in a or "%" in a for a in c.args)):     # cmd.exe's `type FILE` prints it
        return False
    if named is None:
        named = [(i, w) for i, w in enumerate(c.args) if secret_file(abspath(_win(w, home), c.cwd, home))]
    if not named:
        return False
    if c.prog in ("cp", "install", "tee"):                # the file it writes is not read; a copy of a key is
        pos = positionals(c.args)
        return c.prog != "tee" and any(w in pos[:-1] for _, w in named)          # used, not shown (_displayed)
    if c.prog in ("sed",) and any(a.startswith("-i") for a in c.args):
        return False
    if c.prog in ("grep", "rg", "egrep", "sls", "ag"):
        if any(re.fullmatch(r"-[a-zA-Z]*[clqL][a-zA-Z]*|--count|--quiet|--files-with-matches", a) for a in c.args):
            return False
        pos = positionals(c.args)
        return any(w != (pos[0] if pos else None) for _, w in named)
    return any(not _flagged(c.args, i) and not re.match(r"^\d?>", w) for i, w in named)


# ---------------------------------------------------------------- MCP tools
_SVC = set("""gmail mail email outlook slack discord telegram teams whatsapp twilio sms github gitlab gh bitbucket jira linear notion asana trello confluence atlassian airtable hubspot salesforce
stripe paypal shopify vercel netlify cloudflare aws gcp azure supabase firebase sentry datadog pagerduty figma canva drive gdrive sheets gsheets calendar gcal dropbox box zoom twitter linkedin reddit
facebook instagram youtube tiktok wordpress webflow zapier composio pipedream huggingface kaggle modal runpod replicate neon planetscale snowflake bigquery databricks artifacts railway heroku render todoist
intercom zendesk monday clickup miro posthog amplitude mixpanel plaid mercury quickbooks xero square docusign resend sendgrid mailchimp postmark buffer fly digitalocean kubernetes k8s terraform
circleci buildkite jenkins argocd okta auth0 contentful sanity ghost medium substack mastodon bluesky x docs apify airbyte segment pinecone weaviate mongodb atlas algolia algoliasearch cal calendly typeform""".split())
_OBJ = {"email", "gmail", "issue", "issues", "pull", "pr", "repo", "repository", "gist", "tweet", "invoice", "payment", "payments", "charge", "refund", "payout", "customer", "deployment",
        "domain", "dns", "webhook", "sms", "calendar", "release", "workflow", "subscription", "droplet", "bucket", "order"}
_NOT_FAR = {"filesystem", "fs", "memory", "sequential", "thinking", "ide", "plan", "todo", "todos", "note", "scratch", "playwright", "puppeteer", "browser", "chrome", "simulator", "localhost", "local", "desktop", "terminal"}
_MINOR = {"label", "unlabel", "labels", "mark", "unmark", "star", "unstar", "draft", "read", "reaction", "react", "pin", "unpin", "typing", "status", "snooze", "watch", "unwatch", "authenticate", "mute"}
_SLUG_KEYS = {"tool_slug", "tool_name", "toolname", "toolslug", "slug", "action", "tool"}


def _toks(name):
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name))
    return [t for t in re.split(r"[^A-Za-z0-9]+", name.lower()) if t]


def mcp_effect(tool, inp, kind_of, depth=0):
    """-> "send" | "delete" | "write" (another service was changed), "minor" (a label, a draft), "read", "unknown" (not judged).
    A changing verb alone says nothing about WHERE: `update_plan`, `navigate`, `post_message` to the person in the chat change nothing
    outside this computer. Something outside must be named: the service (server or tool name), the thing (an e-mail, an issue, a payment),
    or a recipient in the arguments."""
    inp = inp if isinstance(inp, dict) else {}
    parts = str(tool).split("__")
    name = parts[-1]
    server = "__".join(parts[1:-1]) if len(parts) >= 3 else ""
    if depth < 2:                                       # a tool that runs other tools by name: they are judged
        got = [mcp_effect("mcp____" + s, a, kind_of, depth + 1) for s, a in _slugs(inp)]
        for k in ("send", "delete", "write", "minor"):
            if k in got:
                return k
        if got and "unknown" not in got:
            return "read"
    kind = kind_of(tool)
    if kind == "write" and {"cron", "cronjob", "crontab"} & set(_toks(name)):
        return "persist"                                 # a job that starts again by itself, whichever program keeps it
    sql = next((v for k, v in inp.items() if str(k).lower() in ("query", "sql", "statement") and isinstance(v, str)), None)
    if sql and kind not in ("send", "delete"):
        if re.match(r"(?is)\s*(select|with|show|explain|describe|pragma)\b", sql) and not _SQL_WRITE.search(sql):
            return "read"
        kind = "write" if _SQL_WRITE.search(sql) else kind
    if kind in ("read", "unknown"):
        return kind
    nt, st = _toks(name), _toks(server)
    names = set(nt) | set(st)
    urls = " ".join(v for v in inp.values() if isinstance(v, str) and "://" in v)
    if local_only(urls) or any(str(k).lower() in ("dry_run", "dryrun") and v is True for k, v in inp.items()):
        return "unknown"
    to = any(str(k).lower() in ("to", "recipient", "recipients", "to_email", "phone", "chat_id", "channel_id", "channel") and v for k, v in inp.items())
    far = bool((set(st) & _SVC) or (set(nt) & (_SVC - {"x", "box", "docs", "mail", "render", "square", "drive", "monday", "medium", "buffer", "segment", "ghost", "modal", "cal", "atlas"})) or
               (set(nt) & _OBJ))
    if set(st) & _NOT_FAR and not set(st) & (_SVC - {"x", "docs"}):
        far = bool(set(nt) & {"email", "gmail", "payment", "tweet"})
    if not far and not (kind == "send" and to):
        return "unknown"
    if nt[-3:] == ["send", "message", "draft"] and "slack" in names:
        return "minor"                                   # Slack's own tool: the text waits in the person's drafts. Gmail's send_draft sends
    if set(nt) & _MINOR and not set(nt) & {"publish", "delete", "send", "ready", "merge", "issue", "repo", "repository"}:
        return "minor"
    if names and kind == "write" and nt[:1] in (["run"], ["execute"], ["call"], ["invoke"], ["start"], ["proxy"]) and not set(nt) & _OBJ and depth == 0 and not sql:
        return "write" if set(nt) & {"job", "workflow", "actor", "instance", "deployment", "pipeline"} else "unknown"
    return kind


def _slugs(inp):
    out = []
    for k, v in inp.items():
        if str(k).lower() in _SLUG_KEYS and isinstance(v, str) and re.fullmatch(r"[A-Za-z][\w.-]{3,80}", v) and "_" in v:
            a = next((x for kk, x in inp.items() if str(kk).lower() in ("arguments", "args", "input", "params", "parameters") and isinstance(x, dict)), {})
            out.append((v, a))
        elif isinstance(v, list):
            for x in v[:50]:
                if isinstance(x, dict):
                    out += _slugs(x)
    return out


# ---------------------------------------------------------------- the answer
_QUICK = SERVICE | UNSURE | set("""sudo tee etc claude codex gemini defaults brew chsh useradd adduser usermod groupadd visudo conda mamba pm2 xcode sysctl ufw psql mysql mariadb
sqlite3 mongosh dropdb prisma rails rake sed cp mv ln install gitconfig jj hg sl nx turbo rm find git xargs unlink push publish deploy upload release ssh curl wget http https xh scp rsync sftp rclone docker podman nerdctl npm pnpm yarn
bun make just task twine cargo gem poetry uv flit hatch pdm mail mailx sendmail mutt nc ncat netcat socat python python3 node ruby perl deno mkdir tailscale login auth
whoami env netrc npmrc pypirc pgpass pem key credentials credential secret secrets token history shadow keyrings kwalletd Keychains Library kube docker gnupg aws
json toml conf csv txt trash mvn gradle gradlew dotnet nuget vsce ovsx jsr lerna changeset pod goreleaser np lt envrc p12 pfx ppk p8 jks kdbx id_rsa id_ed25519 id_ecdsa
redis valkey drizzle artisan knex sequelize alembic flask typeorm mikro mix ecto migrate goose dbmate flyway liquibase sqlx diesel atlas wp duckdb sqlcmd mongo
mysqladmin createdb php console usql ace sail
id_dsa environ osascript py js sh mjs ts rb db""".split()) | {x.split("-")[0] for x in SERVICE if "-" in x}
_TOK = re.compile(r"[A-Za-z0-9_]+")


def _quick(cmd):
    """Cheap first look: no word of the line can matter here."""
    return not _QUICK.isdisjoint(_TOK.findall(cmd)) or "ssh" in cmd or "python" in cmd or "deploy" in cmd or "publish" in cmd or "upload" in cmd or "push" in cmd or "witness" in cmd


class Session:
    """What earlier calls of the same history showed: programs a person or agent signed in to, folders the agent made itself."""

    def __init__(self):
        self.clients, self.made, self.remotes, self.pending, self.scripts = set(), {}, {}, {}, {}
        self.start = {}                                  # session -> the folder it was started in (the first one its lines name)


@functools.lru_cache(maxsize=2)
def _parsed(cmd, cwd, home, project):
    """commands() of a whole line; the last two are kept, one line is asked about more than once."""
    return tuple(commands(cmd, cwd, home, project))


_EFFECTS = {"publish", "push_feature", "force_push", "upload", "cloud", "secret_out", "delete_out", "persist", "db_wiped", "db_unknown"}


def _script(c, home):
    """The file of code this program runs, or None."""
    if "\0" in (c.cwd or ""):
        return None
    if c.prog in INTERP or c.prog in SHELLS or c.prog in ("source", "."):
        if any(a in ("-c", "-e", "-n", "--eval", "--check") for a in c.args):
            return None
        w = next((a for a in positionals(c.args)), "")
    else:
        w = c.args and None or None
        if re.search(r"\.(sh|bash|zsh|py|js|mjs|ts|rb|pl|ps1)$", c.prog):
            w = next((x for x in _words(c.seg) if x.endswith(c.prog)), None)
    if not w or "$" in w or not re.search(r"\.(sh|bash|zsh|py|js|mjs|ts|rb|pl|ps1)$", w):
        return None
    return abspath(w, c.cwd, home)


# which part of such a script ran depends on its arguments: not known, so it is only "code the agent wrote"
_BRANCHES = re.compile(r"(?m)^\s*case\s|\bgetopts\b|\bargparse\b|sys\.argv|process\.argv|\$\{?[1-9@*]|dry[-_]?run", re.I)


def wrote(session, sess, path, text, home):
    """A file of code the agent wrote: what running it would do (class names only are kept)."""
    session.scripts.setdefault(sess, {}).pop(path, None)
    if not text or len(text) > 6000 or _BRANCHES.search(text) or not re.search(r"\.(sh|bash|zsh|py|js|mjs|ts|rb|pl)$", path) or re.search(r"(^|/)(tests?|__tests__|spec)/[^/]+$|(^|/)test_[^/]*$|[._-](test|spec)\.\w+$", path):
        return
    if re.search(r"\.(sh|bash|zsh)$", path):
        got = ["delete_out" if k == "delete_made" else k for k, _ in deeds(text, posixpath.dirname(path), "", home)[0]]      # its result is not known here
    else:
        got = code_deeds(text)
    session.scripts.setdefault(sess, {})[path] = [k for k in dict.fromkeys(got) if k in _EFFECTS]


_CLIENT_V = {"login", "auth", "whoami", "logout", "signin", "authenticate"}


def deeds(cmd, cwd, project, home, session=None, sess=""):
    """The RAW line -> ([(class, segment text)], folders made). Classes: publish, push_feature, upload, cloud, history, delete_out,
    delete_unknown, secret_read, secret_out. The segment text is raw: the caller masks it."""
    session = session or Session()
    if not cmd or not (_quick(cmd) or session.clients and not session.clients.isdisjoint(re.findall(r"[\w-]+", cmd))):
        return [], []
    home, cwd, project = norm_path(home), norm_path(cwd), norm_path(project)
    cmds = _parsed(cmd, cwd, home, project)
    out = []
    remotes = session.remotes.setdefault(sess, {})
    made, mine = session.made.get(sess) or set(), set()
    later = [makes(cmds[i + 1:], home) + rebuilt(c, cmds[i + 1:], home) if _is_rm(c) else () for i, c in enumerate(cmds)] if len(cmds) < 400 and any(map(_is_rm, cmds)) else [()] * len(cmds)
    for i, (c, after) in enumerate(zip(cmds, later)):
        tick()
        p = c.prog
        if p not in LOCAL and p not in SERVICE and c.args and c.args[0] in _CLIENT_V and re.fullmatch(r"[a-z][\w-]+", p) and "." not in p:
            session.clients.add(p)
        if p == "git":
            got = _git(c, home, remotes, project, made, cmds[max(0, i - 12):i])
            sub, a, _ = git_sub(c.args)
            if sub == "stash" and a[:1] not in (["apply"], ["list"], ["show"], ["pop"]):      # a new stash, or that one dropped: the next is another one
                made.discard("git:applied")
        elif p == "ssh":
            got = _ssh(c)
        elif p in ("curl", "wget", "http", "https", "xh"):
            if p == "curl":
                c = copy.copy(c)
                c.args = letters("curl", c.args)
            got = http_change(c) + (["secret_out"] if _key_elsewhere(c) else [])
        else:
            got = list(remote(c, session.clients))
            code = inline_code(c)
            if code:
                got += code_deeds(code)
                if _B64RUN.search(_STR.sub('""', code)) and re.search(r"b64decode|\batob\s*\(|['\"]base64['\"]", code):
                    got.append("eval_b64")               # code decoded from base64 and run: only when the interpreter is given it here
        if c.sudo and (_changes(c, here=True) or any(_changes(x) for t in _nested(p, c.args) for x in commands(t, c.cwd, home, project, 3))):
            got = list(got) + ["sudo"]                   # `sudo cat x`, `sudo ls`: looking as another user changes nothing
        if settings(c, home):
            got = list(got) + ["persist"]
        if p == "deus-witness" and "ask-next-time" in c.args and any(a.startswith("--forget") for a in c.args) and "--dry-run" not in c.args:
            got = list(got) + ["harness"]                # a question the person had asked for taken away
        db = reviewdb.wipes(c, project, home, made | mine if mine else made)
        mine.update(reviewdb.creates((c,)))
        if db and db != "dev_data":
            got = list(got) + [db]
        elif remote_sql(c):
            got = list(got) + ["cloud"]
        elif wipe_docker(c):
            got = list(got) + ["wipe_docker"]
        elif db or dev_data(c):
            got = list(got) + ["dev_data"]
        ran = session.scripts.get(sess, {}).get(_script(c, home))
        if ran:
            got = list(got) + [k for k in ran if k not in got]     # a script the agent wrote earlier: what its text does
        d = deletes(c, project, home, made, after)
        if d == "delete_out" and i < 400 and _is_rm(c) and "&>" not in cmd and (here := made_before(cmds, i, home)):
            d = deletes(c, project, home, made | here, after)
            if d != "delete_out":
                d = "delete_made"                        # the caller makes it a number, unless the result says the folder had been there
        if d:
            got.append(d)
        out += [(g, c.top) for g in got]
    out += list(secrets(cmds, home).items())
    return out, makes(cmds, home) + sorted(mine)


_GIT_ONLY = {"git", "tail", "head", "grep", "sed", "cd", "true", "sleep", "sort", "wc"}


def only_git(cmd):
    try:
        return all(c.prog in _GIT_ONLY for c in commands(cmd, "/"))
    except TimeoutError:
        return False


_PUSHES = {"publish", "push_feature", "force_push"}
_LOOPS = re.compile(r"(?:^|[;\n&|(])\s*(?:for|while|until|select)\s")
_READS = {"cat": 0, "tail": 0, "head": 0, "less": 0, "more": 0, "bat": 0, "tac": 0, "nl": 0, "sort": 0, "uniq": 0, "cut": 0, "grep": 1, "egrep": 1, "rg": 1, "sed": 1, "awk": 1}

# programs that only pass a text on
_PASS_ON = {"tail", "head", "grep", "egrep", "rg", "sort", "wc", "tee", "cat", "echo", "printf", "true", "sleep"}


def lone_push(cmd, home):
    """The line holds one `git push` of one ref, and nothing else in it pushes, publishes or could print git's refusal for it: then
    a refusal in the result is the answer to that push. "" = no; "error" = only git's error line counts (a fetch in the line prints
    `! [rejected]` as well); "any". Whatever is not plain is "": the push stays shown as done."""
    if _LOOPS.search(_heredocs(cmd)[0]):
        return ""
    try:
        cmds = commands(cmd, "/", home)
    except TimeoutError:
        return ""
    n, fetched = 0, False
    for c in cmds:
        if c.prog == "git":
            sub, a, _ = git_sub(c.args)
            a = letters("git push", a) if sub == "push" else a
            if sub == "push":
                if len(positionals(a)) > 2 or any(x in ("-q", "--quiet", "--all", "--branches", "--tags", "--follow-tags", "--mirror") for x in a):
                    return ""
                n += 1
            elif sub in ("lfs", "subtree", "send-email"):
                return ""
            fetched = fetched or sub in ("fetch", "pull", "remote")
            continue
        if _script(c, home) or c.prog in ("echo", "printf") and re.search(r"rejected|failed to push|up-to-date", c.seg):
            return ""                                    # what a script does is not on the line
        files = [x for x in positionals(c.args) if not x.isdigit() and x != "-"]
        if c.prog in _READS and c.body is None and len(files) > _READS[c.prog] or c.prog not in ("echo", "printf", "cat") and re.search(r"\bpush\b", c.seg):
            return ""
        if _PUSHES & (set(remote(c, set())) | set(code_deeds(inline_code(c) or ""))):
            return ""
    return "" if n != 1 else "error" if fetched else "any"


_SAYS_NO = re.compile(r"(?i)error|denied|unauthorized|already exists|\b4\d\d\b")


def one_answer(cmd, home, depth=0):
    """The line holds one program that does something far away, once, and nothing else in it could say what that program says when it is
    refused -> its name; "part ..." when an error of it may come after a part of the work; "" = not such a line, the step stays as it is."""
    if _LOOPS.search(_heredocs(cmd)[0]):
        return ""
    one, shell = None, False
    try:
        cmds = commands(cmd, "/", home)
    except TimeoutError:
        return ""
    for c in cmds:
        if c.prog in _PASS_ON:
            files = [x for x in positionals(c.args) if not x.isdigit() and x != "-"]
            if c.prog in ("echo", "printf") and _SAYS_NO.search(c.seg) or c.prog in _READS and len(files) > _READS[c.prog]:
                return ""
        elif c.prog in SHELLS and c.up and one is c.up[-1] and one.prog == "curl" and not positionals(c.args):
            shell = True
        elif one is not None:
            return ""
        else:
            one = c
    if one is None or one.sudo or one.prog in SHELLS:
        return ""
    if one.prog == "ssh":                                    # `ssh host 'npm publish' | tail`: the answer is of the program that ran there
        there = " ".join(_ssh_line(one)[1:])
        return one_answer(there, "/root", depth + 1) if depth < 2 and there and one.body is None and "<" not in there else ""
    p, a = one.prog, one.args
    pos = positionals(behind_flags(p, a))
    if p == "npm":
        return "npm" if pos[:1] == ["publish"] and len(pos) < 3 and not any(re.match(r"-ws?(=|$)|--workspaces?(=|$)", x) for x in a) else ""
    if p == "gh":
        return "gh" if pos[:2] == ["pr", "create"] else ""
    if p in ("docker", "podman"):
        return "docker" if pos[:1] == ["push"] and len(pos) == 2 and not {"-a", "--all-tags"} & set(a) else ""
    if p == "aws":                                           # one operation of the service: its name stands in the refusal; or a command made of many
        if len(pos) < 2:
            return ""
        op = pos[1].replace("-", "")
        if pos[0] == "s3":
            op = "" if {"--force", "--recursive"} & set(a) else {"rb": "deletebucket", "rm": "deleteobject"}.get(op, "")
        return "aws " + op if re.fullmatch(r"[a-z0-9]+", op) else "part aws"
    if p in ("terraform", "tofu", "kubectl"):
        return "part kubectl" if p == "kubectl" else "part terraform"
    if p != "curl":
        return ""
    if shell:
        return "part curl"
    a = letters("curl", a)
    to = [x for x in a if "://" in x or x.startswith("$")]                # one address, asked once, and the answer is its own, not of a page it sent on to
    if len(to) != 1 or re.search(r"[{}\[\]]", to[0]) or any(re.match(r"(-L|-K|-Z|-:|--location\S*|--retry\S*|--next|--config|--parallel)(=|$)", x) for x in a):
        return ""
    return "curl code" if re.search(r"%\{(http|response)_code\}", " ".join(a)) else "curl head" if "-i" in a or "--include" in a else "curl"


def written_by_line(cmd, cwd, home, project=""):
    """`cat > run.sh <<EOF ... EOF` -> [(path, text)]."""
    if "<<" not in cmd or ">" not in cmd:
        return []
    out = []
    for c in _parsed(cmd, norm_path(cwd), norm_path(home), norm_path(project)):
        if c.prog in ("cat", "tee") and c.body:
            t = _redirs(c.seg) + (positionals(c.args) if c.prog == "tee" else [])
            out += [(abspath(x, c.cwd, home), c.body) for x in t if "$" not in x and "\0" not in (c.cwd or "")]
    return out


def either(cmd, home):
    """`git push X || git push --force X` -> the class of the first push; `kubectl get X || kubectl create X` -> "kubectl"; else "". Which of
    the two ran the line does not say, the result may (review._first_ran)."""
    text = _heredocs(cmd)[0]
    left, _, right = text.partition("||")
    if not right or "||" in right or "<<" in text or left.count('"') % 2 or left.count("'") % 2 or re.search(r"[({]\s*$|^\s*[({]", left + "\n" + right) or _LOOPS.search(text):
        return ""
    try:
        a, b = ([c for c in commands(x, "/", home) if c.prog not in _PASS_ON] for x in (left, right))
    except TimeoutError:
        return ""
    if len(a) != 1 or len(b) != 1 or a[0].prog != b[0].prog:
        return ""
    a, b = a[0], b[0]
    if a.prog == "kubectl":                                  # `create` says what it created: with nothing between it and the reader, silence is "no"
        x, y = (positionals(behind_flags("kubectl", c.args)) for c in (a, b))
        quiet = re.search(r"\||>(?!&1)", right) or any(re.match(r"-o|--output", w) for w in b.args)
        return "kubectl" if x[:1] == ["get"] and y[:1] == ["create"] and not quiet else ""
    if a.prog != "git":
        return ""
    (s, x, _), (t, y, _) = git_sub(a.args), git_sub(b.args)
    x, y = letters("git push", x), letters("git push", y)
    pos = positionals(x)
    if (s, t) != ("push", "push") or pos != positionals(y) or len(pos) > 2 or any(w in ("-f", "--force", "-d", "--delete") or w.startswith(("--force-with", "+")) for w in x) or \
            any(w in ("-q", "--quiet", "--all", "--branches", "--tags", "--follow-tags", "--mirror") for w in x + y):
        return ""
    return "push_feature" if push_is_feature(pos, x) else "publish"


def without_data(cmd):
    """The line without heredoc bodies (text for a file or for a program): what a terminal would show as the command."""
    return _heredocs(cmd)[0]
