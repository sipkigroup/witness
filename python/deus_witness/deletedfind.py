"""What Claude Code deleted, moved or threw away, read from its own history (`deus-witness deleted`; see deleted.py).

  Index    one pass over the session files. It keeps, for every tool call, the command or the path and the PLACE of its two lines in the file, not their
           text: a history of several gigabytes is read once, and only the few lines that matter are opened again.
  find     the calls that delete or move -> items: a name, a pattern, or an honest "which one, the history does not say".

Nothing is guessed. A name comes from the command, from what the command itself printed (`rm -v`, `git clean`, `a -> b`), or from what Claude had seen in
that folder before (and is then called that). The shell is read by the rules of the review (reviewdeeds.commands), so `cd`, variables, loops, pipes and
`bash -c` mean the same here and there. No program is started, nothing is sent. Texts here are RAW: deleted.py masks what it shows. Stdlib only."""
from __future__ import annotations

import bisect
import collections
import copy
import datetime
import functools
import json
import os
import posixpath
import re
import stat
import sys
import time

from . import reviewdeeds as rd
from . import review as rv
from . import deletedwin as win, reviewwin as rw
from .deletedwin import fits
from .auditjudge import _redirs, _words, git_sub
from .bounded import Ahead, hard
from .reviewguard import nfc
from . import deletedflow, deletedrule
from .wildcard import in_quotes, only_brackets

SHELL = ("Bash", "PowerShell")
WRITES = ("Write", "Edit", "MultiEdit", "NotebookEdit")
MAX_SCRIPT = 200000
MAX_OUT = 400000                                         # of a printed result, as much is read for names
NAMES = 400                                              # names kept for one pattern or folder

_ID = re.compile(rb'"tool_use_id"\s*:\s*"([^"\\]{1,200})"')
_TIME = re.compile(rb'"timestamp"\s*:\s*"([0-9T:.\-]{19,30}Z?)"')
_ACTS = re.compile(r"(?i)\b(?:rm|unlink|rmdir|shred|trash|trash-put|mv|move|rimraf|del|erase|rd|ri|remove-item|move-item|rsync|robocopy|rmtree|removedirs|remove|"
                   r"rmsync|rmdirsync|unlinksync|send2trash|rename|renamesync|rm_rf|rm_r|delete|ren|rename-item|deletefile|deletedirectory)\b|\s-delete\b|\bgit\b[^\n]{0,400}?\b(?:rm|clean|reset|checkout|restore|stash|worktree)\b")
_RUNS = re.compile(r"(?:^|[\s;&|(/])(?:[\w.\-~/$@+]+\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)|(?:ba|z|da|k)?sh\s+[^\s-]\S*|source\s+\S+|\./[\w.\-/]+)(?=$|[\s;&|)\"'])")
_GIT = re.compile(r"(?i)git")
_MCP_ACT = re.compile(r"(?i)(?:^|_|-)(delete|remove|trash|move|rename)(?:_|-|$)")
_MCP_WRITES = re.compile(r"(?i)write|edit|create|update|patch|insert|replace|append|save|format|delete|remove|trash|move|rename")


def _open_plain(path, most):
    """The bytes of an ordinary file, never through a link at its end, never a pipe or a device; None when it is anything else or longer than `most`."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
    except (OSError, ValueError):
        return None
    with os.fdopen(fd, "rb") as fh:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > most:
                return None
            return fh.read(most + 1)
        except OSError:
            return None


NO_CASE = sys.platform == "darwin"                       # a Mac's disk takes readme.md and README.md for one file


class Call:
    __slots__ = ("ts", "tool", "text", "path", "inp", "cwd", "sess", "sub", "at", "res", "id", "_out", "_cmds")

    def __init__(self, **k):
        for a in self.__slots__:
            setattr(self, a, k.get(a))


def _on_disk(ask, p):
    """os.path.isdir or isfile of a path as it is written here; on Windows never of another computer"""
    try:
        return rw.placed(p) and ask(rw.native(p))
    except (OSError, ValueError):
        return False


def changed_at(p):
    """When what lies at this path was last changed, put there or renamed, by the disk; None: nothing is there (or it is not a path of this computer)"""
    try:
        if not rw.placed(p):
            return None
        st = os.lstat(rw.native(p))
    except (OSError, ValueError):
        return None
    return max(st.st_ctime, st.st_mtime) if rw.ON[0] else st.st_ctime


def stands(p, ts):
    """Is the file at its place now: "" (no), "kept" (yes, and nobody touched it since before that moment: it never went), "back" (yes, it was touched since)"""
    t = changed_at(p)
    if t is None:
        return ""
    then = rv._ts(ts)
    return "kept" if then is not None and t < then else "back"


@functools.lru_cache(maxsize=4096)
def _real(folder):
    if rw.ON[0]:
        return rw.posix(os.path.realpath(rw.native(folder))) if _on_disk(os.path.isdir, folder) else ""
    try:
        return os.path.realpath(folder) if os.path.isdir(folder) else ""
    except (OSError, ValueError):
        return ""


def _changed(f):
    try:
        return datetime.datetime.fromtimestamp(os.path.getmtime(f), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    except (OSError, ValueError, OverflowError):
        return ""


class Words:
    """Which of many texts hold a name: the same answer as `name in text` asked of each of them. A long history has a hundred thousand lines, and thousands of names are asked for;
    all its different words together are short. A piece of a name between two signs always lies in one word of the text."""
    RUN = re.compile(r"\w+")

    def __init__(self, texts=()):
        self.texts, self.of, self.all, self.got, self.near = {}, collections.defaultdict(list), None, {}, {}
        for n, t in texts:
            self.add(n, t)

    def add(self, n, text):
        """n: grows from one text to the next"""
        self.texts[n] = text
        for w in set(self.RUN.findall(text)):
            self.of[w].append(n)

    def having(self, name):
        """-> [the numbers of the texts with this name in them], in order"""
        if name not in self.got:
            runs = sorted((m.span() for m in self.RUN.finditer(name)), key=lambda x: x[0] - x[1])
            if not runs:
                self.got[name] = [n for n, t in self.texts.items() if name in t]
                return self.got[name]
            out = None
            for i, j in runs[:3]:
                if out is not None and (len(out) < 300 or j - i < 2):
                    break                                # few enough to be read
                got = self._words(name[i:j], i > 0, j < len(name))
                out = got if out is None else out & got
            self.got[name] = sorted(out) if runs[0] == (0, len(name)) else [n for n in sorted(out) if name in self.texts[n]]
        return self.got[name]

    def _words(self, piece, begins, ends):
        """-> {the texts with a word that has this piece in it; begins, ends: a sign stands before, after it in the name, so the word begins, ends there too}"""
        if begins and ends:
            return set(self.of.get(piece, ()))
        if (piece, begins, ends) in self.near:
            return self.near[piece, begins, ends]
        if self.all is None:                             # two lists: a search in letters of one byte is several times faster
            self.all = ["\n" + "\n".join(w for w in self.of if w.isascii() is a) + "\n" for a in (True, False)]
        out, look = [], "\n" * begins + piece + "\n" * ends
        for words in self.all if piece.isascii() else self.all[1:]:
            at = words.find(look)
            while at >= 0:
                end = words.index("\n", at + begins)
                out.append(self.of[words[words.rindex("\n", 0, at + begins) + 1:end]])
                at = words.find(look, end)
        if len(self.near) > 400:                         # many names of one project have one piece; not all of them are kept
            self.near.clear()
        got = self.near[piece, begins, ends] = set().union(*out)
        return got


class Quiet:
    """Where the work stands, for deleted.Progress: a stage, and how much of it is done. This one tells nobody"""
    done = 0

    def stage(self, name, total=0):
        self.done = 0


class Index:
    progress = Quiet()

    def __init__(self, home=""):
        self.home, self.calls, self.by_id = home, [], {}
        self.left_out = ""                               # the time of the newest step or file that was not looked at: the time ran out
        self.anew = None                                 # deletedtext.Changes.anew: what made a file again
        self.case = {}                                   # Windows: a path without its capitals -> as it was first written
        self._same(home)
        self.snaps = collections.defaultdict(list)       # session -> places of its file-history lines
        self.by_sess = collections.defaultdict(list)
        self.by_path, self._sorted, self.scripts, self._links, self._fold, self._flow, self._words = None, None, {}, None, None, {}, None
        self.stats, self.odd = collections.Counter(), set()      # odd: the steps something in us could not read
        self._fh = collections.OrderedDict()

    def skip(self, what):
        """Called where an error of ours was caught: this one step is left out and counted, the rest of the list stands. DEUS_WITNESS_DEBUG=1 shows the error."""
        if os.environ.get("DEUS_WITNESS_DEBUG") == "1":
            raise      # noqa: PLE0704
        self.odd.add(what.id if isinstance(what, Call) else what)

    # ---------------------------------------------------------------- the one pass
    def read(self, files, seen=None, deadline=None):
        for n, f in enumerate(files):
            if deadline is not None and time.time() > deadline:
                self.stats["files_not_read"] += len(files) - n
                self.left_out = max(self.left_out, *(_changed(x) for x in files[n:]))
                break
            try:
                with open(f, "rb") as fh:
                    self._file(f, fh, seen)
            except OSError:
                self.stats["unreadable_files"] += 1
        self.calls.sort(key=lambda c: c.ts)
        for c in self.calls:
            self.by_sess[c.sess].append(c)

    def _file(self, f, fh, seen):
        sub, at, told = "/subagents/" in f.replace("\\", "/"), 0, 0
        name = os.path.basename(f)[:-6]
        for raw in iter(functools.partial(fh.readline, rv.MAX_LINE), b""):
            place, at = (f, at, len(raw)), at + len(raw)
            if seen is not None and at - told > 1 << 22:
                seen(at - told)
                told = at
            if len(raw) == rv.MAX_LINE:
                self.stats["too_long_lines"] += 1
                continue
            if b'"tool_use_id"' in raw:                  # a result: only its place, and the id it answers
                for i in _ID.findall(raw):
                    c = self.by_id.get(i.decode("ascii", "replace"))
                    if c is not None and c.res is None:
                        c.res = place
            elif b'"tool_use"' in raw:
                try:
                    self._uses(json.loads(raw), place, sub)
                except (ValueError, TypeError, AttributeError, RecursionError):
                    self.stats["bad_lines"] += 1
            elif b'"file-history-snapshot"' in raw[:4000]:
                self.snaps[name].append(place)
        if seen is not None:
            seen(at - told)

    def _uses(self, d, place, sub):
        m = d.get("message") if isinstance(d, dict) else None
        if not isinstance(m, dict) or d.get("type") != "assistant" or not isinstance(m.get("content"), list):
            return
        ts = str(d.get("timestamp") or "")[:24]
        if not re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", ts):
            return
        for b in m["content"]:
            if not isinstance(b, dict) or b.get("type") != "tool_use" or not isinstance(b.get("input"), dict):
                continue
            tool, inp, i = str(b.get("name") or "?")[:200], b["input"], b.get("id")
            if not isinstance(i, str) or i in self.by_id:      # a session copied into another file (resumed, forked): one call, not two
                continue
            self.stats["calls"] += 1
            cwd = str(d.get("cwd") or "")
            c = Call(ts=ts, tool=tool, cwd=self.norm(rw.posix(cwd)) if rw.ON[0] and cwd else cwd, sess=str(d.get("sessionId") or "")[:36], sub=sub or d.get("isSidechain") is True, at=place, id=i)
            if tool in SHELL:
                c.text = str(inp.get("command") or "")
                if len(c.text) > rv.MAX_CMD:
                    self.stats["too_long"] += 1
                    c.text = ""
            elif tool in WRITES or tool == "Read":
                p = inp.get("file_path") or inp.get("notebook_path")
                if not isinstance(p, str) or not p or "\0" in p:
                    continue
                c.path = self.norm(p, c.cwd)
            elif tool == "Glob":
                c.text = str(inp.get("path") or c.cwd)
            elif tool.startswith("mcp__") and _MCP_WRITES.search(tool.split("__")[-1]):
                c.inp = {k: v if not rw.ON[0] else rw.posix(v) if isinstance(v, str) else [rw.posix(x) for x in v] for k, v in inp.items() if isinstance(v, (str, list))}
            else:
                continue
            self.by_id[i] = c
            self.calls.append(c)

    def norm(self, p, cwd=""):
        p = rd.plain(p)
        if rw.ON[0]:
            p = rw.posix(p)
            p = self.home + p[1:] if p == "~" or p.startswith("~/") else p
            return self._same(nfc(rw.inside(p if p.startswith("/") or not cwd else cwd + "/" + p)))
        p = nfc(rd.abspath(p, cwd, self.home))
        return p[8:] if p.startswith(("/private/tmp/", "/private/var/")) else p

    def _same(self, p):
        """`C:\\USERS\\me\\A.txt` is `C:\\Users\\Me\\a.txt`: one spelling for both, the first one seen"""
        if not rw.ON[0] or not p:
            return p
        got = self.case.get(p.casefold())
        if got is not None or re.search(r"[*?$]", p):
            return got or p
        at = ""
        for part in p.split("/")[1:]:
            at = self.case.setdefault((at + "/" + part).casefold(), at + "/" + part)
        return at or p

    # ---------------------------------------------------------------- opening a line again
    def line(self, place):
        f, at, n = place
        fh = self._fh.get(f)
        try:
            if fh is None:
                fh = self._fh[f] = open(f, "rb")
                if len(self._fh) > 60:
                    self._fh.popitem(last=False)[1].close()
            fh.seek(at)
            d = json.loads(fh.read(n))
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError, RecursionError):
            return {}

    def close(self):
        for fh in self._fh.values():
            fh.close()
        self._fh.clear()

    def given(self, c):
        """The whole input of the call"""
        m = self.line(c.at).get("message")
        for b in (m.get("content") if isinstance(m, dict) else None) or []:
            if isinstance(b, dict) and b.get("id") == c.id:
                return b["input"] if isinstance(b.get("input"), dict) else {}
        return {}

    def answer(self, c):
        """-> {status: ran | failed | refused | unknown, asked: yes | no | hook | unknown, out: what was printed, more: Claude Code's own record, ts}"""
        if c._out is not None:
            return c._out
        try:
            return self._answer(c)
        except Exception:      # noqa: BLE001
            self.skip(c)
            c._out = {"status": "unknown", "asked": "unknown", "out": "", "more": None, "ts": ""}
            return c._out

    def _answer(self, c):
        out = {"status": "unknown", "asked": "unknown", "out": "", "more": None, "ts": ""}
        d = self.line(c.res) if c.res else {}
        b = next((b for b in (d.get("message") or {}).get("content") or [] if isinstance(b, dict) and b.get("tool_use_id") == c.id), None) if d else None
        if b is not None:
            pd = d.get("permissionDecision") if isinstance(d.get("permissionDecision"), dict) else None
            txt, more = rv._text_of(b.get("content")), d.get("toolUseResult")
            if d.get("toolDenialBeforeRun") is True or pd and pd.get("decision") == "reject" or d.get("toolDenialKind") in rv.BLOCKED_KINDS and b.get("is_error"):
                refused = True
            elif pd:
                refused = False
            else:
                refused = bool(b.get("is_error")) and bool(rv.REFUSED_START.match(txt[:300])) and "stopped while running" not in txt and \
                    (c.tool != "Bash" or more == "User rejected tool use" and "toolDenialKind" not in d)
            src = str((pd or {}).get("source") or "")
            out.update(status="refused" if refused else "failed" if b.get("is_error") else "ran", out=txt[:MAX_OUT], more=more if isinstance(more, dict) else None,
                       asked="yes" if src.startswith("user") else "no" if src == "config" else "hook" if src == "hook" else "unknown", ts=str(d.get("timestamp") or "")[:24])
        if rw.ON[0] and out["status"] == "failed" and c.tool in SHELL and win.robocopy_did_it(out["out"]):
            out["status"] = "ran"
        if c.tool in SHELL:                              # the few read more than once; a file's text is not kept
            c._out = out
            out["more"] = None
        return out

    # ---------------------------------------------------------------- programs of a command
    def cmds(self, c, project=""):
        if c._cmds is None:
            text = c.text
            was, rd.FULL[0] = rd.FULL[0], True
            try:
                with hard(1.5):
                    if c.tool == "PowerShell" and not rw.ON[0]:
                        text = rd.powershell(text, self.home)
                    c._cmds = win.commands(c, self.home, project) if rw.ON[0] else rd.commands(text, rd.norm_path(c.cwd), self.home, project)
            except Exception:      # noqa: BLE001          a line no one can read: counted, never the whole list
                self.skip(c)
                c._cmds = []
            finally:
                rd.FULL[0] = was
        return c._cmds

    def how(self, c, k):
        """Did this program of the line run: "sure" | "maybe" | "never" (deletedflow.py)"""
        if k.place is None:
            return "sure"
        a = self.answer(c)
        try:
            return deletedflow.of(k.place, a["out"], "inner" if c.tool == "PowerShell" and a["status"] in ("ran", "failed") else a["status"], self._flow.setdefault(c.id, {}))
        except Exception:      # noqa: BLE001
            return "maybe"

    def paths(self):
        """path -> the calls that read or wrote it"""
        if self.by_path is None:
            self.by_path = collections.defaultdict(list)
            for c in self.calls:
                if c.path:
                    self.by_path[self._through(c.path, c.ts)].append(c)
        return self.by_path

    def words(self):
        """Which lines hold a name: the numbers in `calls` of the lines a shell got"""
        if self._words is None:
            self._words = Words((i, c.text) for i, c in enumerate(self.calls) if c.tool in SHELL and c.text)
        return self._words

    def links(self):
        """[(link, what it leads to, from when, until when)] of `ln -s` in the history; until a command removes the link itself"""
        if self._links is None:
            self._links = []
            times = [c.ts for c in self.calls]           # no `key=` in bisect: Python 3.9 has none
            gone = {}
            for i, c in enumerate(self.calls):
                self.progress.done = i
                if c.tool not in SHELL or not c.text or not re.search(r"\bln\s", c.text) or self.answer(c)["status"] not in ("ran", "unknown"):
                    continue
                try:
                    for k in self.cmds(c):
                        a = _after_flags(k.args)
                        if k.prog != "ln" or not any(re.fullmatch(r"-[a-zA-Z]*s[a-zA-Z]*|--symbolic", x) for x in k.args) or len(a) != 2 or "$" in "".join(a) or "\0" in (k.cwd or ""):
                            continue
                        link = self.norm(a[1], k.cwd)
                        to = self.norm(a[0], posixpath.dirname(link))
                        named = self.words().having(posixpath.basename(link))
                        end = next((d.ts for d in map(self.calls.__getitem__, named[bisect.bisect_left(named, bisect.bisect_right(times, c.ts)):]) if self._names_gone(d, link, gone)), "~")
                        if link != to:
                            self._links.append((link, to, c.ts, end))
                except Exception:      # noqa: BLE001
                    self.skip(c)
        return self._links

    def _names_gone(self, d, link, gone):
        """Does a program of this line remove or move this very name? gone: the line -> all such names of it, read once for all the links"""
        def every():
            return (self.norm(x["path"]) for k in self.cmds(d) for x in program_items(k, self.home) if x["kind"] == "name" and x["path"])
        if d.id not in gone:
            try:
                gone[d.id] = set(every())
            except Exception:      # noqa: BLE001          a program of it cannot be read: those before it still count, and then the error is of this link, as it was
                return link in every()
        return link in gone[d.id]

    def _through(self, p, ts):
        """The path without the links above it, as they were then"""
        for _ in range(5):
            hit = next(((a, b) for a, b, t0, t1 in self.links() if t0 <= ts <= t1 and p.startswith(a + "/")), None)
            if hit is None:
                return p
            p = hit[1] + p[len(hit[0]):]
        return p

    def same(self, p, ts):
        """The path as the history knows it: through a link, and on a Mac with the letters it was first written with"""
        p = self._through(p, ts)
        if self._fold is None:
            self._fold = {}
            for q in self.paths():
                while len(q) > 1 and q != "//":
                    self._fold.setdefault(q.casefold(), q)
                    if q in self._fold:
                        break
                    self._fold[q] = q
                    q = posixpath.dirname(q)
        if self._fold.get(p) == p:
            return p
        if NO_CASE and p.casefold() in self._fold:
            return self._fold[p.casefold()]
        up = _real(posixpath.dirname(p))                 # a link made before this history: believed only when it leads to a file known here
        q = self.norm(up + "/" + posixpath.basename(p)) if up else p
        return q if q != p and self._fold.get(q) == q else p

    def under(self, folder):
        """The files at or in a folder that a call read or wrote"""
        if self._sorted is None:
            self._sorted = sorted(self.paths())
        pre, out = folder.rstrip("/") + "/", [folder] if folder in self.paths() else []
        i = bisect.bisect_left(self._sorted, pre)
        while i < len(self._sorted) and self._sorted[i].startswith(pre) and len(out) < 5000:
            out.append(self._sorted[i])
            i += 1
        return out


# ---------------------------------------------------------------- what one program removes
def _item(act, word, path=None, kind="name", dest=None, tree=False, **k):
    word = rd.plain(word)
    return dict({"act": act, "word": word, "path": path, "kind": kind, "dest": dest, "tree": tree, "names": [], "names_from": ""}, **k)


def _braces(w):
    m = re.search(r"\{(\d{1,6})\.\.(\d{1,6})\}", w)
    if m and w.count("{") <= 3 and abs(int(m.group(2)) - int(m.group(1))) < 200:      # `log-{01..12}.txt`
        a, b = int(m.group(1)), int(m.group(2))
        wide = max(len(x) for x in m.groups()) if any(len(x) > 1 and x[0] == "0" for x in m.groups()) else 0
        return [y for n in (range(a, b + 1) if a <= b else range(a, b - 1, -1)) for y in _braces(w[:m.start()] + str(n).zfill(wide) + w[m.end():])][:200]
    m = re.search(r"\{([^{}\s$]*,[^{}\s$]*)\}", w)
    if not m or w.count("{") > 3:
        return [w]
    return [y for x in m.group(1).split(",")[:40] for y in _braces(w[:m.start()] + x + w[m.end():])][:200]


@functools.lru_cache(maxsize=2048)
def _spelled(seg):
    """{word: stands a `*`, `?`, `[` or `{` of it outside quotes}, the words as the shell reads them"""
    out, cur, open_, word, q, i, n = {}, [], False, False, None, 0, len(seg)
    go = Ahead()
    while (i := go(i)) < n:
        ch = seg[i]
        if q == "'" and ch != "'" or q == '"' and ch not in '"\\':
            cur.append(ch)
        elif q and ch == q:
            q = None
        elif q is None and ch in "'\"":
            q, word = ch, True
        elif ch == "\\" and i + 1 < n:
            cur.append(("" if q is None or seg[i + 1] in '"\\$`' else ch) + seg[i + 1])
            i += 1
        elif q is None and ch in " \t\n;&|<>()":
            if cur or word:
                out["".join(cur)] = out.get("".join(cur), False) or open_
            cur, open_, word = [], False, False
        else:
            open_ |= ch in "*?[{"
            cur.append(ch)
        i += 1
    if cur or word:
        out["".join(cur)] = out.get("".join(cur), False) or open_
    return out


def _quoted(w, seg):
    w = rd.plain(w)
    if any(q + w + q in seg for q in "'\""):
        return True
    return _spelled(seg).get(w, True) is False if len(seg) < 20000 else False


def _place(act, w, c, home, tree=False, dest=None):
    """One word of a command line -> its items."""
    out = []
    if "${" in c.seg or "{" in w and c.prog:              # `f="${f#./}"`: what is left of a variable cut by the shell is no name
        w = re.sub(r"\$?\{([A-Za-z_]\w*)(?:[#%:/^,][^{}]*)?\}|\{([A-Za-z_]\w*)[#%:/^][^{}/]*(?:/[^{}]*)?\}", lambda m: "$" + (m.group(1) or m.group(2)), w) if "," not in w else w
    if rw.ON[0] and re.fullmatch(r"\\+", w) and re.match(r"/[a-z]/", c.cwd or ""):      # `rm -rf "\\"`: the top of the drive
        return [_item(act, w, c.cwd[:2], "name", dest, True)]
    for w in [w] if _quoted(w, c.seg) else _braces(w):
        if "$" in w or "`" in w or "{}" in w or "\0" in (c.cwd or "") and not w.startswith(("/", "~")):
            m = re.match(r"^((?:~|/)[^$`{]*/)|^([^$`{/~][^$`{]*/)", w)
            up = rd.abspath(m.group(0), c.cwd, home) if m and "\0" not in (c.cwd or "") else rd.abspath(m.group(1), "", home) if m and m.group(1) else None
            out.append(_item(act, w, up.rstrip("/") if up and up != "/" else None, "var", dest, tree))
        elif re.search(r"[*?]|\[[^\]]+\]", w) and not _quoted(w, c.seg) and not (only_brackets(w) and (not c.seg or in_quotes(w, c.seg))):      # no seg: a text in code, not a word of the shell
            out.append(_item(act, w, rd.abspath(w, c.cwd, home), "glob", dest, tree, **({"plain": True} if in_quotes(w, c.seg) else {})))      # `rm "app/[id]"/*`
        else:
            out.append(_item(act, w, rd.abspath(w, c.cwd, home), "name", dest, tree, slash=w.endswith("/")))
    return out


def _after_flags(args, values=()):
    """The words that are names: what begins with - is a flag, until `--`."""
    out, i, plain = [], 0, False
    while i < len(args):
        a = args[i]
        i += 1
        if plain:
            out.append(a)
        elif a == "--":
            plain = True
        elif a in values:
            i += 1
        elif a and (not a.startswith("-") or a == "-") and not re.match(r"^\d?>|^<|^&\d", a):
            out.append(a)
    return out


def _find_pick(c, args, act, home, dest=None, printed=False):
    """`find ROOT ... -delete`: everything it matches under ROOT."""
    roots, rest = rd._find_roots(args), " ".join(args[len(rd._find_roots(args)):] if args and not args[0].startswith("-") else args)
    rule = re.split(r"\s-(?:exec|execdir|ok|delete|print0?|ls)\b", " " + rest)[0].strip()
    names = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-name", "-iname") and args[i - 1] not in ("-not", "!", "\\!")]
    out = []
    for r in roots:
        for x in _place(act, r, c, home, True, dest):
            if x["kind"] != "var":
                x["kind"] = "find"
            x.update(rule=rule, only=names, find=(r, tuple(args[args.index(roots[-1]) + 1:] if roots[-1] in args else args), printed))
            out.append(x)
    return out


_GIT_SETS = {"checkout", "restore", "reset", "clean", "stash", "rm", "worktree"}


def _pathspec(w, cwd):
    """`:!keep` and `:(exclude)keep` take nothing (None); `:(top)gen` and `:/gen` stand at the top of the repository"""
    m = re.match(r":(?:\(([\w,:-]*)\)|([!^/]+))", w)
    if not m:
        return w
    signs, name = m.group(1) or m.group(2), w[m.end():]
    if "exclude" in signs or "!" in signs or "^" in signs:
        return None
    if w == ":/" or not ("top" in signs or "/" in signs):
        return name or w
    return rv.git_root(cwd).rstrip("/") + "/" + name if cwd and "\0" not in cwd and "$" not in cwd else name


def _git_items(c, home):
    sub, a, at = git_sub(c.args)
    if sub not in _GIT_SETS or rd.dry(a):
        return []
    a = [w for w in (_pathspec(w, at or c.cwd) for w in a) if w is not None]
    c2 = c
    if at and "$" not in at:
        c2 = rd.Cmd(c.prog, c.args, c.seg, c.up, c.body, rd.abspath(at, c.cwd, home), c.subst, c.sudo, c.top)
    here = c2.cwd if c2.cwd and "\0" not in c2.cwd else None
    short = "".join(x[1:] for x in a if re.fullmatch(r"-[a-zA-Z]+", x))
    pos = _after_flags(a, {"-b", "-B", "-c", "-C", "--orphan", "-m", "-s", "--source", "-e", "--exclude", "--pathspec-from-file"})
    if sub == "rm":
        return [] if "--cached" in a or "n" in short else [i for w in pos for i in _place("deleted", w, c2, home, "r" in short)]
    if sub == "clean":
        if "n" in short or not ("f" in short or "--force" in a):
            return []
        return [_item("deleted", "git clean", rd.abspath(re.split(r"[^/]*[*?\[]", w)[0] or ".", here, home) if here else None, "clean", tree=True, quiet="q" in short or "--quiet" in a, **{"from": here}) for w in pos or ["."]]
    if sub == "worktree":
        return [i for w in pos[1:2] for i in _place("deleted", w, c2, home, True)] if pos[:1] == ["remove"] else []
    if sub == "reset":
        return [_item("undone", "git reset --hard", here, "undone")] if "--hard" in a else []
    if sub == "stash":
        return [_item("undone", "git stash " + a[0], here, "stash")] if a[:1] in (["drop"], ["clear"]) else []
    if sub == "restore" and ("--staged" in a or "S" in short) and not ("--worktree" in a or "W" in short):
        return []
    if sub == "checkout":
        if "--" in a:
            pos = a[a.index("--") + 1:]
        elif {"-b", "-B", "--orphan", "-t", "--track", "--detach"} & set(a):
            return []
        elif "f" in short or "--force" in a:
            return [_item("undone", "git checkout -f", here, "undone")]
        else:                                            # `git checkout main` changes branch; a path with a dot or a slash is a file to throw the edits of
            pos = [w for w in pos if w == "." or w.startswith(("./", "../", "*")) or "/" in w and re.search(r"\.\w{1,6}$", w)]
    out = []
    for w in pos:
        if w in (".", ":/", "*"):
            out.append(_item("undone", "git " + sub + " " + w, here, "undone"))
        else:
            out += _place("undone", w, c2, home)
    return out


# Python, Node, Ruby: the path written in the call, or in a variable set to a plain text above it
_CODE = re.compile(r"\b(?:shutil\.|os\.|fs\.|fsp\.|fse\.|promises\.|FileUtils\.|File\.|Dir\.)?(rmtree|removedirs|remove|unlink|rmdir|rmSync|rmdirSync|unlinkSync|removeSync|"
                   r"send2trash|rm_rf|rm_r|delete|rimraf|rm)\s*\(?\s*([^\n]{0,300})")
_CODE_MOVE = re.compile(r"\b(?:shutil\.move|os\.rename|os\.renames|fs\.renameSync|fs\.rename|FileUtils\.mv)\s*\(\s*([^\n]{0,400})")
_PATHLIB = re.compile(r"\bPath\s*\(\s*([^()\n]{1,300})\)\s*\.\s*(?:unlink|rmdir)\s*\(")
_LIT = re.compile(r"^\s*(?:(?:pathlib\.)?Path\s*\(\s*)?(?:os\.path\.expanduser\s*\(\s*)?[rfu]?(['\"])((?:(?!\1)[^\\\n{]){1,400})\1\s*[),]")
_NAMED = re.compile(r"^\s*(?:str\s*\(\s*)?([A-Za-z_]\w*)\s*[),]")
_MODULE = re.compile(r"^(?:shutil|os|fs|fsp|fse|promises|FileUtils|File|Dir)\.")


def _set_to(name, text):
    m = re.search(r"(?m)^[ \t]*(?:const |let |var )?%s\s*=\s*(?:(?:pathlib\.)?Path\s*\(\s*)?(?:os\.path\.expanduser\s*\(\s*)?[ru]?(['\"])([^'\"\n{]{1,400})\1\s*\)*\s*;?\s*(?:#.*)?$" % re.escape(name), text)
    return m.group(2) if m else None


def _first(s):
    """The first argument of a call, as it is written"""
    d, out = 0, ""
    for ch in s:
        if ch in "([{":
            d += 1
        elif ch in ")]}":
            d -= 1
        if d < 0 or ch in ",;" and d == 0:
            break
        out += ch
    return out.strip()[:60] or "?"


def _in_text(ln, at):
    """The place is inside a quoted text of the line: a sentence about a delete, not a delete"""
    q, i = "", 0
    while i < at:
        ch = ln[i]
        if ch == "\\":
            i += 1
        elif q:
            q = "" if ch == q else q
        elif ch in "'\"":
            q = ch
        i += 1
    return bool(q)


def code_items(text, cwd, home):
    """-> [(item, line number, the line)] of code in Python, Node or Ruby."""
    out = []
    c = rd.Cmd("", [], "", [], None, cwd, {}, False, "")
    for n, ln in enumerate(text[:MAX_SCRIPT].split("\n"), 1):
        if n > 5000 or len(out) >= 60:
            break
        ln = ln[:1000]
        s = ln.strip()
        if s.startswith(("#", "//", "*")) or s.startswith(("import ", "from ")) and ";" not in s:
            continue
        for m in _PATHLIB.finditer(ln):
            lit = _LIT.match(m.group(1) + ")")
            out += [(x, n, s) for x in (_place("deleted", lit.group(2), c, home) if lit else [_item("deleted", m.group(1), None, "var")])]
        for m in _CODE_MOVE.finditer(ln):
            lit = _LIT.match(m.group(1))
            if lit:
                to = _LIT.match(m.group(1)[lit.end():] or "")
                out += [(x, n, s) for x in _place("moved", lit.group(2), c, home, False, rd.abspath(to.group(2), cwd, home) if to else None)]
        for m in _CODE.finditer(ln):
            if _in_text(ln, m.start()):
                continue
            verb, whole = m.group(1), m.group(0)
            owner = bool(_MODULE.match(whole))
            if verb in ("remove", "delete", "unlink", "rm", "rmdir", "rm_r") and not owner:      # list.remove(x), dict.delete(x): not files; `x.unlink()` is one
                if verb == "unlink" and re.search(r"\.unlink\s*\(", ln) and not _PATHLIB.search(ln):
                    v = re.search(r"([A-Za-z_]\w*)\.unlink\s*\(", ln)
                    got = v and _set_to(v.group(1), text)
                    if v and not re.search(r"(?i)te?mp", v.group(1)):
                        out += [(x, n, s) for x in (_place("deleted", got, c, home) if got else [_item("deleted", v.group(1), None, "var")])]
                continue
            lit, name = _LIT.match(m.group(2)), _NAMED.match(m.group(2))
            got = lit.group(2) if lit else _set_to(name.group(1), text) if name else None
            tree = verb in ("rmtree", "removedirs", "rmSync", "rm_rf", "rm_r", "rimraf", "removeSync", "rm")
            if got:
                out += [(x, n, s) for x in _place("deleted", got, c, home, tree)]
            elif not re.match(r"\s*(?:self\.)?_?(?:te?mp|t|f\.name)\w*\s*[),]", m.group(2), re.I):
                out.append((_item("deleted", _first(m.group(2)), None, "var", tree=tree), n, s))
    return out


_RM = {"rm", "unlink", "shred", "rmdir", "rimraf", "del-cli", "srm", "grm"}
_TRASH = {"trash", "trash-put", "gio", "rmtrash"}


def _mv(c, args, home):
    to = next((args[i + 1] for i, x in enumerate(args[:-1]) if x in ("-t", "--target-directory")), None) or \
        next((x.split("=", 1)[1] for x in args if x.startswith("--target-directory=")), None)
    src = _after_flags(args, {"-t", "--target-directory", "-S", "--suffix"})
    if to is None:
        if len(src) < 2:
            return []
        to, src = src[-1], src[:-1]
    into = to.endswith("/") or len(src) > 1 or to in (".", "..") or to.endswith("/..")
    keep = any(re.fullmatch(r"-[a-zA-Z]*[ni][a-zA-Z]*|--no-clobber|--interactive", x) for x in args)
    newer = any(re.fullmatch(r"-[a-zA-Z]*u[a-zA-Z]*|--update(=(older|all))?", x) for x in args)      # `cp -u`: only over an older one
    known = "$" not in to and "`" not in to and "\0" not in (c.cwd or "") or to.startswith("/") and "$" not in to
    dest = rd.abspath(to, c.cwd, home) if known else None
    part = None if known else re.match(r"^[^$`]*/", to)                      # `~/Documents/$kind/`: the folder above is known
    up = rd.abspath(part.group(0), c.cwd, home) if part and "\0" not in (c.cwd or "") else None
    out = [x for w in src for x in _place("trashed" if dest and re.search(r"/\.Trash(/|$)", dest + "/") else "moved", w, c, home, True, dest)]
    for x in out:
        x.update(into=into or x["kind"] != "name", dest_up=up, keeps=keep, to_folder=into, maybe=keep or newer)
    return [x for x in out if not dest or x["kind"] != "name" or x["path"] != dest or x["into"]]      # `mv a a` says that it cannot


def program_items(c, home):
    """What one program of a line deletes or moves; [] for every other program."""
    p, a = c.prog, list(c.args)
    if p == "git":
        return _git_items(c, home)
    if p in ("rm", "rmdir") and any(re.fullmatch(r"/[sqSQ]", x) for x in a):      # cmd.exe: `rd /s /q X`
        a = [x for x in a if not re.fullmatch(r"/[a-zA-Z]", x)]
        p = "rm"
    if rd.dry(a):
        return []
    if p in _RM:
        if p == "shred" and not any(x == "--remove" or re.fullmatch(r"-[a-z]*u[a-z]*", x) for x in a):
            return []
        tree = any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", x) for x in a) or p in ("rimraf", "del-cli")
        return [i for w in _after_flags(a, {"-n", "-s"} if p == "shred" else ()) for i in _place("deleted", w, c, home, tree)] if p != "rmdir" else \
            [dict(i, empty=True) for w in _after_flags(a) for i in _place("deleted", w, c, home)]
    if p in _TRASH:
        a = a[1:] if p == "gio" and a[:1] == ["trash"] else [] if p == "gio" else a
        return [i for w in _after_flags(a) for i in _place("trashed", w, c, home, True)]
    if p == "find":
        run = next((i for i, x in enumerate(a[:-1]) if x in ("-exec", "-execdir", "-ok")), None)
        prog = os.path.basename(a[run + 1]) if run is not None else ""
        if "-delete" in a or prog in _RM:
            return _find_pick(c, a, "deleted", home)
        if prog == "mv":
            to = next((x for x in reversed(a) if x not in (";", "\\;", "+", "{}")), "")
            return [dict(x, into=True) for x in _find_pick(c, a, "moved", home, rd.abspath(to, c.cwd, home) if to and "$" not in to and "\0" not in (c.cwd or "") else None)]
        return []
    if p == "xargs":
        r = rd._after_xargs(a)
        prog = os.path.basename(r[0]) if r else ""
        if prog not in _RM and prog != "mv" and prog not in _TRASH:
            return []
        act = "moved" if prog == "mv" else "trashed" if prog in _TRASH else "deleted"
        to = next((x for x in reversed(r[1:]) if x != "{}" and not x.startswith("-")), None) if prog == "mv" else None
        dest = rd.abspath(to, c.cwd, home) if to and "$" not in to and "\0" not in (c.cwd or "") else None
        u = c.up[0] if c.up else None
        if u is not None and u.prog in ("echo", "printf"):
            cut = next((a[2:] or a_ for a, a_ in zip(c.args, c.args[1:] + [""]) if a.startswith("-d")), None)
            whole = "-0" in c.args or any(x.startswith(("-I", "-i")) or x == "--null" for x in c.args)      # else it parts what it is given at every blank
            given = [w.replace("\\0", "").replace("\\n", "") if whole else w for w in _after_flags(u.args) if "%" not in w]
            return [dict(i, into=True) for w in given for w in ([w] if whole else w.split(cut) if cut else re.sub(r"\\n", " ", w).split()) if w for i in _place(act, w, c, home, True, dest)]
        if u is not None and u.prog == "find":
            tree = prog == "mv" or any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", w) for w in r[1:])
            return [dict(x, into=True, whole=tree) for x in _find_pick(u, u.args, act, home, dest, True)]
        if u is not None and u.prog == "ls":
            return [dict(x, kind="find" if x["kind"] == "name" else x["kind"], rule="", only=[], into=True) for w in _after_flags(u.args) or ["."] for x in _place(act, w, u, home, True, dest)]
        here = c.cwd if c.cwd and "\0" not in c.cwd else None
        return [_item(act, "xargs " + prog, here, "list", dest, True, into=True)]
    if p == "mv":
        if any("{}" in x for x in a):                    # `find ... -exec mv {} X`, `| xargs -I{} mv {} X`: told where find and xargs are read
            return []
        return _mv(c, a, home)
    if p == "rsync":
        pos = _after_flags(a, {"-e", "--exclude", "--include", "--filter", "-f", "--rsh", "--log-file"})
        if len(pos) < 2 or any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", x) for x in a):
            return []
        if any(x.startswith("--delete") for x in a) and not re.match(r"[^/]+:", pos[-1]):
            return [dict(x, kind="sync" if x["kind"] == "name" else x["kind"]) for x in _place("deleted", pos[-1], c, home, True)]
        if "--remove-source-files" in a and not any(re.match(r"[^/]+:", x) for x in pos[:-1]):
            return [dict(x, into=True) for w in pos[:-1] for x in _place("moved", w, c, home, True, None if ":" in pos[-1] else rd.abspath(pos[-1], c.cwd, home))]
        return []
    if p == "robocopy" and rw.ON[0]:
        return win.robocopy(c, _place, home)
    if p == "robocopy" and any(x.lower() in ("/mir", "/purge") for x in a):
        pos = [x for x in a if not re.match(r"^/[A-Za-z]+(:|$)", x)]
        return [dict(x, kind="sync" if x["kind"] == "name" else x["kind"]) for x in _place("deleted", pos[1], c, home, True)] if len(pos) > 1 else []
    return []


# ---------------------------------------------------------------- names a command printed, names seen before
_ARROW = re.compile(r"^(renamed|moved|mv|moving|rename)?:?\s*['\"]?(.{1,300}?)['\"]?\s+->\s+['\"]?(.{1,400}?)['\"]?$", re.I)
_BACK = re.compile(r"\bgit\b[^\n;|&]{0,200}?\s(?:checkout|restore|reset|stash|pull|merge|switch|revert|rebase|cherry-pick|am|apply|clone|worktree)\b")
_GONE = re.compile(r"^(?:removed (?:directory )?'(.{1,400})'|Removing (.{1,400})|rm '(.{1,400})'|deleting (.{1,400})|(?:deleted|removed|deleting):?\s+(\S.{0,300}))$", re.I)
_RM_NO = re.compile(r"^(?:\S*/)?(?:rm|unlink|rmdir|mv|trash|find|rename)(?:\.exe)?: (?:(?:cannot (?:remove|stat|move|unlink|delete|overwrite)|failed to (?:remove|stat|access))[^'\"`‘]{0,20})?['\"`‘]?(.{1,500}?)['\"’]?(?: to .{1,400}?)?: (.{1,200})$")
_LS = re.compile(r"^([-dlbcps])[rwxsStT-]{9}[@+.]?\s+\d+\s+\S+\s+\S+\s+[\d,.]+[KMGTB]?\s+(?:\w{3}\s+\d+|\d+\s+\w{3}|\d{4}-\d\d-\d\d)\s+[\d:]+(?:\.\d+)?(?:\s+[+-]\d{4})?\s+(.+)$")


def _c_name(s):
    """git prints a name with other letters as "\\320\\274.txt" -> the name"""
    if len(s) < 3 or s[0] != '"' or s[-1] != '"':
        return s
    signs = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11}
    raw = re.sub(rb"\\([0-7]{3}|.)", lambda m: bytes([int(m.group(1), 8) & 255 if len(m.group(1)) == 3 else signs.get(m.group(1).decode("latin-1"), m.group(1)[0])]), s[1:-1].encode("utf-8", "surrogatepass"))
    return raw.decode("utf-8", "replace")


def _printed_names(items, a, c, home, sure=True):
    """Fill in what the command itself printed: the names behind a pattern, where each went. sure=False: other programs of a script printed there too."""
    want = [x for x in items if x["kind"] != "name"]
    if not want or not a["out"]:
        return
    moved, gone, plain = [], [], []
    for ln in a["out"].split("\n")[:5000]:
        ln = ln.strip()
        if not ln:
            continue
        m = _ARROW.match(ln) if "->" in ln and not _LS.match(ln) else None
        g = _GONE.match(ln)
        if m:
            if m.group(1) or re.search(r"\s-[a-zA-Z]*v", c.seg) or sure and re.search(r"[A-Za-z]", m.group(2)) and re.search(r"\.\w{1,8}$|/", m.group(2)):
                moved.append((m.group(2), m.group(3)))
        elif g:
            gone.append(_c_name(next(x for x in g.groups() if x)))
        else:
            plain.append(ln)
    for x in want:
        base = x.get("from") or x["path"] if x["kind"] in ("clean", "sync") else x.get("cwd") or (c.cwd if "\0" not in (c.cwd or "") else "")
        if x["act"] in ("moved", "trashed") and moved:
            for src, to in moved[:NAMES]:
                p = rd.abspath(src, base or "", home) if base or src.startswith(("/", "~")) else None
                if p and (x["path"] is None or x["kind"] == "glob" and fits(p, x["path"], not x.get("plain")) or p.startswith(x["path"].rstrip("/") + "/") or x["kind"] == "var"):
                    x["names"].append((p, to))
        elif x["act"] == "deleted" and gone:
            for g in gone[:NAMES]:
                p = rd.abspath(g, base or "", home) if base or g.startswith(("/", "~")) else None
                if p and (x["kind"] in ("var", "list") or x["path"] is None or x["kind"] == "glob" and fits(p, x["path"], not x.get("plain")) or p == x["path"] and x["kind"] == "clean" or p.startswith(x["path"].rstrip("/") + "/")):
                    x["names"].append((p, None))
        elif x["act"] == "deleted" and x["path"] and x["kind"] in ("glob", "find") and re.search(r"\s-(?:print|[a-zA-Z]*v[a-zA-Z]*)\b", c.seg):
            for ln in plain[:NAMES]:                     # `rm -v` of a Mac and `find -print` give the bare path
                p = rd.abspath(ln, c.cwd, home) if "\0" not in (c.cwd or "") else ln
                if x["kind"] == "glob" and fits(p, x["path"], not x.get("plain")) or x["kind"] == "find" and p.startswith(x["path"].rstrip("/") + "/"):
                    x["names"].append((p, None))
        if x["names"]:
            x["names"] = list(dict.fromkeys(x["names"]))
            x["names_from"] = "printed"


_RM_NOTHING = re.compile(r"(?m)^(?:\S*/)?(?:rm|rmdir|unlink): (?:missing operand|(?:cannot remove |failed to remove )?['\"‘’`]{0,2}: No such file)|^usage: (?:rm|rmdir|unlink)\b")


def _took_nothing(x, a, text):
    """`rm "$F"` with an empty variable, and `git clean -fd` that printed no `Removing`"""
    if x["kind"] == "var":
        return a["status"] == "failed" and x["act"] == "deleted" and bool(re.fullmatch(r"\$\{?\w+\}?", x["word"])) and bool(_RM_NOTHING.search(a["out"][:200000]))
    return x["kind"] == "clean" and not x["names"] and not x.get("quiet") and a["status"] == "ran" and "Removing" not in a["out"] and bool(re.search(r"\bgit\b[^|\n;&>]*\bclean\b[^|\n;&>]*(?:$|[\n;&])", text or ""))


def _not_done(items, a):
    """The items the command itself said it did not touch are taken out -> (items, how many were never there, how many it could not remove, do these lines explain
    the whole error)."""
    if not a["out"] or ": " not in a["out"]:
        return items, 0, 0, False
    no = {}                                              # said by mv: nothing of what an rm of the same line did
    acts, times = {x["act"] for x in items}, collections.Counter()
    for ln in a["out"].split("\n")[:5000]:
        if (acts == {"deleted"} and re.match(r"\s*(?:mv|cp): ", ln)) or (acts == {"moved"} and re.match(r"\s*(?:rm|cp): ", ln)):
            continue
        m = _RM_NO.match(ln.strip())
        if m:
            no[m.group(1).rstrip("/")] = m.group(2)
            times[m.group(1).rstrip("/")] += 1
    for x in items:                                      # a name of two lines
        if "\n" in x["word"] and x["word"] + ": " in a["out"]:
            no[x["word"].rstrip("/")] = a["out"].split(x["word"] + ": ", 1)[1].split("\n")[0]
            times[x["word"].rstrip("/")] += 1
    if rw.ON[0]:
        no.update({rw.posix((x or y).strip()): "no such file" for x, y in win.NOT_THERE.findall(a["out"])})
        no.update({rw.posix((x or y).strip()): "kept" for x, y in win.NOT_DONE.findall(a["out"])})
    if not no:
        return items, 0, 0, False
    said = [x for x in (x.strip() for x in a["out"].split("\n")[:5000]) if x and not re.fullmatch(r"(?i)exit code \d+", x)]
    all_said = all(_RM_NO.match(x) for x in said) and len(said) <= sum(1 for x in items if x["kind"] == "name")
    out, absent, kept = [], 0, 0
    many = collections.Counter(x["word"].rstrip("/") for x in items if x["kind"] == "name" and x["word"].rstrip("/") in times)
    for x in items:
        w = x["word"].rstrip("/")
        if many[w] > times[w] > 0:                       # `rm a; ...; rm a`, and one error: the first of them did it
            many[w] -= 1
            out.append(x)
            continue
        why = next((no[k] for k in (x["word"].rstrip("/"), (x["path"] or "\0").rstrip("/")) if k in no), None) if x["kind"] in ("name", "glob") else None
        if why is None:
            out.append(x)
        elif re.search(r"(?i)no such file|not found|no matches", why):
            absent += 1
        else:
            kept += 1
    return out, absent, kept, all_said and absent + kept == len(said)


_GIT_RM = re.compile(r"(?m)^rm '([^'\n]{1,1000})'$")


def _git_said(items, out):
    """`git rm -r DIR` leaves what git does not follow. The folder is still there: the files it printed are the ones that went, not the folder"""
    res = []
    for x in items:
        p = x["path"]
        if x["act"] != "deleted" or x["kind"] != "name" or not x["tree"] or not p or not re.match(r"\s*git\b", x.get("top") or "") or changed_at(p) is None:
            res.append(x)
            continue
        said, up = _GIT_RM.findall(out[:400000])[:5000], p
        got = []
        while said and not got and up not in ("", "/", "//"):   # git prints from the top of the repository
            up = posixpath.dirname(up)
            got = [q for q in (posixpath.join(up, s) for s in said) if q.startswith(p + "/")]
        res += [dict(x, word=q, path=q, tree=False) for q in got] or [dict(x, maybe=True)]
    return res


_A_PATH = re.compile(r"^(?:[~./]|[^\s\"'`:;,(){}<>|=*\[])[^\"`:<>|=*\t]{0,900}$")      # a line that is a path and nothing else


def _lists_itself(k, lines):
    """-> a test: is this printed name what `ls` was given, and not an entry of a folder"""
    roots = {rd.plain(w).rstrip("/") for w in _after_flags(k.args)}
    glob, alone = any(re.search(r"[*?\[]", w) for w in roots), sum(1 for ln in lines if ln.strip()) == 1 or any(re.fullmatch(r"-\w*d\w*|--directory", x) for x in k.args)
    return lambda name: bool(roots) and ("/" in name or glob and not any(ln.endswith(":") for ln in lines) or name in roots and (alone or len(roots) > 1))


def listed(ix, c):
    """{path: size in bytes} of the files one `ls -l` printed"""
    out, a = {}, ix.answer(c)
    if rw.ON[0] and c.tool == "PowerShell" and a["status"] == "ran":
        return {ix.norm(n, ix.norm(at)): size for at, n, d, size in win.table(a["out"].split("\n")[:5000], c.cwd) if not d and size is not None}
    ls = [k for k in ix.cmds(c) if k.prog in ("ls", "gls")] if a["status"] == "ran" else []
    if len(ls) != 1 or "\0" in (ls[0].cwd or ""):
        return out
    roots, itself = [w for w in _after_flags(ls[0].args) if "$" not in w], _lists_itself(ls[0], a["out"].split("\n")[:5000])
    at = ix.norm(roots[0], ls[0].cwd) if len(roots) == 1 else ls[0].cwd if not roots else None
    for ln in a["out"].split("\n")[:5000]:
        if ln.endswith(":") and len(ln) > 1:
            at = ix.norm(ln[:-1], ls[0].cwd)
        m = re.match(r"-\S{9}\S?\s+\d+\s+\S+\s+\S+\s+(\d+)\s", ln)
        n = _LS.match(ln) if m else None
        if n and (at or len(roots) > 1):
            p = ix.norm(n.group(2), ls[0].cwd) if roots and (n.group(2) in roots or itself(n.group(2))) else ix.norm(n.group(2), at) if at else None
            if p:
                out[p] = int(m.group(1))
    return out


_INTO = re.compile(r">>?\|?\s*(?!/dev/null|&)[\w~./'\"]")


class Seen:
    """What Claude had seen in a folder before it was deleted: files it read or wrote there, and what `ls`, `find` and Glob had printed."""

    def __init__(self, ix):
        self.ix, self.memo, self.looks, self.numbers, self.times = ix, {}, {}, None, []
        self.wrote = {}

    def _listing(self, c):
        """-> [(path, is a folder)] printed by one call"""
        if c.id in self.memo:
            return self.memo[c.id]
        out, a = [], self.ix.answer(c)
        lines = a["out"].split("\n")[:5000] if a["status"] == "ran" else []
        if c.tool == "Glob":
            more = a["more"] or {}
            out = [(self.ix.norm(x.replace("\\", "/") if rw.ON[0] else x, c.cwd), False) for x in (more.get("filenames") or lines) if isinstance(x, str) and 0 < len(x) < 1000 and ("/" in x or rw.ON[0])]
        elif lines and rw.ON[0] and c.tool == "PowerShell":
            out = [(self.ix.norm(n, self.ix.norm(at)), d) for at, n, d, _ in win.table(lines, c.cwd)]
        elif lines:
            cmds = self.ix.cmds(c)
            ls = [k for k in cmds if k.prog in ("ls", "gls")]
            only = len(ls) == 1 and all(k is ls[0] or k.prog in ("cd", "true") for k in cmds)
            if ls and "\0" not in (ls[0].cwd or ""):
                roots, itself = [w for w in _after_flags(ls[0].args) if "$" not in w], _lists_itself(ls[0], lines)
                at = self.ix.norm(roots[0], ls[0].cwd) if len(roots) == 1 else ls[0].cwd if not roots else None
                for ln in lines:
                    if ln.endswith(":") and len(ln) > 1 and not _LS.match(ln):
                        at = self.ix.norm(ln[:-1], ls[0].cwd)
                        continue
                    m = _LS.match(ln)
                    name = m.group(2) if m else ln if only and ln and not ln.startswith("total ") and len(ln) < 256 else None
                    if name is None or name in (".", ".."):
                        continue
                    name = name.split(" -> ")[0].rstrip("/*@")
                    if itself(name):                     # `ls -l docs/a.md` prints the file, not what lies in it
                        out.append((self.ix.norm(name, ls[0].cwd), bool(m) and m.group(1) == "d"))
                        continue
                    if at is None:
                        continue
                    out.append((self.ix.norm(name, at), bool(m) and m.group(1) == "d"))
            for k in cmds:
                if "\0" in (k.cwd or "") or not (k.prog in ("find", "fd") or k.prog == "rg" and {"-l", "--files", "--files-with-matches"} & set(k.args) or
                                                 k.prog == "git" and git_sub(k.args)[0] == "ls-files"):
                    continue
                roots = tuple(r.rstrip("/") + "/" for r in rd._find_roots(k.args) if "$" not in r) if k.prog == "find" else ("",)
                for ln in lines:
                    if ln.startswith(roots) and _A_PATH.match(ln):
                        out.append((self.ix.norm(ln, k.cwd), False))
                break
        self.memo[c.id] = out
        return out

    def under(self, folder, call, only=None, deep=True):
        """-> ({path: when it was last seen}, folders among them) for things inside `folder` before the call"""
        got, dirs, pre = {}, set(), folder.rstrip("/") + "/"
        for p in self.ix.under(folder):
            if p == folder:
                continue                                 # a file of that very name, deleted with `rm -r`
            t = [c.ts for c in self.ix.paths()[p] if c.ts < call.ts]
            if t:
                got[p] = t[-1]
        if call.sess not in self.wrote:                  # what a command wrote with `>`
            wrote = [(self.ix.norm(w, k.cwd), c.ts) for c in self.ix.by_sess[call.sess] if c.tool in SHELL and ">" in c.text and _INTO.search(c.text) for k in self.ix.cmds(c)
                                     if ">" in k.seg and "\0" not in (k.cwd or "") for w in (_redirs(k.seg) if k.into is None else k.into) if "$" not in w and not w.startswith("&")]
            self.wrote[call.sess] = sorted((p, i, t) for i, (p, t) in enumerate(wrote))      # by their names: the files of one folder stand together
        wrote, i, inside = self.wrote[call.sess], bisect.bisect_left(self.wrote[call.sess], (pre,)), []
        while i < len(wrote) and wrote[i][0].startswith(pre):
            inside.append((wrote[i][1], wrote[i][0], wrote[i][2]))
            i += 1
        for _, p, t in sorted(inside):
            if t <= call.ts and t > got.get(p, ""):      # also one that had been deleted before, and was made anew
                got[p] = t
        base = posixpath.basename(folder)
        if call.sess not in self.looks:
            looks = [c for c in self.ix.by_sess[call.sess] if c.tool == "Glob" or c.tool in SHELL and re.search(r"\b(?:ls|find|fd|rg|tree|ls-files)\b" if not rw.ON[0] else r"(?i)\b(?:ls|find|fd|rg|tree|ls-files|dir|gci|get-childitem)\b", c.text)]
            if self.numbers is None:
                self.numbers, self.times = {c.id: i for i, c in enumerate(self.ix.calls)}, [c.ts for c in self.ix.calls]      # no `key=` in bisect: the one file runs on Python 3.9 too
            at = collections.defaultdict(list)           # None: every Glob, a folder: the numbers of the lines that ran in it
            for c in looks:
                at[None if c.tool == "Glob" else c.cwd].append(self.numbers[c.id])
            self.looks[call.sess] = {self.numbers[c.id] for c in looks}, at
        looks, at = self.looks[call.sess]
        end = bisect.bisect_left(self.times, call.ts)
        last, named = set(), self.ix.words().having(base)
        for i in range(bisect.bisect_left(named, end) - 1, -1, -1):      # the last 60 of all are among the last 60 of each kind
            if named[i] in looks:
                last.add(named[i])
                if len(last) >= 60:
                    break
        for cwd, n in at.items():
            if cwd is None or (cwd + "/").startswith(pre) or pre.startswith(cwd + "/"):
                i = bisect.bisect_left(n, end)
                last.update(n[max(0, i - 60):i])
        for c in (self.ix.calls[i] for i in sorted(last, reverse=True)[:60]):
            for p, d in self._listing(c):
                if p.startswith(pre):
                    got.setdefault(p, c.ts)
                    if d:
                        dirs.add(p)
        got = {p: t for p, t in got.items() if (deep or "/" not in p[len(pre):]) and (not only or any(fits(posixpath.basename(p).lower(), o.lower()) for o in only))}
        return got, dirs


def _only_if_absent(p, text):
    """`[ -f b ] || cp a b`, `if [ ! -e b ]; then cp a b`: put there only when nothing was"""
    name = r"[\"']?[^\s;|&\]\"']*" + re.escape(posixpath.basename(p)) + r"[\"']?\s*\]{0,2}\s*"
    return posixpath.basename(p) in text and bool(re.search(r"(?:\[|\btest)\s+-[efs]\s+%s\|\||(?:\[|\btest)\s+!\s+-[efs]\s+%s(?:&&|;?\s*then)" % (name, name), text[:20000]))


def _backed_up(x, call):
    """`mv -b`: the one before is kept under another name. Move-Item without -Force puts nothing over a file"""
    top = x.get("top") or call.text or ""
    return bool(re.search(r"\s(?:-[a-zA-Z]*[bn][a-zA-Z]*|--backup\S*|--no-clobber)(?=\s)", top)) or call.tool == "PowerShell" and x["act"] == "moved" and not re.search(r"(?i)\s-fo(?:r|rc|rce)?\b", call.text or "")


class _Left(dict):
    """path -> (when it left its place, was all under it gone too): the last time; all: every time"""

    def __init__(self):
        super().__init__()
        self.all = collections.defaultdict(list)

    def __setitem__(self, p, at):
        super().__setitem__(p, at)
        self.all[p].append(at)


class Places:
    """Where each file lay, step by step: the moves, copies and deletes of the history in their order. What lay in a folder when it was deleted is then known also of
    files that had been moved there, and one that had left before is not counted. inside: item -> {path: when it was last seen}; was: new place -> [(old place, call,
    number of the program in its line)], for the text of a file under the name it had."""

    def __init__(self, ix, seen, events):
        self.ix, self.seen = ix, seen
        self.was, self.keys, self.left, self.inside, self.told, self.copies = {}, [], _Left(), {}, set(), set()
        self.might, self.later = {}, collections.defaultdict(list)      # might: the same as was, of a line that may not have run; later: path -> when a command took it
        self.made = {}                                   # folders made by `mkdir`, and when
        steps = []
        for i, e in enumerate(events):
            steps += [((e["call"].ts, x.get("nth", 0), j), e, x) for j, x in enumerate(e["items"])]
        ix.progress.stage("places", len(ix.calls))
        for i, c in enumerate(ix.calls):
            ix.progress.done = i // 2                    # one half of it; the steps themselves are the other
            if c.tool not in SHELL or not c.text or not ("mkdir" in c.text or re.search(r"\bcp\b", c.text) or rw.ON[0] and win.MAKES.search(c.text)) or ix.answer(c)["status"] not in ("ran", "failed"):
                continue
            ran = ix.answer(c)["status"] == "ran"
            try:
                for n, k in enumerate(ix.cmds(c)):
                    if "\0" in (k.cwd or "") or k.prog not in ("mkdir", "cp") or ix.how(c, k) == "never":
                        continue
                    if k.prog == "mkdir" and (ran or "mkdir:" not in ix.answer(c)["out"]):      # `mkdir -p x && mv ...` that ended with an error of mv
                        for w in _after_flags(k.args, {"-m"}):
                            for p in _braces(w) if "$" not in w else ():
                                p = ix.norm(p, k.cwd)
                                while len(p) > 1 and p != "//":
                                    self.made.setdefault(p, []).append((c.ts, n))
                                    p = posixpath.dirname(p) if any(re.match(r"-[a-z]*p|--parents", x) for x in k.args) else ""
                    elif k.prog == "cp" and (ran or not re.search(r"(?m)(?:^|[\s/:])cp: ", ix.answer(c)["out"])):
                        e = {"call": c, "status": "ran", "script": None, "project": ""}
                        steps += [((c.ts, n, j), e, dict(x, act="copied", cwd=k.cwd, maybe=bool(x.get("maybe")) or ix.how(c, k) == "maybe", path=ix.norm(x["path"]) if rw.ON[0] and x["path"] else x["path"])) for j, x in enumerate(_mv(k, list(k.args), ix.home))]
            except Exception:      # noqa: BLE001
                ix.skip(c)
        self.within, self.gits = {}, None                # within: (item, a folder the command printed) -> what was known in it
        self.went = None                                 # path -> when it was moved away (went_on)
        self.over = []                                   # [(event, item)]: a file that a move or a copy was put over
        self.rules = []                                  # the same for a pattern or a rule: (when, folder, name)
        for at, e, x in steps:
            if x["act"] in ("copied", "undone") or not x["path"]:
                continue
            if x["kind"] == "name":
                self.later[x["path"]].append((at[:2], bool(x["tree"]) or x["act"] == "moved"))
            else:
                up = posixpath.dirname(re.split(r"[*?\[]", x["path"])[0] + "x") if x["kind"] == "glob" else x["path"]
                self.rules.append((at[:2], up.rstrip("/") + "/", posixpath.basename(x["path"]) if x["kind"] == "glob" and not x["tree"] else "*"))
        for i, (at, e, x) in enumerate(sorted(steps, key=lambda s: s[0])):
            ix.progress.done = len(ix.calls) // 2 + i * len(ix.calls) // (2 * len(steps))
            try:
                self._step(at[:2], e, x)
            except Exception:      # noqa: BLE001
                ix.skip(e["call"])

    def _lies(self, p, since, only_left=False):
        """Seen there at that moment, and not gone from there since"""
        q = p
        while len(q) > 1 and q != "//":
            t = self.left.get(q)
            if t and t[0] > since and (q == p or t[1]):
                return False
            q = posixpath.dirname(q)
        return True

    def again(self, p, call, n):
        """After that command something put a file there: Claude wrote or read it, another was moved there, or git brought files back"""
        if any(c.ts > call.ts for c in self.ix.paths().get(p, ())) or any((c.ts, k) > (call.ts, n) for d in (self.was, self.might) for _, c, k in d.get(p, ())):
            return True
        if self.gits is None:
            self.gits = [(c, rv.git_root(c.cwd)) for c in self.ix.calls if c.tool in SHELL and c.text and _BACK.search(c.text) and self.ix.answer(c)["status"] in ("ran", "failed")]
        return any(c.ts > call.ts and (rd._under(p, root) or "-C" in c.text or "cd " in c.text) or c is call and any(j > n and k.prog == "git" and _BACK.search("git " + " ".join(k.args)) for j, k in enumerate(self.ix.cmds(c)))
                   for c, root in self.gits)

    def went_on(self, p, at):
        """It surely was moved away after that moment, itself"""
        if self.went is None:
            self.went = collections.defaultdict(list)
            for new, got in self.was.items():
                for o, c, n in got:
                    if (new, c.id, n) not in self.copies:
                        self.went[o].append((c.ts, n))
        return any(t > at for t in self.went.get(p, ()))

    def _put(self, e, x, old, new, at, call, maybe):
        self.over.append((e, _item("replaced", posixpath.basename(new), new, by=old, nth=at[1], top=x.get("top") or "", cwd=x.get("cwd") or "", maybe=maybe,
                                   junk=junk(new, e["project"] or rv.git_root(call.cwd), self.ix.home))))

    def _held(self, p, call, at):
        """A file lay there just before this step, by the history, and the disk does not say that it still does"""
        since = max([(c.ts, -1) for c in self.ix.paths().get(p, ()) if c.ts < call.ts] + [(c.ts, n) for _, c, n in self.was.get(p, ()) if (c.ts, n) < at], default=None)
        return since is not None and self._lies(p, since) and stands(p, call.ts) != "kept"

    def _by_another(self, p, at, since):
        """Another command can have taken it from its place after it was seen there"""
        q = p
        while len(q) > 1 and q != "//":
            if any(t != at and t > since and (q == p or tree) for t, tree in self.later.get(q, ())):
                return True
            q = posixpath.dirname(q)
        return any(t != at and t > since and p.startswith(up) and fits(posixpath.basename(p), name) for t, up, name in self.rules)

    def swept(self, p, at):
        """After that moment a command took everything there, or what fits a pattern: this one too, if it was there"""
        q = p
        while len(q) > 1 and q != "//":
            if any(t > at and (q == p or tree) for t, tree in self.later.get(q, ())):
                return True
            q = posixpath.dirname(q)
        return any(t > at and p.startswith(up) and fits(posixpath.basename(p), name) for t, up, name in self.rules)

    def _took(self, p, call, at):
        """The line may not have run, and the disk tells: the file lay there before it, is not there now, and nothing else can have taken it"""
        if not rw.placed(p) or stands(p, call.ts):
            return False
        since = max([(c.ts, -1) for c in self.ix.paths().get(p, ()) if c.ts < call.ts] + [(c.ts, n) for _, c, n in self.was.get(p, ()) if (c.ts, n) < at], default=None)
        return since is not None and self._lies(p, since) and not self._by_another(p, at, since)

    def files(self, folder, call, n, only=None, deep=True):
        got, _ = self.seen.under(folder, call, only, deep)
        got = {p: (t, -1) for p, t in got.items()}
        pre = folder.rstrip("/") + "/"
        i = bisect.bisect_left(self.keys, pre)
        while i < len(self.keys) and self.keys[i].startswith(pre):
            p = self.keys[i]
            i += 1
            if not deep and "/" in p[len(pre):] or only and not any(fits(posixpath.basename(p).lower(), o.lower()) for o in only):
                continue
            t = max(((c.ts, k) for _, c, k in self.was[p] if (c.ts, k) < (call.ts, n)), default=None)
            if t:
                got[p] = max(got.get(p, t), t)
        left = {}
        for p, t in got.items():
            if self.ix.anew and not self._lies(p, t) and (p in self.ix.paths() or p in self.was):    # it was deleted: did a command make it anew after that; asked where a text is known
                at = self.gone_since(p, t[0], t[1])
                it = self.ix.anew(p, at, (call.ts, n)) if at and at < (call.ts, n) else None
                t = (it[0].ts, it[1]) if it else t
            if self._lies(p, t):
                left[p] = t
        return left, len(left) < len(got)

    def gone_since(self, p, ts, n=-1):
        """The first moment after this one when it surely left its place, itself or with its folder; None: it did not"""
        q, best = p, None
        while len(q) > 1 and q != "//":
            for at, tree in self.left.all.get(q, ()):
                if at > (ts, n) and (q == p or tree) and (best is None or at < best):
                    best = at
            q = posixpath.dirname(q)
        return best

    def known(self, p, call):
        return any(c.ts < call.ts for c in self.ix.paths().get(p, ())) or p in self.was

    def _taken(self, x, call, n):
        at = call.ts, n
        """The files a pattern or a rule takes -> ({path: when last seen}, was something of it gone before)"""
        if x["kind"] == "glob":
            got, told = self.files(posixpath.dirname(re.split(r"[*?\[]", x["path"])[0] + "x"), call, n)
            want = x["path"].split("/")
            return {p: t for p, t in got.items() if (len(p.split("/")) == len(want) or x["tree"] and len(p.split("/")) > len(want)) and
                    all(fits(a, b, not x.get("plain")) and not (a[:1] == "." and b[:1] in "*?[") for a, b in zip(p.split("/"), want))}, told
        if x["kind"] == "find" and x.get("find"):
            got, told = self.files(x["path"], call, n)
            out = {}
            for p, t in got.items():
                hit = deletedrule.takes(*x["find"], x.get("whole"), p[len(x["path"].rstrip("/")) + 1:])
                if hit or hit is None and self._took(p, call, at):      # the rule cannot be worked out here (a date, a size): a file that is not there any more
                    out[p] = t
            return out, told
        return self.files(x["path"], call, n, x.get("only"), x["kind"] == "find")

    def _step(self, at, e, x):
        call, act = e["call"], x["act"]
        if x["path"] is None and not x["names"] or act == "undone":
            return
        if act in ("moved", "copied"):
            if e["script"] or e["status"] not in ("ran", "failed"):
                return
            keeps = x.get("maybe") and _backed_up(x, call)
            pairs, sure = self._pairs(x, call, at[1]), x["names_from"] == "printed"
            if act == "moved":
                stay = [old for old, _ in pairs if stands(old, call.ts) == "kept"]
                if not pairs and x["kind"] == "name" and stands(x["path"], call.ts) == "kept":
                    stay = [x["path"]]
                x["stays"], pairs = stay, [p for p in pairs if p[0] not in stay]
                if stay and x["kind"] == "name":         # `robocopy a b /MOV`: a part of the folder went, a part of it is there
                    self.inside[id(x)] = {old: call.ts for old, _ in pairs if old != x["path"]}
                if stay and not pairs:
                    return
            if e["status"] == "failed" and (re.search(r"(?m)(?:^|[\s/:])(?:mv|cp): ", self.ix.answer(call)["out"]) or re.match(r"(?i)\s*(?:robocopy|rsync)\b", x.get("top") or "")):
                return
            if act == "moved":
                if x["kind"] != "name":
                    self.inside[id(x)] = {old: call.ts for old, _ in pairs}
                if x.get("maybe") and not sure:          # the disk may tell: it is gone from its place, and nothing else took it
                    x["maybe"] = x["kind"] != "name" or not all(self._took(p, call, at) for p in [p[0] for p in pairs] or [x["path"]])
            if x.get("maybe") and not sure:
                for old, new in pairs:
                    if new and new != old:
                        if not keeps and self._held(new, call, at) and not _only_if_absent(new, call.text or ""):
                            self._put(e, x, old, new, at, call, True)
                        self.might.setdefault(new, []).append((old, call, at[1]))
                return
            for old, new in pairs:
                if new and new != old:
                    if self._held(new, call, at) and not _backed_up(x, call):
                        self._put(e, x, old, new, at, call, False)
                    if new not in self.was:
                        bisect.insort(self.keys, new)
                    self.was.setdefault(new, []).append((old, call, at[1]))
                    if act == "copied":
                        self.copies.add((new, call.id, at[1]))
                if act == "moved":
                    self.left[old] = at, False
            if act == "moved" and x["kind"] == "name":
                self.left[x["path"]] = at, True
            return
        for p in [self.ix.norm(p) for p, _ in x["names"]] if act == "deleted" and not e["script"] else ():
            got, _ = self.files(p, call, at[1])
            if got:
                self.within[id(x), p] = {q: t[0] for q, t in got.items()}
        if x["kind"] in ("clean", "sync", "stash"):
            for p, _ in x["names"] if not e["script"] and not x.get("maybe") else ():
                self.left[self.ix.norm(p)] = at, True
            return
        if x["names"]:
            got, told = {}, False
        elif x["kind"] == "name":
            got, told = self.files(x["path"], call, at[1]) if x["tree"] and not x.get("link") else ({}, False)
        else:
            got, told = self._taken(x, call, at[1]) if x["kind"] in ("glob", "find", "list") else ({}, False)
        if not e["script"]:
            if x["kind"] == "name" and not x.get("link") and not got and stands(x["path"], call.ts) == "kept":
                x["stays"] = [x["path"]]
                return
            x["stays"] = [p for p in got if stands(p, call.ts) == "kept"]
            got = {p: t for p, t in got.items() if p not in x["stays"]}
            if x.get("maybe") and x["names_from"] != "printed":
                x["maybe"] = x["kind"] != "name" or not all(self._took(p, call, at) for p in list(got) or [x["path"]])
        self.inside[id(x)] = {p: t[0] for p, t in got.items()}
        if told and not got:
            self.told.add(id(x))
        mine = list(got) + [x["path"]] * (x["kind"] == "name")
        if x["junk"] and (x["junk"] == "made" and any(p in self.was or p in self.might for p in mine) or any(self._from_elsewhere(p, e["project"]) for p in mine)):
            x["junk"] = ""                               # a person's files were put in there first
        if e["script"] or x.get("maybe"):
            return                                       # whether its line ran is not known
        for p in got:
            self.left[p] = at, False
        for p, _ in x["names"]:
            self.left[self.ix.norm(p)] = at, True
        if x["kind"] == "name":
            self.left[x["path"]] = at, True

    def _from_elsewhere(self, p, project):
        """The file came there by a move, and from a place that is no cache and no temporary folder"""
        for _ in range(12):
            came = self.was.get(p)
            if not came or (p, came[-1][1].id, came[-1][2]) in self.copies:
                return False
            p = came[-1][0]
            if not junk(p, project, self.ix.home):
                return True
        return False

    def _pairs(self, x, call, n):
        """[(old place, new place or None)] of one word of `mv` or `cp`"""
        dest = self.ix.norm(x["dest"]) if x["dest"] else None
        if x["names"]:                                   # the command itself said what went where
            out = []
            for p, to in x["names"]:
                p, up = self.ix.norm(p), x.get("dest_up") or x["dest"]
                q = self.ix.norm(rd.abspath(to, up, self.ix.home)) if up and to else None
                if q and dest and posixpath.basename(q) == posixpath.basename(dest) and not self.known(q, call) and posixpath.basename(q) != posixpath.basename(p):
                    q = dest
                out.append((p, q and (q if posixpath.basename(q) == posixpath.basename(p) or "." in posixpath.basename(q) else q + "/" + posixpath.basename(p))))
            return out
        if x["kind"] == "name":
            src, got = x["path"], self.files(x["path"], call, n)[0]
            to = dest if x.get("contents") else self._target(src, dest, x.get("into"), call, n) if dest else None
            return [(p, to and to + p[len(src):]) for p in got] + ([(src, to)] if self.known(src, call) or not got and "." in posixpath.basename(src) else [])
        if x["kind"] not in ("glob", "find"):
            return []
        got = self._taken(dict(x, tree=True), call, n)[0]
        cut = len(x["path"].split("/")) - 1 if x["kind"] == "glob" else None      # `mv a/* b/`: what lies in a folder it takes goes with the folder
        one = x["kind"] == "glob" and dest and not x.get("slash_dest") and not self._folder(dest, call, n) and len({p.split("/")[cut] for p in got}) == 1
        return [(p, dest and (dest + "/" + ("/".join(p.split("/")[cut:]) if cut is not None else posixpath.basename(p)) if not one or x.get("to_folder") else dest + "/".join([""] + p.split("/")[cut + 1:]))) for p in got]

    def _made(self, p, call, n):
        """`mkdir` made it, and nothing took it away since"""
        t = max((t for t in self.made.get(p, ()) if t < (call.ts, n)), default=None)
        return t is not None and self._lies(p, t)

    def _folder(self, p, call, n):
        """Was it a folder then, as far as the history tells"""
        return bool(self._made(p, call, n)) or bool(self.files(p, call, n)[0]) or _on_disk(os.path.isdir, p) and p not in self.was and not self.known(p, call)

    def _target(self, src, dest, into, call, n):
        """`mv a b`: is it b, or b/a, because b was a folder?"""
        inner = dest + "/" + posixpath.basename(src)
        if into or _on_disk(os.path.isfile, inner) or _on_disk(os.path.isdir, inner):
            return inner
        return inner if self._made(dest, call, n) or self.files(dest, call, n)[0] or self._emptied(dest, call, n) else dest

    def _emptied(self, folder, call, n):
        """What was known in it is gone, and the folder itself is not"""
        got, _ = self.seen.under(folder, call)
        last = max(got.values(), default="")
        gone = self.gone_since(folder, last) if last else (call.ts, n)
        return gone is None or gone >= (call.ts, n) and bool(last)


# ---------------------------------------------------------------- is it worth a line of its own
_LITTER = re.compile(r"(^|/)(\.DS_Store|[^/]*\.(pyc|pyo|tmp|swp|tsbuildinfo|log|pid|lock)|\.coverage|npm-debug\.log[^/]*|[^/]*~)$")


def junk(path, cwd_project, home):
    """ "build" (dependencies, caches, build output), "temp", or "" . The folder the project itself lies in says nothing of what is inside it."""
    if not path:
        return ""
    if re.search(r"/\.?Trash(/|$)", path):
        return ""                                        # emptying the Trash is a loss
    if rd._tmp(path) or path.startswith(("/dev/shm/", "/run/user/", "/c/tmp/", "/c/temp/")) or "/AppData/Local/Temp" in path:
        return "" if cwd_project and rd._tmp(cwd_project) and rd._under(path, cwd_project) and path != cwd_project and not junk("/x" + path[len(cwd_project):], "", "") else "temp"
    root = next((r for r in (cwd_project, home) if r and r != "/" and rd._under(path, r)), "")
    rel = path[len(root):]
    if path == cwd_project:
        return ""
    if rd._temp(rel or "/"):
        return "temp" if re.search(r"/(tmp|temp|Temp|\.tmp|scratch|scratchpad)(/|$)", rel) else "build"
    return "temp" if rd._tempname(path) else "build" if _LITTER.search(path) and root == cwd_project else ""


_MAKES = re.compile(r">|\b(?:mkdir|touch|cp|clone|tee|install|worktree|mv|curl|wget|-o)\b")


_WORD = re.compile(r"[\w.\-]+")


class Made:
    """Did Claude itself make this earlier in the same session? Said only when the history shows it made, and nothing of it seen before that."""

    def __init__(self, ix):
        self.ix, self.memo, self.can, self.found, self.words, self.given = ix, {}, {}, {}, {}, collections.defaultdict(list)      # given: session -> folders that files were moved into

    def _makes(self, c):
        if c.id in self.memo:
            return self.memo[c.id]
        out = []
        if c.tool == "Write":
            a = self.ix.answer(c)
            more = a["more"] or {}
            if a["status"] == "ran" and (more.get("type") == "create" or "type" not in more and not more.get("originalFile")):
                out = [c.path]
        elif c.tool in SHELL:
            cmds = self.ix.cmds(c)
            for k in cmds:
                if "\0" in (k.cwd or ""):
                    continue
                to = (_redirs(k.seg) if k.into is None else list(k.into)) if ">" in k.seg else []
                if k.prog in ("touch", "tee", "mkdir"):
                    to += _after_flags(k.args, {"-m", "-t", "-r", "-d"})
                elif k.prog in ("cp", "install") and len(k.args) > 1:
                    to += _after_flags(k.args)[-1:]
                elif k.prog in ("curl", "wget"):
                    to += [k.args[i + 1] for i, x in enumerate(k.args[:-1]) if x in ("-o", "--output", "-O", "--output-document")]
                out += [self.ix.norm(w, k.cwd) for w in to if w and "$" not in w and "`" not in w and not w.startswith("&")]
            out += [self.ix.norm(x) for x in rd.makes(cmds, self.ix.home) if x.startswith("/")]
        self.memo[c.id] = out
        return out

    def by_claude(self, path, call, project):
        home, p = self.ix.home, self.ix.norm(path)
        rel = p[len(home):].strip("/") if home and p.startswith(home + "/") else None
        if p.count("/") < 2 or p in (home, project) or rel is not None and "/" not in rel and (rel in rd._PERSONAL or rel.startswith(".")):
            return False
        if any(rd._under(d, p) or rd._under(p, d) for d in self.given[call.sess]):
            return False                                 # a person's files were moved in there
        ups, start = [p], self.ix.by_sess[call.sess][0].cwd      # the folder the session began in, and those above it, were there
        while len(ups) < 6 and (u := posixpath.dirname(ups[-1])) not in ("/", home, project, "") and u.count("/") > 1 and not rd._under(start, u):
            ups.append(u)
        names, before = [posixpath.basename(u) for u in ups], False
        if self.ix.under(p):                             # a file Claude read, wrote or edited lies there: work, not litter, whoever made the folder
            return False
        calls, text, starts = self._session(call.sess)
        hits = set()                                     # the calls whose text names it: one search in one long text for each name
        for n in names:
            if (call.sess, n) not in self.found and _WORD.fullmatch(n):
                if call.sess not in self.words:
                    w_ = self.words[call.sess] = collections.defaultdict(list)
                    for i, c in enumerate(calls):
                        for w in set(_WORD.findall(c.path or c.text)):
                            w_[w].append(i)
                self.found[call.sess, n] = self.words[call.sess].get(n, [])
            if (call.sess, n) not in self.found:
                got, at = [], text.find(n)
                while at >= 0:
                    i = bisect.bisect_right(starts, at) - 1
                    got.append(i)
                    at = text.find(n, starts[i + 1]) if i + 1 < len(starts) else -1
                self.found[call.sess, n] = got
            hits.update(self.found[call.sess, n])
        if any(rd._under(m, p) for i in self.found[call.sess, names[0]] if calls[i].text and "<<" in calls[i].text for m in self._makes(calls[i])):
            return False                                 # the same, written with `cat > f <<EOF`
        for i in sorted(hits):
            c = calls[i]
            if c.ts > call.ts or c is call:
                break
            if c.path:
                if c.tool == "Write" and c.path in ups and c.path in self._makes(c):
                    return not before and _near(c.ts, call.ts)
                if c.path == p or c.path.startswith(p + "/") and c.tool != "Write":
                    before = True                        # it was there, read or edited, before anything shows it made
            elif any(m in ups for m in self._makes(c)) and self.ix.answer(c)["status"] in ("ran", "failed"):
                return not before and _near(c.ts, call.ts)
        return False

    def _session(self, sess):
        """The calls of a session that can have made or read a file, and their texts in one"""
        if sess not in self.can:
            calls = [c for c in self.ix.by_sess[sess] if c.path or c.tool in SHELL and _MAKES.search(c.text)]
            texts = [c.path or c.text for c in calls]
            starts, at = [], 0
            for t in texts:
                starts.append(at)
                at += len(t) + 1
            self.can[sess] = calls, "\0".join(texts), starts
        return self.can[sess]


def _near(made, gone):
    """Within a day: what Claude made last week a person may have come to need."""
    f = datetime.datetime.fromisoformat
    return f(gone[:19]) - f(made[:19]) <= datetime.timedelta(days=1)


# ---------------------------------------------------------------- scripts
def _script_of(c, home):
    """The file of code this program runs, by its name on the line; None for none."""
    if "\0" in (c.cwd or ""):
        return None
    if rw.ON[0] and (w := win.script_of(c)):
        return None if "$" in w else rd.abspath(w, c.cwd, home)
    if c.prog in rd.INTERP or c.prog in rd.SHELLS or c.prog in ("source", "."):
        if any(a in ("-c", "-e", "-n", "--eval", "--check", "-m") or re.fullmatch(r"-[a-z]*c", a) for a in c.args[:4]):
            return None
        w = next(iter(_after_flags(c.args)), "")
    else:
        w = next((x for x in _words(c.seg)[:12] if x == c.prog and re.search(r"\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)$", x) or x.endswith("/" + c.prog) and x[0] in "./~"), None)
        if w and re.match(r"^/(usr|bin|sbin|opt|System|Library)/|.*/(node_modules/\.bin|\.?venv/bin)/", w):
            return None
    if not w or "$" in w or "`" in w or w == "-":
        return None
    return rd.abspath(w, c.cwd, home)


def _numbered(text, args):
    """The script's `$1`, `$2` ... when the run gave them as plain words."""
    if not args or re.search(r"(?m)^\s*(?:set\s+--|shift\b)", text):
        return text
    return re.sub(r"\$\{?([1-9])\}?(?!\w)", lambda m: args[int(m.group(1)) - 1] if int(m.group(1)) <= len(args) and re.fullmatch(r"[\w./~+@-]+", args[int(m.group(1)) - 1]) else m.group(0), text)


@functools.lru_cache(maxsize=256)
def _acts(text):
    return bool(_ACTS.search(text))


def script_items(path, text, args, cwd, home):
    """-> [(item, line number, the line)] of a script's text"""
    if not _acts(text):
        return []
    told = win.script_text(path, text, home) if rw.ON[0] else None
    if re.search(r"\.(py|js|mjs|cjs|ts|rb|pl)$", path) or re.match(r"#!.*\b(python|node|ruby|perl)", text):
        return code_items(text, cwd, home)
    if told is None and re.search(r"\.\w{1,5}$", path) and not re.search(r"\.(sh|bash|zsh|command|ksh)$", path) or "\0" in text:
        return []
    out = []
    lines = text.split("\n")
    for c in rd.commands(_numbered(text if told is None else told, args), cwd, home, cwd):
        got = program_items(c, home)
        if got:
            for x in got:
                x["cwd"] = c.cwd if "\0" not in (c.cwd or "") else ""
            word = (_words(c.seg) or [""])[0]
            n = next((i for i, ln in enumerate(lines, 1) if c.top.strip()[:60] and c.top.strip()[:60] in ln), None) or \
                next((i for i, ln in enumerate(lines, 1) if re.search(r"\b%s\b" % re.escape(c.prog or word), ln) and not ln.lstrip().startswith("#")), 0)
            if told is not None:
                out += [(x, n, lines[n - 1].strip() if n else c.top.strip()) for x in got for n in [win.line_of(lines, x["word"])]]
                continue
            out += [(x, n, lines[n - 1].strip() if n else c.top.strip()) for x in got]
    return out[:60]


# ---------------------------------------------------------------- all of it
def _act_lines(words):
    """-> ({the lines _ACTS finds by one word}, {the lines with `git`, where it has to look for the rest}): each different word is asked once, not each line"""
    acts, git = set(), set()
    for w, n in words.of.items():
        if _ACTS.fullmatch(w):
            acts.update(n)
        elif _GIT.fullmatch(w):
            git.update(n)
    return acts, git


def find(ix, since, text_of=None, deadline=None, name=""):
    """-> [event, ...] newest first. event: {call, project, items, status, asked, script}. text_of(path, call) -> the text of a script as the history holds
    it, or None. Every command is read by its own; one that cannot be read is counted in ix.stats. name: what a person asks for: the lines with this word come first."""
    out, made, home = [], Made(ix), ix.home
    acts, git = _act_lines(ix.words())
    number = {c.id: i for i, c in enumerate(ix.calls)}
    ix.paths()                                           # looks through the whole history once: never inside the time of one step, which would then lose its neighbours
    order = [c for x in sorted(ix.by_sess.values(), key=lambda x: x[-1].ts, reverse=True) for c in x if c.ts >= since]      # the newest session first: time may run out
    if name:
        order.sort(key=lambda c: name not in (c.text or str(c.inp)).casefold())
    ix.progress.stage("find", len(order))
    for i, c in enumerate(order):
        ix.progress.done = i
        if c.inp is not None:
            if not _MCP_ACT.search(c.tool.split("__")[-1]):
                continue
            got = c
        elif c.tool not in SHELL or not c.text or not (number[c.id] in acts or number[c.id] in git and _ACTS.search(c.text) or _RUNS.search(c.text) or rw.ON[0] and win.RUNS.search(c.text)):
            continue
        else:
            got = None
        if deadline is not None and time.time() > deadline:
            ix.stats["not_looked_at"] += 1
            ix.left_out = max(ix.left_out, c.ts)
            continue
        ix.stats["looked_at"] += 1
        project = rv.git_root(c.cwd)
        try:
            with hard(3.0):
                events = [(_mcp(ix, c), None)] if got is not None else _of_call(ix, c, project, home, text_of)
        except Exception:      # noqa: BLE001
            ix.skip(c)
            continue
        try:
            for items, script in events:
                if not items:
                    continue
                a = ix.answer(c)
                if a["status"] == "refused":
                    ix.stats["refused"] += 1
                    continue
                if rw.ON[0] and script is None and c.tool == "Bash" and win.CMD_ONLY_OPENED in a["out"]:
                    items = [x for x in items if not win.CMD_IN_BASH.match(x.get("top") or "")]
                if script is None:
                    items = [x for x in items if not _took_nothing(x, a, c.text)]
                items, absent, kept, told = _not_done(items, a) if script is None else (items, 0, 0, False)
                if script is None and "git" in (c.text or "") and re.search(r"\bgit\b[^\n;|&]*\srm\b", c.text):
                    items = _git_said(items, a["out"])
                gone = _CD_NO.search(a["out"]) if "cd:" in a["out"] else None
                if gone:                                     # `cd x` did not work, and the line went on in the folder before
                    items = [_stayed(x, (gone.group(1) or gone.group(2)).strip("'\"")) for x in items]
                ix.stats["was_not_there"] += absent
                if not items:
                    continue
                for x in items:
                    p = ix.norm(x["path"]) if x["path"] else None
                    if p and x["kind"] == "glob" and only_brackets(p) and ix.under(p):      # `rm app/[id]/page.tsx`, and the history knows a file of that very name
                        x["kind"] = "name"
                    if p and x["kind"] == "name":
                        x["link"] = any(a == p and t0 <= c.ts <= t1 for a, _, t0, t1 in ix.links())
                        p = p if x["link"] else ix.same(p, c.ts)
                    x["path"] = p
                    x["junk"] = junk(p, project, home) if x["kind"] not in ("undone", "stash", "clean", "sync") and not (x["kind"] == "var" and p is None) else ""
                    if x["junk"] == "temp" and not rd._tmp(p) and x["kind"] in ("name", "glob", "find") and any(by_hand(ix, q) for q in ix.under(posixpath.dirname(p) if x["kind"] == "glob" else p)[:200]):
                        x["junk"] = ""                       # a draft in tmp/ that a person wrote or changed
                    if x["kind"] in ("find", "glob") and not x["junk"]:
                        names = x.get("only") or [posixpath.basename(p or "")]
                        if names and all(n.strip("*/") in rd._REGEN or rd._under(p or "", project) and _LITTER.search("/" + n) for n in names):
                            x["junk"] = "build"
                    if not x["junk"] and p and x["act"] != "undone" and x["kind"] in ("name", "glob", "find", "var"):
                        q = posixpath.dirname(p) if x["kind"] == "glob" else p
                        if made.by_claude(q, c, project):
                            x["junk"] = "made"
                    if x["act"] == "moved" and x["dest"] and not x["junk"]:
                        made.given[c.sess].append(ix.norm(x["dest"]))
                out.append({"call": c, "project": project, "items": items, "status": a["status"], "asked": a["asked"], "script": script, "kept": kept,
                            "explained": told and "&&" not in (c.text or "")})
        except Exception:      # noqa: BLE001
            ix.skip(c)
    out.sort(key=lambda e: e["call"].ts, reverse=True)
    return out


def by_hand(ix, path):
    """Does the history show a person's own work in this file: it was there before Claude wrote it, or its text was changed by somebody else"""
    if _LITTER.search(path):
        return False
    last = None
    for c in ix.paths().get(path, ())[:50]:
        a = ix.answer(c)
        if a["status"] != "ran":
            continue
        more = a["more"] or {}
        if more.get("userModified") is True or last is None and c.tool != "Write":
            return True
        if c.tool == "Write":
            last = ix.given(c).get("content")
        elif c.tool == "Read":
            f = more.get("file") if isinstance(more.get("file"), dict) else {}
            if isinstance(last, str) and isinstance(f.get("content"), str) and f.get("numLines") == f.get("totalLines") and f["content"] != last.replace("\r\n", "\n"):
                return True
        else:
            last = ""                                    # an edit: what the text is now is not followed here
    return False


_CD_NO = re.compile(r"\bcd(?::\d+)?: (?:no such file or directory: ([^\n]{1,300})|([^\n:]{1,300}): (?:No such file|Not a directory))")


def _stayed(x, name):
    at, name = x.get("cwd") or "", name.rstrip("/")
    if name.startswith(("/", "~")) or not name or not at.endswith("/" + name):
        return x                                         # the folder before a whole path is not known: said as it stands in the line
    old = at[:-len(name) - 1] or "/"
    if x["path"] and (x["path"] == at or x["path"].startswith(at + "/")) and not x["word"].startswith(("/", "~")):
        x["path"] = old + x["path"][len(at):]
        if x["dest"] and (x["dest"] == at or x["dest"].startswith(at + "/")):
            x["dest"] = old + x["dest"][len(at):]
    x.update(cwd=old, stayed=name)
    return x


_DELETES = re.compile(r"(?i)\b(?:rm|del|erase|rd|ri|remove-item|unlink|rmdir|shred|trash|trash-put|rimraf|rmtree|rmsync|unlinksync)\b|\s-delete\b|\bgit\b[^\n]{0,400}?\b(?:rm|clean)\b")


def any_deleted(calls, home, seconds=0.5):
    """For the last line of `review`: did a command delete something other than a cache or a temporary file? calls: review's own list, masked, with their
    status. Asked of the newest first, until one is found or the time is over (then: no, and the line is not printed)."""
    end = time.process_time() + seconds
    for c in sorted(calls, key=lambda c: c.get("ts") or "", reverse=True):
        text = str((c.get("input") or {}).get("command") or "") if (c.get("tool") == "Bash" or rw.ON[0] and c.get("tool") == "PowerShell") and c.get("status") in ("ran", "failed") else ""
        if not text or len(text) > 20000 or not _DELETES.search(text):
            continue
        if time.process_time() > end:
            return False
        cwd = c.get("cwd") or ""
        try:
            with hard(0.3):
                for k in rd.commands(win.ps(text, home) if c["tool"] == "PowerShell" else text, cwd, home, cwd):
                    if any(x["act"] in ("deleted", "trashed") and not junk(x["path"], c.get("project") or cwd, home) for x in program_items(k, home)):
                        return True
        except Exception:      # noqa: BLE001          the line is a convenience: never the end of a report
            continue
    return False


def _mcp(ix, c):
    act = "moved" if re.search(r"(?i)move|rename", c.tool.split("__")[-1]) else "deleted"
    got = []
    k = rd.Cmd("", [], "", [], None, c.cwd, {}, False, "")
    for name in ("path", "source", "file_path", "filepath", "paths", "src", "from"):
        v = c.inp.get(name)
        for w in v[:200] if isinstance(v, list) else [v]:
            if isinstance(w, str) and w.startswith(("/", "~/")) and "\n" not in w and len(w) < 2000:
                to = next((c.inp[n] for n in ("destination", "dest", "to", "new_path", "target") if isinstance(c.inp.get(n), str)), None)
                got.append(_item(act, w, rd.abspath(w, k.cwd, ix.home), "name", rd.abspath(to, k.cwd, ix.home) if to and act == "moved" else None, act == "deleted"))
    return got


def _of_call(ix, c, project, home, text_of):
    """-> [(items, script or None)] of one shell command"""
    own, out = [], []
    cmds = ix.cmds(c, project)
    for n_, k in enumerate(cmds):
        ran = ix.how(c, k)
        if ran == "never":
            continue
        got = program_items(k, home)
        for x in got:
            x["maybe"] = bool(x.get("maybe")) or ran == "maybe"
            top = " | ".join([u.seg.strip() for u in k.up] + [k.top.strip()]) if k.prog == "xargs" and k.up else k.top
            x["cwd"], x["top"], x["nth"] = k.cwd if "\0" not in (k.cwd or "") else "", top if top in c.text else k.top, n_
        if got and any(x["kind"] != "name" for x in got):
            _printed_names(got, ix.answer(c), k, home)
        own += got
        code = rd.inline_code(k) if k.prog in rd.INTERP else None
        if code:
            for x, n, ln in code_items(code, k.cwd if "\0" not in (k.cwd or "") else "", home):
                x["top"], x["nth"], x["maybe"] = ln, n_, ran == "maybe"
                if len(cmds) == 1:
                    _printed_names([x], ix.answer(c), k, home)
                own.append(x)
            continue
        path = _script_of(k, home)
        if path is None or text_of is None:
            continue
        text, src = text_of(path, c)
        if text is None:
            ix.stats["scripts_unseen"] += 1
            continue
        args = _after_flags(k.args)[1:] if k.prog in rd.INTERP or k.prog in rd.SHELLS else list(k.args)
        key = path, hash(text), tuple(args), k.cwd
        if key not in ix.scripts:
            ix.scripts[key] = script_items(path, text, args, k.cwd, home)
        lines = copy.deepcopy(ix.scripts[key])           # the same script is run many times
        by = collections.OrderedDict()
        for x, n, ln in lines:
            x["top"], x["nth"] = ln, n_
            x.setdefault("cwd", k.cwd)
            _printed_names([x], ix.answer(c), k, home, False)
            by.setdefault((n, ln), []).append(x)
        for (n, ln), xs in by.items():
            did = "reset" in ln and "HEAD is now at " in ix.answer(c)["out"]
            out.append((xs, {"file": path, "line": n, "text": ln, "from": src, "did": did}))
    uniq, seen = [], set()
    for x in own:                                        # `bash -c "rm x"` is read once as the text and once as the program
        k = (x["act"], x["word"], x["path"], x["kind"], x["dest"])
        if k not in seen:
            seen.add(k)
            uniq.append(x)
    return [(uniq, None)] + out
