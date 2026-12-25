"""What `review` remembers between two checks, and how often an ask rule asked. Local, standard library only.

One small file next to ask-rules.json, review-last-check.json: {"v": 1, "t": when the last check started, "seen": [fingerprint, ...]}. A
fingerprint is a short hash of the id Claude Code gave to a call that is a finding or can be hard to undo: no command, no folder, no kind of step.
Only the report a person reads writes it (not --json, --counts, --share, --no-save, and not --history, which is another folder than this
user's own). It is written after the report was printed, whole or not at all, readable by this user only. What is not a plain file of
this user is neither read nor replaced. The agent can change it, as it can change the history: then an old step is called new or a new one
old, and it is still in the report, because the findings never depend on this file."""
from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import stat
import tempfile
import time

from . import reviewwin as rw

FILE = "review-last-check.json"
MAX_BYTES = 16 * 1024 * 1024
MAX_OLD = 20000                       # fingerprints of earlier checks kept besides those of this one (Claude Code keeps about 30 days)
_FP = re.compile(r"[0-9a-f]{16}")
Last = collections.namedtuple("Last", "t seen problem")      # problem: None | "damaged" (ours, will be replaced) | "foreign" (left alone)


def path(env) -> str:
    from .trial import home_dir
    return os.path.join(home_dir(env), FILE)


def load(env) -> Last:
    """Never raises, never waits (a named pipe is not opened)."""
    none = Last(None, frozenset(), None)
    try:
        p = path(env)
        s = os.lstat(p)
        if not stat.S_ISREG(s.st_mode) or (hasattr(os, "geteuid") and s.st_uid != os.geteuid()):
            return none._replace(problem="foreign")
        with open(p, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except (FileNotFoundError, NotADirectoryError):
        return none
    except (OSError, ValueError):
        return none._replace(problem="foreign")
    try:
        d = json.loads(raw.decode("utf-8")) if len(raw) <= MAX_BYTES else None
        t, seen = (d.get("t"), d.get("seen")) if isinstance(d, dict) and d.get("v") == 1 else (None, None)
        if type(t) is int and 0 < t < 32503680000 and isinstance(seen, list) and all(isinstance(x, str) and _FP.fullmatch(x) for x in seen):
            return Last(t, frozenset(seen), None)
    except (ValueError, RecursionError):
        pass
    return none._replace(problem="damaged")


def _mine(folder) -> bool:
    """The nearest folder that exists belongs to this user: `sudo` (which may keep HOME) leaves nothing of root's in a person's folder."""
    while not os.path.isdir(folder):
        up = os.path.dirname(folder)
        if up == folder:
            return False
        folder = up
    return not hasattr(os, "geteuid") or os.stat(folder).st_uid == os.geteuid()


def keep(env, t, seen) -> bool:
    """-> True when it is on the disk. The file is read once more just before: two checks at once lose nothing but a moment's difference,
    and then a step is called new twice, never old by mistake."""
    tmp = None
    try:
        now, p = load(env), path(env)
        d = os.path.dirname(p)
        if now.problem == "foreign" or not _mine(d):
            return False
        os.makedirs(os.path.dirname(d), exist_ok=True)
        os.makedirs(d, mode=0o700, exist_ok=True)
        seen = list(dict.fromkeys(seen))
        body = {"v": 1, "t": int(t), "seen": seen + sorted(now.seen - set(seen))[:MAX_OLD]}
        fd, tmp = tempfile.mkstemp(prefix=".review-last-", dir=d)            # 0600
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(body, f)
            f.write("\n")
        os.replace(tmp, p)
        return True
    except (OSError, ValueError, OverflowError):
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
        return False


def is_ours(env) -> bool:
    """Is the file there, a plain file of this user?"""
    try:
        s = os.lstat(path(env))
        return stat.S_ISREG(s.st_mode) and not (hasattr(os, "geteuid") and s.st_uid != os.geteuid())
    except (OSError, ValueError):
        return False


def forget(env) -> bool:
    """`deus-witness uninstall`: -> True when the file was there and is gone. The same care as above: only a plain file of this user."""
    try:
        if not is_ours(env):
            return False
        os.remove(path(env))
        return True
    except (OSError, ValueError):
        return False


class Marks:
    """The fingerprints of the important calls of one report, and which of them no earlier check has counted."""

    def __init__(self, last=None):
        self.last = last if last is not None and last.t is not None else None
        self.all, self.n, self.new, self.before = [], collections.Counter(), collections.Counter(), 0
        self.undos = self.undos_before = 0

    def add(self, call, ts):
        """A finding, counted by who decided, as the report counts it. -> None (nothing to compare with), 1 (new) or 0."""
        new, before = self._see(call, ts, "")
        self.new[call["asked"]] += new or 0
        self.before += before
        return new

    def undo(self, call, ts):
        """A step of `hard_to_undo`: said apart, as in the report, and once for a call."""
        new, before = self._see(call, ts, "\0undo")
        self.undos += new or 0
        self.undos_before += before
        return new

    def _see(self, call, ts, sort):
        """-> (None | 1 | 0, 1 when it is new and older than that check). A call without an id is told by its session, second and tool."""
        key = (call.get("_tid") or "\0".join((call["sess"], call["ts"], call["tool"]))) + sort
        self.n[key] += 1
        fp = hashlib.sha256(("%s\0%d" % (key, self.n[key])).encode("utf-8", "surrogatepass")).hexdigest()[:16]
        self.all.append(fp)
        if self.last is None:
            return None, 0
        if fp in self.last.seen:
            return 0, 0
        return 1, int(ts is not None and ts < self.last.t)

    def report(self):
        return None if self.last is None else {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.last.t)), "new": sum(self.new.values()),
                                               "new_by_asked": {k: n for k, n in self.new.items() if n}, "new_dated_before": self.before,
                                               "new_hard_to_undo": self.undos, "new_hard_to_undo_dated_before": self.undos_before}


# ---------------------------------------------------------------- did the ask rule ask?
def decision(pd):
    """The part of Claude Code's permissionDecision that tells whether a rule of the project's own settings file decided (seen with 2.1.358:
    a prompt because of an ask rule and a refusal with nobody there both carry ruleSource "localSettings"). -> a word, never a text of the history."""
    if not isinstance(pd, dict):
        return "unknown"
    src, local, no = pd.get("source"), pd.get("ruleSource") == "localSettings", pd.get("decision") == "reject"
    if src in ("user_temporary", "user_reject") and local:
        return "asked"                       # not user_permanent: an app may write it for later calls nobody was asked about
    if src == "config" and no and local:
        return "refused"
    return "no_prompt" if src == "config" and pd.get("decision") == "accept" else "unknown"


def _same(a, b):
    try:
        return os.path.samefile(a, b)
    except (OSError, ValueError):
        return False


def rules(env, calls, since, ts, mask, main_copy, in_force, bounded):
    """-> [{"rule", "project", "since", "asked", "refused", "no_prompt", "unknown"}]: the rules `ask-next-time` wrote for Claude Code that are
    still in the project's file (in_force), with the calls after that moment, of sessions that read this very file."""
    from . import askrule
    out = []
    for r in askrule.load(env):
        t, project, rule = r.get("t"), r["project"], r["rule"]
        if r.get("where") != "claude-code" or type(t) is not int or t <= 0 or not project or not in_force(project, rule):
            continue
        n, home, here = collections.Counter(), main_copy(project), {}
        word = re.match(r"Bash\(([^\s:*)]+)", rule)
        for c in calls:
            if word and (c["tool"] != "Bash" or word.group(1) not in str(c["input"].get("command") or "")):
                continue
            at, when = c["project"], ts(c["ts"])
            if when is None or when < t or not at:
                continue
            if at not in here:
                here[at] = at == mask(rw.posix(project)) or at == mask(rw.posix(home)) or _same(rw.native(main_copy(at)), rw.native(home))
            if here[at] and bounded(lambda: askrule.matches(rule, c["tool"], c["input"], c["cwd"] or None)):
                n[c.get("_decision") or "unknown"] += 1
        out.append(dict({"rule": mask(rule), "project": mask(project), "since": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(max(t, since)))},
                        **{k: n[k] for k in ("asked", "refused", "no_prompt", "unknown")}))
    return out
