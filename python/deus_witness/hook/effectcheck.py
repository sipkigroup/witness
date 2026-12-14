"""r0442 (П1, server app/effectobs.py): what a shell command CHANGED in the project, observed by the hook before and after it.

The witness declares what to observe (the signed scan list: the executed-file shapes it already sends, plus its "effect" section: exact
paths and trees of places an agent / editor / git hook manager reads later, and json_keys -- a file whose digest is of some keys only).
The hook does not know why a file is on the list. Before a Bash call the witness let run (PreToolUse, not deny) the hook keeps a record:
the digests of those places (the walk prescan already made for `_witness.exec`, plus the effect places). After the call (PostToolUse /
PostToolUseFailure) it fingerprints the same places again and tells the witness what differs: POST /v1/hook/effect {path, before, after}
-- digests only, never a byte of a file. It sends only when something differs, or when the witness said it waits for the report
(`effect_wait`: it left a "later run" place of the line to this report). PermissionDenied (the call did not run): an empty report if the
witness waits, else nothing.

Why the walk and content digests (not mtime + size, not `git status`): the agent controls mtime (`touch -r`) and can keep the size, so
only a content digest says the file is the same; git status stats every tracked file, starts a process and knows nothing of a project
without git or of .git/hooks / .git/config. The walk is the one the witness already trusts (bounded: entries, depth, seconds, files) and
hashes only the listed places (<= the list's file bound), so its cost is the directory walk itself (measured: OTCHET-r0442.md).

Never raises; a failure tells nothing (the witness then asks the next call when it waited: fail closed on its side)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time

from . import fingerprint

DIR = "effect"
AFTER = ("PostToolUse", "PostToolUseFailure", "PermissionDenied")
MAX_CHANGES = 64
KEEP_S = 86400
LOG = "effect.log"


def _home(env):
    from ..trial import home_dir
    return home_dir(env)


def _name(ev):
    sid, tid = ev.get("session_id"), ev.get("tool_use_id")
    if not isinstance(tid, str) or not tid:
        return None
    return hashlib.sha256(("%s\0%s" % (sid if isinstance(sid, str) else "", tid)).encode("utf-8")).hexdigest() + ".json"


def _keyed(path, keys):
    """The digest of the named keys of a JSON file (package.json: its scripts); not JSON -> the digest of the whole file."""
    try:
        with open(path, "rb") as f:
            raw = f.read(4 * 1024 * 1024 + 1)
    except OSError:
        return "unreadable"
    try:
        obj = json.loads(raw.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError
        sel = {k: obj.get(k) for k in keys}
        data = b"dw-keys1\0" + json.dumps(sel, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogatepass")
    except (ValueError, UnicodeDecodeError):
        data = raw
    h = hashlib.sha256()
    if os.path.islink(path):
        h.update(b"link:" + os.path.realpath(path).encode("utf-8", "surrogateescape") + b"\0")
    h.update(data)
    return h.hexdigest()


def snapshot(root, lst, rep=None):
    """-> ({absolute path: digest}, {paths of git's own report}, [effect paths first], cut) for `root` by the signed list `lst`.
    `rep`: the exec walk already made (facts.exec), else walked here."""
    spec = fingerprint.Spec(lst)
    eff = lst.get("effect") if isinstance(lst.get("effect"), dict) else {}
    jk = eff.get("json_keys") if isinstance(eff.get("json_keys"), dict) else {}
    if not isinstance(rep, dict) or not isinstance(rep.get("files"), dict):
        rep = fingerprint.scan(root, spec)
    if not isinstance(rep, dict):
        return {}, set(), [], False
    r = root.rstrip("/") or "/"
    out, first = {}, []
    for rel, dg in (rep.get("files") or {}).items():
        out[r + "/" + rel] = dg
    git = dict(rep.get("git") or {})
    out.update(git)
    cut = bool(rep.get("truncated"))
    for rel in eff.get("paths") or []:
        if not isinstance(rel, str) or rel.startswith("/") or ".." in rel.split("/"):
            continue
        p = r + "/" + rel
        if os.path.lexists(p) and not os.path.isdir(p):
            out[p] = fingerprint.file_digest(p, spec)
            first.append(p)
    depth, nmax = int(eff.get("tree_depth") or 3), int(eff.get("tree_files") or 64)
    for t in eff.get("trees") or []:
        if not isinstance(t, str) or t.startswith("/") or ".." in t.split("/"):
            continue
        base = r + "/" + t
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        n, stack = 0, [(base, 0)]
        while stack:
            d, dp = stack.pop()
            try:
                it = sorted(os.scandir(d), key=lambda e: e.name)
            except OSError:
                continue
            for e in it:
                try:
                    if e.is_dir(follow_symlinks=False):
                        if dp + 1 < depth:
                            stack.append((e.path, dp + 1))
                        else:
                            cut = True
                        continue
                except OSError:
                    continue
                n += 1
                if n > nmax:
                    cut = True
                    stack = []
                    break
                out[e.path] = fingerprint.file_digest(e.path, spec)
                first.append(e.path)
    for p in list(out):
        keys = jk.get(os.path.basename(p))
        if isinstance(keys, list) and p not in git:
            out[p] = _keyed(p, [str(k) for k in keys])
            first.append(p)
    return out, set(git), first, cut


def diff(before, after, gitset, first, cut_after, spec_prio=None):
    """-> (changes sorted: effect places first, then named files, then the rest; capped), more."""
    ch = []
    for p in set(before) | set(after):
        b, a = before.get(p, "absent"), after.get(p, "absent")
        if b == a:
            continue
        if a == "absent" and cut_after:
            continue                                   # the walk after was cut: a missing file is not a removal
        c = {"path": p, "before": b, "after": a}
        if p in gitset:
            c["git"] = True
        ch.append(c)
    fs = set(first)

    def key(c):
        p = c["path"]
        return (0 if p in fs or c.get("git") else 1, spec_prio(p) if spec_prio else (0,), p)
    ch.sort(key=key)
    return ch[:MAX_CHANGES], max(0, len(ch) - MAX_CHANGES)


# r0533 (audit R0531-AUDIT3-0912 1c, the r0531 limit "a SHELL write of a file named by an install script is not classified"): a changed
# file that a place run later names (quietfacts.named_later: a package.json install script, Cargo `build =`, a git hook manager, .npmrc,
# .yarnrc.yml, a folderOpen task, .envrc) is marked `named` in the report; the witness classes it as a place run later (effectobs). Only
# a boolean leaves the hook. Bounded: the first NAMED_CHECK changed files that still exist.
NAMED_CHECK = 16
NAMED_WRITES = 8                                       # the line's own written paths checked the same way before it runs


def _mark_named(changes, root):
    try:
        from . import quietfacts
        n = 0
        for c in changes:
            if n >= NAMED_CHECK:
                break
            if c.get("after") == "absent" or c.get("git"):
                continue
            n += 1
            if quietfacts.named_later(c["path"], root) is True:
                c["named"] = True
    except Exception:      # noqa: BLE001  no mark: classed by its place, as before
        pass
    return changes


def _named_paths(root, writes):
    """r0533: the paths the witness saw the line write (inside the root, at most NAMED_CHECK) that a place run later names: fingerprinted
    before and after as the effect places are (the exec walk does not list scripts/postinstall.js)."""
    out = []
    try:
        from . import quietfacts
        r = root.rstrip("/") + "/"
        for p in (writes or [])[:NAMED_WRITES]:
            if isinstance(p, str) and p.startswith(r) and p not in out and quietfacts.named_later(p, root) is True:
                out.append(p)
    except Exception:      # noqa: BLE001
        pass
    return out


def _add_named(snap, paths, lst):
    if paths:
        spec = fingerprint.Spec(lst)
        for p in paths:
            try:
                snap[p] = fingerprint.file_digest(p, spec) if os.path.lexists(p) and not os.path.isdir(p) else "absent"
            except Exception:      # noqa: BLE001
                snap[p] = "unreadable"
    return snap


def agent_tag(key):
    """r0603: -> a short tag of the agent key that judged a command (never the key: a salted digest), None without a key. A record is
    told only under the key that made it (orphans): its rids are that agent's actions, its `before` that agent's project."""
    if not isinstance(key, str) or not key:
        return None
    return hashlib.sha256(("dw-ak\0%s" % key).encode("utf-8", "surrogatepass")).hexdigest()[:16]


def remember(ev, out, env, state, ak=None) -> None:
    """PreToolUse of Bash whose answer is not deny, with the witness's list cached -> the record for the check after the call.
    `ak`: agent_tag of the key in use (r0603)."""
    try:
        if not isinstance(ev, dict) or ev.get("tool_name") != "Bash" or (ev.get("hook_event_name") or "PreToolUse") != "PreToolUse":
            return
        hs = out.get("hookSpecificOutput") if isinstance(out, dict) else None
        if isinstance(hs, dict) and hs.get("permissionDecision") == "deny":
            return
        facts = state.get("facts") if isinstance(state, dict) else None
        lst = getattr(facts, "_lst", None) if facts is not None else None
        root = getattr(facts, "root", None) if facts is not None else None
        if not isinstance(lst, dict) or not isinstance(lst.get("effect"), dict) or not isinstance(root, str) or not os.path.isabs(root):
            return
        n = _name(ev)
        if n is None:
            return
        rep = getattr(facts, "exec", None)
        rep = rep if isinstance(rep, dict) and rep.get("root") == root else None
        before, _g, _f, cut = snapshot(root, lst, rep)
        named = _named_paths(root, state.get("writes"))
        _add_named(before, named, lst)
        d = os.path.join(_home(env), DIR)
        os.makedirs(d, mode=0o700, exist_ok=True)
        lp = os.path.join(d, "list-%s.json" % str(lst.get("rev"))[:40])
        if not os.path.exists(lp):
            _write(lp, json.dumps(lst))
        rids = [rid for _t, rid in (state.get("out_parts") or []) if isinstance(rid, str)][:16]
        rec = {"t": int(time.time()), "root": root, "rev": str(lst.get("rev"))[:40], "rids": rids, "before": before, "cut": cut,
               "wait": bool(state.get("effect_wait")), "sid": _sid(ev)}
        if named:
            rec["named"] = named
        if ak:
            rec["ak"] = ak                            # r0603: told only under this key (orphans)
        if detached(ev):
            rec["bg"] = True                          # r0533: kept after its PostToolUse (see detached)
        _np_mark(rec, ev, env, state)                 # r0606: a client that sends no PostToolUse: closed by the next PreToolUse
        wq = _win_path(d, ev) if rec.get("np") else None
        if wq and os.path.exists(wq) and not os.path.exists(os.path.join(d, ABS % _h(rec["sid"], rec.get("cid")))):
            try:                                      # r0606: this record covers the call's window (a single Bash call): one, not two
                with open(wq, encoding="utf-8") as f:
                    w_ = json.load(f)
                co = [x for x in (w_.get("co") or []) + (rec.get("co") or []) if isinstance(x, str)]
                if co:
                    rec["co"] = list(dict.fromkeys(co))[:16]
                os.unlink(wq)
            except (OSError, ValueError):
                pass
        _write(os.path.join(d, n), json.dumps(rec))
        _write(os.path.join(d, SES % rec["sid"]), json.dumps({"root": root, "rev": rec["rev"]}))
        _sweep(d)
    except Exception:      # noqa: BLE001  the check is extra safety; the decision stands without it
        pass


# r0533 (audit R0531-AUDIT3-0912 1d): a command that leaves a child writing after it returns (`(sleep 1; sh gen.sh) &`, `nohup x &`,
# `setsid`, `disown`, Claude Code's run_in_background): its PostToolUse comes BEFORE the write and removed the record, so the write was
# never compared. Such a record is now told what differs at PostToolUse as before and then KEPT (its `before` = the present), to be
# compared again by every next PreToolUse (orphans) until ORPHAN_LAST_S, like a lost report. A false mark (an `&` in a quoted string)
# costs only that walk while the record is open.
_BG_WORD = re.compile(r"(?<![\w-])(?:nohup|setsid|disown|daemonize|start-stop-daemon)(?![\w-])"
                      # r0534 (audit R0533-AUDIT4-0912 1c): a child that outlives the call without `&` -- a detached screen / tmux
                      # session, at / batch, launchctl submit, interpreter code that forks or starts a new session (Popen
                      # start_new_session, os.fork, perl fork, setsid(), daemon(), node spawn detached)
                      r"|(?<![\w-])screen\s+(?:-\S+\s+)*-\w*[dD]|(?<![\w-])tmux\b[^;&|\n]*?(?:\s-\w*d\b|\s(?:new|new-session)\s+-\w*d)"
                      r"|(?:^|[;&|(]\s*)(?:at|batch)\s|(?<![\w-])launchctl\s+submit|start_new_session|\bfork\b"
                      r"|setsid\s*\(|\bdaemon\s*\(|detached\s*:\s*true|setpgrp|preexec_fn")


def detached(ev) -> bool:
    try:
        ti = ev.get("tool_input") if isinstance(ev, dict) else None
        if not isinstance(ti, dict):
            return False
        if ti.get("run_in_background") not in (None, False, "", 0, "false"):
            return True
        cmd = ti.get("command")
        if not isinstance(cmd, str):
            return False
        if _BG_WORD.search(cmd):
            return True
        t = re.sub(r"&&|[0-9]*>&[0-9-]*|&>>?|\|&|<&[0-9-]*", " ", cmd)
        return "&" in t
    except Exception:      # noqa: BLE001
        return True


def _sid(ev):
    sid = ev.get("session_id") if isinstance(ev, dict) else None
    return hashlib.sha256(("dw-sid\0%s" % (sid if isinstance(sid, str) else "")).encode("utf-8")).hexdigest()[:16]


# r0531 (audit R0529-AUDIT2-0912, "the lost report"): a record without its PostToolUse (an interrupt, a crash, a hook timeout) was kept
# 24 h and never compared: what the command wrote into a place run later was lost when the line named no place (no wait row on the
# witness). Now every PreToolUse (any tool) compares the open records first: a record of THIS session (its command ended, or runs in
# parallel), or of another session older than ORPHAN_LAST_S (longer than any Bash call: its report will not come), is fingerprinted
# again and what differs is told to the witness at once (the same report as after the call: the witness asks this call). Its `before`
# becomes the present (the real PostToolUse, if it comes, tells only what changed after). A record older than ORPHAN_LAST_S is
# compared a last time and removed. Cost: a directory listing per call; a walk only while a record is open.
ORPHAN_MAX = 4
ORPHAN_LAST_S = 900


# r0606 (13-edit-drift-sbros-1212, MIR-DEN-PRICHINY-1212: 211 of 393 questions of the world's day, 152 on pure reads): a client that
# sends no PostToolUse to this check (Codex as its README sets it up: PreToolUse + SessionStart only; Goose, OpenHands: main.py never
# routes their after-events here) left EVERY Bash record open. A record of THIS session was compared at every next PreToolUse with its
# `before` moved on after each report, so it stayed open for the whole session: whatever changed later (an apply_patch of the Dockerfile,
# another command) was told with ITS rids (a silent `cat`: not seen -> asked); in the next task (a new session of the same key) the last
# open records were compared "a last time" after ORPHAN_LAST_S against a disk the new task had changed for 15 minutes -> one question per
# open record, on whatever call came next.
#
# Now such a record ("np": made in a session that never delivered a PostToolUse here, by a client other than Claude Code) is CLOSED by
# the next PreToolUse instead: compared once (what differs is told with its rids, an empty report when the witness waits for it, as
# after() does), then removed -- the next PreToolUse is where a client without PostToolUse is known to have moved on. Every PreToolUse
# of such a session also opens a WINDOW record BEFORE the call is judged (no rids: a refused call runs nothing); a Bash call's own record
# takes it over, any other call that runs (an Edit / Write / apply_patch part, an MCP tool) gives it its rids (window()). So the project
# stays covered from one PreToolUse to the next whatever the call; a change in that window is told with that call's rids, except a file the call
# itself edits that landed exactly as Witness judged it (editcheck's `want`; editcheck reports any other landing on its own). A record of
# ANOTHER session of the same key is closed the same way at once (not after 900 s). The window of a call is the place a write of a call
# still running in parallel would land: the rids of a record closed young (PAR_S; another session's: any age below ORPHAN_LAST_S) are
# carried (`co`) into the records this call opens and a change in their window is told under those rids too (asked unless the person saw
# THAT line). Detached records (bg) keep r0533. A session that delivers a PostToolUse (post-<sid> marker) keeps r0531 unchanged.
PAR_S = 5
SES = "ses-%s.m"
POST = "post-%s.m"
ABS = "abs-%s.m"
NP_MAX = 16
_PART = re.compile(r"-p\d+$")


def _cid(ev):
    """the id of the CALL (agents.normalize names part i of a Codex call `<id>-p<i>`)"""
    tid = ev.get("tool_use_id") if isinstance(ev, dict) else None
    return _PART.sub("", tid) if isinstance(tid, str) and tid else None


def _h(*xs):
    return hashlib.sha256("\0".join(str(x) for x in xs).encode("utf-8", "surrogatepass")).hexdigest()[:32]


def no_post(ev, env) -> bool:
    """r0606: this session's client sends no PostToolUse to this check: not Claude Code (main.py routes after-events here for Claude Code
    and, from r0606, Codex) and no after-event of a Bash call of this session came yet."""
    try:
        ag = str((env or {}).get("DEUS_WITNESS_AGENT") or "").strip().lower()
        if ag in ("", "claude-code"):
            return False
        return not os.path.exists(os.path.join(_home(env), DIR, POST % _sid(ev)))
    except Exception:      # noqa: BLE001  unknown: the r0531 behaviour (records kept)
        return False


def _np_mark(rec, ev, env, state):
    if no_post(ev, env):
        rec["np"] = True
        rec["cid"] = _cid(ev)
    co = state.get("effect_co") if isinstance(state, dict) else None
    if isinstance(co, list) and co:
        rec["co"] = [x for x in co if isinstance(x, str)][:16]


def _absorb(d, rec):
    """{path: [landing digests]} of the files this record's call edits by a judged Edit / Write (abs-<sid,cid>)"""
    if not rec.get("cid"):
        return {}
    try:
        with open(os.path.join(d, ABS % _h(rec.get("sid"), rec["cid"])), encoding="utf-8") as f:
            a = json.load(f)
        return a if isinstance(a, dict) else {}
    except (OSError, ValueError):
        return {}


def _absorbed(c, ab):
    """a change of a file the call itself edits, that landed as Witness judged it (editcheck's want; none computed -> editcheck's own
    'uncomputed' journal line, as for Claude Code)"""
    if c.get("git"):
        return False
    p = os.path.normpath(c["path"])
    want = ab.get(p)
    if want is None:
        try:
            want = ab.get(os.path.realpath(p))
        except OSError:
            want = None
    if want is None:                                   # the same file by another spelling (a case-insensitive disk: Makefile / makefile)
        for k, v in list(ab.items())[:64]:
            try:
                if os.path.samefile(p, k):
                    want = v
                    break
            except OSError:
                continue
    if want is None:
        return False
    if not want:
        return True
    try:
        from . import editcheck
        return editcheck.state(p) in want
    except Exception:      # noqa: BLE001
        return False


def _win_path(d, ev):
    cid = _cid(ev)
    return os.path.join(d, "win-%s.json" % _h(_sid(ev), cid)) if cid else None


def _open_window(ev, env, ak, co):
    """r0606: at a PreToolUse of a session without PostToolUse: the window of this call (rids none yet: nothing of it is the call's
    doing until window() / remember() say the call runs) from now to the next PreToolUse. Opened BEFORE the call is judged, so a call
    that is refused (or answered early) still leaves the project covered: a write of a command still running lands in it and is told
    under no seen line. Never raises."""
    try:
        if not no_post(ev, env):
            return
        d = os.path.join(_home(env), DIR)
        q = _win_path(d, ev)
        if q is None or os.path.exists(q):
            return                                       # another part of the same call: its window is open already
        sid = _sid(ev)
        try:
            with open(os.path.join(d, SES % sid), encoding="utf-8") as f:
                ses = json.load(f)
            with open(os.path.join(d, "list-%s.json" % str(ses.get("rev"))[:40]), encoding="utf-8") as f:
                lst = json.load(f)
        except (OSError, ValueError, AttributeError):
            return                                       # no Bash record yet in this session: nothing to carry on
        root = ses.get("root")
        if not isinstance(root, str) or not os.path.isabs(root) or not isinstance(lst, dict):
            return
        before, _g, _f, cut = snapshot(root, lst)
        rec = {"t": int(time.time()), "root": root, "rev": str(lst.get("rev"))[:40], "rids": [], "before": before, "cut": cut,
               "wait": False, "sid": sid, "win": True, "np": True, "cid": _cid(ev)}
        if ak:
            rec["ak"] = ak
        if co:
            rec["co"] = [x for x in co if isinstance(x, str)][:16]
        _write(q, json.dumps(rec))
    except Exception:      # noqa: BLE001
        pass


def window(ev, out, env, state, ak=None) -> None:
    """r0606: the end of a judged PreToolUse in a session without PostToolUse: the call's window (opened by orphans) gets the call's
    rids when the witness let it run, and the file a judged Edit / Write leaves as Witness computed it (editcheck's landing: read here,
    so it is called after editcheck.remember). A Bash call with its own record (remember) needs no window. Never raises."""
    try:
        if not isinstance(ev, dict) or (ev.get("hook_event_name") or "PreToolUse") != "PreToolUse" or not no_post(ev, env):
            return
        cid = _cid(ev)
        if not cid:
            return
        d = os.path.join(_home(env), DIR)
        sid = _sid(ev)
        n = _name(ev)
        if ev.get("tool_name") == "Bash" and n and os.path.exists(os.path.join(d, n)):
            return
        hs = out.get("hookSpecificOutput") if isinstance(out, dict) else None
        runs = not (isinstance(hs, dict) and hs.get("permissionDecision") in ("deny", "ask", "defer"))
        if not runs:
            return
        try:
            from . import editcheck
            en = editcheck._name(ev)
            if en and ev.get("tool_name") in editcheck.TOOLS:
                with open(os.path.join(editcheck._home(env), editcheck.DIR, en), encoding="utf-8") as f:
                    er = json.load(f)
                if isinstance(er, dict) and isinstance(er.get("path"), str):
                    q = os.path.join(d, ABS % _h(sid, cid))
                    try:
                        with open(q, encoding="utf-8") as f:
                            ab = json.load(f)
                    except (OSError, ValueError):
                        ab = {}
                    w = [x for x in er.get("want") or [] if isinstance(x, str)]
                    p = os.path.normpath(er["path"])
                    ab[p] = sorted(set((ab.get(p) or []) + w)) if (ab.get(p) or w) else []
                    _write(q, json.dumps(ab))
        except (OSError, ValueError):
            pass
        q = _win_path(d, ev)
        try:
            with open(q, encoding="utf-8") as f:
                rec = json.load(f)
        except (OSError, ValueError, TypeError):
            return
        rids = [rid for _t, rid in (state.get("out_parts") or []) if isinstance(rid, str)] if isinstance(state, dict) else []
        rec["rids"] = list(dict.fromkeys((rec.get("rids") or []) + rids))[:16]
        _write(q, json.dumps(rec))
    except Exception:      # noqa: BLE001
        pass


# r0603 (MIR-VOPROSY-PRICHINY-1212 3.1: 107 of 384 questions of the bot world): a record made under ANOTHER agent key is never told
# under this key. The world re-seeds the project folder with another repo for each task and registers a new agent key in the same
# home; Codex there sends no PostToolUse, so every record of the earlier tasks stayed open and, after ORPHAN_LAST_S, was compared "a last
# time" against the other repo: its package.json / Makefile / .github "changed", told under the NEW key (rids not its actions -> not
# seen -> asked) = a question about a change no command of this agent made. Such a record is removed after ORPHAN_LAST_S (a line in
# effect.log), not told. A record without the tag (an older hook) is compared as before; the same key keeps every compare.
def orphans(ev, env, send, ak=None, state=None) -> int:
    """PreToolUse of any tool -> the open records compared now (see above); -> how many were told. Never raises.
    `ak`: agent_tag of the key in use (r0603: a record of another key is not told under it).
    `state` (r0606): receives `effect_co`, the rids of the records closed here that may still run (see PAR_S)."""
    told_n = 0
    co_out = []
    try:
        if not isinstance(ev, dict) or (ev.get("hook_event_name") or "PreToolUse") != "PreToolUse" or send is None:
            return 0
        d = os.path.join(_home(env), DIR)
        try:
            ents = [e for e in os.scandir(d) if e.name.endswith(".json") and not e.name.startswith("list-") and e.is_file()]
        except OSError:
            ents = []
        me, now, n, nclose = _sid(ev), time.time(), 0, 0
        cid = _cid(ev)
        recs = []
        for e in sorted(ents, key=lambda x: x.name):
            try:
                with open(e.path, encoding="utf-8") as f:
                    rec = json.loads(f.read(8 * 1024 * 1024))
            except (OSError, ValueError):
                continue
            if not isinstance(rec, dict) or not isinstance(rec.get("root"), str) or not isinstance(rec.get("before"), dict):
                continue
            recs.append((e, rec))
        # r0606: the records closed by this PreToolUse first (oldest first), then the r0531 compares in name order as before
        recs.sort(key=lambda er: (0, float(er[1].get("t") or 0)) if er[1].get("np") is True and not er[1].get("bg") else (1, 0))
        for e, rec in recs:
            age = now - float(rec.get("t") or 0)
            last = age > ORPHAN_LAST_S
            if ak and isinstance(rec.get("ak"), str) and rec["ak"] != ak:
                if last:                                   # r0603: another key's record: never told under this key
                    try:
                        os.unlink(e.path)
                    except OSError:
                        pass
                    _log(d, {"t": int(now), "orphan": True, "other_key": True, "removed": True})
                continue
            own = rec.get("sid") == me
            close = rec.get("np") is True and not rec.get("bg")
            if close and own and cid and rec.get("cid") == cid:
                continue                                   # r0606: another part of this same call (it has not run yet)
            if close:
                if nclose >= NP_MAX:
                    continue
                nclose += 1
            else:
                if n >= ORPHAN_MAX:
                    continue
                if not own and not last:
                    continue                               # another session's command may still run: its own report will come
                n += 1
            try:
                with open(os.path.join(d, "list-%s.json" % str(rec.get("rev"))[:40]), encoding="utf-8") as f:
                    lst = json.load(f)
            except (OSError, ValueError):
                continue
            after_, gitset, first, cut = snapshot(rec["root"], lst)
            _add_named(after_, rec.get("named") if isinstance(rec.get("named"), list) else [], lst)
            spec = fingerprint.Spec(lst)
            r = rec["root"].rstrip("/") + "/"
            changes, more = diff(rec["before"], after_, gitset, first, cut,
                                 lambda p: spec.prio(p[len(r):]) if p.startswith(r) else (1, 99, p))
            if rec.get("np") is True:
                ab = _absorb(d, rec)
                if ab:
                    changes = [c for c in changes if not _absorbed(c, ab)]   # r0606: the call's own judged edit, landed as judged
            _mark_named(changes, rec["root"])
            cut_now = cut and not rec.get("cut")
            ok = True
            if changes or cut_now or (close and rec.get("wait")):
                body = {"v": 1, "tool": "Bash", "root": rec["root"], "rids": rec.get("rids") or [], "changes": changes, "cut": cut_now,
                        "ran": True}
                if more:
                    body["more"] = more
                try:
                    ok = send(body) is not None
                except Exception:      # noqa: BLE001
                    ok = False
                told_n += 1 if ok else 0
                _log(d, {"t": int(now), "orphan": True, "closed": close, "changes": len(changes), "witness_told": ok})
            co = [x for x in rec.get("co") or [] if isinstance(x, str)][:16]
            if co and changes and co != (rec.get("rids") or []):
                # r0606: a call that may still have run when this record opened: the change is told under its rids too
                try:
                    ok = (send({"v": 1, "tool": "Bash", "root": rec["root"], "rids": co, "changes": changes, "cut": False, "ran": True})
                          is not None) and ok
                except Exception:      # noqa: BLE001
                    ok = False
            try:
                if close:
                    if ok:
                        os.unlink(e.path)
                        if (own and age < PAR_S) or (not own and not last):
                            co_out.extend(x for x in rec.get("rids") or [] if isinstance(x, str) and x not in co_out)
                    # not told (the witness did not answer): kept, compared again by the next PreToolUse
                elif last and ok:
                    os.unlink(e.path)
                elif ok and (changes or cut_now):
                    rec["before"], rec["cut"] = after_, cut
                    _write(e.path, json.dumps(rec))
            except OSError:
                pass
    except Exception:      # noqa: BLE001  the check is extra safety; the decision stands without it
        pass
    if isinstance(state, dict) and co_out:
        state["effect_co"] = co_out[:16]
    _open_window(ev, env, ak, co_out)                    # r0606: no gap between this PreToolUse and the next (a client without PostToolUse)
    return told_n


def _write(q, body):
    fd = os.open(q + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, body.encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(q + ".tmp", q)


def _sweep(d):
    try:
        now = time.time()
        for e in os.scandir(d):
            if (e.name.endswith(".json") and not e.name.startswith("list-") or e.name.endswith(".m")) and now - e.stat().st_mtime > KEEP_S:
                os.unlink(e.path)
    except OSError:
        pass


def _post_mark(d, ev):
    try:
        q = os.path.join(d, POST % _sid(ev))
        if not os.path.exists(q):
            os.makedirs(d, mode=0o700, exist_ok=True)
            _write(q, "1")
    except OSError:
        pass


def after(ev, env, send) -> None:
    """PostToolUse / PostToolUseFailure / PermissionDenied of Bash -> the witness is told what the call changed (when anything did, or when
    it waits). `send(body) -> dict | None`. Never raises; never an output for the agent."""
    t0 = time.monotonic()
    try:
        if not isinstance(ev, dict) or ev.get("hook_event_name") not in AFTER or ev.get("tool_name") != "Bash":
            return None
        d = os.path.join(_home(env), DIR)
        _post_mark(d, ev)                             # r0606: this session's client sends PostToolUse (its records: r0531 as before)
        n = _name(ev)
        if n is None:
            return None
        q = os.path.join(d, n)
        try:
            with open(q, encoding="utf-8") as f:
                rec = json.loads(f.read(8 * 1024 * 1024))
        except (OSError, ValueError):
            return None
        keep = bool(rec.get("bg")) and ev.get("hook_event_name") != "PermissionDenied"
        try:
            if not keep:
                os.unlink(q)
        except OSError:
            pass
        if ev.get("hook_event_name") == "PermissionDenied":
            if rec.get("wait") and send is not None:
                send({"v": 1, "tool": "Bash", "root": rec["root"], "rids": rec.get("rids") or [], "changes": [], "cut": False, "ran": False})
            return None
        with open(os.path.join(d, "list-%s.json" % rec["rev"]), encoding="utf-8") as f:
            lst = json.load(f)
        after_, gitset, first, cut = snapshot(rec["root"], lst)
        _add_named(after_, rec.get("named") if isinstance(rec.get("named"), list) else [], lst)
        spec = fingerprint.Spec(lst)
        r = rec["root"].rstrip("/") + "/"
        changes, more = diff(rec.get("before") or {}, after_, gitset, first, cut,
                             lambda p: spec.prio(p[len(r):]) if p.startswith(r) else (1, 99, p))
        _mark_named(changes, rec["root"])
        cut_now = cut and not rec.get("cut")
        told = None
        if (changes or rec.get("wait") or cut_now) and send is not None:
            body = {"v": 1, "tool": "Bash", "root": rec["root"], "rids": rec.get("rids") or [], "changes": changes, "cut": cut_now,
                    "ran": True}
            if more:
                body["more"] = more
            try:
                told = send(body)
            except Exception:      # noqa: BLE001
                told = None
        _log(d, {"t": int(time.time()), "changes": len(changes), "more": more, "wait": bool(rec.get("wait")),
                 "witness_told": told is not None, "ms": round((time.monotonic() - t0) * 1000, 1)})
        if keep:
            try:
                if told is not None or not (changes or rec.get("wait") or cut_now):
                    rec["before"], rec["cut"], rec["wait"] = after_, cut, False
                _write(q, json.dumps(rec))            # r0533: a detached child may still write: the next PreToolUse compares again
            except OSError:
                pass
    except Exception:      # noqa: BLE001
        return None
    return None


def _log(d, row):
    try:
        with open(os.path.join(d, LOG), "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
    except OSError:
        pass
