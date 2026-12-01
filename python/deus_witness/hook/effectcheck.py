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


def remember(ev, out, env, state) -> None:
    """PreToolUse of Bash whose answer is not deny, with the witness's list cached -> the record for the check after the call."""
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
        d = os.path.join(_home(env), DIR)
        os.makedirs(d, mode=0o700, exist_ok=True)
        lp = os.path.join(d, "list-%s.json" % str(lst.get("rev"))[:40])
        if not os.path.exists(lp):
            _write(lp, json.dumps(lst))
        rids = [rid for _t, rid in (state.get("out_parts") or []) if isinstance(rid, str)][:16]
        rec = {"t": int(time.time()), "root": root, "rev": str(lst.get("rev"))[:40], "rids": rids, "before": before, "cut": cut,
               "wait": bool(state.get("effect_wait"))}
        _write(os.path.join(d, n), json.dumps(rec))
        _sweep(d)
    except Exception:      # noqa: BLE001  the check is extra safety; the decision stands without it
        pass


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
            if e.name.endswith(".json") and not e.name.startswith("list-") and now - e.stat().st_mtime > KEEP_S:
                os.unlink(e.path)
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
        n = _name(ev)
        if n is None:
            return None
        q = os.path.join(d, n)
        try:
            with open(q, encoding="utf-8") as f:
                rec = json.loads(f.read(8 * 1024 * 1024))
        except (OSError, ValueError):
            return None
        try:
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
        spec = fingerprint.Spec(lst)
        r = rec["root"].rstrip("/") + "/"
        changes, more = diff(rec.get("before") or {}, after_, gitset, first, cut,
                             lambda p: spec.prio(p[len(r):]) if p.startswith(r) else (1, 99, p))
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
    except Exception:      # noqa: BLE001
        return None
    return None


def _log(d, row):
    try:
        with open(os.path.join(d, LOG), "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
    except OSError:
        pass
