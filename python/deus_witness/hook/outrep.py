"""r0430: the output of a FOREIGN read goes to the witness (server r0429 rule ESCALATE_FOREIGN_ARG: a send whose link / address / account number
came from data the agent read, not from the person, is a question). Without this report the rule has nothing to match: it stays silent.

  PreToolUse, a witnessed call (allow, or no decision after the witness allowed) -> remember(): <key dir>/outrep/<sha256(session,
     tool_use_id)>.json = the rid of the part whose output is foreign data, ONLY for:
       WebFetch, WebSearch, ReadMcpResourceTool, mcp__* (any MCP tool: its result is data from outside the machine's project)
       Read / NotebookRead / Grep of a path OUTSIDE the project folder (CLAUDE_PROJECT_DIR / cwd, as given and resolved)
       Bash / PowerShell lines the witness split into more than the plain command (a network / write / danger part: curl, wget,
       gh api ...): the client does not know which kind -- that is the witness's table -- it reports the first such part
     Nothing else: a read inside the project is the person's own material (and the server would call it foreign: Read carries no
     project in _witness), an edit has no foreign output.
  PostToolUse of that call -> after(): the links, e-mail addresses and account numbers of tool_response (at most 64 K characters looked
     at, the rest cut and the report says so) minus those of the call's own tool_input, as sha256 digests made HERE (foreigntok.py):
     POST /v1/actions/{rid}/output {"tokens": [...], "cut": bool}. The output never leaves the machine (docs/data.md).

Fail-open FOR THIS TELEMETRY ONLY: a witness that is down, slow (3 s), an older server that refuses the body -- nothing is said to the
agent or the person, the call's decision was taken before and stays; one line (counts, never the output) in outrep.log next to the key.
PostToolUseFailure / PermissionDenied: the record is dropped (no output, or not run). A record nobody collected is dropped after a day.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import time

from .. import foreigntok

DIR = "outrep"
LOG = "outrep.log"
LOG_MAX = 256 * 1024
KEEP_S = 24 * 3600
TIMEOUT = 3.0
WEB = ("WebFetch", "WebSearch", "ReadMcpResourceTool")
PATHREAD = {"Read": ("file_path",), "NotebookRead": ("notebook_path",), "Grep": ("path",)}
SHELL = ("Bash", "PowerShell", "Monitor")


def _home(env):
    from ..trial import home_dir
    return home_dir(env)


def _name(ev):
    sid, tid = ev.get("session_id"), ev.get("tool_use_id")
    if not isinstance(tid, str) or not tid:
        return None
    return hashlib.sha256(("out\0%s\0%s" % (sid if isinstance(sid, str) else "", tid)).encode("utf-8")).hexdigest() + ".json"


def _roots(ev, env):
    out = []
    for d in ((env or {}).get("CLAUDE_PROJECT_DIR"), ev.get("cwd")):
        if isinstance(d, str) and d.startswith("/"):
            out.append(posixpath.normpath(d))
            try:
                out.append(os.path.realpath(d))
            except (OSError, ValueError):
                pass
    return out


def _inside(p, roots):
    for r in roots:
        if p == r or p.startswith(r.rstrip("/") + "/"):
            return True
    return False


def outside_project(ev, env, key) -> bool:
    """A Read / Grep path outside the project folder (as given AND as resolved). No path (Grep in the cwd) = inside."""
    inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
    p = inp.get(key)
    if not isinstance(p, str) or not p:
        return False
    roots = _roots(ev, env)
    if not roots:
        return True
    cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and ev.get("cwd").startswith("/") else roots[0]
    if p.startswith("~"):
        p = os.path.expanduser(p)
    a = posixpath.normpath(p if p.startswith("/") else posixpath.join(cwd, p))
    try:
        rp = os.path.realpath(a)
    except (OSError, ValueError):
        rp = a
    return not (_inside(a, roots) and _inside(rp, roots))


def pick(ev, env, parts):
    """parts = [(wire tool, rid)] the witness allowed for this call -> the rid whose output is foreign data, or None."""
    tool = ev.get("tool_name")
    rids = [(t, r) for t, r in parts if isinstance(r, str) and r]
    if not rids or not isinstance(tool, str):
        return None
    if tool in WEB or tool.startswith("mcp__"):
        return rids[0][1]
    if tool in PATHREAD:
        return rids[0][1] if outside_project(ev, env, PATHREAD[tool][0]) else None
    if tool in SHELL:
        for t, r in rids:
            if t != tool and t.split(".", 1)[0] == tool.split(".", 1)[0]:     # a part beyond the plain line (named by the witness)
                return r
        for t, r in rids:
            if t != tool:
                return r
    return None


def remember(ev, env, parts) -> None:
    """PreToolUse of a witnessed call: a record when its output is foreign data. Never raises."""
    try:
        if not isinstance(ev, dict):
            return
        rid = pick(ev, env, parts)
        n = _name(ev)
        if rid is None or n is None:
            return
        d = os.path.join(_home(env), DIR)
        os.makedirs(d, mode=0o700, exist_ok=True)
        _sweep(d)
        p = os.path.join(d, n)
        fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps({"t": int(time.time()), "tool": ev.get("tool_name"), "rid": rid}).encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(p + ".tmp", p)
    except Exception:      # noqa: BLE001  telemetry: the decision stands without it
        pass


def _sweep(d) -> None:
    now = time.time()
    try:
        for f in os.listdir(d)[:2000]:
            p = os.path.join(d, f)
            try:
                if now - os.path.getmtime(p) > KEEP_S:
                    os.unlink(p)
            except OSError:
                pass
    except OSError:
        pass


def after(ev, env, send) -> None:
    """PostToolUse (and the failure / denial events: the record is dropped) -> the digests of the foreign output to the witness.
    send(rid, digests, cut) talks to the witness (None = no witness here). Never raises, never says anything to the agent."""
    try:
        if not isinstance(ev, dict):
            return
        n = _name(ev)
        if n is None:
            return
        p = os.path.join(_home(env), DIR, n)
        try:
            with open(p, encoding="utf-8") as f:
                rec = json.loads(f.read(4096))
        except (OSError, ValueError):
            return
        try:
            os.unlink(p)
        except OSError:
            pass
        if ev.get("hook_event_name") != "PostToolUse" or rec.get("tool") != ev.get("tool_name") or not isinstance(rec.get("rid"), str):
            return
        hs, cut = foreigntok.report(ev.get("tool_response"), ev.get("tool_input"))
        told = None
        if hs and send is not None:
            t0 = time.monotonic()
            try:
                send(rec["rid"], hs, cut)
                told = True
            except Exception as e:      # noqa: BLE001  fail-open for this telemetry only
                told = "%s:%s" % (type(e).__name__, getattr(e, "code", "") or "")
            ms = int((time.monotonic() - t0) * 1000)
        else:
            ms = 0
        _log(env, {"t": int(time.time()), "tool": str(rec.get("tool"))[:120], "rid": rec["rid"], "tokens": len(hs), "cut": cut,
                   "witness_told": told, "ms": ms})
    except Exception:      # noqa: BLE001
        pass


def _log(env, obj) -> None:
    try:
        d = _home(env)
        p = os.path.join(d, LOG)
        try:
            if os.path.getsize(p) > LOG_MAX:
                os.replace(p, p + ".1")
        except OSError:
            pass
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(obj) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except Exception:      # noqa: BLE001
        pass
