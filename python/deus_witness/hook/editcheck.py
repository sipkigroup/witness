"""r0394e: what the hook judged for an Edit / MultiEdit / Write == what landed on the disk? A structural check of any difference.

Why (SVERKA-POMOSHCHNIKOV-2511): Claude Code changes a file edit between the hook and the disk in ways the hook does not see --
anthropics/claude-code#101842 (the PreToolUse hook gets new_string with the trailing blanks of each line already cut, outside .md),
#108916 (an empty new_string also takes the line break after the text), #93311 / #46001 (no PreToolUse at all when old_string does not
match), and its own read / write path (CRLF read as LF and written back as CRLF, a BOM kept, curly quotes matched). Every one of those, and
any next one, is a difference between "what Witness judged" and "what is in the file". Modelling each one is a race; this module closes it
structurally:

  PreToolUse (a decision that is not deny)  -> remember(): the file's hash before, and the hash(es) of the file Claude Code will leave,
                                               computed here (landing()); a record in <key dir>/edits/<sha256(session, tool_use_id)>.json
  PostToolUse / PostToolUseFailure          -> check(): the hash of the real file now. Not one of the computed ones -> a fact for the
                                               witness (POST /v1/hook/drift: path, hashes, kind of file -- NEVER a byte of the file) and a
                                               line for the person; the witness asks the agent's next call when the file is one that
                                               runs or configures something (its own rule of places).
  no PostToolUse                            -> sweep() / the next PreToolUse of the same file: the file is still as before (not run, or
                                               the person declined) -> nothing; as computed -> landed (the Post hook did not come); neither
                                               -> the same fact, kind "no_post".

The model of Claude Code 2.1.332 (L1: read from the code of claude.exe, functions yAt / Hun / _Es / M / vvo / E3e / SRn / nQt; a live
probe of which input the hook receives is still to do):
  Edit / MultiEdit: the file is read as UTF-8 with every CRLF made LF; its line ends are CRLF when the first 4096 characters have more CRLF
    than bare LF; the edits are applied (cfgkeys.apply_edits, byte-equal to vvo / gEs); each new_string loses the blanks at the end of every
    line (yAt) unless the path ends in .md / .mdx (Hun); an edit that changes nothing fails; the text is written back with CRLF when the
    file had them.
  Write: the content loses the same trailing blanks outside .md / .mdx, is written as sent (LF as given), a BOM of the old file is kept.
  The trailing-blank cut is computed BOTH ways (with and without): #101842 says the hook already sees the cut text, the code says the cut
  happens on the tool's input -- either landing is "as judged"; the local log says which one came (the live probe for free).
  Not modelled (the landing is then "not computed": a change is reported as kind "uncomputed", a journal line, never a question): curly
  quotes / \\uXXXX matched by Claude Code when old_string is not in the file, UTF-16 files, files over MAX_BYTES.

Known limits: another process that rewrites the file between the edit and the check (a formatter in a PostToolUse hook of the person, an
editor) is seen as a difference -- said as such ("landed differently"), the witness then asks once. Two edits of the same file judged
before either ran (parallel calls) compare against a stale "before". Never raises; never blocks (the call already ran)."""
from __future__ import annotations

import hashlib
import json
import os
import time

from . import cfgkeys

DIR = "edits"
LOG = "edits.log"
TOOLS = ("Edit", "MultiEdit", "Write")
AFTER = ("PostToolUse", "PostToolUseFailure")
MAX_BYTES = 8 * 1024 * 1024
KEEP_S = 24 * 3600
NOPOST_S = 120                       # a record older than this with no PostToolUse is looked at (sweep)
LOG_MAX = 1024 * 1024
ABSENT = "absent"
# kinds told to the witness (its table edit_drift)
MISMATCH, NO_POST, FAILED_CHANGED, UNCOMPUTED, NO_PRE, PERSON = "mismatch", "no_post", "failed_changed", "uncomputed", "no_pre", "person"

yat = cfgkeys.yat                    # Claude Code `yAt` (one copy: cfgkeys, byte-equal with the server's)
is_md = cfgkeys.is_md                # Claude Code `Hun`


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _read(p):
    """-> bytes, ABSENT (no file), or None (cannot read / not a regular file / too large)."""
    try:
        st = os.stat(p)
    except FileNotFoundError:
        return ABSENT
    except (OSError, ValueError, TypeError):
        return None
    import stat as _st
    if not _st.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
        return None
    try:
        with open(p, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except OSError:
        return None
    return raw if len(raw) <= MAX_BYTES else None


def state(p):
    """-> the hash of the file now, ABSENT, or None (cannot tell)."""
    raw = _read(p)
    if raw is None or raw == ABSENT:
        return raw
    return _sha(raw)


def _text(raw):
    """Claude Code's read (TSt / zwe): -> str or None (not modelled: UTF-16, NUL bytes, not UTF-8)."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\0" in raw[:8000]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _crlf(text) -> bool:
    """Claude Code `SRn`: CRLF when the first 4096 characters have more CRLF than bare LF."""
    head = text[:4096]
    crlf = head.count("\r\n")
    return crlf > head.count("\n") - crlf


def _variants(path, f):
    """The input with the trailing blanks cut (Claude Code's own normalisation) and as given: both are "as judged"."""
    if is_md(path):
        return [f(lambda s: s)]
    a, b = f(yat), f(lambda s: s)
    return [a] if a == b else [a, b]


def landing(path, tool, inp, raw=None):
    """-> [sha256 of the file Claude Code leaves, ...] (one or two: the trailing-blank cut both ways), or None (not computed: the tool
    would refuse, or the case is not modelled). `raw`: the file's bytes now (ABSENT for none); read here when not given."""
    if raw is None:
        raw = _read(path)
    if raw is None or not isinstance(inp, dict):
        return None
    if tool == "Write":
        c = inp.get("content")
        if not isinstance(c, str):
            return None
        old = "" if raw == ABSENT else _text(raw)
        if old is None:
            return None

        def w(cut):
            t = cut(c)
            if t != "" and old.startswith("﻿") and not t.startswith("﻿"):
                t = "﻿" + t                     # nQt: the old file's BOM is kept
            return t
        return [_sha(t.encode("utf-8")) for t in _variants(path, w)]
    eds = cfgkeys.edits_of(tool, inp)
    if not eds:
        return None
    text = "" if raw == ABSENT else _text(raw)
    if text is None:
        return None
    crlf = raw != ABSENT and _crlf(text)
    base = text.replace("\r\n", "\n")
    out = []
    for cut in ((yat, lambda s: s) if not is_md(path) else (lambda s: s,)):
        e2 = [dict(e, new_string=cut(e["new_string"])) if isinstance(e.get("new_string"), str) else e for e in eds]
        if raw == ABSENT and not (len(e2) == 1 and e2[0].get("old_string") == ""):
            return None                              # an Edit of a file that is not there fails (only old "" creates it)
        after = cfgkeys.apply_edits(base, e2)
        if after is None or after == base:
            return None                              # M(): the tool refuses (missing / not unique / nothing changes)
        if crlf:
            after = "\r\n".join(after.replace("\r\n", "\n").split("\n"))      # E3e
        h = _sha(after.encode("utf-8"))
        if h not in out:
            out.append(h)
    return out or None


def _home(env):
    from ..trial import home_dir
    return home_dir(env)


def _name(ev):
    sid, tid = ev.get("session_id"), ev.get("tool_use_id")
    if not isinstance(tid, str) or not tid:
        return None
    return hashlib.sha256(("%s\0%s" % (sid if isinstance(sid, str) else "", tid)).encode("utf-8")).hexdigest() + ".json"


def _path(ev):
    inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
    p = inp.get("file_path")
    if not isinstance(p, str) or not p or "\0" in p:
        return None
    if not os.path.isabs(p):
        cwd = ev.get("cwd")
        if not isinstance(cwd, str) or not os.path.isabs(cwd):
            return None
        p = os.path.join(cwd, p)
    return os.path.normpath(p)


def _ext(p) -> str:
    try:
        return cfgkeys._kind(p) or "other"
    except Exception:      # noqa: BLE001
        return "other"


def remember(ev, out, env, report=None) -> None:
    """PreToolUse of Edit / MultiEdit / Write whose answer is not deny -> the record for the check after the call. Never raises."""
    try:
        if not isinstance(ev, dict) or ev.get("tool_name") not in TOOLS or (ev.get("hook_event_name") or "PreToolUse") != "PreToolUse":
            return
        hs = out.get("hookSpecificOutput") if isinstance(out, dict) else None
        if isinstance(hs, dict) and hs.get("permissionDecision") == "deny":
            return                                   # it will not run
        n, p = _name(ev), _path(ev)
        if n is None or p is None:
            return
        inp = hs.get("updatedInput") if isinstance(hs, dict) and isinstance(hs.get("updatedInput"), dict) else ev.get("tool_input")
        d = os.path.join(_home(env), DIR)
        os.makedirs(d, mode=0o700, exist_ok=True)
        _settle_path(d, p, env, report)              # an older record of the same file that never got its PostToolUse
        raw = _read(p)
        rec = {"t": int(time.time()), "tool": ev.get("tool_name"), "path": p,
               "before": None if raw is None else (ABSENT if raw == ABSENT else _sha(raw)),
               "want": (landing(p, ev.get("tool_name"), inp, raw) or []) if raw is not None else []}
        body = json.dumps(rec)
        q = os.path.join(d, n)
        fd = os.open(q + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, body.encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(q + ".tmp", q)
    except Exception:      # noqa: BLE001  the check is extra safety; the decision stands without it
        pass


def _load(q):
    try:
        with open(q, encoding="utf-8") as f:
            rec = json.loads(f.read(65536))
        return rec if isinstance(rec, dict) and isinstance(rec.get("path"), str) else None
    except (OSError, ValueError):
        return None


def check(ev, env, report=None) -> dict | None:
    """PostToolUse / PostToolUseFailure of Edit / MultiEdit / Write -> None, or the hook output that tells the person the file is not
    what Witness judged. `report(fact) -> dict | None` tells the witness. Never raises."""
    try:
        if not isinstance(ev, dict) or ev.get("hook_event_name") not in AFTER or ev.get("tool_name") not in TOOLS:
            return None
        d = os.path.join(_home(env), DIR)
        n = _name(ev)
        rec = _load(os.path.join(d, n)) if n else None
        if rec is None:
            if ev["hook_event_name"] == "PostToolUse" and _path(ev):
                # a write ran that this hook never judged (no PreToolUse record: #46001-like, a hook that was not there): said to the journal
                _fact(env, report, NO_PRE, {"path": _path(ev), "tool": ev.get("tool_name"), "before": None, "want": []}, state(_path(ev)))
            return None
        try:
            os.unlink(os.path.join(d, n))
        except OSError:
            pass
        now = state(rec["path"])
        resp = ev.get("tool_response") if isinstance(ev.get("tool_response"), dict) else {}
        if ev["hook_event_name"] == "PostToolUseFailure":
            if now == rec.get("before"):
                _log(env, rec, "failed, nothing landed", now)
                return None
            return _say(env, report, FAILED_CHANGED, rec, now)
        if resp.get("userModified") is True:
            _log(env, rec, "the person changed the edit before accepting it", now)
            _fact(env, report, PERSON, rec, now)
            return None
        want = rec.get("want") or []
        if now in want:
            _log(env, rec, "landed as judged" + ("" if len(want) < 2 or now == want[0] else " (trailing blanks kept)"), now)
            return None
        if not want:
            if now == rec.get("before"):
                _log(env, rec, "ran, the file is unchanged", now)
                return None
            _log(env, rec, "landed; what it would leave was not computed", now)
            _fact(env, report, UNCOMPUTED, rec, now)
            return None
        return _say(env, report, MISMATCH, rec, now)
    except Exception:      # noqa: BLE001
        return None


def _say(env, report, kind, rec, now) -> dict:
    told = _fact(env, report, kind, rec, now)
    ask = isinstance(told, dict) and told.get("ask_next") is True
    from . import ulang
    if ulang.ru(env):      # r0545: the person's line in the account's language, whole (the model's context stays as the hook's instruction)
        msg = ("DEUS WITNESS: %s файла %s легло иначе, чем то, что показали Witness и он оценил (файл на диске не совпадает с результатом, который он "
               "вычислил). %s" % ("правка" if rec.get("tool") != "Write" else "запись", _short(rec["path"]),
                                  "Witness спросит вас перед следующим действием агента." if ask else
                                  "Проверьте файл, прежде чем на него полагаться."))
    else:
        msg = ("DEUS WITNESS: the %s of %s landed differently from what Witness was shown and judged (the file on disk is not the result it "
               "computed). %s" % ("edit" if rec.get("tool") != "Write" else "write", _short(rec["path"]),
                                  "Witness will ask you before the agent's next action." if ask else
                                  "Check the file before you rely on it."))
    ctx = ("Deus Witness warning: the file %s is NOT what Witness approved (the edit landed differently). Tell the user; do not describe "
           "this edit as witnessed." % _short(rec["path"]))
    ev_name = "PostToolUse" if kind != FAILED_CHANGED else "PostToolUseFailure"
    return {"systemMessage": msg, "hookSpecificOutput": {"hookEventName": ev_name, "additionalContext": ctx}}


def _short(p, n=160) -> str:
    try:
        from . import mask
        s = mask.mask_value(p, 4096)
    except Exception:      # noqa: BLE001
        s = "(not shown)"
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n - 3] + "..."


def _fact(env, report, kind, rec, now):
    """-> the witness's answer (dict), False (could not be told), None (no witness). One line in edits.log either way."""
    fact = {"v": 1, "kind": kind, "tool": rec.get("tool"), "path": rec["path"], "ext": _ext(rec["path"]),
            "before": rec.get("before"), "judged": list(rec.get("want") or [])[:2], "landed": now}
    told = None
    if report is not None:
        try:
            told = report(fact)
            told = told if isinstance(told, dict) else True
        except Exception:      # noqa: BLE001  an older witness (no /v1/hook/drift) or none reachable: the local line stays
            told = False
    _log(env, rec, "fact " + kind, now, told=(told if not isinstance(told, dict) else bool(told.get("ok", True))))
    return told


def _log(env, rec, outcome, now, told=None) -> None:
    try:
        d = _home(env)
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = os.path.join(d, LOG)
        try:
            if os.path.getsize(p) > LOG_MAX:
                os.replace(p, p + ".1")
        except OSError:
            pass
        line = {"t": int(time.time()), "tool": str(rec.get("tool"))[:40], "path_sha256": _sha(str(rec.get("path")).encode("utf-8")),
                "before": rec.get("before"), "judged": rec.get("want"), "landed": now, "outcome": outcome}
        if told is not None:
            line["witness_told"] = told
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(line) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except Exception:      # noqa: BLE001
        pass


def _settle(q, rec, env, report, force=False) -> None:
    """A record with no PostToolUse: the file as before -> kept (not run yet / declined) until a day passes; as computed -> landed;
    anything else -> the fact "no_post"."""
    now = state(rec["path"])
    age = time.time() - (rec.get("t") or 0)
    if now == rec.get("before") and now is not None:
        if age > KEEP_S:
            _log(env, rec, "no PostToolUse within a day; the file is as before", now)
            _unlink(q)
        return
    _unlink(q)
    if now in (rec.get("want") or []):
        _log(env, rec, "landed as judged (no PostToolUse came)", now)
    elif not rec.get("want"):
        _log(env, rec, "changed with no PostToolUse; what it would leave was not computed", now)
        _fact(env, report, UNCOMPUTED, rec, now)
    else:
        _fact(env, report, NO_POST, rec, now)


def _unlink(q):
    try:
        os.unlink(q)
    except OSError:
        pass


def _settle_path(d, p, env, report) -> None:
    for f in _list(d):
        q = os.path.join(d, f)
        rec = _load(q)
        if rec is not None and rec.get("path") == p:
            _settle(q, rec, env, report)


def _list(d):
    try:
        return [f for f in os.listdir(d)[:500] if f.endswith(".json")]
    except OSError:
        return []


def sweep(env, report=None) -> None:
    """Records older than NOPOST_S: settled (see _settle). Cheap when there are none (one listdir). Never raises."""
    try:
        d = os.path.join(_home(env), DIR)
        now = time.time()
        for f in _list(d):
            q = os.path.join(d, f)
            try:
                if now - os.path.getmtime(q) < NOPOST_S:
                    continue
            except OSError:
                continue
            rec = _load(q)
            if rec is None:
                _unlink(q)
                continue
            _settle(q, rec, env, report)
            try:
                if os.path.exists(q):
                    os.utime(q, None)                # looked at again in NOPOST_S, not at every call
            except OSError:
                pass
    except Exception:      # noqa: BLE001
        pass
