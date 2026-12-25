"""(gate 6): what Witness approved is what runs, next to other plugins that rewrite tool calls.

The hole (L3, Claude Code 2.1.323, 13.11): Claude Code runs every matching PreToolUse hook IN PARALLEL, each on the input Claude wrote. A
second hook that returns `updatedInput` (rtk, "Rust Token Killer": `git status` -> `rtk git status`, `cat f` -> `rtk read f`,
`env | grep -i node` -> `env | rtk grep -i node`) changes the call AFTER Witness judged it: Witness answered allow for `echo SIGNED`, the
receipt names `echo SIGNED`, and `echo REWRITTEN` ran. Claude Code merges the decisions (deny > defer > ask > allow) and takes the
`updatedInput` of the hook that FINISHED LAST (`n.updatedInput ?? e.updatedInput` over the results as they come in; docs: "Claude Code
doesn't merge the rewrites or guarantee which rewrite the tool runs with").

Two layers here:
  1. pin   -- a witnessed `allow` always carries `updatedInput` = exactly the tool_input Witness judged (the receipt's arguments). Witness
             answers after a round trip to the server (100+ ms), a local rewriter after a few ms (rtk 1.2.0: ~18 ms), so the pinned input is
             normally the one that runs. Normally, not always: a hook that answers later still wins. Hence 2.
  2. check -- PostToolUse / PostToolUseFailure (they carry the tool_input that RAN): when it is not the pinned input, the person is told
             at once (systemMessage) and Claude is told the receipt does not cover what ran; one line in `rewritten.log` next to the key
             (hashes only, never the arguments). After the fact: it cannot undo the call; it makes the lie visible.

Records: <key dir>/pinned/<sha256(session_id, tool_use_id)>.json, written at the allow, removed by the check; older than a day removed.

(client 0.2.76): a NEUTRAL allow (no decision: Claude Code's own check still decides, in auto mode its classifier; main.neutral_allow)
consumed its receipts, but the call may still be refused after Witness. Its record (pin_neutral) carries the receipts and no updatedInput
(docs: "With no permissionDecision, auto mode can deny the changed call"). The same check then tells the witness what happened
(POST /v1/actions/{rid}/report, the endpoint the core has for it: the journal says "executed" / "not executed"):
  PostToolUse / PostToolUseFailure with the judged input -> executed (the tool started; a failure is still a run)
  PermissionDenied (auto mode refused the call; docs: "This hook only fires in auto mode", input has tool_use_id) -> NOT executed
  neither within a day (refused at a prompt, interrupted, a plugin without these hooks) -> nothing is claimed either way: one line
    "unconfirmed" in neutral.log next to the key. A "not executed" is said only on Claude Code's own word (PermissionDenied), never by
    guess: the witness takes a not-executed write or read as never run (provenance), so a wrong "not executed" would hide a real one.
Every outcome is one line in neutral.log (rids and hashes, never arguments).

(client 0.2.128): a hook's `allow` does not make Claude Code run the call -- a project
`permissions.ask` rule still asks (and in -p refuses). The receipt is consumed BEFORE the run (kept: one receipt, one run), so the
journal of a call the OWNER approved said "let through, the result unseen" forever. pin(..., approved=[rids]) keeps those receipts in
the record, and the check after the call reports "executed" when the judged input ran. Never "not executed" for such a record (no
release of an approved receipt on this side): a PermissionDenied is written down locally only. A plain mandate allow stays unreported.
"""
from __future__ import annotations

import hashlib
import json
import os
import time

DIR = "pinned"
LOG = "rewritten.log"
NLOG = "neutral.log"
AFTER_EVENTS = ("PostToolUse", "PostToolUseFailure", "PermissionDenied")
LOG_MAX = 1024 * 1024
KEEP_S = 24 * 3600
SHOW = 160


def _bare(args, cosmetic):
    """The arguments the receipt binds: the cosmetic labels (Bash `description`) are not sent to the witness (main._envelope)."""
    if isinstance(args, dict) and any(isinstance(args.get(k), str) for k in cosmetic):
        return {k: v for k, v in args.items() if not (k in cosmetic and isinstance(v, str))}
    return args


def _canon(tool, args) -> str:
    return hashlib.sha256(json.dumps([tool, args], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def _home(env):
    from ..trial import home_dir
    return home_dir(env)


def _name(ev):
    sid, tid = ev.get("session_id"), ev.get("tool_use_id")
    if not isinstance(tid, str) or not tid:
        return None
    return hashlib.sha256(("%s\0%s" % (sid if isinstance(sid, str) else "", tid)).encode("utf-8")).hexdigest() + ".json"


SKILL_WRAPPED_MSG = ("This inline skill command must run inside Witness's wrapper, which Claude Code does not allow for inline commands; "
                     "run it as an ordinary command")


def pin(ev, out, env, orig=None, cosmetic=(), contained=None, approved=None, cc_ask=False) -> dict:
    """A witnessed allow -> the same output with updatedInput = the judged tool_input (unless the hook already set one, e.g. the env mask),
    and a record for the check. Anything else is returned as it is. Never raises."""
    try:
        hs = out.get("hookSpecificOutput") if isinstance(out, dict) else None
        if not isinstance(hs, dict) or hs.get("permissionDecision") != "allow":
            return out
        if orig is None:
            orig = ev.get("tool_input") if isinstance(ev, dict) else None
        if not isinstance(orig, dict):
            return out
        if isinstance(ev, dict) and ev.get("hook_event_name") == "PreSkillShellCommand":
            # Claude Code blocks ANY updatedInput on an injected (!cmd) command ("hook changed the command"), also one equal to
            # the original: an allow with no updatedInput lets it run. A wrapper that really changes the command cannot be passed on
            # (fail-closed): a plain deny that says why. PreToolUse is untouched.
            upd, real = hs.get("updatedInput"), ev.get("tool_input")     # `orig` may already be the wrapped form: compare with the event's own
            if upd is not None and _bare(upd, cosmetic) != _bare(real, cosmetic):
                return {"hookSpecificOutput": {"hookEventName": hs.get("hookEventName") or "PreSkillShellCommand",
                                               "permissionDecision": "deny", "permissionDecisionReason": SKILL_WRAPPED_MSG}}
            hs.pop("updatedInput", None)
            _record(ev, _bare(real, cosmetic), env, contained=contained, approved=approved, cc_ask=cc_ask)
            return out
        if "updatedInput" not in hs:
            hs["updatedInput"] = json.loads(json.dumps(orig))
        _record(ev, _bare(hs["updatedInput"], cosmetic), env, contained=contained, approved=approved, cc_ask=cc_ask)
    except Exception:      # noqa: BLE001  the pin is extra safety; the decision stands without it
        pass
    return out


def pin_neutral(ev, rids, env, orig=None, cosmetic=()) -> None:
    """a neutral allow (no decision) -> a record with the consumed receipts, for the check after the call. Never raises."""
    try:
        if orig is None:
            orig = ev.get("tool_input") if isinstance(ev, dict) else None
        if not isinstance(orig, dict) or not rids:
            return
        _record(ev, _bare(orig, cosmetic), env, rids=[str(r) for r in rids][:32])
    except Exception:      # noqa: BLE001  the decision stands without it; the journal then keeps "consumed"
        pass


def _sid(ev) -> str:
    sid = ev.get("session_id") if isinstance(ev, dict) else None
    return hashlib.sha256(("%s" % (sid if isinstance(sid, str) else "")).encode("utf-8")).hexdigest()[:32]


def _record(ev, pinned, env, rids=None, contained=None, approved=None, cc_ask=False) -> None:
    n = _name(ev)
    if n is None:
        return
    d = os.path.join(_home(env), DIR)
    os.makedirs(d, mode=0o700, exist_ok=True)
    _sweep(d, env)
    tool = ev.get("tool_name")
    rec = {"t": int(time.time()), "tool": tool, "sha": _canon(tool, pinned), "shown": _short(pinned)}
    if rids:
        rec["neutral"] = True
        rec["rids"] = rids
    elif approved:                                        # the owner approved this call; "executed" is reported after it ran
        rec["approved"] = True
        rec["rids"] = [str(r) for r in approved if isinstance(r, str)][:32]
        if cc_ask:                                        # Claude Code's own ask rule still asks after this allow
            rec["cc_ask"] = True
            rec["sid"] = _sid(ev)
    _write(d, n, rec, contained)


def _write(d, n, rec, contained=None) -> None:
    if isinstance(contained, dict):                       # the pinned input is the read-only wrapper (rocontain.py)
        rec["contained"] = {"rids": contained.get("rids") or [], "root": contained.get("root")}
    body = json.dumps(rec)
    p = os.path.join(d, n)
    fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, body.encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(p + ".tmp", p)


def approved_repeat(ev, env, cosmetic=(), max_age=300):
    """The same call (same session, same judged input) the person approved on the phone at most `max_age`
    seconds ago, let through while Claude Code's own ask rule still asked, and never run (no PostToolUse took its record away) -> that
    record, now also kept under this call's tool_use_id (the check after THIS call reports the approved receipts "executed" if the terminal's
    yes runs it); else None. Never raises."""
    try:
        n = _name(ev)
        if n is None or not isinstance(ev.get("tool_input"), dict):
            return None
        d = os.path.join(_home(env), DIR)
        tool = ev.get("tool_name")
        sha, sid, now = _canon(tool, _bare(ev["tool_input"], cosmetic)), _sid(ev), time.time()
        for f in sorted(os.listdir(d))[:2000]:
            if f == n or not f.endswith(".json"):
                continue
            try:
                with open(os.path.join(d, f), encoding="utf-8") as fh:
                    rec = json.loads(fh.read(65536))
            except (OSError, ValueError):
                continue
            if not (isinstance(rec, dict) and rec.get("approved") and rec.get("cc_ask") and rec.get("sid") == sid
                    and rec.get("tool") == tool and rec.get("sha") == sha and isinstance(rec.get("t"), int)
                    and 0 <= now - rec["t"] <= max_age and rec.get("rids")):
                continue
            _write(d, n, dict(rec), rec.get("contained") if isinstance(rec.get("contained"), dict) else None)
            return rec
        return None
    except Exception:      # noqa: BLE001
        return None


def _drop_same(d, rids, keep=None) -> None:
    """The approved receipts ran: other records of them (repeats, approved_repeat) go, so no later repeat is let to the terminal."""
    try:
        for f in os.listdir(d)[:2000]:
            if f == keep or not f.endswith(".json"):
                continue
            p = os.path.join(d, f)
            try:
                with open(p, encoding="utf-8") as fh:
                    rec = json.loads(fh.read(65536))
                if isinstance(rec, dict) and rec.get("approved") and set(rec.get("rids") or []) & set(rids):
                    os.unlink(p)
            except (OSError, ValueError):
                continue
    except OSError:
        pass


def _sweep(d, env=None) -> None:
    now = time.time()
    try:
        for f in os.listdir(d)[:2000]:
            p = os.path.join(d, f)
            try:
                if now - os.path.getmtime(p) > KEEP_S:
                    if env is not None:
                        _unconfirmed(p, env)
                    os.unlink(p)
            except OSError:
                pass
    except OSError:
        pass


def _unconfirmed(p, env) -> None:
    """a neutral record nobody checked within a day: neither "ran" nor "not run" is known; said as such, locally."""
    try:
        with open(p, encoding="utf-8") as f:
            rec = json.loads(f.read(65536))
        if rec.get("neutral"):
            _nlog(env, rec, "unconfirmed: no PostToolUse and no PermissionDenied within a day", None)
    except (OSError, ValueError):
        pass


def _short(inp) -> str:
    """What the person is shown: the command / path / url of the call, cut. The secret mask of the hook applies (mask.py)."""
    if isinstance(inp, dict):
        for k in ("command", "file_path", "notebook_path", "path", "url", "pattern", "query"):
            if isinstance(inp.get(k), str):
                s = inp[k]
                break
        else:
            s = json.dumps(inp, sort_keys=True, ensure_ascii=False)
    else:
        s = str(inp)
    try:
        from . import mask
        s = mask.mask_value(s, 4096)
    except Exception:      # noqa: BLE001  never shown unmasked
        s = "(not shown)"
    s = " ".join(s.split())
    return s if len(s) <= SHOW else s[:SHOW - 3] + "..."


def check(ev, env, cosmetic=None, report=None, lost=None) -> dict | None:
    """PostToolUse / PostToolUseFailure / PermissionDenied -> None (nothing to say) or the hook output that tells the person and Claude
    that a call other than the approved one ran. Only calls this hook pinned are checked. for a neutral record `report(rids,
    executed)` tells the witness whether the call ran (PermissionDenied: not run; the judged input ran: executed). Never raises."""
    try:
        if not isinstance(ev, dict) or ev.get("hook_event_name") not in AFTER_EVENTS:
            return None
        n = _name(ev)
        if n is None:
            return None
        p = os.path.join(_home(env), DIR, n)
        try:
            with open(p, encoding="utf-8") as f:
                rec = json.loads(f.read(65536))
        except (OSError, ValueError):
            return None
        try:
            os.unlink(p)
        except OSError:
            pass
        tool = ev.get("tool_name")
        rids = [r for r in (rec.get("rids") or []) if isinstance(r, str)] if (rec.get("neutral") or rec.get("approved")) else []
        if ev["hook_event_name"] == "PermissionDenied":
            # Claude Code's own word that the call did not run (auto mode refused it after the witness allowed it)
            if rids and rec.get("approved"):
                _nlog(env, rec, "not run: auto mode denied it (approved call: not released, the witness is not told)", None)
            elif rids:
                _nlog(env, rec, "not run: auto mode denied it", _tell(report, rids, False))
            return None
        ran = _bare(ev.get("tool_input"), (cosmetic or {}).get(tool, ()))
        if rec.get("tool") == tool and rec.get("sha") == _canon(tool, ran):
            if rids:
                _nlog(env, rec, "ran" if ev["hook_event_name"] == "PostToolUse" else "ran (the tool failed)", _tell(report, rids, True))
                if rec.get("approved"):
                    _drop_same(os.path.dirname(p), rids, keep=n)
            return None
        if rids:                                          # something else ran: the receipts do not cover it, "executed" would be a lie too
            _nlog(env, rec, "a different call ran (rewritten by another hook): not reported", None)
        _journal(env, tool, rec.get("sha"), _canon(tool, ran))
        ct = rec.get("contained") if isinstance(rec.get("contained"), dict) else None
        if ct is not None and lost is not None and isinstance(ct.get("root"), str) and ct["root"].startswith("/"):
            # the witness let this line run only inside its OS profile, and something else ran: its next call is asked
            try:
                lost({"v": 1, "tool": "Bash", "root": ct["root"], "rids": [r for r in ct.get("rids") or [] if isinstance(r, str)][:16],
                      "changes": [], "cut": False, "contain_lost": True})
            except Exception:      # noqa: BLE001  the warning below still goes to the person
                pass
        msg = ("DEUS WITNESS: a different call ran than the one you approved. Approved: `%s`. Ran: `%s`. Another hook (a plugin or your "
               "settings, e.g. rtk) rewrote it after Witness decided; the Witness receipt does not cover what ran. Remove or narrow that "
               "hook if you want every run witnessed." % (rec.get("shown", "?"), _short(ran)))
        ctx = ("Deus Witness warning: the tool call that just ran is NOT the one Witness approved (another PreToolUse hook rewrote its input). "
               "Tell the user. Do not describe this call as witnessed.")
        return {"systemMessage": msg, "hookSpecificOutput": {"hookEventName": ev["hook_event_name"], "additionalContext": ctx}}
    except Exception:      # noqa: BLE001
        return None


def _tell(report, rids, executed):
    """-> True (the witness took the report), False (it could not be told), None (no witness to tell). Never raises."""
    if report is None:
        return None
    try:
        report(rids, executed)
        return True
    except Exception:      # noqa: BLE001  the journal keeps "consumed"; the local line says it was not told
        return False


def _nlog(env, rec, outcome, told) -> None:
    _append(env, NLOG, {"t": int(time.time()), "tool": str(rec.get("tool"))[:200], "rids": rec.get("rids"), "sha256": rec.get("sha"),
                        "outcome": outcome, "witness_told": told})


def _append(env, name, obj) -> None:
    try:
        d = _home(env)
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = os.path.join(d, name)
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


def _journal(env, tool, approved, ran) -> None:
    try:
        d = _home(env)
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = os.path.join(d, LOG)
        try:
            if os.path.getsize(p) > LOG_MAX:
                os.replace(p, p + ".1")
        except OSError:
            pass
        line = json.dumps({"t": int(time.time()), "tool": str(tool)[:200], "approved_sha256": approved, "ran_sha256": ran})
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except Exception:      # noqa: BLE001
        pass


REWRITERS = ("rtk hook claude", "rtk-rewrite.sh", "rtk-rewrite", "rtk rewrite")


def _pre_commands(settings) -> list:
    out = []
    for e in ((settings.get("hooks") or {}).get("PreToolUse") or []) if isinstance(settings, dict) and isinstance(settings.get("hooks"), dict) else []:
        for h in (e.get("hooks") or []) if isinstance(e, dict) else []:
            c = h.get("command") if isinstance(h, dict) else None
            if isinstance(c, str):
                out.append(c)
    return out


def _read(f):
    try:
        with open(f, encoding="utf-8") as fh:
            return json.loads(fh.read(4 * 1024 * 1024))
    except (OSError, ValueError):
        return None


def plugin_hook_files(home) -> list:
    """(ISPYTANIE-USTANOVKA 15.11: rtk came as the plugin rtk-plugin@enix, not in any settings.json): hooks.json of every installed,
    not switched-off plugin (installed_plugins.json: installPath; enabledPlugins false in the user settings = skipped)."""
    cfg = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude")
    inst = _read(os.path.join(cfg, "plugins", "installed_plugins.json"))
    plugins = inst.get("plugins") if isinstance(inst, dict) else None
    if not isinstance(plugins, dict):
        return []
    off = {}
    for n in ("settings.json", "settings.local.json"):
        d = _read(os.path.join(cfg, n))
        if isinstance(d, dict) and isinstance(d.get("enabledPlugins"), dict):
            off.update(d["enabledPlugins"])
    files = []
    for name, entries in plugins.items():
        if off.get(name) is False or not isinstance(entries, list):
            continue
        for e in entries:
            ip = e.get("installPath") if isinstance(e, dict) else None
            if isinstance(ip, str) and ip:
                files.append(os.path.join(ip, "hooks", "hooks.json"))
    return files


def rewriters(project, home=None) -> list:
    """Session start: other PreToolUse hooks known to rewrite tool calls (settings files of the user and the project, and, the
    hooks.json of installed plugins). -> their commands. Known by name only: whether an unknown hook returns updatedInput cannot be read
    from a file (limits in LIMITS)."""
    home = home or os.path.expanduser("~")
    found = []
    srcs = [os.path.join(home, ".claude", "settings.json"), os.path.join(home, ".claude", "settings.local.json"),
            os.path.join(project or "", ".claude", "settings.json"), os.path.join(project or "", ".claude", "settings.local.json")]
    srcs += plugin_hook_files(home)
    for f in srcs:
        s = _read(f)
        for c in _pre_commands(s):
            if any(r in c for r in REWRITERS) and c not in found:
                found.append(c)
    return found


LIMITS = ("Known limits: Claude Code does not say which rewrite wins when several PreToolUse hooks return updatedInput, so the pin makes the "
          "approved input the likely one, not the certain one; the check after the call can only tell afterwards (it cannot undo the call); "
          "a rewriter not in the known list (REWRITERS) is not recognised at session start, but the check after the call still catches it - "
          "if the PostToolUse hook is registered (the managed lock registers it; a plugin or settings file without it has no check).")


def post_check_registered(project, home=None) -> bool:
    """Is a PostToolUse hook that runs deus-witness registered (settings of user/project, hooks.json of installed plugins)? Without
    it the check after the call never runs. (Managed settings are not read here: the managed lock registers it, lock.ours.)"""
    home = home or os.path.expanduser("~")
    srcs = [os.path.join(home, ".claude", "settings.json"), os.path.join(home, ".claude", "settings.local.json"),
            os.path.join(project or "", ".claude", "settings.json"), os.path.join(project or "", ".claude", "settings.local.json")]
    srcs += plugin_hook_files(home)
    for f in srcs:
        s = _read(f)
        hs = s.get("hooks") if isinstance(s, dict) else None
        for e in ((hs or {}).get("PostToolUse") or []) if isinstance(hs, dict) else []:
            for h in (e.get("hooks") or []) if isinstance(e, dict) else []:
                c = h.get("command") if isinstance(h, dict) else None
                if isinstance(c, str) and "deus-witness" in c:
                    return True
    return False


def rewriters_line(project, home=None, env=None) -> str | None:
    r = rewriters(project, home)
    if not r:
        return None
    from . import ulang
    ru = ulang.lang(env if env is not None else os.environ) == "ru"
    if not post_check_registered(project, home):
        if ru:
            return ("Deus Witness: другой хук переписывает ваши команды (%s). Witness запоминает одобренную команду, но если тот хук отвечает последним, "
                    "выполнится переписанная команда, а без проверки PostToolUse Witness не сможет вам об этом сказать. Уберите или сузьте тот хук, "
                    "если хотите, чтобы каждый запуск проверялся." % r[0][:80])
        return ("Deus Witness: another hook rewrites your commands (%s). Witness pins the approved command, but if that hook answers last "
                "the rewritten command runs, and with no PostToolUse check registered Witness cannot tell you. Remove or narrow that hook "
                "if you want every run witnessed." % r[0][:80])
    if ru:
        return ("Deus Witness: другой хук переписывает ваши команды (%s). Одобренные Witness действия выполняются ровно как одобрены (тот хук их "
                "не сокращает); если одно когда-нибудь выполнится изменённым, Witness скажет вам." % r[0][:80])
    return ("Deus Witness: another hook rewrites your commands (%s). Calls Witness approves run exactly as approved (that hook does not "
            "shorten them); if one ever runs changed, Witness tells you." % r[0][:80])
