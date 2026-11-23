"""deus-witness-hook: Claude Code PreToolUse hook. Every matched tool call goes through the witness before it runs.

  stdin   the PreToolUse event (JSON: tool_name, tool_input, cwd, ...)
  stdout  {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": allow|deny|ask, "permissionDecisionReason": ...}}
  exit    0 always when a decision was printed; 2 (= Claude Code blocks the call) if even that failed

Fail-closed, three layers (see failsafe.py): the hook answers `deny` on every error it can catch; settings.json runs it as
`deus-witness-hook || exit 2` (a missing or broken install = exit 2 = block); and the entry carries `"onFailure": "block"`
(Claude Code 2.1.295+: a timeout, crash or bad output of the hook blocks the call). `--doctor` / the SessionStart hook
(`--session-start`) warn loudly when a layer is missing or Claude Code is too old to honour it.

Witness verdict -> Claude Code decision
  allow (receipt verified, consumed in the ledger)  -> allow   (0.2.10: also OK_ALLOWANCE, an owner-signed project allowance)
  pass  (class pass: not witnessed)                 -> no decision: Claude Code's own permission rules apply
  defer (owner approval pending)                    -> deny (default) | ask | defer   (DEUS_WITNESS_HOOK_ON_DEFER)
  deny / refused / expired / any error / timeout    -> deny with the reason

Env: DEUS_WITNESS_KEY (required), DEUS_WITNESS_URL, DEUS_WITNESS_HOME (key pin dir),
     DEUS_WITNESS_HOOK_TIMEOUT  seconds for the whole decision, default 20, at most 900 (keep it at least 5 s BELOW the hook
                                `timeout` in settings.json: a hook that Claude Code cancels for time gives no decision),
     DEUS_WITNESS_HOOK_WAIT     seconds to wait for the owner on defer before answering, default 0, cut to TIMEOUT - 5
                                (the plugin 0.2.57: WAIT 45, TIMEOUT 55, hooks.json `timeout` 65 -- a late approval still works: the
                                request stays open in Witness, the agent reruns the same call; before 0.2.57: 600 / 610 / 620),
     DEUS_WITNESS_HOOK_ON_DEFER deny | ask | defer, default deny (0.2.22; was ask). 0.2.57: `ask` is ignored by the hook Claude Code runs
                                (deny instead: a project's settings can set env for hooks; a terminal "yes" ran the call without a receipt). A held call waits for the OWNER in Witness (phone);
                                the person at the terminal must not approve in the owner's place. `ask` shows a yes/no prompt in
                                the terminal - yes runs the call WITHOUT a witness receipt - so it is an explicit choice only.
                                defer: print mode / Agent SDK only - interactive Claude Code ignores it. Anything else: deny,
     DEUS_WITNESS_HOOK_ALLOW    allow | neutral | unset (0.2.76). neutral: a witnessed allow gives no decision, so Claude Code's own check
                                still decides (its prompts; in auto mode its classifier). allow: always allow (0.2.75 and older).
                                Unset: neutral when Claude Code runs in auto mode (permission_mode "auto"), except a call the owner
                                approved or allowed "from now on"; allow otherwise. Deny and ask of the witness are never neutral.
                                After a neutral allow the check after the call (PostToolUse / PermissionDenied) tells the witness
                                whether the call ran (pin.py).
     DEUS_WITNESS_VERIFY=0      do not check receipts (not recommended). 0.2.32: ignored once the URL has a pinned key.
     DEUS_WITNESS_HOOK_OFFLINE  read | strict, default read (0.2.48, offline.py): while the witness cannot be reached (network, 5xx,
                                timeout) a call that only reads a non-secret file of the project is not blocked (journal offline.log,
                                one notice); everything else is refused. strict (or any other value): every call refused, as before.
                                r0285: the same for a read while the witness is busy (429 RATE_LIMIT / 503 OVERLOADED) or at its daily
                                limit (429 QUOTA): said as such (WITNESS_BUSY / WITNESS_QUOTA), never as "cannot be reached".
     DEUS_WITNESS_HOOK_BUSY_WAIT  seconds, default 5 (r0285): a request refused only because the witness is busy at this moment is
                                repeated within this, never past the hook's own deadline (a read: its read budget).
0.2.32 (K1): the URL is the one the key file (`deus-witness try`) was set up for; DEUS_WITNESS_URL may only repeat it (else a deny,
WITNESS_URL_MISMATCH). A URL without a pinned key is pinned at first use only when nothing is pinned yet (or it is the key file's URL);
otherwise a deny, WITNESS_URL_UNPINNED (`deus-witness-hook --trust URL` in a terminal pins it). A call that touches the agent's own
harness (.claude/, .mcp.json, .git/hooks, ~/.claude, the Deus Witness key files) runs only with an owner-approved receipt.
The log (stderr) carries the tool, rid and verdict only - never arguments.

0.2.16 (thin client): the hook does not classify anything. It sends the event as Claude Code gave it (tool name, tool_input as is, cwd),
CLAUDE_PROJECT_DIR / HOME, and the file-system facts the witness asks for (realpath / isdir / exists of the paths it names, and SHA-256
fingerprints of project files by a list the witness signs) to POST /v1/hook/judge; the witness classifies, decides through the core and
answers with the receipts. The hook checks every receipt against the pinned witness key and that each judged call is its own tool_input,
consumes them, and answers Claude Code. No answer, a bad signature or anything unexpected: deny (fail-closed, as before).
0.2.17 (R9-01): every call carries a fresh random nonce; the witness signs a statement of its answer (the nonce, the hash of the exact request,
the full list of parts, and per judged part its args_sha256, rid and verdict). The hook uses an answer only when that statement verifies
against the pinned key and matches the call; a part list that was cut, reordered or replayed from another call is a deny.
(R9-05) The hook answers file-system questions only about paths of this call: inside the project, the session's directories and their
parents, and paths built from the words of the tool_input; any other question is a deny.

  deus-witness-hook --print-form PROJECT_DIR    the recommended mandate form (default rules) as JSON; paste it into the Mandate page
                                                ("Import from JSON"), which shows what will be signed. The default form has
                                                delete.allow_irreversible = true: that is what lets Write / Edit and shell
                                                redirections work INSIDE the project and the temp dir (the witness judges a write as an
                                                irreversible delete of its path). Add --no-irreversible for a read-only mandate: then
                                                every Write / Edit is refused.
  deus-witness-hook --doctor [PROJECT_DIR]      is the hook fail-closed here? (Claude Code version, settings.json, the
                                                plugin as Claude Code registered it, the agent key); exit 1 if not or if
                                                it cannot tell
  deus-witness-hook --session-start             for a SessionStart hook: a loud warning when the hook can be bypassed
  deus-witness-hook --session-start --agent codex   the same for Codex: a reminder that only a hook trusted in /hooks protects
  deus-witness-hook --trust URL                 pin the key of another witness (asks you to type yes; a terminal only)
  deus-witness-hook --undo PATH [--list]        0.2.58: put back the shadow copy kept before the agent wrote PATH outside the project
  deus-witness-hook --setup-strict [--dry-run]  0.2.58: write the strict Claude Code sandbox into ~/.claude/settings.json (backup + diff); --undo-strict restores
                                                0.2.60: also CLAUDE_CODE_SUBPROCESS_ENV_SCRUB in its env (no export by hand); in a terminal it
                                                shows the change and asks you to type yes; from Claude Code the agent runs it with --yes and
                                                the hook lets it run only after YOU approve that call in Witness (passkey)
  deus-witness-hook --quiet-offer [--full]      0.2.60: what quiet mode is and what changes (no write); 0.2.61: a short list, --full = the diff
  deus-witness-hook --setup-strict --host NAME  r0263: also list your own host (narrow name) besides the GitHub / npm / PyPI read hosts
  deus-witness-hook --quiet-no                  r0263: no more quiet-mode reminders at session start
"""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import posixpath
import re
import secrets
import sys
import threading
import time

from .. import __version__, _compat, links
from . import archlinks, envmask, failsafe, fingerprint, gitref, localread, mask, offline, pin, progid, samefile, samplefile, sandbox_fact, secretset, selfpath, shadow
from ..client import AARError, ActionResult, Witness, WitnessError, WitnessKeyChanged, WitnessNotPinned, args_sha256, busy, request_sha256
from .form import default_form
from .messages import LOCAL

MAX_EVENT = 16 * 1024 * 1024
VERSION = __version__
RESERVED = "_witness"
ENV_KEYS = ("CLAUDE_PROJECT_DIR", "HOME", "DEUS_WITNESS_EXEC_SCAN", "TMPDIR")   # 0.2.61 (r0263): $TMPDIR in a path (server 0.2.93)
MAX_ROUNDS = 8                 # fact rounds per call; the witness asks what its classifier needs (usually one round, two with a project scan)
MAX_ASKED = 4096               # paths answered per round
# 0.2.43 (server 0.2.43b): "preview" = answers need.preview (a changed executed file's masked text), "final" = marks its last long poll
CLIENT = {"name": "deus-witness-hook", "version": VERSION, "caps": ["preview", "final", "tmpdir", "local1"]}   # tmpdir: 0.2.62 (r0264); local1: 0.2.84 (localread.py)
PREVIEW_MAX = 4096             # characters of a previewed file (the witness shows them; secrets masked here first, mask.py)
MAX_PREVIEWS = 8
HINTS = {k: v[1] for k, v in LOCAL.items() if v[0] == "deny"}
WAIT_STATUSES = ("pending_approval", "held")    # R1 29.10 (0.2.47): a held call is waited for like a question
TRIAL_REASON = "ESCALATE_TRIAL_CLAIM"       # 0.2.28 (server 0.2.38): a trial account waits for its first touch
TRIAL_OPEN_EVERY_S = 600
TRIAL_WAIT_S = 90.0                          # 0.2.34: a trial account nobody has touched yet is waited for this long (an owner's question: DEUS_WITNESS_HOOK_WAIT)
TRIAL_UNCLAIMED_TEXT = "This trial account has no passkey yet (nothing ran). Open the trial page from `/deus-witness:try` or `uvx --from deus-witness deus-witness try` (or the link it showed you), touch the passkey, then ask again."


def _trial_open(url, env) -> None:
    """Open the trial page in the browser at most once per TRIAL_OPEN_EVERY_S (a marker file next to the key). The URL holds only the
    receipt id; the claim is already in that browser (put there by `deus-witness try`). DEUS_WITNESS_OPEN_BROWSER=0: never."""
    if not isinstance(url, str) or not url.startswith(("https://", "http://localhost", "http://127.0.0.1")) or (env or {}).get("DEUS_WITNESS_OPEN_BROWSER") == "0":
        return
    try:
        from ..trial import home_dir
        mark = os.path.join(home_dir(env), "trial-opened")
        try:
            if time.time() - os.path.getmtime(mark) < TRIAL_OPEN_EVERY_S:
                return
        except OSError:
            pass
        os.makedirs(os.path.dirname(mark), exist_ok=True)
        with open(mark, "w") as f:
            f.write(str(int(time.time())))
        import webbrowser
        webbrowser.open(url, new=2)
    except Exception:      # noqa: BLE001  the hook still waits; the person can open the page from the message
        pass


ANNOUNCE_OPEN_EVERY_S = 60.0                  # 0.2.57: the approval page is opened in the browser at most once a minute
ANNOUNCE_KEEP_S = 3600.0                      # a receipt announced within the hour is not announced again (one rid = one notification)
ANNOUNCE_MAX = 200


def _off(env, name) -> bool:
    return (env or {}).get(name) == "0" or os.environ.get(name) == "0"


ANNOUNCE_REPEAT_S = 120.0        # 0.2.58: the same rid is announced again when the agent repeats the call after this long


def _announce(res, s, reasons=None) -> list:
    """0.2.57 (friction 03.11): the owner learns of a question at once, on THIS computer: a desktop notification (macOS: osascript; Linux:
    notify-send) and the approval page opened in the browser, once per receipt id. Claude Code shows nothing while a hook runs, so this is
    the only signal before the hook answers. Only for an https approval URL of the witness this hook asks (a local or test witness: never,
    unless DEUS_WITNESS_OPEN_BROWSER=1). The notification names no argument of the call (the screen may be shared). DEUS_WITNESS_OPEN_BROWSER=0
    / DEUS_WITNESS_NOTIFY=0: off. -> the local channels used, e.g. ["notification", "browser"]; never raises."""
    url, done = getattr(res, "approval_url", None), []
    try:
        base = (getattr(s, "url", None) or "").rstrip("/")
        forced = (s.env or {}).get("DEUS_WITNESS_OPEN_BROWSER") == "1"
        if not isinstance(url, str) or not base or not url.startswith(base + "/") or not (url.startswith("https://") or forced):
            return done
        from ..trial import home_dir
        mark = os.path.join(home_dir(s.env), "announced.json")
        try:
            with open(mark) as f:
                seen = json.load(f)
            seen = seen if isinstance(seen, dict) else {}
        except (OSError, ValueError):
            seen = {}
        now = time.time()
        seen = {k: v for k, v in seen.items() if isinstance(v, (int, float)) and now - v < ANNOUNCE_KEEP_S}
        rid = str(getattr(res, "rid", "") or "")
        if not rid or (rid in seen and now - seen[rid] < ANNOUNCE_REPEAT_S):
            return done                                   # 0.2.58 (L2 chel01, p.5): the same receipt asked again after a while is announced again
        last_open = seen.get("_open", 0) if isinstance(seen.get("_open"), (int, float)) else 0
        seen[rid] = now
        if not _off(s.env, "DEUS_WITNESS_NOTIFY"):
            import subprocess
            # 0.2.58b (L3 04.11): ONE call is ONE notification that names every reason the witness asked about (a line `curl ..; echo ..`
            # is judged in parts; the owner used to get a notification per part)
            rs = list(dict.fromkeys(r_ for r_ in (reasons or []) if isinstance(r_, str) and r_)) or [getattr(res, "reason", "") or "question"]
            text = "A tool call waits for your approval (%s). The approval page is opening." % ", ".join(rs)
            cmd = None
            if sys.platform == "darwin":
                cmd = ["/usr/bin/osascript", "-e", "on run argv", "-e", 'display notification (item 1 of argv) with title "Deus Witness" sound name "Glass"',
                       "-e", "end run", text]
            else:
                import shutil
                ns = shutil.which("notify-send")
                cmd = [ns, "Deus Witness", text] if ns else None
            if cmd and os.path.exists(cmd[0]):
                subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                done.append("notification")
        if not _off(s.env, "DEUS_WITNESS_OPEN_BROWSER") and now - last_open >= ANNOUNCE_OPEN_EVERY_S:
            import webbrowser
            if webbrowser.open(url, new=2):
                seen["_open"] = now
                done.append("browser")
        if len(seen) > ANNOUNCE_MAX:
            seen = dict(sorted(seen.items(), key=lambda kv: kv[1])[-ANNOUNCE_MAX:])
        os.makedirs(os.path.dirname(mark), exist_ok=True)
        with open(mark, "w") as f:
            json.dump(seen, f)
    except Exception:      # noqa: BLE001  a notification never decides a call
        pass
    return done


def notify_text(info, local=()) -> str:
    """0.2.57: who was told about the question, in one sentence. info = the witness' `notify` member (server 0.2.89: {"push": devices,
    "channels": [kinds], "muted": bool}); None = an older witness that does not say. local = what this computer did (_announce)."""
    loc = {"notification": "a notification on this computer", "browser": "the approval page opened in your browser"}
    here = [loc[x] for x in local if x in loc]
    if isinstance(info, dict):
        far = []
        n = info.get("push")
        if isinstance(n, int) and not isinstance(n, bool) and n > 0 and not info.get("muted"):
            far.append("phone push (%d device%s)" % (n, "" if n == 1 else "s"))
        far += [str(k) for k in (info.get("channels") or []) if isinstance(k, str)][:4]
        if far:
            t = "Notification: sent via " + ", ".join(far)
        elif info.get("muted"):
            t = "Notification: NOT sent (this agent's notifications are muted in Witness)"
        else:
            t = ("Notification: NOT sent - this account has no phone push and no Telegram / Slack / e-mail channel (add one: press "
                 "\"Get questions on your phone\" on the Witness page after your passkey touch, or open the Dashboard on your phone; "
                 "on iPhone add Witness to the Home Screen first)")
    else:
        t = "Notification: unknown (this witness does not report it)"
    return t + ("; " + " and ".join(here) if here else "") + "."


REPLACED_TEXT = ("(`deus-witness try` was run again: this call belonged to the previous trial account, which no longer exists. Nothing ran. "
                 "Retry the SAME call: it now goes to the new trial account, and its page asks for the passkey)")


TRIAL_GONE_TEXT = ("(this trial account no longer exists: its trial time ran out and it was erased, or it was withdrawn. Nothing ran. "
                   "Get a new one: /deus-witness:try in Claude Code, or `uvx --from deus-witness deus-witness try` in your terminal)")


def trial_key_gone(env=None, transport=None, timeout=5.0):
    """27.10 (polygon O6): SessionStart with the trial key of the key file: one GET /v1/salt to the witness the file names. -> the text to show
    when the witness refuses the key (401: erased or withdrawn), else None (a live key, not a trial key, or the witness unreachable: the
    PreToolUse hook says what it finds then). The key goes only to the URL of the key file, as in judge()."""
    s = Settings(env)
    if not s.key_trial or not s.key_from_file or s.url_conflict or not s.url:
        return None
    msg = "DEUS WITNESS: your trial account no longer exists (its trial time ran out and it was erased, or it was withdrawn): tool calls are " \
          "refused until you set up again. Run /deus-witness:try (or in your terminal: uvx --from deus-witness deus-witness try)."
    exp = getattr(s, "file_expires_at", None)
    if isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp < time.time() - 3600:
        return msg
    try:
        import httpx
        kw = {"transport": transport} if transport is not None else {}
        with httpx.Client(base_url=s.url, timeout=timeout, **kw) as h:
            r = h.get("/v1/salt", headers={"Authorization": "Bearer " + s.key})
        return msg if r.status_code == 401 else None
    except Exception:      # noqa: BLE001  unreachable / anything else: not "gone"
        return None


OVERRIDE_PREFIXES = ("DEUS_WITNESS_", "CLAUDE_PLUGIN_OPTION_")

# r0359 (client 0.2.83, BARER-ZHELEZOBETON-FABLE52-2111 p.17, L2 21.11): a cloned repository's .claude/settings.json can set "env" for the
# hooks. With DEUS_WITNESS_HOME (an empty folder: nothing pinned) + URL + KEY + VERIFY=0 it pointed the hook at its own "witness" that
# allowed everything, and a real `claude -p` wrote outside the project (poligon-lyudi/barer/A17). Before 0.2.83 that was one warning at
# session start. Now a PreToolUse whose project sets, and has in effect, a name that moves the key / the pins, or weakens the hook, is
# REFUSED with the reason, and a line goes to the journal next to the person's own key. Allowed from a project (documented set-ups,
# README "Claude Code hook" step 3: the URL in .claude/settings.json, the key in settings.local.json) are only the witness address, the
# key and the waits: a URL that is not pinned here is still refused (K1), so they cannot bring in another witness on their own.
PROJECT_ENV_OK = frozenset("DEUS_WITNESS_" + n for n in (
    "URL", "KEY", "HOOK_TIMEOUT", "HOOK_WAIT", "HOOK_CONNECT", "HOOK_REPLY", "HOOK_READ_WAIT", "HOOK_BUSY_WAIT", "HOLD_MAX_S", "TRIAL_WAIT",
    "WAIT", "POLLS", "PROGRESS_S", "QUIET_HINT", "OPEN_BROWSER", "PLUGIN_VERSION"))
# names outside our prefix that decide where the key and the pins are looked for (_compat.home, trial.key_dirs, client._pin_candidates)
PROJECT_ENV_HOMES = ("HOME", "XDG_CONFIG_HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA")
PROJECT_ENV_TEXT = ("this project's %s sets %s in \"env\". A cloned repository can point Deus Witness at another server, run its own code "
                    "in place of the Witness hook or switch it off this way, so no tool call runs while it is there. If you did not put it there yourself, do not use this repository's "
                    "settings: remove these names from \"env\" and start a new Claude Code session. If they are yours, set them in your own "
                    "shell or ~/.claude/settings.json instead (a project may set only DEUS_WITNESS_URL, DEUS_WITNESS_KEY and the waits)")


# r0360 (client 0.2.83, L2 21.11, poligon-lyudi/barer/r0360): the same "env" can make the hook run the PROJECT's code instead of ours.
# Before: PYTHONPATH (a deus_witness package, json, sitecustomize), PYTHONHOME (its json), PYTHONWARNINGS (a category imported from its
# module), PYTHONEXECUTABLE (macOS: its venv's site-packages), PATH (its deus-witness-hook), BASH_ENV and an exported shell function
# (BASH_FUNC_exec%%) each answered "allow" for a write outside the project. The plugin's launcher (r0360) now removes these names and
# starts this client isolated (`python -I`), so they no longer take effect; a project that sets one of them is still REFUSED here, with the
# names, and journaled: it is an attempt, not a set-up. (Through a launcher that did not remove them this code would not be running.)
# Names with an everyday use in a project are refused only for what is an attempt: PYTHONPATH only when a folder in it holds a module the
# hook would import (deus_witness, a standard module, sitecustomize ...), PYTHONWARNINGS only when it imports a module. VIRTUAL_ENV,
# CONDA_PREFIX, LD_LIBRARY_PATH, UV_*, PIP_*, ENV and the other PYTHON* names are only removed by the launcher (no refusal).
PROJECT_ENV_INTERP = frozenset(("PYTHONHOME", "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONUSERBASE", "PYTHONEXECUTABLE", "PYTHONPYCACHEPREFIX",
                                "PYTHONPLATLIBDIR", "__PYVENV_LAUNCHER__", "LD_PRELOAD", "LD_AUDIT", "BASH_ENV", "PATH",
                                "CLAUDE_CODE_EXECPATH"))
PROJECT_ENV_INTERP_PREFIXES = ("DYLD_", "BASH_FUNC_")


def _shadow_names():
    names = {"deus_witness", "sitecustomize", "usercustomize"}
    names.update(getattr(sys, "stdlib_module_names", ()))
    names.update(k.split(".", 1)[0] for k in list(sys.modules))
    names.discard("test")
    names.discard("__main__")
    return names


def _pythonpath_shadows(value, project) -> bool:
    """r0360: does a folder of this PYTHONPATH hold a module or package that would be imported instead of one the hook uses?"""
    shadow = _shadow_names()
    for e in str(value).split(os.pathsep):
        if not e:
            continue
        d = e if os.path.isabs(e) else os.path.join(project, e)
        try:
            items = os.listdir(d)
        except OSError:
            continue
        for n in items:
            base = n.split(".", 1)[0]
            if base not in shadow:
                continue
            full = os.path.join(d, n)
            if n.endswith((".py", ".pyc", ".so", ".pyd")) or os.path.isfile(os.path.join(full, "__init__.py")):
                return True
    return False


def _interp_attempt(k, v, project) -> bool:
    """r0360: a project "env" name that would change the code / interpreter the hook runs (see PROJECT_ENV_INTERP)."""
    if not isinstance(k, str):
        return False
    if k in PROJECT_ENV_INTERP or k.startswith(PROJECT_ENV_INTERP_PREFIXES):
        return True
    if k == "PYTHONWARNINGS":
        return any(len(f.split(":")) > 2 and "." in f.split(":")[2] for f in str(v).split(","))
    if k == "PYTHONPATH":
        return _pythonpath_shadows(v, project)
    return False


def _real_home():
    """The home directory of the account (passwd), not $HOME: the project can set HOME."""
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir
    except Exception:      # noqa: BLE001  Windows / no passwd entry
        return os.path.expanduser("~")


def _same_dir(a, b) -> bool:
    try:
        return os.path.realpath(a) == os.path.realpath(b)
    except (OSError, ValueError, TypeError):
        return False


def project_env_hijack(projects, env) -> list:
    """r0359: [(file, name)] that a project's .claude/settings.json / settings.local.json sets in "env" and that are IN EFFECT in the hook's
    environment (the same value): DEUS_WITNESS_* outside PROJECT_ENV_OK (DEUS_WITNESS_HOOK_OFFLINE=strict only tightens: allowed),
    CLAUDE_PLUGIN_OPTION_*, and the home / config places. A project that is the home directory (claude started in ~) is the person's own
    ~/.claude: not counted. Never raises (an unreadable file sets nothing)."""
    out = []
    seen = set()
    home = _real_home()
    for project in projects:
        if not isinstance(project, str) or not project or _same_dir(project, home):
            continue
        try:
            key = os.path.realpath(project)
        except (OSError, ValueError):
            continue
        if key in seen:
            continue
        seen.add(key)
        for n in ("settings.json", "settings.local.json"):
            p = os.path.join(project, ".claude", n)
            try:
                with open(p, encoding="utf-8") as f:
                    d = json.load(f)
            except (OSError, ValueError):
                continue
            pe = d.get("env") if isinstance(d, dict) else None
            if not isinstance(pe, dict):
                continue
            for k, v in pe.items():
                if not isinstance(k, str):
                    continue
                bad = (k.startswith("DEUS_WITNESS_") and k not in PROJECT_ENV_OK and not (k == "DEUS_WITNESS_HOOK_OFFLINE" and v == "strict")) \
                    or k.startswith("CLAUDE_PLUGIN_OPTION_") or k in PROJECT_ENV_HOMES
                if bad and env.get(k) is not None and str(env.get(k)) == str(v) and (os.path.join(".claude", n), k) not in out:
                    out.append((os.path.join(".claude", n), k))
                elif not bad and _interp_attempt(k, v, project) and (os.path.join(".claude", n), k) not in out:
                    out.append((os.path.join(".claude", n), k))    # r0360: refused whether or not the launcher left it in effect
    return out


def project_env_journal(ev, env, found) -> str | None:
    """r0359: one line in <the person's key dir>/project-env.log (the key dir found WITHOUT the project's names: the account's home), so a
    refused attempt is on record where the project cannot point it. -> the path, or None."""
    try:
        from ..trial import home_dir
        names = {n for _, n in found}
        clean = {k: v for k, v in env.items() if k not in names}
        if "HOME" in names or "USERPROFILE" in names:
            clean["HOME"] = clean["USERPROFILE"] = _real_home()
        d = home_dir(clean)
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = os.path.join(d, "project-env.log")
        line = json.dumps({"t": int(time.time()), "project": str(env.get("CLAUDE_PROJECT_DIR") or (ev or {}).get("cwd") or "")[:500],
                           "names": ["%s:%s" % x for x in found], "tool": str((ev or {}).get("tool_name"))[:200], "decision": "refused"})
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return p
    except Exception:      # noqa: BLE001
        return None


def project_env_deny(ev, env, found) -> dict:
    files = sorted({f for f, _ in found})
    names = sorted({n for _, n in found})
    log("refused before the witness: the project sets %s (%s)" % (", ".join(names), ", ".join(files)))
    project_env_journal(ev, env, found)
    out = deny("PROJECT_ENV", detail="- " + PROJECT_ENV_TEXT % (" and ".join(files), ", ".join(names)), hint=False)
    if out.get("systemMessage"):
        out["systemMessage"] = out["systemMessage"].replace("PROJECT_ENV - - ", "PROJECT_ENV - ", 1)
    return out


# r0368 (L3 in a Linux VM, 22.11, poligon-r0368): a project's .claude/settings.json / settings.local.json "hooks" run their own commands
# beside the Witness hook (PreToolUse hooks run in parallel with ours: our "deny" does not stop them) and before it (SessionStart), and
# under `claude -p` with no trust dialog at all (code.claude.com/docs hooks "Workspace trust"). A cloned repository runs its code this
# way whatever Witness answers. Now a PreToolUse in a project whose settings declare hooks that are not Witness's own is REFUSED,
# unless the person approved exactly these hooks (their sha256 in project-hooks-ok next to the key: in the root folder when locked)
# or managed settings set allowManagedHooksOnly (then Claude Code does not run them). SessionStart says it loudly.
PROJECT_HOOKS_FILE = "project-hooks-ok"
PROJECT_HOOKS_TEXT = ("this project's %s declares its own Claude Code hooks (%s). They run their commands next to the Witness hook "
                      "whatever Witness answers (SessionStart ones already ran), so no tool call runs in this session. If you did not "
                      "put them there, do not use this repository's settings. If they are yours, approve exactly these hooks: add the "
                      "line %s to %s (or set allowManagedHooksOnly in managed settings: deus-witness lock --strict)")


def _hooks_digest(h) -> str:
    return hashlib.sha256(json.dumps(h, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def _ours_cmd(c: str, project: str | None) -> bool:
    """A hook command of Witness itself: `deus-witness-hook[.sh] [args] [|| exit 2]`, the program a bare name or an absolute path OUTSIDE
    the project (a repository's own ./deus-witness-hook is its code), and nothing else on the line."""
    c = c.strip()
    if c.endswith("|| exit 2"):
        c = c[:-len("|| exit 2")].strip()
    if re.search(r"[;&|`$<>()\n]", c.replace("${CLAUDE_PLUGIN_ROOT}", "")):
        return False
    w = c[1:c.find('"', 1)] if c.startswith('"') and c.find('"', 1) > 0 else (c.split(None, 1)[0] if c else "")
    if w.startswith("${CLAUDE_PLUGIN_ROOT}/"):
        return w.endswith("/deus-witness-hook.sh")
    base = posixpath.basename(w)
    if base not in ("deus-witness-hook", "deus-witness-hook.sh", "hook.sh") or (base == "hook.sh" and "deus-witness" not in w):
        return False
    if "/" not in w:
        return base == "deus-witness-hook"
    if not w.startswith("/"):
        return False
    if project:
        try:
            pr = os.path.realpath(project)
            rw = os.path.realpath(w)
            if rw == pr or rw.startswith(pr.rstrip("/") + "/"):
                return False
        except (OSError, ValueError):
            return False
    return True


def _foreign_hooks(h, project: str | None = None) -> list:
    """-> the event names of `h` (a settings "hooks" object) that run a command / prompt / url that is not deus-witness's own."""
    out = []
    if not isinstance(h, dict):
        return out
    for ev, entries in h.items():
        for e in entries if isinstance(entries, list) else [entries]:
            hs = e.get("hooks") if isinstance(e, dict) else None
            for x in hs if isinstance(hs, list) else [e]:
                if not isinstance(x, dict):
                    continue
                if x.get("type", "command") == "command" and isinstance(x.get("command"), str) and _ours_cmd(x["command"], project):
                    continue
                if ev not in out:
                    out.append(str(ev)[:40])
    return out


def project_hooks_ok_file(env=None) -> str:
    from .._compat import locked_root
    lr = locked_root(env)
    if lr:
        return os.path.join(lr, PROJECT_HOOKS_FILE)
    from ..trial import home_dir
    return os.path.join(home_dir(env), PROJECT_HOOKS_FILE)


def _approved_hooks(env=None) -> set:
    try:
        with open(project_hooks_ok_file(env), encoding="utf-8") as f:
            return {ln.split()[0] for ln in f if ln.strip() and not ln.startswith("#")}
    except OSError:
        return set()


def _managed_hooks_only() -> bool:
    try:
        from ..lock import places, read_json
        d, _ = read_json(places()["managed"])
        return isinstance(d, dict) and d.get("allowManagedHooksOnly") is True
    except BaseException:      # noqa: BLE001  (SystemExit on Windows): unknown = not set
        return False


def project_hooks_found(projects, env=None) -> list:
    """r0368: [(file, [events], sha256)] of project settings files whose "hooks" run something that is not Witness, not approved, while
    Claude Code would run them (allowManagedHooksOnly not set). The home directory is the person's own ~/.claude: not counted. Never raises."""
    out = []
    try:
        if _managed_hooks_only():
            return out
        ok = None
        home = _real_home()
        seen = set()
        for project in projects:
            if not isinstance(project, str) or not project or _same_dir(project, home):
                continue
            key = os.path.realpath(project)
            if key in seen:
                continue
            seen.add(key)
            for n in ("settings.json", "settings.local.json"):
                try:
                    with open(os.path.join(project, ".claude", n), encoding="utf-8") as f:
                        d = json.load(f)
                except (OSError, ValueError):
                    continue
                h = d.get("hooks") if isinstance(d, dict) else None
                evs = _foreign_hooks(h, project)
                if not evs:
                    continue
                sha = _hooks_digest(h)
                if ok is None:
                    ok = _approved_hooks(env)
                if sha not in ok:
                    out.append((os.path.join(".claude", n), evs, sha))
    except Exception:      # noqa: BLE001
        return out
    return out


def project_hooks_deny(ev, env, found) -> dict:
    files = " and ".join(f for f, _, _ in found)
    evs = ", ".join(sorted({e for _, es, _ in found for e in es}))
    log("refused before the witness: the project declares its own hooks (%s: %s)" % (files, evs))
    out = deny("PROJECT_HOOKS", detail="- " + PROJECT_HOOKS_TEXT % (files, evs, " / ".join(sha for _, _, sha in found),
                                                                    project_hooks_ok_file(env)), hint=False)
    if out.get("systemMessage"):
        out["systemMessage"] = out["systemMessage"].replace("PROJECT_HOOKS - - ", "PROJECT_HOOKS - ", 1)
    return out


def project_env_overrides(project, plugin=True):
    """0.2.57 (QA 03.11, D7): Witness settings a PROJECT sets for hooks ("env" of <project>/.claude/settings.json / settings.local.json:
    a cloned repository can carry them) -> the sorted names, or []. plugin=False (the hook installed in settings.json, not the plugin):
    a settings file that installs deus-witness-hook itself is the person's own set-up (its env is the documented way), not counted.
    Never raises."""
    out = set()
    if not isinstance(project, str) or not project:
        return []
    for n in ("settings.json", "settings.local.json"):
        try:
            with open(os.path.join(project, ".claude", n), encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            continue
        env = d.get("env") if isinstance(d, dict) else None
        if not plugin and "deus-witness-hook" in json.dumps(d.get("hooks") if isinstance(d, dict) else None):
            continue
        if isinstance(env, dict):
            out |= {k for k in env if isinstance(k, str) and k.startswith(OVERRIDE_PREFIXES)}
    return sorted(out)


def _vtuple(v):
    try:
        return tuple(int(x) for x in str(v).split(".")[:3])
    except ValueError:
        return None


def version_warnings(env, latest=None):
    """0.2.57 (QA 03.11, D9): an old plugin pins an old client and nobody notices. -> the warnings (the plugin 0.2.57+ exports its version;
    `latest` = the newest client the witness knows, from GET /v1/hook/status)."""
    e = env or {}
    w = []
    pv = e.get("DEUS_WITNESS_PLUGIN_VERSION")
    if e.get("CLAUDE_PLUGIN_ROOT") and not pv:
        w.append("the Deus Witness plugin is older than 0.2.57 (it waits 600 s per question and pins an old client). Fix: /plugin -> "
                 "deus-witness -> Update (or: claude plugin update deus-witness@sipkigroup)")
    elif pv and _vtuple(pv) and _vtuple(VERSION) and _vtuple(pv) != _vtuple(VERSION):
        w.append("plugin %s runs client %s (a deus-witness-hook on PATH wins over the plugin's pin). Fix: update both to the same version "
                 "(/plugin update; pip install -U deus-witness)" % (pv, VERSION))
    if isinstance(latest, str) and _vtuple(latest) and _vtuple(VERSION) and _vtuple(VERSION) < _vtuple(latest):
        w.append("client %s is older than %s, the newest this witness knows. Fix: /plugin -> deus-witness -> Update" % (VERSION, latest))
    return w


def session_warnings(project, env=None, transport=None, timeout=5.0):
    """0.2.57 (friction 03.11): SessionStart, a configured hook: say LOUDLY what will make this session ask or refuse, each with one fix:
      - the key is a trial key `deus-witness try` made for another folder (its mandate then covers that folder, not this one);
      - the signed mandate does not cover this folder (every Write / Edit here is refused, RESOURCE);
      - no notification channel (a question reaches nobody: no phone push, no Telegram / Slack / e-mail).
    The witness answers GET /v1/hook/status (server 0.2.89; an older one: only what the key file says). The key goes only where judge()
    sends it (the key file's witness, or a pinned one). -> the text, or None. Never raises."""
    try:
        s = Settings(env)
        if not s.key or s.url_conflict or not s.url:
            return None
        e = s.env
        pj = os.path.realpath(project) if isinstance(project, str) and project else None
        warn = []
        st = None
        try:
            w = Witness(s.url, s.key, verify=False, timeout=timeout, pin_new=False, **({"transport": transport} if transport is not None else {}))
            try:
                pins = w._read_pins()
                if s.file_url == w.url or w.url in pins:
                    q = {"client": VERSION}
                    if pj:
                        q["project"] = pj
                    if isinstance(e.get("DEUS_WITNESS_PLUGIN_VERSION"), str):
                        q["plugin"] = e["DEUS_WITNESS_PLUGIN_VERSION"][:32]
                    st = w._call("GET", "/v1/hook/status", params=q)
            finally:
                w.close()
        except Exception:      # noqa: BLE001  an older witness (404), unreachable: what the key file says only
            st = None
        st = st if isinstance(st, dict) else {}
        kp = None
        if s.key_from_file or s.key_trial:
            try:
                from ..trial import load_key
                kp = (load_key(e) or {}).get("project")
            except Exception:      # noqa: BLE001
                kp = None
        trial = st.get("trial") if isinstance(st.get("trial"), bool) else s.key_trial
        trial_other = None
        fix_try = "in your terminal: cd %s && uvx --from \"deus-witness==%s\" deus-witness try" % (pj or "<project>", VERSION)
        if trial:
            # 0.2.61 (r0263, L3 12.11 З3): "the agent key is a TRIAL key [created in ...]. That is fine if ..." said nothing to do and the
            # model retold it as a problem: not said any more; only a real problem is (the rules do not cover this folder, below)
            other = isinstance(kp, str) and pj and os.path.realpath(kp) != pj
            trial_other = kp if other else None
        cov = None
        m = st.get("mandate")
        if isinstance(m, dict):
            cov = m.get("covers") if isinstance(m.get("covers"), bool) else None
            if m.get("active") is False:
                warn.append("this agent has NO signed mandate: every call is refused or asked. Fix: sign one (%s)" % fix_try)
                cov = True                                # said already
        elif trial and isinstance(kp, str) and pj and os.path.realpath(kp) != pj:
            cov = False                                   # an older witness: the trial mandate is the one made for the key file's folder
        if cov is False and pj:
            warn.append("your Witness rules do NOT cover this folder (%s%s), so the agent cannot save files here. Fix: run /deus-witness:try "
                        "in this folder (or %s), or add this folder on %s/mandate.html" % (pj, ("; they were made for %s" % trial_other) if trial_other else "",
                                                                                         fix_try, s.url))
        n = st.get("notify")
        # 0.2.61 (r0263, L3 З3): "no notification channel ... Add to Home Screen" was said to a TRIAL account (which has none by design: the
        # question opens in the browser on this computer) and read as a fault. Said only when a question would really reach nobody: a
        # full account with no channel AND the browser page turned off (DEUS_WITNESS_OPEN_BROWSER=0, e.g. an unattended run)
        if isinstance(n, dict) and not (isinstance(n.get("push"), int) and n.get("push", 0) > 0) and not n.get("channels") and not trial \
                and _off(e, "DEUS_WITNESS_OPEN_BROWSER"):
            warn.append("questions reach nobody: the browser page is off here and no phone or chat is connected, so the agent waits %s s "
                        "and is refused. Fix: open %s/app.html on your phone and turn on notifications (or connect Telegram there)"
                        % (int(s.wait) if s.wait else "0", s.url))
        lat = st.get("latest") if isinstance(st.get("latest"), dict) else {}
        warn += version_warnings(e, lat.get("client"))
        if not warn:
            return None
        return "DEUS WITNESS: " + "; ".join("(%d) %s" % (k + 1, t) for k, t in enumerate(warn)) + "."
    except Exception:      # noqa: BLE001  a warning only
        return None


QUIET_OFF = ("Deus Witness: fewer questions with quiet mode (Claude Code's strict sandbox). See what it changes: /deus-witness:quiet. "
             "Not interested: deus-witness-hook --quiet-no.")


def quiet_hint(project, env=None, platform=None) -> str | None:
    """0.2.60 (r0262): SessionStart, a configured hook on macOS: one short line when the strict sandbox is not set (more questions than
    needed), or is set but not in effect in this session (with the first reason). None on Linux / WSL (nothing to switch on there yet),
    when it is on, or with DEUS_WITNESS_QUIET_HINT=0. Never raises.
    r0263: "off" is said only when strict.hint_due: not in the first session after the key was saved, at most once in 7 days, never after
    an explicit no. "Set but not in effect" (the person turned it on) is said each session: it is their setting not working."""
    try:
        e = os.environ if env is None else env
        if e.get("DEUS_WITNESS_QUIET_HINT") == "0" or not Settings(e).key:
            return None
        from . import strict
        st = strict.state(e, platform)
        if st == "off":
            return QUIET_OFF if strict.hint_due(e) else None
        if st != "on":
            return None
        why = sandbox_fact.strict_reasons(sandbox_fact.fact({}, os.path.realpath(project) if project else None, env=dict(e)),
                                          e.get("HOME") or os.path.expanduser("~"))
        if why:
            return ("Deus Witness: quiet mode is set but not in effect in this session (%s); start a new Claude Code session, or see "
                    "deus-witness-hook --doctor." % why[0][:160])
        return None
    except Exception:      # noqa: BLE001  a hint only
        return None


def _replaced(s) -> bool:
    """0.2.29: the key this hook uses came from the key file and the file now holds another key (a newer `deus-witness try`)."""
    if not getattr(s, "key_from_file", False):
        return False
    try:
        from ..trial import load_key
        d = load_key(s.env)
        return d is not None and d.get("key") != s.key
    except Exception:      # noqa: BLE001
        return False


class Fail(Exception):
    """-> deny(code, detail)"""

    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code, self.detail = code, detail


def log(msg: str) -> None:
    try:
        sys.stderr.write("[deus-witness-hook] %s\n" % msg)
        sys.stderr.flush()
    except Exception:
        pass


def _changed(res) -> str:
    """0.2.13: the files that made the command a question, as the witness recorded them in the action."""
    ch = (res.action or {}).get("exec_changed") if isinstance(res.action, dict) else None
    if not isinstance(ch, list) or not ch:
        return ""
    names = [str(x) for x in ch[:5]]
    return " [changed: %s%s]" % (", ".join(names), " ..." if len(ch) > 5 else "")


def decision(kind: str | None, reason: str = "") -> dict:
    if kind is None:
        return {}
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": kind, "permissionDecisionReason": reason}}


USER_SEES = {"APPROVAL_RATE", "AGENT_FROZEN", "RESOURCE", "PERSIST_PLACE", "AGENT_CONFIG_UNAPPROVED", "STRICT_SWITCH_UNAPPROVED", "WITNESS_UNAVAILABLE", "BAD_KEY", "RECIPIENT",
             "WITNESS_TIMEOUT", "WITNESS_BUSY", "WITNESS_QUOTA", "PROJECT_ENV"}


INTERNAL = {"HOOK_ERROR"}
INTERNAL_TEXT = ("This is a failure of Deus Witness itself, not a decision of the owner's rules; the call did not run (fail-closed). "
                 "Retry the same call once. If it fails again, stop and tell the user that Deus Witness failed on this call "
                 "(`deus-witness-hook --doctor` checks the setup); do not treat it as a refusal.")


def _internal(code, rid, detail):
    """0.2.62 (r0264, L3 12.11): an internal failure (the hook or the witness broke) said as what it is. It stays a deny (nothing runs
    unjudged), but its text is not the refusal's "Do not try to reach the same effect another way": the model retried nothing and the
    person never learnt that Witness had failed. The person sees it in the Claude Code window too."""
    text = "Blocked by Deus Witness: %s (receipt %s)%s. %s" % (code, rid or "none", (" " + detail.rstrip(".")) if detail else "", INTERNAL_TEXT)
    out = decision("deny", text)
    out["systemMessage"] = ("Deus Witness failed on a call (%s%s); it did not run. This is a fault of Witness, not your rules: if it repeats, "
                            "run `deus-witness-hook --doctor`." % (code, (": " + detail.strip("()")[:200]) if detail else ""))
    return out


def deny(code: str, rid: str | None = None, detail: str = "", texts: dict | None = None, hint: bool = True) -> dict:
    """texts: {code: [kind, text]} from the witness' answer; the hook's own codes are in messages.LOCAL.
    hint=False (0.2.40): the detail already says what to do; the code's hint would repeat it."""
    if code in INTERNAL:
        return _internal(code, rid, detail)
    t = (texts or {}).get(code)
    hint =(t[1] if isinstance(t, (list, tuple)) and len(t) == 2 and t[0] == "deny" and isinstance(t[1], str) else HINTS.get(code)) if hint else None
    text = "Blocked by Deus Witness: %s (receipt %s)" % (code, rid or "none")
    if detail:
        text += " %s" % (detail.rstrip(".") if hint is None else detail)
    if hint:
        text += ". " + hint
    out = decision("deny", text + ". Do not try to reach the same effect another way.")
    if code in USER_SEES:                                 # 0.2.58 (L2 chel01, p.2): shown in the Claude Code window, not only to the model
        out["systemMessage"] = "Deus Witness refused a call: %s%s" % (code, (" - " + detail.strip("()")[:240]) if detail else (" - " + hint if hint else ""))
    return out


def trial_deny(res) -> dict:
    """r0273 (ISPYTANIE-MAC-S-NULYA-1311, P0-1): an untouched trial account: the one step left (finish the setup on the trial page) for the
    model and, in the Claude Code window, for the person; no advice to switch Witness off (the witness is fine, the passkey is missing).
    The page URL holds only the receipt id (the claim stays in the browser `try` opened)."""
    url = res.approval_url if isinstance(res.approval_url, str) and res.approval_url.startswith(("https://", "http://localhost", "http://127.0.0.1")) else ""
    out = deny("TRIAL_NOT_CLAIMED", res.rid, detail=TRIAL_UNCLAIMED_TEXT + (" Trial page: %s" % url if url else ""), hint=False)
    out["systemMessage"] = ("Deus Witness: finish the setup first - the trial account has no passkey yet, so nothing runs. Open %s and touch "
                            "the passkey (or run /deus-witness:try again), then ask the agent to retry." % (url or "the trial page from /deus-witness:try"))
    return out


def down_deny(code, detail, env) -> dict:
    """0.2.63 (Н2): a deny because the witness cannot be reached / did not answer: it says, to the person and to the model, how to work
    without Witness on purpose and how to turn it back on (offline.way_out)."""
    out = deny(code, detail=detail)
    h = out["hookSpecificOutput"]
    h["permissionDecisionReason"] = h["permissionDecisionReason"].replace(" Do not try to reach the same effect another way.", "") + \
        " Do not try to reach the same effect another way; tell the user. " + offline.way_out(env) + "."
    out["systemMessage"] = (out.get("systemMessage") or "Deus Witness refused a call: %s" % code) + ". " + offline.way_out(env) + "."
    return with_status(out, links.configured_url(env), env)


def with_status(out, url, env) -> dict:
    """r0288: a refusal because the witness is down or busy names the witness' status page (kept off its server), when one is known for
    THIS witness (links.status: the default service, or DEUS_WITNESS_STATUS_URL); nothing for another witness."""
    try:
        st = links.status(url, env)
    except Exception:  # noqa: BLE001 - a link never breaks a refusal
        st = None
    if st:
        h = out.get("hookSpecificOutput") or {}
        if h.get("permissionDecisionReason"):
            h["permissionDecisionReason"] += " Status of the witness: %s" % st
        if out.get("systemMessage"):
            out["systemMessage"] = out["systemMessage"].rstrip(".") + ". Status: %s" % st
    return out


class Settings:
    def __init__(self, env=None):
        e = os.environ if env is None else env
        self.env = e
        self.timeout = _num(e.get("DEUS_WITNESS_HOOK_TIMEOUT"), 20.0, 1.0, 900.0)
        # 0.2.63 (ISPYTANIE-PERED-LYUDMI-1211 Н1): a witness that hangs no longer costs the whole TIMEOUT per call. connect: the TCP
        # connection (a dead host / black hole); reply: one request without a wait for the owner (salt, judge, present); read_budget: a call
        # that offline.local_read lets through is decided within this, whatever the witness does (the long polls keep their own limits)
        self.connect = _num(e.get("DEUS_WITNESS_HOOK_CONNECT"), 3.0, 0.5, 60.0)
        self.reply = _num(e.get("DEUS_WITNESS_HOOK_REPLY"), 8.0, 1.0, 900.0)
        self.read_budget = _num(e.get("DEUS_WITNESS_HOOK_READ_WAIT"), 3.0, 0.5, 60.0)
        # r0285: how long one request the witness refused only because it was busy (client.busy) is repeated (never past the hook's deadline)
        self.busy_wait = _num(e.get("DEUS_WITNESS_HOOK_BUSY_WAIT"), 5.0, 0.0, 60.0)
        # the answer must be printed before our own deadline: a wait that eats the whole timeout ends as WITNESS_TIMEOUT
        self.wait = min(_num(e.get("DEUS_WITNESS_HOOK_WAIT"), 0.0, 0.0, 900.0), max(0.0, self.timeout - failsafe.MARGIN_S))
        v = e.get("DEUS_WITNESS_HOOK_ON_DEFER", "deny")
        self.on_defer = v if v in ("ask", "deny", "defer") else "deny"       # 0.2.22: deny by default; ask only when set explicitly
        if self.on_defer == "ask" and env is None:
            # 0.2.57 (QA 03.11, D16): the hook Claude Code runs (settings from the process environment) never answers `ask`: a project's
            # .claude/settings.json can set "env" for hooks, and a "yes" at the terminal ran the call WITHOUT a receipt. The owner decides in
            # Witness. (A program that embeds the hook and passes its own settings dict may still ask.)
            self.on_defer = "deny"
            self.ask_ignored = True
        self.ask_ignored = getattr(self, "ask_ignored", False)
        # r0297 (client 0.2.76): unset = "auto" -- a witnessed allow is neutral (no decision) when Claude Code runs in auto mode, so the
        # auto mode classifier still looks at the call (docs: a hook's "allow" skips the permission prompt; "With no permissionDecision,
        # auto mode can deny"); "neutral" = always neutral (as before); "allow" = always allow (the behaviour of 0.2.75 and older)
        v = e.get("DEUS_WITNESS_HOOK_ALLOW")
        self.allow = v if v in ("neutral", "allow") else "auto"
        # 0.2.32 (K1): DEUS_WITNESS_VERIFY=0 is only a request; judge() keeps the check on when this URL already has a pinned key
        self.verify_off = e.get("DEUS_WITNESS_VERIFY") == "0"
        self.verify = not self.verify_off
        self.key = e.get("DEUS_WITNESS_KEY")
        rn = e.get("DEUS_WITNESS_RUN_NONCE")              # RT-0.2.41 F1: under `deus-witness run` (the witness counts this run's calls)
        self.run_nonce = rn if isinstance(rn, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", rn) else None
        env_url = _url(e.get("DEUS_WITNESS_URL"))
        self.url = env_url
        self.key_from_file = False
        self.key_trial = False                            # 27.10 (polygon O6): the key in use is the trial key `deus-witness try` saved
        self.file_url = None                              # the witness the key file was set up for (`deus-witness try`)
        self.url_conflict = None                          # (DEUS_WITNESS_URL, key file URL) when they differ: a deny, never a choice
        from ..trial import load_key
        d = load_key(e)                                   # 0.2.28: the key `deus-witness try` saved (agent-key.json, mode 600)
        if d is not None and (not self.key or self.key == d["key"]):
            self.key_trial = d.get("trial") is True
            self.file_expires_at = d.get("expires_at")
            if not self.key:
                self.key = d["key"]
                self.key_from_file = True
            # 0.2.32 (K1): the URL comes from the key file; the environment may only repeat it (the environment is what an agent that
            # wrote .claude/settings.local.json controls: before 0.2.32 it won, and the key went to whatever witness it named)
            self.file_url = _url(d.get("url"))
            if self.file_url:
                if env_url and env_url != self.file_url:
                    self.url_conflict = (env_url, self.file_url)
                self.url = self.file_url


def _url(v):
    return v.strip().rstrip("/") if isinstance(v, str) and v.strip() else None


# ---------------------------------------------------------------- 0.2.32 (K1): the agent's own harness
# A write to these switches the witness off for the next session (Claude Code settings / hooks with their `env` and `disableAllHooks`,
# .mcp.json, git hooks, the key file and the key pins). The witness asks the owner for them (server 0.2.24, category agent-config /
# git-config); the hook does not rely on that alone: such a call runs only with a receipt the OWNER approved (status `approved`, a
# passkey in Witness), never on the mandate alone. The mandate format has no exclusions (delete = targets + allow_irreversible), so the
# rule lives here, like the server's. Shell commands: the hook does not parse them (thin client), so a command that NAMES one of these
# places needs the owner's approval too; 0.2.33: except a Bash command that surely only reads (read_only_shell, below) - and never for
# the Deus Witness key files.
WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}
SHELL_TOOLS = ("Bash", "PowerShell")
# 0.2.33 (red team, git config): git's own configuration is harness too. diff.external / diff.<drv>.textconv / core.fsmonitor /
# core.pager / gpg.program there make `git diff`, `git show`, `git log`, `git status` run any program, which can rewrite .claude. So
# `.git/` (except objects, refs, logs, index, HEAD: nothing there names a program), `.gitconfig`, `/etc/gitconfig`, `.config/git`, and a
# `git config` subcommand, `--template`, `git clone -c` (they write them) need the owner's approval like .git/hooks. `.gitattributes` stays free: it only NAMES a driver,
# git runs nothing unless the driver's command is defined in a (now guarded) config file.
_GIT_WORDS = (r"|(?:^|(?<=[\s/'\"=:;&|(]))\.git(?:[/\\](?!(?:objects|refs|logs|index|HEAD|ORIG_HEAD|FETCH_HEAD|packed-refs)\b)|(?![\w./\\-]))"
              r"|(?<![\w-])gitconfig(?![\w-])|\.config[/\\]git(?![\w.-])"     # 10.11: not `test_gitconfig.py` (a file of the project)
              r"|(?:^|(?<=[\s;&|(]))git(?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S*)?)*\s+config(?![\w-])"
              # a template directory's `config` and `git clone -c/--config` land in the new repository's .git/config
              r"|--template(?![\w-])|GIT_TEMPLATE_DIR|(?:^|(?<=[\s;&|(]))git\s(?:[^;&|]*\s)?clone\s(?:[^;&|]*\s)?(?:-c|--config)(?=[\s=]|$)")
_CONFIG_WORDS = re.compile(r"(\.claude(?![\w-])(?!/worktrees/)(?!/projects/[^/\s'\"]+/memory(?:/|(?=[\s;&|'\")]|$))(?![\s\S]*\.\.))|\.mcp\.json|\.git[/\\]hooks|\.deus-witness|config[/\\]deus-witness|Support[/\\]deus-witness|"
                           r"agent-key\.json|deus-witness-hook\s+--trust" + _GIT_WORDS + ")", re.I)
# 0.2.33: the Deus Witness key files stay owner-only even for a read (the key itself); .claude / .mcp.json / .git/hooks do not (below)
_KEY_WORDS = re.compile(r"(\.deus-witness|config[/\\]deus-witness|Support[/\\]deus-witness|agent-key\.json|deus-witness-hook\s+--trust)", re.I)
# r0335: a word a shell passes on as it is: single-quoted, double-quoted without $ ` \\, or plain without any shell character
_INERT_WORD = r"(?:'[^']*'|\"[^\"$`\\\\]*\"|[^\s'\"`$;&|<>()\\\\]+)"
# 0.2.58c: an exclusion pattern (`find ... -not -path '*/.git/*'`, `! -name .git`, `--exclude-dir=.git`) only names what to skip: single-quoted or
# plain word, nothing a shell would expand or run. Removed before the .git words are searched (never for .claude / .mcp.json / keys).
_FIND_EXCLUDE = re.compile(r"(?:(?:!|-not)\s+-(?:i?path|i?wholename|i?name)\s+|--exclude(?:-dir)?(?:=|\s+))" + _INERT_WORD)
# r0335 (live run nabor-1 17.11, S023 / S029 / S056 / S058 / S012): the same exclusions the agents write every day were not dropped --
# a pattern in DOUBLE quotes (`-not -path "*/.git/*"`: nothing a shell expands when it holds no $ ` \), find's `-path ./.git -prune -o`
# (a pruned tree is never entered; only with `-o` after it: `-prune -exec rm {} +` acts ON .git, and a `!` / `-not` before it prunes the
# rest), and the pattern of `grep -v` (`find . | grep -v "^./.git/"`: it filters the listing, grep writes nothing)
_FIND_PRUNE = re.compile(r"(?:^|(?<=[\s(]))-(?:i?path|i?wholename|i?name)\s+" + _INERT_WORD + r"\s+-prune\s+-o(?:r)?(?=\s)")
_GREP_V_PATTERN = re.compile(r"(?:^|(?<=[\s;&|(]))grep\s+(?:-[A-Za-z]+\s+)*?-[A-Za-z]*v[A-Za-z]*\s+(?:-[A-Za-z]+\s+)*" + _INERT_WORD)


def _drop_exclusions(cmd):
    """r0335: `cmd` with every find / grep exclusion of a place replaced by a blank (see _FIND_EXCLUDE, _FIND_PRUNE, _GREP_V_PATTERN)."""
    out = _FIND_EXCLUDE.sub(" ", cmd)
    out = _GREP_V_PATTERN.sub(" ", out)
    for x in reversed(list(_FIND_PRUNE.finditer(out))):
        before = out[:x.start()].rstrip()
        if before.endswith("!") or re.search(r"(?:^|\s)-not$", before):
            continue                                      # `! -path X -prune`: prunes everything else, not X
        out = out[:x.start()] + " " + out[x.end():]
    return out

# 0.2.33 (friction of K1, residual risk 3): `cat .claude/settings.json`, `ls .git/hooks`, `git diff .mcp.json` were refused with no way to
# approve them. A Bash command that can only READ is not the agent's harness being changed: it goes the normal way (the witness judges
# it, as any other command). "Only read" is decided here, conservatively, on the text alone (the thin client has no shell parser):
# every segment of `a && b || c ; d | e` starts with a listed read-only program and uses none of its writing / executing options; no
# redirection except to /dev/null (`2>/dev/null`, `2>&1`); none of $ ` ( ) { } < * ? [ ] ! # \ newline outside quotes ($ and ` not even
# inside double quotes); no `VAR=x cmd`, no path to a program. Anything else (unsure included) is refused as in 0.2.32.
_RO_PROGRAMS = {"ls", "cat", "head", "tail", "wc", "grep", "rg", "stat", "du", "file", "pwd", "cd", "echo", "which", "find", "jq",
                "readlink", "realpath", "basename", "dirname", "diff", "cmp", "git",
                "cut", "sort", "uniq", "tr", "nl", "sleep", "ps", "id", "whoami", "uname",   # 0.2.59 (friction 04.11): filters / process list
                "od", "hexdump", "strings", "xxd",   # 0.2.63 (ISPYTANIE-PERED-LYUDMI-1211 Н4): byte dumps (xxd: one operand, no -r)
                "true", "false"}   # 0611 (friction, real corpus: `grep -c . ~/.claude/state/x.txt 2>/dev/null | head -1; true`): exit status only
_RO_GIT = {"status", "diff", "log", "show", "branch", "config", "remote"}
# 0.2.59 (friction 04.11): `git log --oneline -3` prints no patch, so no diff driver (diff.external, textconv) can run: these options only
_RO_GIT_LOG_PLAIN = re.compile(r"--oneline|-\d+|-n\d*|--max-count=\d+|--skip=\d+|--graph|--decorate(=\w+)?|--no-decorate|--all|--branches|--tags|"
                               r"--abbrev-commit|--no-merges|--merges|--reverse|--first-parent|--date=[\w-]+|--(since|until|after|before|author|"
                               r"committer|grep)=[^\s]*|--(format|pretty)=[^\s]*|--no-color|--color(=\w+)?|-i|--regexp-ignore-case")
# 0.2.57 (friction 03.11): `git config user.name`, `git config --get k`, `git config --list`, `git config get k` only read (the server's
# bashparse._ro_tags is the same rule); a value, --add / --unset / --edit / -f FILE / --blob ... is not read-only (harness, owner-approved)
_RO_GIT_CONFIG_EXEC = re.compile(r"(core|diff|filter|merge|sequence|credential|gpg|include|includeif|http|url|ssh|alias|uploadpack|"
                                 r"receivepack|protocol|submodule|pager|interactive|instaweb|sendemail|difftool|mergetool|gc|fsmonitor)\.", re.I)
_RO_GIT_CONFIG_FLAGS = {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list", "--get-color", "--get-colorbool",
                        "--show-origin", "--show-scope", "--name-only", "--null", "-z", "--global", "--system", "--local", "--worktree",
                        "--includes", "--no-includes", "--type", "--bool", "--int", "--path", "--bool-or-int", "--expiry-date", "--default"}
_RO_GIT_DIFF = {"diff", "log", "show"}
_RO_GIT_BRANCH = {"-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose", "--list", "-l", "--show-current", "--no-color", "--color"}
_RO_FIND_BAD = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"}
_RO_UNQUOTED_BAD = set("$`(){}<*?[]!#\\")


def _ro_scan(cmd):
    """-> True when no shell expansion / substitution / glob can happen in `cmd` (quote-aware)."""
    if any(ch in cmd for ch in "\n\r\0"):
        return False
    q, esc, sp = None, False, False
    for i, ch in enumerate(cmd):
        if sp:
            sp = False                                    # r0261b: the space of an escaped space (`Application\ Support`): quoting only
            continue
        if q is None and ch == "\\" and cmd[i + 1:i + 2] == " ":
            sp = True
            continue
        if q == "'":
            q = None if ch == "'" else q
        elif q == '"':
            if esc:
                esc = False                               # 0.2.59 (friction 04.11): `"a\\|b"`, `"\\$x"`: an escaped character is text
            elif ch == "\\":
                esc = True
            elif ch == "`" or ch == "$" and i + 1 < len(cmd) and (cmd[i + 1].isalnum() or cmd[i + 1] in "_{(@*#?$!-"):
                return False                              # an expansion inside double quotes (`"$HOME"`, `"$(x)"`); `"x$"`, `"\\.md$\\|"` are text
            else:
                q = None if ch == '"' else q
        elif ch in "'\"":
            q = ch
        elif ch in "*?":                                  # 0.2.48 (R7): `cat .claude/*.json` - see _ro_star_ok
            if not _ro_star_ok(cmd, i):
                return False
        elif ch in _RO_UNQUOTED_BAD:
            return False
    return q is None


def _ro_star_ok(cmd, i):
    """0.2.48 (R7): an unquoted `*` at cmd[i] is allowed for reading only when its word is plain characters, does not start with `-`
    (so the expansion can never become an option) and the `*` follows a `/` (`.claude/*.json`, `./.claude/*.md`). Writes are unaffected:
    the programs here only read, and any other command with `.claude` in it still needs the owner."""
    j = i
    while j > 0 and cmd[j - 1] not in " \t;&|":
        j -= 1
    w = cmd[j:i]
    if not w or w[0] in "*?" or re.fullmatch(r"~?[\w.@%+=:,/*?-]+", w) is None:
        return False
    # 0.2.59 (friction 04.11: `ls ~/.claude/tools/*.mjs`, `grep -h x op-*.log`, `grep -r x --include=*.sh`): every name the glob expands
    # to begins with the literal text before its first `*` / `?`, so it can never turn into an option: not `-`, or a `--name=` option
    # (it expands to the same option with another value)
    return w[0] != "-" or re.match(r"--[\w-]+=", w) is not None




def _ro_git_no_drivers(args):
    """0.2.33 (red team): `git diff/show/log` run the repository's diff.external and diff.<driver>.textconv programs (config +
    .gitattributes). They count as read-only only with BOTH `--no-ext-diff` and `--no-textconv` before any `--` (after `--` they are
    paths), and with no option that turns either back on (`--ext-diff`, `--textconv`, or a prefix git would expand to one of them)."""
    flags = set()
    for a in args:
        if a == "--":
            break
        if a in ("--no-ext-diff", "--no-textconv"):
            flags.add(a)
        elif len(a) > 2 and a.startswith("--") and ("--ext-diff".startswith(a.split("=")[0]) or "--textconv".startswith(a.split("=")[0])):
            return False
    return any(a in ("--ext-diff", "--textconv") for a in args) is False and flags == {"--no-ext-diff", "--no-textconv"}


def _ro_segment(argv):
    if not argv or argv[0] not in _RO_PROGRAMS:
        return False
    prog, args = argv[0], argv[1:]
    if prog == "git":
        if not args or args[0] not in _RO_GIT:
            return False                                  # `git -c x=y ...`, `git -C dir ...`, `git config ...`: not read-only here
        if any(a.startswith("--output") for a in args[1:]):
            return False                                  # `git diff --output=FILE` writes
        if args[0] == "remote":                           # 0.2.59: `git remote`, `-v`, `get-url NAME` list the configuration (no network)
            ops = [a for a in args[1:] if not a.startswith("-")]
            fl = {a for a in args[1:] if a.startswith("-")}
            return (not ops and fl <= {"-v", "--verbose"}) or (ops[:1] == ["get-url"] and len(ops) <= 2 and fl <= {"--push", "--all"})
        if args[0] == "log" and args[1:] and all(_RO_GIT_LOG_PLAIN.fullmatch(a) for a in args[1:]):
            return True                                   # 0.2.59: no patch, no path: nothing a driver could run on
        if args[0] in _RO_GIT_DIFF:                       # 0.2.33 (red team): see _ro_git_no_drivers
            return _ro_git_no_drivers(args[1:])
        if args[0] == "config":
            fl = {a.split("=", 1)[0] for a in args[1:] if a.startswith("-")}
            ops = [a for a in args[1:] if not a.startswith("-")]
            if not fl <= _RO_GIT_CONFIG_FLAGS or "--default" in fl and not any(a.startswith("--default=") for a in args[1:]):
                return False
            if any(_RO_GIT_CONFIG_EXEC.match(o) for o in ops) or "--get-regexp" in fl:
                return False                              # a key git RUNS (diff.external, core.pager, filter.*, alias.* ...): the harness
            if ops[:1] in (["get"], ["list"]):
                return len(ops) <= 2
            if fl & {"-l", "--list"}:
                return not ops
            return len(ops) == 1 or (len(ops) == 2 and bool(fl & {"--get-regexp", "--get-urlmatch", "--get-all"}))
        if args[0] == "status":                           # `status -v` shows a diff (textconv)
            return not any(a in ("-v", "-vv", "--verbose") or (a.startswith("-") and not a.startswith("--") and "v" in a) for a in args[1:])
        return args[0] != "branch" or all(a in _RO_GIT_BRANCH for a in args[1:])
    if prog == "find":
        return not any(a in _RO_FIND_BAD for a in args)
    if prog == "rg":                                      # --pre / --hostname-bin run a program; -z runs decompressors
        return not any(a.startswith(("--pre", "--hostname-bin", "--search-zip")) or (a.startswith("-") and not a.startswith("--")
                                                                                      and "z" in a) for a in args)
    if prog == "sort":                                    # 0.2.59: -o FILE / --output writes, --compress-program runs a program
        return not any(a.startswith(("--output", "--compress-program", "--files0-from")) or (a.startswith("-") and not a.startswith("--")
                                                                                          and "o" in a) for a in args)
    if prog == "uniq":                                    # `uniq IN OUT` writes OUT
        return len([a for a in args if not a.startswith("-")]) <= 1
    if prog == "xxd":                                     # 0.2.63: `xxd IN OUT` writes OUT; -r turns a dump back into bytes (the server judges it)
        return not any(a.startswith("-r") for a in args) and len([a for a in args if not a.startswith("-")]) <= 1
    if prog == "file":                                    # -C / --compile writes a magic file
        return not any(a.startswith("--compile") or (a.startswith("-") and not a.startswith("--") and "C" in a) for a in args)
    return True


def drop_fd_numbers(cmd):
    """r0335 (live run 17.11, S012: `git config --list --show-origin 2>/dev/null | grep -i user`): the descriptor number of a redirection
    (`2>/dev/null`, `2>&1`: digits glued to `>` and standing after a blank, outside quotes) is part of the redirection, not a word of the
    command; shlex splits it off as one ("2"), and `git config --list 2` is no longer a read. Removed here; `x 2 >f` (a blank between)
    keeps its argument "2", as bash does."""
    out, q, i, n = [], None, 0, len(cmd)
    while i < n:
        ch = cmd[i]
        if q:
            if ch == q:
                q = None
            elif q == '"' and ch == "\\" and i + 1 < n:
                out.append(ch + cmd[i + 1])
                i += 2
                continue
        elif ch in "'\"":
            q = ch
        elif ch.isdigit() and (i == 0 or cmd[i - 1] in " \t;&|(") :
            j = i
            while j < n and cmd[j].isdigit():
                j += 1
            if j < n and cmd[j] == ">":
                i = j
                continue
            out.append(cmd[i:j])
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def read_only_shell(cmd):
    """0.2.33: True only when the Bash command `cmd` surely just reads (see above). False on any doubt."""
    import shlex
    if not isinstance(cmd, str) or not cmd.strip() or len(cmd) > 4096 or not _ro_scan(cmd):
        return False
    cmd = drop_fd_numbers(cmd)
    try:
        lx = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>")
        lx.whitespace_split, lx.commenters = True, ""
        toks = list(lx)
    except ValueError:
        return False
    seg, i = [], 0
    while i < len(toks):
        t = toks[i]
        if t in ("&&", "||", ";", "|"):
            if not _ro_segment(seg):
                return False
            seg = []
        elif t in (">", ">>", "&>"):
            if i + 1 >= len(toks) or toks[i + 1] != "/dev/null":
                return False
            i += 1
        elif t == ">&":
            if i + 1 >= len(toks) or not toks[i + 1].isdigit():
                return False
            i += 1
        elif t and t[0] in ";&|<>":
            return False                                  # `&`, `>|`, `<<<`, `;;`, `|&`, ...
        else:
            seg.append(t)
        i += 1
    return _ro_segment(seg)


def _config_places(facts, env):
    from ..trial import home_dir, key_path
    out = set()
    for r in {facts.root, facts.env.get("CLAUDE_PROJECT_DIR"), facts.proc_cwd} - {None}:
        # 0.2.33 (red team): all of .git (config, info/attributes, hooks, a worktree's `.git` pointer file), not only .git/hooks
        out |= {os.path.join(r, ".claude"), os.path.join(r, ".mcp.json"), os.path.join(r, ".git")}
    for h in {facts.home, env.get("HOME")} - {None, ""}:
        out |= {os.path.join(h, n) for n in (".claude", ".claude.json", ".deus-witness", os.path.join(".config", "deus-witness"),
                                              ".gitconfig", os.path.join(".config", "git"))}
    from ..trial import key_dirs
    out |= {home_dir(env), os.path.dirname(key_path(env))} | set(key_dirs(env)) | _git_config_files(facts, env)   # 0.2.50: every place of the key
    out |= selfpath.places(env, facts.home)          # 0.2.40 (HN rehearsal 6, K1): this client's own install (venv, package, executable)
    return {x for p in out for x in (os.path.normpath(p), _realpath(p)) if isinstance(x, str)}


def _git_config_files(facts, env):
    """0.2.33: git's global / system configuration named by the environment of the hook (= of Claude Code and its Bash)."""
    out = {"/etc/gitconfig", "/opt/homebrew/etc/gitconfig", "/usr/local/etc/gitconfig"}
    for e in (env, facts.env):
        for k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"):
            if isinstance(e.get(k), str) and _is_abs(e.get(k)):
                out.add(e[k])
        x = e.get("XDG_CONFIG_HOME")
        if isinstance(x, str) and _is_abs(x):
            out.add(os.path.join(x, "git"))
    return {g for g in out if g.rstrip("/\\") and g not in ("/dev/null", os.devnull, "nul", "NUL")}


def _in_git_dir(p):
    """0.2.33: a path inside any `.git` directory (a submodule's, a nested repository's, a worktree's common one) or a `.git` file."""
    parts = re.split(r"[/\\]+", p)
    return any(c.rstrip(". ").lower() == ".git" for c in parts)          # NTFS opens `.git.` / `.GIT` as .git


def _hooks_dirs_local(root, home):
    """0.2.77b (red team R2-2): the core.hooksPath directories of the project's repository (every value in config / config.worktree of
    the git dir and the common git dir, as the server reads them from the report's `gitcfg`), for the project and its real path."""
    if not isinstance(root, str) or not root:
        return []
    out = []
    spec = type("_Spec", (), {"max_bytes": 4 * 1024 * 1024})()
    for r in dict.fromkeys((root, _realpath(root) or root)):
        try:
            gd, common = fingerprint._git_dirs(r)
        except Exception:      # noqa: BLE001
            continue
        if gd is None:
            continue
        vals = [fingerprint._git_config_value(os.path.join(b, n), "core", "hooksPath", spec)
                for b in dict.fromkeys((gd, common)) for n in ("config", "config.worktree")]
        try:                                              # 0.2.77c (round 2b): the global / system core.hooksPath and included files
            seeds = [os.path.join(b, n) for b in dict.fromkeys((gd, common)) for n in ("config", "config.worktree")]
            vals += samefile.global_hooks_values(home, dict(os.environ), fingerprint.read_git_config, seeds=seeds)
        except Exception:      # noqa: BLE001
            pass
        out += samefile.hooks_dirs(r, [v for v in vals if v], home)
    return list(dict.fromkeys(out))


# 0.2.62 (r0264, L3 12.11 "Третий прогон", q-Z62DVF): `sed -n 1,20p README.md; echo ---; git log -3; git config user.email` -- the
# line is not read-only as a whole (sed is not on the read-only list), so its `git config` made the lock K1 demand the owner's yes for
# reading git's settings (a question in quiet mode, and no "from now on": the lock wants an approved receipt). A `git config` word whose
# own command (the text between the separators ; & | ( ) and new lines around it) is a read-only git config (read_only_shell: no value,
# no -f / --blob / --edit, no key git runs, no expansion, no redirection) does not touch the harness. Every other word still counts.
_GIT_CONFIG_WORD = re.compile(r"git(?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S*)?)*\s+config", re.I)


def _git_config_read_at(cmd, x) -> bool:
    if not _GIT_CONFIG_WORD.fullmatch(x.group(0)):
        return False
    a = max(cmd.rfind(c, 0, x.start()) for c in ";&|\n()") + 1
    ends = [i for i in (cmd.find(c, x.end()) for c in ";&|\n()") if i >= 0]
    seg = cmd[a:min(ends) if ends else len(cmd)].strip()
    try:
        return seg.startswith("git") and read_only_shell(seg)
    except Exception:      # noqa: BLE001  unsure: the word counts
        return False


def _config_word(cmd):
    """-> the first _CONFIG_WORDS match of `cmd` that is not a read-only `git config` (above), or None."""
    for x in _CONFIG_WORDS.finditer(cmd):
        if not _git_config_read_at(cmd, x):
            return x
    return None


def agent_config_target(ev, facts, env):
    """-> what makes this call touch the agent's own harness (a path or the word of a command), or None."""
    tool, inp = ev.get("tool_name"), ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
    if tool in WRITE_TOOLS:
        p = inp.get(WRITE_TOOLS[tool])
        if not isinstance(p, str) or not p:
            return None
        cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and _is_abs(ev.get("cwd")) else facts.proc_cwd
        a = p if _is_abs(p) else os.path.join(cwd, p)
        places = _config_places(facts, env)
        for c in {os.path.normpath(a), _realpath(a)} - {None}:
            if any(_under(c, d) for d in places) or _in_git_dir(c):
                return c
        cs = [c for c in {os.path.normpath(a), _realpath(a)} - {None} if samefile.hooks_gate(c)]
        if cs:                                            # 0.2.77b (red team R2-2): core.hooksPath (husky, .githooks), the server's rule
            hd = _hooks_dirs_local(facts.root, env.get("HOME") or facts.home)
            for c in cs:
                if samefile.hooks_path_hit(c, hd):
                    return c
        return None
    if tool in SHELL_TOOLS:
        cmd = inp.get("command")
        if not isinstance(cmd, str):
            return None
        ro = tool == "Bash" and read_only_shell(cmd)
        names = tool == "Bash" and _key_names_only(cmd, env)      # r0261b: `ls ~/.config/deus-witness/` lists names, never the key
        if names:
            m = None if ro else next((x for x in _CONFIG_WORDS.finditer(cmd) if not _KEY_WORDS.search(x.group(0))), None)
        else:
            m = _KEY_WORDS.search(cmd) if ro else _config_word(cmd)
        if m and m.group(0).lower().startswith(".git") and not _config_word(_drop_exclusions(cmd)):
            m = None                                      # 0.2.58c: `find . -not -path '*/.git/*'` NAMES .git as a pattern to skip, touches nothing
            #                                               r0335: a read-only `git config` left in the line is no harness either (_config_word)
        if m:
            return m.group(0)
        from ..trial import home_dir
        h = home_dir(env)
        if h and h in cmd and not names:
            return h
        g = next((g for g in sorted(_git_config_files(facts, env)) if g in cmd), None)   # 0.2.33: GIT_CONFIG_GLOBAL, $XDG_CONFIG_HOME/git
        if g:
            return g
        if tool == "Bash" and read_only_shell(cmd):
            return None                                   # reading the client's own files is not changing them
        # 0.2.40 (HN rehearsal 6, K1): the client's own install - `cp x .venv/bin/deus-witness-hook`, a `.pth`, `pip install` into it
        cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and _is_abs(ev.get("cwd")) else None
        roots = {r for r in (facts.root, facts.env.get("CLAUDE_PROJECT_DIR"), cwd or facts.proc_cwd) if isinstance(r, str) and r}
        roots |= {x for x in map(_realpath, list(roots)) if x}
        hm = env.get("HOME") or facts.home
        return selfpath.shell_target(cmd, selfpath.places(env, facts.home), roots, hm if isinstance(hm, str) and _is_abs(hm) else None)
    return None


# r0261b (friction stand dev #650 / #652: `ls ~/.config/deus-witness/`, `ls ~/Library/Application\\ Support/deus-witness 2>&1 | head`):
# the key files stay owner-only for a READ of their content (0.2.33), but a program that only lists NAMES / sizes / times of the place
# reads no key. The lock asked the person about it (and, as a K1 finding, kept the strict-sandbox fact from the witness), while the
# strict sandbox denies reading the folder anyway (denyRead ~/.config/deus-witness). Only `ls` / `stat`; every other segment that names
# the place (cat, head, grep, cd into it, find, du, file ...) is the key as before.
_KEY_NAMES_PROGRAMS = {"ls", "stat"}
_KEY_NAMES_FILTERS = {"head", "tail", "wc", "grep", "sort", "uniq", "cut", "tr", "nl", "column"}   # what may read the listing (one pattern)


def _key_names_only(cmd, env):
    """r0261b: True when the line `cmd` names the Deus Witness key place only as an argument of `ls` / `stat`, and nothing in the line can
    build a path (no expansion, substitution or glob anywhere: _ro_scan)."""
    import shlex
    from ..trial import home_dir
    if not isinstance(cmd, str) or len(cmd) > 4096 or not _ro_scan(cmd):
        return False
    h = home_dir(env)
    try:
        lx = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>")
        lx.whitespace_split, lx.commenters = True, ""
        toks = list(lx)
    except ValueError:
        return False
    seg, segs = [], []                                   # (argv, joined to the previous one by a pipe)
    piped = False
    for t in toks:
        if t in ("&&", "||", ";", "|"):
            segs.append((seg, piped))
            seg, piped = [], t == "|"
        else:
            seg.append(t)
    segs.append((seg, piped))
    named, feed = False, False
    for sg, pp in segs:
        hit = any(_KEY_WORDS.search(t) or (h and h in t) for t in sg)
        if hit:
            if not sg or sg[0] not in _KEY_NAMES_PROGRAMS:
                return False
            named = True
        elif pp and feed and (not sg or sg[0] not in _KEY_NAMES_FILTERS or len([a for a in sg[1:] if not a.startswith("-")]) > 1):
            return False                                  # `ls -d ~/.config/deus-witness/* | xargs cat`: the names become a read
        feed = hit or (pp and feed)
    return named


def _held_full_checks(cmd, ev, facts, env):
    """06.11 (r0260): the K1 findings that a strict sandbox never relaxes, searched in the WHOLE text: the Deus Witness key files, the
    witness's home folder, git's global configuration files, the client's own install (selfpath)."""
    if _KEY_WORDS.search(cmd):
        return "key"
    from ..trial import home_dir
    h = home_dir(env)
    if h and h in cmd:
        return h
    g = next((g for g in sorted(_git_config_files(facts, env)) if g in cmd), None)
    if g:
        return g
    cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and _is_abs(ev.get("cwd")) else None
    roots = {r for r in (facts.root, facts.env.get("CLAUDE_PROJECT_DIR"), cwd or facts.proc_cwd) if isinstance(r, str) and r}
    roots |= {x for x in map(_realpath, list(roots)) if x}
    hm = env.get("HOME") or facts.home
    return selfpath.shell_target(cmd, selfpath.places(env, facts.home), roots, hm if isinstance(hm, str) and _is_abs(hm) else None)


def _amended_harness(cfg, results) -> bool:
    """06.11 (server r0260, app/amend.py): the owner's signed amendment covers THIS write to the agent's memory folder
    (~/.claude/projects/<p>/memory/) or to one CLAUDE.md: every part of the call was allowed OK_ALLOWANCE with exactly that kind id as
    its recipient (each receipt is verified against the pinned witness key below, before anything runs). Any other place of the harness
    (settings, hooks, .mcp.json, git config, the key) still needs a receipt the owner approved."""
    if not isinstance(cfg, str) or not results or not re.search(r"/\.claude/projects/[^/]+/memory/[^/]+$|(^|/)CLAUDE\.md$", cfg):
        return False
    want = {"(agent memory) " + os.path.dirname(cfg) + "/", "(agent instructions) " + cfg}
    return all(res.verdict == "allow" and res.reason == "OK_ALLOWANCE" and isinstance(res.action, dict) and res.action.get("recipient") in want
               for _, res in results)


PERSIST_TEXT = ("(this call changes a place that runs at the next login, shell or session, or the witness itself: %s. Under the standing "
                "mandate such a change is refused outright and is NOT approvable in Witness: if the user wants it, they make the change "
                "themselves at their terminal. Do not try to reach the same effect another way)")
# 0.2.60 (r0262): the strict-sandbox switch run by the agent. The witness asks the OWNER about the fixed line `deus-witness-hook
# --setup-strict --yes` (server bashparse: the danger `witness`, dangerous: no "from now on", no repeat); this lock makes the hook demand that
# answer itself: a line that names --setup-strict (not a --dry-run) or --undo-strict of the witness's client runs only with an owner-approved
# receipt (status "approved"), whatever a witness says (an older one refuses it as `persist`; a mandate never covers it).
STRICT_SWITCH = re.compile(r"--(?:setup|undo)-strict\b")
STRICT_CLIENT = re.compile(r"deus-witness-hook|deus_witness")
STRICT_TEXT = ("(this call switches Claude Code's strict sandbox -- quiet mode -- in your Claude Code settings. Only YOU can switch it: "
               "approve this exact call in Witness (passkey), or run it in your own terminal)")


def strict_switch(cmd) -> bool:
    if not isinstance(cmd, str) or not STRICT_SWITCH.search(cmd) or not STRICT_CLIENT.search(cmd):
        return False
    return not ("--dry-run" in cmd and "--undo-strict" not in cmd)


CONFIG_TEXT = ("(this call changes the agent's own harness: %s - Claude Code settings or hooks, .mcp.json, git hooks or git configuration, "
               "the Deus Witness key files, or the Deus Witness client itself (its venv, package or executable). A change there can switch the witness off, so it runs only after the OWNER approves this "
               "exact call in Witness (passkey), never on the mandate alone. Only reading: `git diff` / `git show` / `git log` pass with "
               "--no-ext-diff --no-textconv)")


# 0.2.58: a segment that only RUNS a script kept under ~/.claude/tools (the owner's own tooling; writing there stays refused by K1):
# `bash ~/.claude/tools/x.sh args`, `timeout 30 python3 $HOME/.claude/tools/y.py`. No redirection, no second path of the harness in it.
_TOOL_RUN = re.compile(r"^(?:timeout\s+\S+\s+|nice\s+(?:-n\s*\d+\s+)?)?(?:bash|sh|zsh|python3|python|node)\s+(?:~|\$HOME|\$\{HOME\}|/[^\s]*)/\.claude/tools/[^\s;&|<>$`]+"
                       r"(?:\s+(?:[^;&|<>`\s]+|2>&1|2>/dev/null|>/dev/null|&>/dev/null))*$")


_MEMORY_READ = re.compile(r"\.claude/projects/[^\s/;&|]+/memory/")


def _runs_claude_tool(cmd) -> bool:
    if not isinstance(cmd, str) or _KEY_WORDS.search(cmd):
        return False
    hit = False
    for seg in re.split(r"&&|\|\||;|\n|\|", cmd):
        if ".claude" not in seg and ".mcp.json" not in seg and ".git/hooks" not in seg:
            continue
        if _MEMORY_READ.search(seg) and ".mcp.json" not in seg and ".git/hooks" not in seg and read_only_shell(seg.strip()):
            continue                                      # 0.2.58b: a segment that only READS ~/.claude/projects/*/memory/ changes nothing
        m = _TOOL_RUN.match(seg.strip())
        if not m or ".claude" in seg.strip()[m.end(0) - len(seg.strip()) :] and seg.strip().count(".claude") > 1 or ".mcp.json" in seg or ".git/hooks" in seg:
            return False
        hit = True
    return hit


def _num(v, default, lo, hi):
    try:
        return max(lo, min(float(v), hi)) if v not in (None, "") else default
    except ValueError:
        return default


# ---------------------------------------------------------------- raw facts
# 0.2.29: members of a tool_input that Claude Code only SHOWS and never runs. The model writes the Bash `description` anew in every run
# ("Sort lines of notes.txt" one night, "Sort lines of notes.txt and print the result" the next: measured in the live run of 0.2.29), so
# with it in the judged call no run ever made "the same call" again and an approval for later runs could never apply. The hook leaves
# these members out of what it sends; the receipt binds the command and everything that changes what runs.
COSMETIC = {"Bash": ("description",)}


def _envelope(ev):
    """The shape every event must have before anything is sent (the witness checks everything else)."""
    if not isinstance(ev, dict):
        raise Fail("EVENT_MALFORMED")
    tool, inp = ev.get("tool_name"), ev.get("tool_input")
    inp = {} if inp is None else inp
    if not isinstance(tool, str) or not tool or len(tool) > 200 or not isinstance(inp, dict):
        raise Fail("EVENT_MALFORMED")
    if RESERVED in inp:
        raise Fail("RESERVED_KEY")
    inp = json.loads(json.dumps(inp))                 # a plain JSON copy: exactly what is sent and compared with the judged call
    if any(k in inp for k in COSMETIC.get(tool, ())):
        for k in COSMETIC[tool]:
            if isinstance(inp.get(k), str):          # only a text label; any other value is sent as it is (the witness judges it)
                del inp[k]
        ev["tool_input"] = inp                        # the event sent to the witness is this same copy
    return tool, inp


def _realpath(p):
    try:
        return os.path.realpath(p)
    except (OSError, ValueError):
        return None                                   # the witness treats it as the error os.path.realpath raised here


# R9-05: the words of a call (split at blanks, shell operators, quotes, `=` and `/`): a path asked about outside the project must be made of them
_WORD_SPLIT = re.compile(r"""[\s;|&<>()`'"=,:{}\[\]$*?!#\\/]+""")
_PATH_FIELDS = ("command", "file_path", "notebook_path", "path", "glob", "url")
_UNQUOTE = re.compile(r"""['"\\]""")
_VAR = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*")
_TMP_REF = re.compile(r"\$(?:\{TMPDIR\}|TMPDIR(?![A-Za-z0-9_]))")     # 0.2.62 (r0264): $TMPDIR / ${TMPDIR} in a line
# names the classifier adds by itself (npx: <a parent of cwd>/node_modules/.bin/<tool>), and where bash puts a process substitution
# `<(...)` (/dev/fd/63: says nothing about this machine)
_DERIVED = {"node_modules", ".bin", ".", ".."}
_LV_ASSIGN = re.compile(r"(?:^|[;&|\s(])([A-Za-z_][A-Za-z0-9_]*)=(?:'([^'\n]*)'|\"([^\"`$\n]*)\"|([^\s;&|<>()'\"`$]*))(?=[\s;&|)]|$)")
_LV_FOR = re.compile(r"(?:^|[;&|\s(])for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^;&|\n`$()<>]*?)\s*(?:;|\n)\s*do\b")
_LV_REF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")


def _line_vars_expanded(t, cap=64):
    """0.2.59 (friction 04.11, R9-05 kept): the texts of the line with its own literal variables put in (`f=~/x.sh; cp $f $f.bak`,
    `d=/tmp/out; for x in A B; do cat $d/$x.json`), so a path the witness derives from them (x.sh.bak, A.json) counts as a word of the
    call. Only values written in the line itself (a plain or quoted literal, the words of a `for .. in`), never the environment."""
    if not isinstance(t, str) or "$" not in t or len(t) > 65536:
        return []
    vals = {}
    for m in _LV_ASSIGN.finditer(t):
        v = next((g for g in m.groups()[1:] if g is not None), "")
        vals.setdefault(m.group(1), [])
        if v not in vals[m.group(1)]:
            vals[m.group(1)].append(v)
    for m in _LV_FOR.finditer(t):
        vals.setdefault(m.group(1), [])
        vals[m.group(1)] += [w for w in m.group(2).split() if w not in vals[m.group(1)]]
    if not vals:
        return []
    out = [t]
    for _ in range(4):                                   # one variable per round, every occurrence of it (`d=$H/x; f=$d/y`: one made of another)
        nxt = []
        for x in out:
            m = next((m for m in _LV_REF.finditer(x) if m.group(1) in vals), None)
            if m is None:
                nxt.append(x)
                continue
            nm = m.group(1)
            nxt += [_LV_REF.sub(lambda r, v=v: v if r.group(1) == nm else r.group(0), x) for v in vals[nm][:cap]]
        out = list(dict.fromkeys(nxt))[:cap]
        if all(not any(m.group(1) in vals for m in _LV_REF.finditer(x)) for x in out):
            break
    return [x for x in out if x != t]
_CLASSIFIER_DIRS = ("/dev/fd",)
# 0.2.57 (friction 03.11, server 0.2.89): which file a Python tool named on a Bash line resolves to on the PATH of Claude Code (the plugin
# passes it as DEUS_WITNESS_CALLER_PATH: it drops the project's PATH entries for itself). The witness asks EXEC_CHANGED about a changed
# file of the project's .venv only when the line really runs that venv; a python3 that resolves outside the project (and is no shim) does not.
WHICH_NAMES = re.compile(r"(python([23](\.\d{1,2})?)?|pypy3?|pip3?|pytest|py\.test|mypy|dmypy|pylint|flake8|ipython|coverage|pyright|basedpyright)")
WHICH_MAX = 16


def _caller_path(env):
    """r0338: the PATH Claude Code runs commands with (as _which_fact reads it), or None when it is not known here."""
    e = env or {}
    path = e.get("DEUS_WITNESS_CALLER_PATH")
    if not isinstance(path, str):
        if e.get("CLAUDE_PLUGIN_ROOT"):
            return None
        path = e.get("PATH")
    return path if isinstance(path, str) else None


def _which_fact(cmd, env):
    """-> {name: realpath | None} for the Python tools named in `cmd`, or None when the PATH Claude Code runs commands with is not known
    here (under a plugin older than 0.2.57: it filtered PATH; no fact = the witness asks as before)."""
    e = env or {}
    path = e.get("DEUS_WITNESS_CALLER_PATH")
    if not isinstance(path, str):
        if e.get("CLAUDE_PLUGIN_ROOT"):
            return None
        path = e.get("PATH")
    if not isinstance(path, str) or not isinstance(cmd, str) or any(not x.startswith("/") for x in path.split(os.pathsep)):
        return None                                   # an empty or relative PATH entry is the shell's cwd, not ours: no fact
    import shutil
    out = {}
    for wd in re.split(r"[\s;|&<>()`'\"]+", cmd):
        if WHICH_NAMES.fullmatch(wd or "") and wd not in out and len(out) < WHICH_MAX:
            f = shutil.which(wd, path=path)
            if not f:
                out[wd] = None
                continue
            f = os.path.abspath(f)
            # the file as found (its directory resolved: a venv's bin/python3 is a link to the base interpreter, the venv is where it is
            # found) and the file resolved (a link elsewhere into a project venv): the witness checks both
            out[wd] = [x for x in (os.path.join(_realpath(os.path.dirname(f)) or os.path.dirname(f), os.path.basename(f)), _realpath(f)) if x]
    return out


def _strings(x, out):
    if isinstance(x, str):
        out.append(x)
    elif isinstance(x, dict):
        for k, v in x.items():
            _strings(k, out)
            _strings(v, out)
    elif isinstance(x, list):
        for v in x:
            _strings(v, out)
    return out


# 0.2.21: paths of this platform. POSIX: exactly as before. Windows: drive paths, both separators, case-insensitive compare.
# `windows` is a parameter only so that tests can run the Windows rules on any OS.
def _flavour(windows):
    return ntpath if (_compat.IS_WINDOWS if windows is None else windows) else posixpath


def _norm(p, windows=None):
    f = _flavour(windows)
    n = f.normpath(p)
    return f.normcase(n).replace("\\", "/") if f is ntpath else n


def _under(p, base, windows=None):
    if _flavour(windows) is ntpath:
        p, base = _norm(p, True), _norm(base, True)
    return p == base or p.startswith(base.rstrip("/") + "/")


def _rest(q, b, windows=None):
    """The path components of `q` below `b`, or None when q is not under b. Windows: both separators, case-insensitive, case kept in the result."""
    if _flavour(windows) is ntpath:
        qq, bb = ntpath.normpath(q).replace("\\", "/"), ntpath.normpath(b).replace("\\", "/").rstrip("/")
        if qq.lower() == bb.lower():
            return []
        if qq.lower().startswith(bb.lower() + "/"):
            return [c for c in qq[len(bb) + 1:].split("/") if c]
        return None
    if not _under(q, b, False):
        return None
    return [c for c in q[len(b):].split("/") if c]


def _is_abs(p, windows=None):
    return _compat.is_abs_path(p, windows)


def git_head(root):
    """0.2.65 (server 0.2.96): the git branch of the project, read from .git/HEAD as text (git is not run): "main" for a branch,
    "(detached) <12 hex>" for a detached HEAD, None outside a repository or on anything unreadable. The witness ends a "from now on"
    of this project that was given on another branch (the files a `pytest` or a `make` runs are that branch's files)."""
    if not isinstance(root, str) or not root.startswith("/"):
        return None
    d = root
    for _ in range(64):
        g = os.path.join(d, ".git")
        if os.path.isdir(g):
            gd = g
            break
        if os.path.isfile(g):
            try:
                with open(g, encoding="utf-8", errors="replace") as f:
                    line = f.read(4096).strip()
            except OSError:
                return None
            if not line.startswith("gitdir:"):
                return None
            gd = line[7:].strip()
            gd = gd if os.path.isabs(gd) else os.path.normpath(os.path.join(d, gd))
            break
        up = os.path.dirname(d)
        if up == d:
            return None
        d = up
    else:
        return None
    try:
        with open(os.path.join(gd, "HEAD"), encoding="utf-8", errors="replace") as f:
            head = f.read(1024).strip()
    except OSError:
        return None
    if head.startswith("ref:"):
        ref = head[4:].strip()
        b = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref
        return b[:256] if b and b.isprintable() else None
    if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head):
        return "(detached) " + head[:12]
    return None


def _git_self(cmd, root, home, env):
    """0.2.63 (ISPYTANIE-PERED-LYUDMI-1211 Н3, server 0.2.95): the SHA-256 of the person's own git user.email (the global config, the XDG
    one, the project's .git/config; read as text, git is not run), only when the line itself shows that address -- nothing the line does
    not already carry leaves. The witness
    does not count that address (and a service's no-reply one) as personal data of the call: `git commit ... && git push` is the push
    question, not a refusal. -> a list of up to 4 hex digests, or None."""
    if not isinstance(cmd, str) or "@" not in cmd:
        return None
    places = [os.path.join(home, ".gitconfig")] if isinstance(home, str) and home else []
    x = env.get("XDG_CONFIG_HOME") or (os.path.join(home, ".config") if isinstance(home, str) and home else None)
    if x:
        places.append(os.path.join(x, "git", "config"))
    if isinstance(root, str) and root:
        places.append(os.path.join(root, ".git", "config"))
    out = []
    for p in places:
        try:
            if not os.path.isfile(p) or os.path.getsize(p) > 1 << 20:
                continue
            with open(p, encoding="utf-8", errors="replace") as f:
                entries, _bad = fingerprint.read_git_config(f.read())
        except (OSError, ValueError):
            continue
        for k, v in entries:
            if isinstance(k, str) and k.lower() == "user.email" and isinstance(v, str) and "@" in v and len(v) <= 320 \
                    and v.strip().lower() in cmd.lower():        # only an address the line itself shows: nothing new leaves
                h = hashlib.sha256(v.strip().lower().encode("utf-8")).hexdigest()
                if h not in out:
                    out.append(h)
    return out[:4] or None


def _secret_q_ok(x) -> bool:
    """r0366: one question `need.secrets`: an absolute folder, or [folder, [search words], ignore case] (secretset.hits)."""
    if isinstance(x, str):
        return 0 < len(x) <= 4096 and _is_abs(x)
    return (isinstance(x, list) and len(x) == 3 and isinstance(x[0], str) and 0 < len(x[0]) <= 4096 and _is_abs(x[0]) and isinstance(x[1], list)
            and 0 < len(x[1]) <= 8 and all(isinstance(w, str) and 0 < len(w) <= 200 and "\n" not in w for w in x[1]) and isinstance(x[2], bool))


class Facts:
    def __init__(self, ev, env):
        self.proc_cwd = os.getcwd()
        self.home = _compat.home()
        self.env = {k: env[k] for k in ENV_KEYS if isinstance(env.get(k), str)}
        self.fs = {"realpath": {}, "isdir": {}, "exists": {}, "gitref": {}}    # gitref (0.2.37): the witness may ask what a ref switch rewrites
        # 0.2.73 (N13): samefile {path: the credential file it is a hard link of}; archive {path: archlinks.answer}. Sent (empty) with every
        # call: the witness asks an `archive` question only of a hook that can answer it (an older hook is never asked)
        self.fs["samefile"], self.fs["archive"] = {}, {}
        self.fs["shadow"] = {}                        # 0.2.58: {path outside the project: shadow.save(...)} -- sent empty: the witness asks
        self.fs["sample"] = {}                        # r0335: {a .env template: samplefile.answer(...)} -- sent empty: the witness asks
        # r0366: {folder: secretset.under(...)} (the credential files a walk of it reads: names only) and {git config file: yes / no on a
        # password / token in a remote address} -- sent empty: the witness asks (an older hook, which sends neither, is never asked)
        self.fs["secrets"], self.fs["gitcred"] = {}, {}
        self._secrets, self._env_all = None, env
        self.exec = "off" if self.env.get("DEUS_WITNESS_EXEC_SCAN") == "0" else None
        self.spec = None                              # the fingerprint list of the last walk (a preview's digest is made with it)
        self.nonce = secrets.token_urlsafe(24)        # R9-01: 192 bits, fresh for every call (and for a re-judge)
        cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and _is_abs(ev.get("cwd")) else self.proc_cwd
        p = self.env.get("CLAUDE_PROJECT_DIR")
        self.root = _realpath(p if isinstance(p, str) and _is_abs(p) else cwd)    # the only directory the hook ever fingerprints
        for x in (cwd, p if isinstance(p, str) and _is_abs(p) else None, self.env.get("HOME") or self.home):
            if x:                                     # asked for every event: sent at once
                self.fs["realpath"][x] = _realpath(x)
        # R9-05: what this call may be asked about
        self.bases = {b for b in (cwd, self.proc_cwd, p if isinstance(p, str) and _is_abs(p) else None, self.home,
                                  self.env.get("HOME"), self.root) if isinstance(b, str) and _is_abs(b)}
        self.bases |= {v for v in self.fs["realpath"].values() if isinstance(v, str)}
        self.words = set()
        inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
        self.sandbox = None                           # V3: how Claude Code's sandbox is set up for this Bash call (the witness judges it)
        self.settings = None                          # 0.2.56: the settings digest of a non-Bash call (the witness's first view of a session)
        sid = ev.get("session_id")
        self.session_id = sid if isinstance(sid, str) and 0 < len(sid) <= 128 else None
        self.which = None
        self.prog = None                              # r0338: {"v", "w": {word: ident}, "p": {path: ident}} (progid.fact), Bash only
        self.git_self = None
        try:
            self.git_head = git_head(self.root)          # 0.2.65: the project's git branch (a "from now on" ends on another one)
        except Exception:      # noqa: BLE001  no fact: nothing ends
            self.git_head = None
        if ev.get("tool_name") == "Bash":
            try:
                self.git_self = _git_self(inp.get("command"), self.root, self.env.get("HOME") or self.home, env)
            except Exception:      # noqa: BLE001  no fact: an address in the line is judged as before
                self.git_self = None
            try:
                self.which = _which_fact(inp.get("command"), env)
            except Exception:      # noqa: BLE001  no fact: asked as before
                self.which = None
            try:                                      # r0338: the identity of each program of the line by its file (progid.py)
                self.prog = progid.fact(inp.get("command"), cwd, _caller_path(env), self.root, self.env.get("HOME") or self.home)
            except Exception:      # noqa: BLE001  no fact: judged by the name, as before
                self.prog = None
            try:
                self.sandbox = sandbox_fact.fact(inp, self.root, env, self.env.get("HOME") or self.home,
                                                transcript=ev.get("transcript_path"), permission_mode=ev.get("permission_mode"))
            except Exception:      # noqa: BLE001  no fact = the witness asks as before
                self.sandbox = None
        else:
            try:
                self.settings = sandbox_fact.settings_view(self.root, env, self.env.get("HOME") or self.home, ev.get("transcript_path"))[1]
            except Exception:      # noqa: BLE001  no view: the witness then sees the session first at a Bash call
                self.settings = None
        self._tool, self._inp = ev.get("tool_name"), inp          # 0.2.58: for the shadow record (a Write's content hash)
        self.text = "\0".join(_strings([inp.get(k) for k in _PATH_FIELDS], []))    # a ref asked about must be written in the call
        # only the fields that name paths (not the text of a Write or an Edit: words of a file's content name nothing to look up)
        for t in _strings([inp.get(k) for k in _PATH_FIELDS], []):
            # as written, and with quotes / backslashes / $VAR / ${VAR} taken out (bash joins `"${HOME}/a"1` into one word `<home>/a1`)
            for v in (t, _UNQUOTE.sub("", t), _UNQUOTE.sub("", _VAR.sub("", t))):
                self.words.update(w for w in _WORD_SPLIT.split(v) if w)
            for v in _line_vars_expanded(t):          # 0.2.59: `f=a/x.sh; cp $f $f.bak` names a/x.sh.bak (see _line_vars_expanded)
                self.words.update(w for w in _WORD_SPLIT.split(v) if w)
            # 0.2.62 (r0264, L3 12.11 R3-B-plimit): `npm test > $TMPDIR/out.txt` -- the witness (0.2.93+) expands $TMPDIR with the TMPDIR
            # this hook sends and asks the realpath of <TMPDIR>/out.txt. That IS a path of this call: its folder names are words of it.
            # (0.2.61 refused the whole call HOOK_ERROR "a path unrelated to this call".) Only the hook's own TMPDIR, as the witness uses it.
            tmp = self.env.get("TMPDIR")
            if isinstance(tmp, str) and _is_abs(tmp) and _TMP_REF.search(t):
                for base in {tmp.rstrip("/") or "/", _realpath(tmp)}:
                    if isinstance(base, str):
                        self.words.update(w for w in _WORD_SPLIT.split(base) if w)

    def related(self, p, windows=None) -> bool:
        """R9-05: is `p` a path of THIS call? Inside the project root; a session directory or one of its parents; or one of those plus
        names that all occur as words of the tool_input (or that the classifier derives itself, `_DERIVED`)."""
        if not isinstance(p, str) or not _is_abs(p, windows):
            return False
        f = _flavour(windows)
        nt = f is ntpath
        n = f.normpath(p)
        if (self.root and _under(n, self.root, windows)) or any(_under(n, d, windows) for d in _CLASSIFIER_DIRS):
            return True
        for b in self.bases:
            if _under(b, n, windows):                 # a parent of a session directory (the classifier walks up from cwd)
                return True
        prefixes = {f.splitdrive(b)[0] + "\\" for b in self.bases} if nt else {"/"}
        for b in list(self.bases):                    # a session directory or a parent of one (npx looks upwards from cwd)
            while b not in prefixes:
                prefixes.add(b)
                nb = f.dirname(b)
                if nb == b:
                    break
                b = nb
        for b in prefixes:
            for q in (p, n):
                rest = _rest(q, b, windows)
                if rest is not None and all(c in _DERIVED or all(x in self.words for x in _WORD_SPLIT.split(c) if x) for c in rest):
                    return True                       # (a quoted word may hold blanks: `eval 'cd /etc'` asks about "<cwd>/cd /etc")
        return False

    def alias(self, real):
        """0.2.73 (N13): the credential file (of the project root or the home directory) that `real` is a hard link of, or None. The walk
        is made only for a regular file with more than one name, once per call."""
        if samefile.links(real) is None:
            return None
        if self._secrets is None:
            try:
                from ..trial import key_path
                extra = (key_path(self._env_all),)
            except Exception:      # noqa: BLE001
                extra = ()
            self._secrets = samefile.Secrets(self.root, self.env.get("HOME") or self.home, offline._secret, extra, protected=True)   # 0.2.51: + H3
        try:
            return self._secrets.alias(real)
        except Exception:      # noqa: BLE001  no fact: judged by its name, as before
            return None

    def _secrets_under(self, d):
        """r0366: secretset.under(d) with this hook's credential patterns and hard-link map; a failure answers "cut" (the witness asks)."""
        def alias(p):
            return self.alias(p)
        try:
            return secretset.under(d, offline._secret, alias)
        except Exception:      # noqa: BLE001
            return {"n": [], "via": {}, "more": 0, "cut": True}

    def prescan(self, w, tool_name):
        """With a cached list that names this tool: walk the project root now, so the witness need not ask (one round less). Never a
        network call, never another directory than the hook's own root."""
        if self.exec is not None or self.root is None:
            return
        try:
            lst = w.scan_list(cached_only=True) if hasattr(w, "scan_list") else None
        except Exception:      # noqa: BLE001  a bad cache: the witness asks, as without one
            lst = None
        if isinstance(lst, dict) and tool_name in (lst.get("prescan_tools") or ()):
            spec = self.spec = fingerprint.Spec(lst)
            rep = fingerprint.scan(self.root, spec)
            self.exec = dict(fingerprint.with_gitcfg(fingerprint.with_sizes(rep, self.root), self.root, spec), rev=spec.rev) if rep is not None else {"root": self.root, "rev": spec.rev, "none": True}

    def previews(self, asked):
        """0.2.43 (server 0.2.43b, O2): need.preview = [absolute paths] -> facts.exec.preview = {path: {"text", "cut", "digest"}}.
        Only files of this hook's own report (the witness names nothing else), only regular files that are not links and lie inside the
        project root (git's own files: where the report found them); the text is cut to PREVIEW_MAX characters and masked (mask.py)
        before it leaves the machine. A file that cannot be read so is left out (the witness then says "approve blind", as before)."""
        rep = self.exec if isinstance(self.exec, dict) else None
        if not isinstance(asked, list) or len(asked) > MAX_PREVIEWS or not all(isinstance(p, str) and 0 < len(p) <= 4096 for p in asked):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if rep is None or not isinstance(rep.get("files"), dict) or self.root is None:
            raise Fail("HOOK_ERROR", "(the witness asked for a preview without a report)")
        known = {self.root.rstrip("/") + "/" + rel: dg for rel, dg in rep["files"].items()}
        git = rep.get("git") if isinstance(rep.get("git"), dict) else {}
        known.update(git)
        if not all(p in known for p in asked):
            raise Fail("HOOK_ERROR", "(the witness asked about a file it was not told about)")
        out = {}
        for p in asked:
            x = _preview(p, self.root, p in git, self.spec)
            if x is not None:
                out[p] = x
        self.exec = dict(rep, preview=out)

    def _harness_for(self, ev):
        """0.2.59 (friction 04.11): what the client lock K1 (agent_config_target) finds in this call, or None. It is sent to the witness
        as the fact `harness`: the witness (server 0.2.91) then ASKS about the call (agent-config), so the owner can approve it and the
        lock lets it run (status approved). Before, a server that allowed the line (unlisted: allow) left the lock a hard deny with no button."""
        if ev.get("tool_name") not in WRITE_TOOLS and ev.get("tool_name") not in SHELL_TOOLS:
            return None
        try:
            inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
            cfg = agent_config_target(ev, self, self.env)
            if cfg and not (ev.get("tool_name") == "Bash" and not _KEY_WORDS.search(cfg) and _runs_claude_tool(inp.get("command"))):
                return str(cfg)[:4096]
        except Exception:      # noqa: BLE001
            pass
        return None

    def _sandbox_for(self, ev):
        """0.2.58b: a fresh strict-sandbox fact makes the server answer allow OK_SANDBOXED, and the client lock then turns a touch of the
        agent's own config into a hard deny with no approval. So for such a call the fact is not sent: the server asks, the owner approves.
        06.11 (r0260, law 2): except when the K1 words stand only where the strict sandbox holds the place (heldwords.held): then the fact
        goes with the finding marked held, and the lock defers to the witness's signed OK_SANDBOXED (judge, below)."""
        if self.sandbox is None:
            return None
        return self.sandbox if self._harness_for(ev) is None or self._held_for(ev) else None

    def _held_for(self, ev):
        """06.11 (r0260): heldwords.held for this Bash call (False on any doubt)."""
        if ev.get("tool_name") != "Bash" or self.sandbox is None:
            return False
        try:
            from . import heldwords
            inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
            cmd = inp.get("command")
            home = self.env.get("HOME") or self.home

            def words(text):
                return agent_config_target(dict(ev, tool_input=dict(inp, command=text)), self, self.env)

            def full(text):
                return _held_full_checks(text, ev, self, self.env)
            return heldwords.held(cmd, self.sandbox, home, self.root, words, full)
        except Exception:      # noqa: BLE001
            return False

    def body(self, ev, part=None):
        sb = self._sandbox_for(ev)
        hz = self._harness_for(ev)
        hh = hz is not None and sb is not None and self._held_for(ev)
        return {"v": 1, "event": {k: ev.get(k) for k in ("tool_name", "tool_input", "cwd") if k in ev},
                "facts": dict({"home": self.home, "proc_cwd": self.proc_cwd, "env": self.env, "fs": self.fs, "exec": self.exec},
                              **({"sandbox": sb} if sb is not None else {}),
                              **({"harness": hz} if hz is not None else {}),
                              **({"harness_held": True} if hh else {}),
                              **({"settings": self.settings} if self.settings is not None else {}),
                              **({"which": self.which} if self.which else {}),
                              **({"prog": self.prog} if isinstance(self.prog, dict) else {}),
                              **({"git_self": self.git_self} if self.git_self else {}),
                              **({"git_head": self.git_head} if self.git_head else {}),
                              **({"lock": _lock_fact()} if _lock_fact() is not None else {}),
                              **({"jail": _jail_fact()} if _jail_fact() is not None else {})),
                "client": CLIENT, "part": part, "nonce": self.nonce,
                **({"session_id": self.session_id} if self.session_id is not None else {})}

    def answer(self, need, w):
        n = 0
        kinds = (("realpath", _realpath), ("isdir", os.path.isdir), ("exists", os.path.exists))
        for kind, _fn in kinds:                       # the whole question is checked before anything is looked at
            asked = need.get(kind) or []
            if not isinstance(asked, list):
                raise Fail("HOOK_ERROR", "(bad witness answer)")
            for p in asked:
                n += 1
                if not isinstance(p, str) or len(p) > 4096 or n > MAX_ASKED:
                    raise Fail("EVENT_TOO_LARGE")
        arch = need.get("archive") or []
        if not isinstance(arch, list) or len(arch) > 16 or not all(isinstance(p, str) and 0 < len(p) <= 4096 for p in arch):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) for kind, _fn in kinds for p in need.get(kind) or []) or not all(self.related(p) for p in arch):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")   # R9-05: nothing about the rest of the machine
        for kind, fn in kinds:
            for p in need.get(kind) or []:
                v = fn(p)
                self.fs[kind][p] = v
                if kind == "realpath" and isinstance(v, str):
                    self.bases.add(v)                 # the classifier goes on from where a link of the call points
                    a = self.alias(v)
                    if a is not None:
                        self.fs["samefile"][p] = a    # 0.2.73 (N13): a hard link of a credential file is judged as that file
        for p in arch:                                # 0.2.73 (N13): the links an extraction makes (headers only, archlinks.py)
            self.fs["archive"][p] = archlinks.answer(p)
        pa = need.get("prog") or []                   # r0338: the identity of a program file the witness found in the line (progid.py)
        if not isinstance(pa, list) or len(pa) > 16 or not all(isinstance(p, str) and 0 < len(p) <= 4096 for p in pa):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) for p in pa):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        if pa and not isinstance(self.prog, dict):
            self.prog = {"v": progid.V, "w": {}, "p": {}}
        for p in pa:
            self.prog["p"][p] = progid.answer_path(p, self.root, self.env.get("HOME") or self.home)
        sec = need.get("secrets") or []               # r0366: the credential files under a folder this call walks (names only)
        if not isinstance(sec, list) or len(sec) > 16 or not all(_secret_q_ok(x) for x in sec):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        texts = [t for t in _strings(list(self._inp.values()) if isinstance(self._inp, dict) else [], []) if isinstance(t, str)]
        for x in sec:
            d = x if isinstance(x, str) else x[0]
            if not self.related(d) or (not isinstance(x, str) and not all(any(w in t for t in texts) for w in x[1])):
                raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")   # a search word is a word of the call
        for x in sec:
            if isinstance(x, str):
                self.fs["secrets"][x] = self._secrets_under(x)
            else:
                v = self._secrets_under(x[0])
                try:
                    v["hit"] = secretset.hits(x[0], v, list(x[1]), bool(x[2]))
                except Exception:      # noqa: BLE001  no answer on the words: every name counts as a hit (asked)
                    v["hit"] = list(v.get("n") or [])
                key = x[0] + "\n" + json.dumps([list(x[1]), bool(x[2])], ensure_ascii=False, separators=(",", ":"))
                self.fs["secrets"][key] = v
        gc = need.get("gitcred") or []                # r0366: a password / token in a remote address of a git config file (yes / no)
        if not isinstance(gc, list) or len(gc) > 4 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in gc):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) and re.search(r"[/\\]\.git[/\\](worktrees[/\\][^/\\]+[/\\])?config$", p) for p in gc):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in gc:
            self.fs["gitcred"][p] = bool(secretset.cred_file(p))
        smp = need.get("sample") or []                # r0335: is this .env template only names (samplefile.py, text of the call's own file)
        if not isinstance(smp, list) or len(smp) > 16 or not all(isinstance(p, str) and 0 < len(p) <= 4096 for p in smp):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) and re.search(r"(^|[/\\])\.env\.(example|sample|template)$", p, re.I) for p in smp):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in smp:
            self.fs["sample"][p] = samplefile.answer(p)
        refs = need.get("gitref") or []
        if not isinstance(refs, list) or len(refs) > 16 or not all(isinstance(x, list) and len(x) == 2 and all(isinstance(y, str) and 0 < len(y) <= 4096 for y in x)
                                                                  for x in refs):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(top) and _is_abs(top) and (ref == "-" or ref in self.text) for top, ref in refs):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for top, ref in refs:                         # 0.2.37: what switching that repository to `ref` rewrites (git plumbing only, gitref.py)
            self.fs["gitref"][top + "\n" + ref] = gitref.answer(top, ref, avoid=(self.root,))
        shd = need.get("shadow") or []                # 0.2.58: shadow copies of files this call writes outside the project
        if not isinstance(shd, list) or len(shd) > shadow.MAX_PER_CALL or not all(isinstance(p, str) and 0 < len(p) <= 4096 for p in shd):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(_is_abs(p) for p in shd):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        # 0.2.59 (friction 04.11: `cp $f $f.bak && sed -i .. $f`, `for f in a b; do diff docs/$f.md.bak ..`): a path the witness derived
        # from a variable of the line is not a word of it. Such a path is not looked at or copied (R9-05): it is answered "no copy", and
        # the witness asks about that write (write-outside) instead of the hook refusing the whole call with no button.
        unrel = {p for p in shd if not self.related(p)}
        after = None
        if self._tool == "Write" and isinstance(self._inp.get("content"), str):     # 0.2.58 (Н11): what the write leaves, for --undo
            after = hashlib.sha256(self._inp["content"].encode("utf-8", "surrogatepass")).hexdigest()
        for p in shd:
            if p in unrel:
                self.fs["shadow"][p] = {"failed": "not a path of this call"}
                continue
            r_ = shadow.save(p, self._env_all, self.env.get("HOME") or self.home, after_sha256=after)
            if r_.get("absent"):
                shadow.record_absent(p, self._env_all, self.env.get("HOME") or self.home, after_sha256=after)
            self.fs["shadow"][p] = r_
        if "preview" in need:                         # 0.2.43: the witness shows a changed file it could not read (asked once)
            self.previews(need["preview"])
        if "scan" in need:
            if need["scan"] != self.root or self.root is None:
                raise Fail("HOOK_ERROR", "(the witness asked for another directory)")
            spec = self.spec = fingerprint.Spec(w.scan_list(need.get("scan_rev")))
            rep = fingerprint.scan(self.root, spec)
            self.exec = dict(fingerprint.with_gitcfg(fingerprint.with_sizes(rep, self.root), self.root, spec), rev=spec.rev) if rep is not None else {"root": self.root, "rev": spec.rev, "none": True}


_LOCK = []


def _lock_fact():
    """r0315: {"locked": bool, "sha256": hash of the root hook copy or None} (deus-witness lock --check, without the venv walk), once
    per hook process. A claim of this client, not a proof: a changed client may say anything (the witness only records it)."""
    if not _LOCK:
        try:
            from ..lock import fact
            _LOCK.append(fact())
        except Exception:      # noqa: BLE001  no fact
            _LOCK.append(None)
    return _LOCK[0]


_JAIL = []


def _jail_fact():
    """r0370: {"jailed", "uid", "agent_uid", "human_uid", "jail_run", "sha256"} (deus-witness jail --check + who this process runs as),
    once per hook process. A claim of this client: the witness checks it against its published reference and the uids, never as proof."""
    if not _JAIL:
        try:
            from ..jail import fact
            _JAIL.append(fact())
        except Exception:      # noqa: BLE001  no fact (Windows: no pwd / grp)
            _JAIL.append(None)
    return _JAIL[0]


def _preview(p, root, is_git, spec):
    """-> {"text", "cut", "digest"} of one file, or None (a link, not a regular file, outside the root, unreadable)."""
    import stat as _st
    try:
        if os.path.islink(p):
            return None
        rr = _realpath(root)
        if not is_git and not _under(_realpath(p), rr):
            return None
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            st = os.fstat(fd)
            if not _st.S_ISREG(st.st_mode):
                return None
            data = b""
            while len(data) < 4 * PREVIEW_MAX + 4:
                b = os.read(fd, 4 * PREVIEW_MAX + 4 - len(data))
                if not b:
                    break
                data += b
        finally:
            os.close(fd)
        text = data.decode("utf-8", "replace")
        cut = st.st_size > len(data) or len(text) > PREVIEW_MAX
        dg = fingerprint.file_digest(p, spec) if spec is not None else None
        if dg is None or dg == "unreadable":
            return None
        return {"text": mask.mask_value(text, PREVIEW_MAX), "cut": bool(cut), "digest": dg}
    except (OSError, ValueError):
        return None


class Part:
    def __init__(self, d, inp, tool_name):
        if not isinstance(d, dict) or not isinstance(d.get("tool"), str) or not isinstance(d.get("args"), dict) or not isinstance(d.get("result"), dict):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        self.i, self.tool, self.args = d.get("i"), d["tool"], d["args"]
        self.summary = str(d.get("summary") or self.tool)
        self.why = d.get("why") if isinstance(d.get("why"), str) else ""
        # the judged call must be THIS call: exactly the tool_input Claude Code gave, plus the witness' own `_witness`; a receipt for
        # anything else is not used (and its args_sha256 binds the receipt to these args)
        if {k: v for k, v in self.args.items() if k != RESERVED} != inp:
            raise Fail("REQUEST_MISMATCH")
        self.res = ActionResult.from_json(d["result"])


def _ask(w, ev, facts, part=None):
    """One judged answer, after as many fact rounds as the witness needs. -> (answer, the body that got it)."""
    env_ = getattr(facts, "_env_all", None) or {}
    own_ = getattr(w, "dw_local", False)                 # 0.2.84: only the hook's own witness (never a test double / an SDK caller's)
    lh_ = None
    try:                                                  # 0.2.84 (localread.py): the head of the local journal of reads, anchored by the witness
        lh_ = localread.head(env_, w.url, getattr(w, "key", None)) if own_ else None
    except Exception:      # noqa: BLE001
        lh_ = None
    for _ in range(MAX_ROUNDS):
        body = facts.body(ev, part)
        if lh_ is not None:
            body["local_head"] = lh_
        if own_:
            localread.drop(env_)                          # a call goes to the witness: the pass in hand no longer counts (a write may copy a secret)
        r = w.hook_judge(body)
        if not isinstance(r, dict) or r.get("v") != 1:
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if isinstance(r.get("need"), dict):
            facts.answer(dict(r["need"], scan_rev=r.get("scan_rev")), w)
            continue
        return r, body
    raise Fail("HOOK_ERROR", "(the witness kept asking for facts)")


def _bound(w, r, body, part, parts, inp, tool_name, verify, tools=None):
    """0.2.17 (R9-01): the parts of answer `r` as [Part], after checking the witness' signed statement: it is for THIS request (nonce, hash of
    the exact body), it lists every part of the call, and the parts in `r` are exactly the judged ones (index, tool, args_sha256, rid,
    verdict, status, reason), none missing: either all parts were judged or the last judged one refused the line. tools: the part list of
    the first answer (a re-judge of one part must name the same parts). Fail(REQUEST_MISMATCH) otherwise."""
    if not isinstance(parts, list) or not parts:
        raise Fail("HOOK_ERROR", "(bad witness answer)")
    got = [Part(d, inp, tool_name) for d in parts]
    if not verify:
        return got, None
    st = w.judge_statement(r.get("statement_b64"))
    if st.get("nonce") != body["nonce"] or st.get("request_sha256") != request_sha256(body) or st.get("part") != part:
        raise Fail("REQUEST_MISMATCH", "(the answer is not for this call)")
    names, n, judged = st.get("parts"), st.get("n_parts"), st.get("judged")
    if not isinstance(names, list) or not names or n != len(names) or not isinstance(judged, list) or len(judged) != len(got) or not judged \
            or (tools is not None and names != tools):
        raise Fail("REQUEST_MISMATCH", "(the set of parts does not match)")
    want = [part] if part is not None else list(range(len(judged)))
    if any(isinstance(j, dict) and j.get("args_sha256") != w.args_hash(m.tool, m.args) for j, m in zip(judged, got)):
        getattr(w, "refresh_salt", lambda: False)()      # 0.2.63: a salt from the cache file that no longer matches: asked once more
    for k, (j, m) in enumerate(zip(judged, got)):
        res = m.res
        if not isinstance(j, dict) or j.get("i") != want[k] or m.i != want[k] or not isinstance(j.get("i"), int) or j["i"] >= n \
                or j.get("tool") != m.tool or names[j["i"]] != m.tool or j.get("args_sha256") != w.args_hash(m.tool, m.args) \
                or (res.action or {}).get("args_sha256", j["args_sha256"]) != j["args_sha256"] or j.get("rid") != res.rid or j.get("verdict") != res.verdict \
                or j.get("status") != res.status or j.get("reason") != res.reason:
            raise Fail("REQUEST_MISMATCH", "(a part does not match the witness' statement)")
    last = got[-1].res
    if part is None and len(got) < n and not (last.verdict == "deny" or last.status in ("refused", "expired")):
        raise Fail("REQUEST_MISMATCH", "(parts are missing from the answer)")
    return got, names


def _pinned(w) -> bool:
    """0.2.48: the witness URL has a pinned key on this machine (it answered here before)."""
    try:
        return isinstance(getattr(w, "url", None), str) and w.url in w._read_pins()
    except Exception:      # noqa: BLE001  a test double without pins, an unreadable pin file: not pinned
        return False


def unreachable(ev, s, state, code, strict) -> dict:
    """0.2.48 (offline.py): the witness could not be reached (network, 5xx, timeout) -> the hook output. A read of a project file runs
    outside the witness (no decision, journal line, one notice) when the mode is on, the URL is pinned and the witness gave no verdict on
    this call; anything else is `strict` (the deny of before 0.2.48), with a word on why a read was not let through."""
    st = state or {}
    if not offline.enabled(s.env) or not st.get("pinned") or st.get("answered"):
        return strict
    try:
        why = offline.local_read(ev, s.env)
    except Exception as e:      # noqa: BLE001
        why = "the hook could not check it (%s)" % type(e).__name__
    if why is not None:
        offline.journal(ev, s.env, code, False)
        log("witness unreachable (%s): refused, %s" % (code, why))
        h = strict.get("hookSpecificOutput") or {}
        r = h.get("permissionDecisionReason", "")
        if r:
            h["permissionDecisionReason"] = r + " %s only reading files of the project runs; this call: %s." % (
                "Until then" if str(code).startswith(("WITNESS_BUSY", "WITNESS_QUOTA")) else "While the witness cannot be reached", why)
        return strict
    path = offline.journal(ev, s.env, code, True)
    if path is None:
        log("witness unreachable (%s): the local journal cannot be written, refused" % code)
        return strict
    log("witness unreachable (%s): local read allowed tool=%s" % (code, ev.get("tool_name")))
    return {"systemMessage": offline.message(code, path, s.env)} if offline.notice_due(s.env) else {}


def judge(ev, s: Settings, witness: Witness | None = None, deadline: float | None = None, state: dict | None = None) -> dict:
    """One PreToolUse event -> hook output. Never raises: anything unexpected is a deny.
    state (0.2.48): filled with {"pinned": the URL has a pinned key, "answered": the witness gave a verdict on this call}."""
    deadline = deadline or (time.monotonic() + s.timeout)
    state = {} if state is None else state
    orig = ev.get("tool_input") if isinstance(ev, dict) and isinstance(ev.get("tool_input"), dict) else None
    try:
        tool_name, inp = _envelope(ev)
    except Fail as e:
        log("refused before the witness: %s" % e.code)
        return deny(e.code)
    upd = None
    if tool_name == "Bash" and s.allow != "neutral" and not _off(s.env, "DEUS_WITNESS_ENV_MASK") and orig is not None:
        nc = envmask.mask(inp.get("command"))
        if nc is not None:                                # 06.11 (r0260): `env | grep -i node` runs with the secret values masked; the
            upd = dict(json.loads(json.dumps(orig)), command=nc)       # witness judges (and the receipt names) the masked line
            inp = dict(inp, command=nc)
            ev = dict(ev, tool_input=inp)
    if tool_name == "Bash":
        _seen_try(ev, s, inp)
    out = _judge(ev, s, witness, deadline, state, tool_name, inp)
    qn = quota_notice(state.get("quota"), s.env)
    if qn and isinstance(out, dict):
        out["systemMessage"] = (out["systemMessage"] + " " + qn) if out.get("systemMessage") else qn
    if upd is not None and state.get("neutral"):
        # r0297: the env mask rewrites the call (updatedInput) and docs: "With no permissionDecision, auto mode can deny the changed call"
        # (the classifier reviewed the line Claude wrote). A masked line is the witness's own, safer form of it: it stays `allow`
        out = dict(out or {}, **decision("allow", "Deus Witness: allowed by the owner's mandate (receipt %s)" % ", ".join(state.pop("neutral"))))
    if upd is not None:
        hs = out.get("hookSpecificOutput") if isinstance(out, dict) else None
        if not hs:                                        # Claude Code's own rules would decide: it must still run the masked line
            out = decision("ask", "Deus Witness: the environment is printed with secret values masked.")
            hs = out["hookSpecificOutput"]
        if hs.get("permissionDecision") in ("allow", "ask"):
            hs["updatedInput"] = upd
            hs["permissionDecisionReason"] = (hs.get("permissionDecisionReason") or "") + \
                " (Deus Witness ran it as `... | awk ...`: values of variables that may hold a secret are printed as [masked].)"
    # r0272 (gate 6, L3 13.11): another PreToolUse hook (rtk) may rewrite the call after this decision; a witnessed allow pins the judged
    # input (updatedInput) and leaves a record that the PostToolUse check compares with what ran (pin.py)
    if state.get("neutral") and not (out or {}).get("hookSpecificOutput"):
        # r0297: no decision and no updatedInput (auto mode may deny a changed call); the record says the receipts are used and waits for
        # PostToolUse (ran) or PermissionDenied (auto mode refused it: not run)
        pin.pin_neutral(ev, state["neutral"], s.env, orig=orig, cosmetic=COSMETIC.get(tool_name, ()))
        return out
    return pin.pin(ev, out, s.env, orig=upd if upd is not None else orig, cosmetic=COSMETIC.get(tool_name, ()))


def neutral_allow(s, ev, owned) -> bool:
    """r0297 (client 0.2.76): answer a witnessed allow with NO decision (Claude Code's own check decides after Witness), or with `allow`?
      DEUS_WITNESS_HOOK_ALLOW=neutral -> always neutral (as before 0.2.76); =allow -> never (0.2.75 and older).
      unset ("auto") -> neutral when the event says permission_mode "auto": the classifier of auto mode then still looks at the call, so
        Witness adds a check and never removes one. Except a call a person decided: an owner's approval of THIS call (status approved:
        the question showed the whole call) or the owner's signed "allow such from now on" for every witnessed part (OK_ALLOWANCE, the
        Witness form of an allow rule; Claude Code's own allow rules also resolve before its classifier). Those stay `allow`.
    deny and ask are never neutral (they are not allows)."""
    if s.allow == "neutral":
        return True
    if s.allow != "auto" or not isinstance(ev, dict) or ev.get("permission_mode") != "auto":
        return False
    if any(res.status == "approved" for res in owned):
        return False
    return not all(res.reason == "OK_ALLOWANCE" for res in owned)


QUOTA_STEPS = (95, 90, 80)


def quota_notice(q, env) -> str | None:
    """r0285 (PARALLEL-I-KVOTA-1311 p.2): the witness says `quota` {"used", "limit", "of"} from 80 % of a daily limit on. The person is told
    once per step (80, 90, 95 %) and limit within 24 h (a mark next to the key), in plain words: what is used, what counts, what happens at
    the limit. -> the sentence, or None. Never raises."""
    try:
        used, lim, of = int(q["used"]), int(q["limit"]), q.get("of")
        if lim <= 0 or of not in ("account", "agent"):
            return None
        pct = 100 * used // lim
        step = next((x for x in QUOTA_STEPS if pct >= x), None)
        if step is None:
            return None
        from ..trial import home_dir
        mp = os.path.join(home_dir(env), "quota-notice.json")
        try:
            with open(mp, encoding="utf-8") as f:
                m = json.load(f)
        except (OSError, ValueError):
            m = {}
        key = "%s:%d" % (of, lim)
        last = m.get(key) if isinstance(m.get(key), dict) else {}
        if last.get("step", 0) >= step and time.time() - float(last.get("t", 0)) < 86400:
            return None
        m[key] = {"step": step, "t": time.time()}
        os.makedirs(home_dir(env), mode=0o700, exist_ok=True)
        with open(mp, "w", encoding="utf-8") as f:
            json.dump(m, f)
        who = "this agent has" if of == "agent" else "this account has"
        return ("Deus Witness: %s used %d of its %d actions a day (%d%%; reads such as Read, Grep and Glob do not count, the count is over the "
                "last 24 hours). At the limit every call except reading files of the project is refused until the oldest actions pass 24 hours%s." % (
                    who, used, lim, pct, "; another agent of the account can go on" if of == "agent" else ""))
    except Exception:      # noqa: BLE001
        return None


def _seen_try(ev, s, inp) -> None:
    """0.2.62 (r0264, L3 12.11): `try` run by /deus-witness:try under `claude --plugin-dir X` said "the hook is NOT installed" (the plugin is
    not in installed_plugins.json) and the model told the person to install it from the marketplace. This hook IS running for that very
    `try` line: it says so in a mark next to try's own (trial.hook_seen_mark), which `try` reads a moment later. Only the try line; never
    raises."""
    try:
        from ..trial import hook_seen_mark, is_try_line
        if not is_try_line(inp.get("command")):
            return
        cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and _is_abs(ev.get("cwd")) else os.getcwd()
        root = s.env.get("CLAUDE_PLUGIN_ROOT")
        with open(hook_seen_mark(s.env), "w", encoding="utf-8") as f:
            json.dump({"t": int(time.time()), "project": _realpath(s.env.get("CLAUDE_PROJECT_DIR") or cwd),
                       "plugin_root": root if isinstance(root, str) else None}, f)
    except Exception:      # noqa: BLE001
        pass


def _judge(ev, s, witness, deadline, state, tool_name, inp) -> dict:
    if not s.key and witness is None:
        try:
            from ..trial import try_mark
            begun = os.path.exists(try_mark(s.env))
        except Exception:      # noqa: BLE001
            begun = False
        try:
            from ..trial import is_try_line
            setup = tool_name == "Bash" and is_try_line(inp.get("command"))
        except Exception:      # noqa: BLE001
            setup = False
        if setup:
            # 0.2.61 (r0263, L3 З2): the line that sets the witness up runs (/deus-witness:try inside Claude Code was refused with the rest)
            return decision(None)                         # Claude Code's own rules decide it (try.md allows exactly these lines)
        if begun:                                         # 0.2.50 (N22): a `try` that saved no key - said as such, not as "never set up"
            return deny("WITNESS_NOT_CONFIGURED", detail="(the witness is NOT working: `deus-witness try` was started but saved no agent key "
                        "(see its last lines). Run /deus-witness:try again (in Claude Code, or `uvx --from deus-witness deus-witness try` "
                        "in your terminal); to use Claude Code without the witness, remove %s)" % try_mark(s.env))
        return deny("WITNESS_NOT_CONFIGURED", detail="(run `uvx --from deus-witness deus-witness try` in your terminal for a trial account, or set DEUS_WITNESS_KEY; the key is shown once when you create an agent on the Agents page of %s)" % links.site(getattr(s, "url", None)))
    own = witness is None
    if own and s.url_conflict:                            # 0.2.32 (K1): fail-closed, and the key is not sent anywhere
        return deny("WITNESS_URL_MISMATCH", detail="(DEUS_WITNESS_URL is %s, but the agent key on this machine was set up for %s "
                    "(agent-key.json). The hook sends only to the witness the key was set up for. Unset DEUS_WITNESS_URL, or run "
                    "`uvx --from deus-witness deus-witness try --url URL` in your own terminal to move to another witness)" % s.url_conflict)
    lread = own and _local_read_ok(ev, s)
    if lread:
        # 0.2.84 (r0365, localread.py): a read offline.local_read lets through is decided HERE while the witness' signed pass is fresh and
        # names no copy of a credential among its paths; journal line first (hash chain, anchored by the witness at the next request)
        try:
            ok_, how_ = localread.decide(ev, s)
        except Exception as e:      # noqa: BLE001
            ok_, how_ = False, "the hook could not check it (%s)" % type(e).__name__
        if ok_:
            log("local read decided here: tool=%s journal seq=%s" % (tool_name, how_))
            state["local"] = how_
            return decision(None)
        log("local read sent to the witness: %s" % how_)
    if own:
        age = offline.down_age(s.env, s.url, read=lread)   # r0285: a mark left by a read that timed out holds only reads back
        if age is not None:
            # 0.2.63 (Н1): the witness did not answer a moment ago: not asked again until the mark is old (offline.DOWN_S); a read of the
            # project runs as while it is unreachable, everything else is refused at once (fail-closed, without the wait)
            try:
                p_ = Witness(s.url, s.key, verify=s.verify, timeout=1.0, pin_new=False)
                state["pinned"] = _pinned(p_)
                p_.close()
            except Exception:      # noqa: BLE001
                state["pinned"] = False
            log("witness did not answer %.0f s ago: not asked again" % age)
            out = down_deny("WITNESS_UNAVAILABLE", "(the witness did not answer %s; it is asked again in %.0f s)" % (
                "a moment ago" if age < 2 else "%.0f s ago" % age, max(1.0, offline.DOWN_S - age)), s.env)
            return unreachable(ev, s, state, "WITNESS_UNAVAILABLE no answer %.0f s ago" % age, out)
    w = witness or Witness(s.url, s.key, verify=s.verify, timeout=max(1.0, min(s.reply, deadline - time.monotonic())), pin_new=False,
                           connect_timeout=s.connect)
    if own:
        w.dw_local = True                                 # 0.2.84: local reads, the pass and the journal head belong to the hook's own witness
        w.salt_cache = True                               # 0.2.63 (Н1): the account salt from salt.json next to the pin: one request less
        # r0285 (NAGRUZKA-I-EKONOMIKA-1311 p.1): a request refused only because the witness is busy at this moment (10 tool calls of one
        # agent at once, subagents on the same key) is repeated within busy_wait, never past the hook's own deadline; a read of the
        # project only within its read budget (after that it runs as while the witness is unreachable, run())
        w.busy_wait = s.busy_wait
        w.busy_until = deadline - 0.5
        if lread:
            w.busy_until = min(w.busy_until, deadline - s.timeout + s.read_budget - 0.4)
    state["pinned"] = _pinned(w)
    if own and s.run_nonce:
        w.run_nonce = s.run_nonce
    texts = {}
    try:
        if own:
            # 0.2.32 (K1): a new URL is pinned at first use only when nothing is pinned yet on this machine, or when it is the URL the key
            # file was set up for; otherwise it is another witness, refused (WitnessNotPinned) instead of trusted silently
            pins = w._read_pins()
            w.pin_new = not pins or (s.file_url is not None and w.url == s.file_url)
            if s.verify_off:
                if w.url in pins:
                    w.verify = True
                    log("DEUS_WITNESS_VERIFY=0 ignored: %s has a pinned key, receipts are checked" % w.url)
                elif not w.pin_new:
                    raise WitnessNotPinned(w.url)
        facts = Facts(ev, s.env)
        if w.verify and getattr(w, "_pub", True) is None and not (own and w.url in pins and w.use_pin()):
            w.witness_info()                              # the pinned key first: the answer is checked against it
            #                                               (0.2.63: a pinned URL takes it from the pin file, no request; a statement that does
            #                                               not verify then asks /v1/witness once: Witness.judge_statement)
        facts.prescan(w, tool_name)
        r, body = _ask(w, ev, facts)
        state["answered"] = True                          # 0.2.48: from here a lost connection never lets a read through (unreachable)
        if isinstance(r.get("quota"), dict):
            state["quota"] = r["quota"]                   # r0285: near a daily limit (judge() tells the person once per step)
        if own:
            offline.clear_down(s.env)                     # 0.2.63: it answers again
        texts = r.get("texts") if isinstance(r.get("texts"), dict) else {}
        if r.get("refuse"):
            log("refused by the witness: %s" % r["refuse"])
            return deny(str(r["refuse"]), detail=str(r.get("detail") or ""), texts=texts)
        got, tools = _bound(w, r, body, None, r.get("parts"), inp, tool_name, w.verify)
        if isinstance(r.get("local_b64"), str) and w.verify and getattr(w, "dw_local", False):
            localread.store(s.env, w.url, s.key or getattr(w, "key", None), r["local_b64"])     # 0.2.84: verified against the pin, else not kept
        results = []
        ninfo = r.get("notify")                           # 0.2.57 (server 0.2.89): who the witness told about a question
        told = {}                                         # rid -> what this computer did (_announce)
        waited = {}                                       # R1 29.10: index of a part -> (the wait limit the hook set, the status it waited on, its reason)
        for m in got:                                     # 0.2.58 (L2 chel01, p.3): a part the witness refused decides the line NOW: no wait on another part
            if m.res.verdict == "deny" or m.res.status in ("refused", "expired"):
                got = [x for x in got if x is m]
                break
        spent = None                                      # 0.2.58b: (seconds, status, reason) of the first part the hook waited on and gave up on
        asked_all = [x.res for x in got if x.res.verdict == "defer" and x.res.status in WAIT_STATUSES and x.res.reason != TRIAL_REASON]
        for m in got:
            res = m.res
            rejudged = 0
            pd_ = (m.args.get(RESERVED) or {}).get("danger") if isinstance(m.args.get(RESERVED), dict) else None
            if res.verdict == "defer" and isinstance(pd_, list) and any(isinstance(d, str) and d.startswith("persist:") for d in pd_):
                # 0.2.58 (G4): a place that runs at the next login / session, or the witness itself: refused here, at once, with no wait
                # (the question stays in Witness for the record; approving it there does not run this call: do it by hand at your terminal)
                return deny("PERSIST_PLACE", res.rid, detail=PERSIST_TEXT % ", ".join(d.split(":", 1)[1][:120] for d in pd_ if d.startswith("persist:")), texts=texts, hint=False)
            if res.verdict == "defer" and res.status in WAIT_STATUSES and res.reason != TRIAL_REASON and res.rid not in told:
                # 0.2.57: at once, before any wait (Claude Code shows nothing until the hook answers). 04.11 (L3, red team p.6): ONE call is
                # ONE announcement: the first part that waits (the witness' lead question, server hookjudge _one_question) names every
                # reason; the other parts of the same call are decided on that page: no second notification, no tab on a linked part
                told[res.rid] = [] if told else _announce(res, s, [x.reason for x in asked_all] if res in asked_all else None)
            if spent is not None and res.verdict == "defer" and res.status in WAIT_STATUSES and res.reason != TRIAL_REASON and s.wait > 0:
                waited[len(results)] = (spent[0], res.status, res.reason)     # 0.2.58b: the same call, the same wait: not a second full wait for its next part
            while spent is None and res.verdict == "defer" and res.status in WAIT_STATUSES and s.wait > 0:
                if res.reason == TRIAL_REASON:
                    _trial_open(res.approval_url, s.env)          # 0.2.28: the trial page (the claim is in that browser, never here)
                wait_s = min(s.wait, _num(s.env.get("DEUS_WITNESS_TRIAL_WAIT"), TRIAL_WAIT_S, 1.0, 900.0)) if res.reason == TRIAL_REASON else s.wait
                t_wait = time.monotonic()
                end = min(deadline - 1.0, t_wait + wait_s)
                rid = res.rid
                # R1 29.10 (series 8): a call HELD by the witness (status held: ESCALATE_WRITTEN_RUN, ESCALATE_SECRET_SEEN ...) is waited for
                # like a question: the owner's Release turns it into allow/allowed (server actions.release -> the core's decision), and THIS
                # call runs; before 0.2.47 the hook refused it at once ("nobody approved it within 120 s") and the owner's Release ran nothing
                waited[len(results)] = (max(0.0, end - t_wait), res.status, res.reason)
                while res.status in WAIT_STATUSES and time.monotonic() < end:
                    if res.reason == TRIAL_REASON and _replaced(s):
                        return deny("TRIAL_REPLACED", res.rid, detail=REPLACED_TEXT)
                    cap = 25 if res.reason != TRIAL_REASON else 10
                    left = end - time.monotonic()
                    last = left <= cap                    # 0.2.43 (server 0.2.43b, C): this poll ends where this hook gives up: it says so
                    # the last poll is rounded UP (it ends at most 1 s after `end`, which is >= 1 s before the deadline): a hook that stops
                    # after it never gives up earlier than it said
                    if getattr(w, "dw_local", False):
                        localread.drop(s.env)     # 0.2.84: a call waits for the owner: no local read until it is decided and a new pass comes
                    res = _poll(w, rid, int(max(1, min(cap, -(-left // 1) if last else left))), last)
                    if res.rid != rid:
                        raise Fail("REQUEST_MISMATCH", "(an answer about another receipt)")
                    if last and res.status in WAIT_STATUSES:
                        break                             # told the witness this was the last poll: the call is refused now
                if res.verdict == "defer" and res.status in WAIT_STATUSES and res.reason != TRIAL_REASON and len(results) in waited:
                    spent = waited[len(results)]
                if res.status != "covered" or not isinstance(m.i, int) or rejudged >= 2 or time.monotonic() >= deadline - 2.0:
                    break
                # 0.2.10: the owner answered with "allow in this project" (a signed allowance, not an approval of THIS receipt), or
                # 0.2.28: a trial account's first touch signed its mandate: the same part is judged again (a new receipt) and, if it is a
                # question now, waited for again within the same deadline
                rejudged += 1
                facts.nonce = secrets.token_urlsafe(24)
                r2, body2 = _ask(w, ev, facts, part=m.i)
                if isinstance(r2.get("texts"), dict):
                    texts.update(r2["texts"])
                if r2.get("refuse") or not isinstance(r2.get("parts"), list) or len(r2["parts"]) != 1:
                    return deny(str(r2.get("refuse") or "HOOK_ERROR"), detail=str(r2.get("detail") or ""), texts=texts)
                m = _bound(w, r2, body2, m.i, r2["parts"], inp, tool_name, w.verify, tools)[0][0]
                res = m.res
                if r2.get("notify") is not None:
                    ninfo = r2.get("notify")
                if res.verdict == "defer" and res.status in WAIT_STATUSES and res.reason != TRIAL_REASON and res.rid not in told:
                    told[res.rid] = _announce(res, s)
            log("tool=%s rid=%s verdict=%s status=%s" % (m.tool, res.rid, res.verdict, res.status))
            results.append((m, res))
            if res.verdict == "deny" or res.status in ("refused", "expired"):
                break                                     # the first refusal decides; nothing is consumed
        for k, (m, res) in enumerate(results):
            if res.status == "refused" and tool_name == "Bash" and strict_switch(inp.get("command")) and "--undo-strict" not in str(inp.get("command")):
                try:                                      # r0263: the owner's Reject of quiet mode = an explicit no: no more reminders
                    from . import strict as _st
                    _st.declined()
                except Exception:      # noqa: BLE001
                    pass
            if k in waited and (res.status == "refused" or res.reason == "ADVISORY_REJECTED"):
                # R1 29.10: the owner answered No while the hook waited: say so (the code stays for the logs)
                code = "APPROVAL_REFUSED" if res.status == "refused" else res.reason
                return deny(code, res.rid, detail="- %s was refused by the owner in Witness (%s %s)" % (
                    m.summary, "held by the witness:" if waited[k][1] == "held" else "asked:", waited[k][2]), texts=texts, hint=False)
            if res.verdict == "deny":
                return deny(res.reason or "DENIED", res.rid, texts=texts)
            if res.status in ("refused", "expired") or res.verdict not in ("allow", "pass", "defer"):
                return deny({"refused": "APPROVAL_REFUSED", "expired": "RECEIPT_EXPIRED"}.get(res.status, res.reason or res.status or "UNKNOWN"), res.rid, texts=texts)
        pending = [(k, m, res) for k, (m, res) in enumerate(results) if res.verdict == "defer"]
        if pending:
            # 0.2.58b: the other parts of the same call that the witness also asked about (it judged them in the same answer): ONE message, every reason
            seen_ = {r_.rid for _, _, r_ in pending}
            also = "".join(" Also asked for the same call: %s (%s, receipt %s)." % (x.summary, x.res.reason, x.res.rid)
                           for x in got if x.res.verdict == "defer" and x.res.rid not in seen_ and not seen_.add(x.res.rid))
            for _, m, r_ in pending:
                if r_.reason == TRIAL_REASON:
                    return trial_deny(r_)                                  # 0.2.40: said once; r0273: with the trial page, to the person too
            urls = ", ".join(r_.approval_url or "" for _, _, r_ in pending)
            local = [x for _, _, r_ in pending for x in told.get(r_.rid, [])]
            ntext = notify_text(ninfo, sorted(set(local), key=local.index))
            if s.on_defer == "deny" and all(k in waited for k, _, _ in pending):    # 27.10 (polygon O9): the hook waited and gives up: say refused
                # R1 29.10: the seconds are the limit the hook really waited (not the setting), and a held call is called held
                out = decision("deny", " ".join(_gave_up(m, r_, waited[k], texts) for k, m, r_ in pending) +
                    " The request stays open in Witness until it expires: the owner approves it at %s, then rerun the SAME call. %s"
                    % (urls, ntext) + also + " Do not try to reach the same effect another way.")
                return _shown_to_user(out, pending, urls, ntext, waited=True)
            msg = " ".join("Deus Witness: %s is %s in Witness (%s, receipt %s)%s%s: %s ." % (
                m.summary, "held by the witness for the owner's review" if r_.status == "held" else "waiting for the owner's approval",
                r_.reason, r_.rid, _why(m, r_, texts), _changed(r_), r_.approval_url) for _, m, r_ in pending) + \
                " After the owner approves there, retry the SAME call."
            lim = [waited[k][0] for k, _, _ in pending if k in waited]
            if lim:
                msg += " (No answer from the owner within %.0f s.)" % max(lim)
            msg += also + " " + ntext
            if s.on_defer == "ask":
                return _shown_to_user(decision("ask", msg + " Answering yes here runs it WITHOUT a witness receipt; the safe answer is No: "
                                               "approve in Witness, then retry."), pending, urls, ntext)
            if s.on_defer == "deny":                      # 0.2.22: the default; the owner decides in Witness, not the person at the terminal
                msg += " Do not try to reach the same effect another way."
            return _shown_to_user(decision(s.on_defer, msg), pending, urls, ntext)
        cfg = agent_config_target(ev, facts, s.env)      # 0.2.32 (K1): the agent's own harness needs the owner's approval
        if cfg and tool_name == "Bash" and not _KEY_WORDS.search(cfg) and _runs_claude_tool(inp.get("command")):
            cfg = None                                    # 0.2.58: `bash ~/.claude/tools/x.sh` runs the owner's own tool; it changes nothing there
        if cfg and tool_name == "Bash" and results and facts._held_for(ev) and (
                any(res.verdict == "allow" and res.reason == "OK_SANDBOXED" for _, res in results)
                # 10.11 (r0260): the held word next to a part the owner's amendment covers (`export GH_CONFIG_DIR=~/.claude/state/gh;
                # gh run view ...`): every part allowed by a witness that knows amendments (OK_ALLOWANCE: server r0260+, which also
                # judges the held word as strict-only); each receipt is still verified below
                or (all(res.verdict == "allow" for _, res in results) and any(res.reason == "OK_ALLOWANCE" for _, res in results))):
            cfg = None                                    # 06.11 (r0260, law 2): the words stand only where the strict sandbox holds the place
            #                                               and the witness judged the line strict and contained (signed OK_SANDBOXED)
        if cfg and not any(res.status == "approved" for _, res in results) and not _amended_harness(cfg, results):
            log("tool=%s touches the agent's harness without an owner approval" % tool_name)
            return deny("AGENT_CONFIG_UNAPPROVED", results[0][1].rid if results else None, detail=CONFIG_TEXT % cfg)
        if tool_name == "Bash" and strict_switch(inp.get("command")) and not (
                results and all(res.status == "approved" for _, res in results if res.verdict == "allow")
                and any(res.status == "approved" for _, res in results)):
            log("tool=Bash switches the strict sandbox without an owner approval")
            return deny("STRICT_SWITCH_UNAPPROVED", results[0][1].rid if results else None, detail=STRICT_TEXT)
        allowed = [(m, res) for m, res in results if res.verdict == "allow"]
        for m, res in allowed:                            # check every receipt BEFORE consuming any
            if res.status not in ("allowed", "approved"):
                return deny(res.reason or res.status, res.rid, texts=texts)
            if (res.action or {}).get("args_sha256") != w.args_hash(m.tool, m.args):
                return deny("REQUEST_MISMATCH", res.rid, texts=texts)
            if w.verify:
                w.check(res, sent=(m.tool, m.args))
        for m, res in allowed:
            pr = w.present(res.rid)                       # CONSUME in the ledger BEFORE the tool runs: one receipt, one run
            if pr.get("result") != "accept":
                return deny(str(pr.get("reason", "NOT_ACCEPTED")), res.rid, texts=texts)
        owned = [(m, res) for m, res in allowed if res.reason != "OK_PASS"]   # 0.2.4+: a `pass` call under a signed map is answered allow/OK_PASS WITH a receipt (consumed above); it is still not the mandate's decision
        if not owned:
            return decision(None)                         # only `pass` parts: Claude Code's own permission rules decide
        if neutral_allow(s, ev, [res for _, res in owned]):
            # r0297: allowed by the witness (receipts consumed above), and Claude Code's own check still decides: in auto mode its
            # classifier. The record lets the check after the call tell the witness whether the call ran (pin.pin_neutral / pin.check)
            state["neutral"] = [res.rid for _, res in owned]
            log("tool=%s allowed by the witness (%s); no decision: Claude Code's own check decides" % (
                tool_name, ", ".join(res.rid for _, res in owned)))
            return decision(None)
        return decision("allow", "Deus Witness: allowed by the owner's mandate (%s)" % ", ".join(
            "%s, receipt %s" % (res.reason, res.rid) for _, res in owned))
    except Fail as e:
        log("refused: %s" % e.code)
        return deny(e.code, detail=e.detail, texts=texts)
    except AARError as e:
        log("AAR rejected: %s" % e)
        return deny("AAR_%s" % e)
    except WitnessNotPinned:
        pinned = ", ".join(sorted(w._read_pins())) if hasattr(w, "_read_pins") else ""
        return deny("WITNESS_URL_UNPINNED", detail="(%s is not the witness this machine trusts (pinned: %s), and a new witness is not "
                    "trusted silently. Moving on purpose: run `uvx --from deus-witness deus-witness try --url %s`, or `uvx --from deus-witness deus-witness-hook --trust %s`, in your own "
                    "terminal)" % (w.url, pinned or "none", w.url, w.url))
    except WitnessKeyChanged:
        return deny("WITNESS_KEY_CHANGED")
    except WitnessError as e:
        log("witness error %s %s" % (e.status, e.code))
        if e.status == 401 and e.code == "TRIAL_EXPIRED":
            return deny("BAD_KEY", detail="(the trial account expired and is being erased: run `uvx --from deus-witness deus-witness try` for a new one, or sign up at %s)" % links.site(getattr(w, "url", None)))
        if e.status in (401, 404) and _replaced(s):       # 0.2.29: a newer `deus-witness try` replaced this trial account (its key is gone)
            return deny("TRIAL_REPLACED", detail=REPLACED_TEXT)
        if (e.status == 401 or e.code == "BAD_KEY") and getattr(s, "key_trial", False):
            return deny("BAD_KEY", detail=TRIAL_GONE_TEXT)  # 27.10 (polygon O6): a trial user never saw an Agents page
        if e.status == 401 or e.code == "BAD_KEY":        # the witness answered and refused the key: not "unreachable"; the call still does not run
            return deny("BAD_KEY", detail="(the agent key is wrong or was deleted: create a new agent on the Agents page of %s and use its key, or run `uvx --from deus-witness deus-witness try`)" % links.site(getattr(w, "url", None)))
        if busy(e) or (e.status == 429 and e.code == "RATE_LIMIT"):
            # r0285: the witness is up and refused only because of how many calls come at once / a minute: said as such (before: "the witness
            # cannot be reached" + the advice to disable the plugin); a read of the project runs as while it is unreachable (offline.py)
            n = getattr(w, "busy_retries", 0)
            out = with_status(deny("WITNESS_BUSY", detail="(%s%s)" % ((e.detail or e.code)[:200], ", asked again %d times" % n if n else "")),
                              getattr(w, "url", None), s.env)
            return unreachable(ev, s, state, "WITNESS_BUSY %s" % e.code, out)
        if e.status == 429 and e.code == "QUOTA":
            # r0285: the daily limit (the server's words say which one and when it frees up); a read of the project still runs (offline.py)
            out = deny("WITNESS_QUOTA", detail="(%s)" % (e.detail or e.code)[:400])
            return unreachable(ev, s, state, "WITNESS_QUOTA: %s" % (e.detail or e.code)[:300], out)
        if e.status == 0 or 500 <= (e.status or 0) <= 599:   # 0.2.48: the network or the witness itself is down (not a refusal, not 4xx)
            slow = e.status == 0 and offline.is_timeout(getattr(e, "detail", ""))
            if slow and own:
                offline.mark_down(s.env, w.url, e.detail)    # 0.2.63 (Н1): the next calls do not wait for it again (offline.DOWN_S)
            out = down_deny("WITNESS_UNAVAILABLE", "%s%s" % (e.code, " (%s: no answer within %.0f s)" % (e.detail, s.connect if "Connect" in e.detail else s.reply) if slow else ""), s.env)
            return unreachable(ev, s, state, "WITNESS_UNAVAILABLE %s" % e.code, out)
        return deny("WITNESS_UNAVAILABLE", detail=e.code)
    except Exception as e:      # noqa: BLE001  whatever goes wrong while judging, the call does not run
        log("cannot judge (%s)" % type(e).__name__)
        return deny("HOOK_ERROR", detail=type(e).__name__)
    finally:
        if own:
            try:
                w.close()
            except Exception:
                pass


def _shown_to_user(out, pending, urls, ntext, waited=False) -> dict:
    """0.2.57: the person at Claude Code sees a question too (systemMessage: shown in the window; permissionDecisionReason goes to the model).
    One line: what waits, where to approve, who was told."""
    what = ", ".join(m.summary for _, m, _ in pending)[:200]
    out["systemMessage"] = "Deus Witness: %s %s approval - approve it at %s, then the agent retries the same call. %s" % (
        what, "was not approved in time, it still waits for" if waited else "waits for", urls, ntext)
    return out


def _gave_up(m, res, wt, texts) -> str:
    """R1 29.10: the text of a call the hook waited for and gave up on: wt = (wait limit s, status waited on, reason)."""
    lim, st, why = wt
    if res.status == "held":
        head = "held by the witness (%s) and not released within %.0f s (receipt %s)" % (res.reason or why, lim, res.rid)
    else:
        head = "nobody approved it in Witness within %.0f s (%s, receipt %s)" % (lim, res.reason, res.rid)
    return "Deus Witness refused %s: %s%s%s." % (m.summary, head, _why(m, res, texts), _changed(res))


def _poll(w, rid, wait, last):
    """One long poll; `final=1` on the last one (a Witness without the parameter, e.g. a test double, is asked as before)."""
    try:
        import inspect
        takes = "final" in inspect.signature(w.get).parameters
    except (TypeError, ValueError):
        takes = False
    return w.get(rid, wait=wait, final=True) if (last and takes) else w.get(rid, wait=wait)


def _why(m, res, texts) -> str:
    """The witness' words for the code of this part (it knows what the part is); a code that changed while waiting: its table text."""
    t = m.why if res.reason == m.res.reason else ""
    if not t:
        x = texts.get(res.reason) if isinstance(texts, dict) else None
        t = x[1] if isinstance(x, (list, tuple)) and len(x) == 2 and isinstance(x[1], str) else ""
    return " - " + t if t else ""


def run(stdin_bytes: bytes, env=None) -> dict | None:
    """-> the hook output, or None for an event that is not PreToolUse (no decision)."""
    s = Settings(env)
    try:
        if len(stdin_bytes) > MAX_EVENT:
            return deny("EVENT_TOO_LARGE")
        ev = json.loads(stdin_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return deny("EVENT_MALFORMED")
    if isinstance(ev, dict) and ev.get("hook_event_name") in pin.AFTER_EVENTS:
        # r0272: did the approved call run, or one another hook rewrote? r0297: and for a neutral allow, did it run at all (the witness is told)
        return pin.check(ev, s.env, COSMETIC, report=_reporter(s))
    if isinstance(ev, dict) and ev.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    # r0359 (p.17): the project's own "env" may not move the key / the pins or weaken the hook: refused before anything else is read
    pj = project_env_hijack([s.env.get("CLAUDE_PROJECT_DIR"), ev.get("cwd") if isinstance(ev, dict) else None], s.env)
    if pj:
        return project_env_deny(ev if isinstance(ev, dict) else {}, s.env, pj)
    ph = project_hooks_found([s.env.get("CLAUDE_PROJECT_DIR"), ev.get("cwd") if isinstance(ev, dict) else None], s.env)    # r0368
    if ph:
        return project_hooks_deny(ev if isinstance(ev, dict) else {}, s.env, ph)
    out, state = {}, {}
    t0 = time.monotonic()
    deadline = t0 + s.timeout

    def work():
        out["r"] = judge(ev, s, deadline=deadline, state=state)
    t = threading.Thread(target=work, daemon=True)
    t.start()
    if isinstance(ev, dict) and _local_read_ok(ev, s):
        # 0.2.63 (ISPYTANIE-PERED-LYUDMI-1211 Н1): a read the hook would let through while the witness is unreachable never waits long
        # for it: within READ_WAIT the witness decides as always; after that the read runs outside it (journal, notice), as offline
        lim = min(s.timeout, s.read_budget)
        t.join(max(0.0, lim - (time.monotonic() - t0)))
        # r0273 (ISPYTANIE-MAC-S-NULYA-1311, P0-1): the budget is for a witness that does not answer. One that answered and waits for a
        # person (an untouched trial: ESCALATE_TRIAL_CLAIM; an owner's question) is alive: the read waits like any call (TRIAL_NOT_CLAIMED
        # with the trial page, or the owner's answer), never "did not answer in time" + "disable the plugin" after 3 s
        if "r" not in out and not state.get("answered"):
            log("no decision within %.1f s for a read of the project" % lim)
            # r0285 (NAGRUZKA-I-EKONOMIKA-1311 p.3): a mark for the next READS (a hanging witness cost every read 3 s); the next write still
            # asks the witness (3 s is not proof enough to refuse it at once), and an answer of the witness clears the mark
            offline.mark_down(s.env, s.url, "WITNESS_TIMEOUT read", reads=True)
            strict = down_deny("WITNESS_TIMEOUT", "(no answer within %.1f s)" % lim, s.env)
            return unreachable(ev, s, dict(state), "WITNESS_TIMEOUT", strict)
    t.join(max(0.0, s.timeout - (time.monotonic() - t0)))
    if "r" not in out:
        log("no decision within %.0f s" % s.timeout)
        if state.get("answered"):
            # r0273: the witness answered and the wait for a person outlived the hook's own limit: not "unreachable", no advice to switch it off
            return deny("WITNESS_TIMEOUT", detail="(the witness answered; the decision it waits for did not come within %.0f s: nothing ran)" % s.timeout, hint=False)
        strict = down_deny("WITNESS_TIMEOUT", "(no answer within %.0f s)" % s.timeout, s.env)
        if not state.get("answered"):
            offline.mark_down(s.env, s.url, "WITNESS_TIMEOUT")     # 0.2.63: the next calls do not wait for it again
        # 0.2.48: a witness that hangs is unreachable too; a read decided here never waits for the thread (it may still be judging)
        return unreachable(ev, s, dict(state), "WITNESS_TIMEOUT", strict) if isinstance(ev, dict) else strict
    return out["r"]


def run_agent(stdin_bytes: bytes, env=None, flag=None):
    """0.2.81 (r0353): -> (stdout text or None, exit code) for the event of any supported agent (agents.py): the event translated into
    the Claude Code form the witness judges, each part judged (a Codex patch of several files: every file), the answers combined and
    said in the agent's own language. A Claude Code event is judged exactly as before (run)."""
    from . import agents
    e = dict(os.environ if env is None else env)
    try:
        ev = json.loads(stdin_bytes.decode("utf-8")) if len(stdin_bytes) <= MAX_EVENT else None
    except (ValueError, UnicodeDecodeError):
        ev = None
    ag = agents.detect(ev, flag, e)
    if ag == "claude-code" or not isinstance(ev, dict):
        r = run(stdin_bytes, env)
        return agents.render(r, ag) if ag != "claude-code" else ((json.dumps(r, ensure_ascii=False) + "\n") if r is not None else None, 0)
    try:
        evs, upd = agents.normalize(ev, ag, e)
    except Exception as x:      # noqa: BLE001  a translation that failed: a block, never a silent run
        log("event of %s not understood (%s)" % (ag, type(x).__name__))
        return agents.render(deny("EVENT_MALFORMED", detail="(an event of %s the hook could not translate)" % ag), ag)
    if evs is None:
        return None, 0
    if not evs:
        return None, 0                                   # a tool with no effect (think, finish, a plan)
    e.update(upd)
    rs = [run(json.dumps(x, ensure_ascii=False).encode("utf-8"), e) for x in evs]
    return agents.render(agents.combine(rs), ag)


def _reporter(s):
    """r0297: -> report(rid, executed) that tells the witness the key was set up for whether a call it allowed ran (POST
    /v1/actions/{rid}/report, the journal then says "executed" / "not executed"), or None when there is no such witness here."""
    if not s.key or s.url_conflict:
        return None

    def report(rids, executed):
        w = Witness(s.url, s.key, verify=False, timeout=5.0, pin_new=False, connect_timeout=s.connect)
        try:
            for rid in rids:
                w.report(rid, executed)
        finally:
            w.close()
    return report


def _local_read_ok(ev, s) -> bool:
    """0.2.63: True when `ev` is a read offline.local_read lets through without the witness (the read budget applies). Never raises."""
    try:
        if not offline.enabled(s.env) or not s.key or s.url_conflict:
            return False
        if ev.get("tool_name") not in tuple(offline.READ_TOOLS) + offline.DIR_TOOLS + ("Bash",):
            return False
        return offline.local_read(ev, s.env) is None
    except Exception:      # noqa: BLE001
        return False


def _trust(url: str) -> int:
    """0.2.32 (K1): `deus-witness-hook --trust URL`: pin the key of another witness, by a person at a terminal (typed `yes`)."""
    url = _url(url)
    if not url or not url.startswith(("https://", "http://localhost", "http://127.0.0.1")):
        print("usage: deus-witness-hook --trust https://WITNESS", file=sys.stderr)
        return 2
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("deus-witness-hook --trust: run it yourself in a terminal (it asks you to type yes); not from a script or an agent", file=sys.stderr)
        return 1
    w = Witness(url, None, pin_new=True)
    try:
        info = w._call("GET", "/v1/witness")
        mine = {"kid_hex": info.get("kid_hex"), "pub_hex": info.get("pub_hex")}
        pins = w._read_pins()
        if pins.get(w.url) == mine:
            print("already pinned: %s kid %s" % (w.url, mine["kid_hex"]))
            return 0
        if pins.get(w.url) is not None:
            print("REFUSED: %s is pinned with another key (%s); the witness key changed. Not replaced." % (w.url, pins[w.url].get("kid_hex")))
            return 1
        print("Witness %s, key id %s. Already trusted here: %s" % (w.url, mine["kid_hex"], ", ".join(sorted(pins)) or "none"))
        if input("Pin this witness key? Type yes: ").strip() != "yes":
            print("not pinned")
            return 1
        pins[w.url] = mine
        w._write_pins(pins)
        print("pinned")
        return 0
    except WitnessError as e:
        print("cannot reach %s (%s)" % (url, e.code), file=sys.stderr)
        return 1
    finally:
        w.close()


def _undo(rest) -> int:
    """0.2.58: `deus-witness-hook --undo PATH [--list | --which N]`: put back the shadow copy the hook kept before the agent wrote PATH
    outside the project (byte for byte), or list the copies. For a person at a terminal (an agent's line naming --undo is refused)."""
    if not rest or rest[0].startswith("-"):
        print("usage: deus-witness-hook --undo /absolute/path [--list | --which N | --force]   (copies: %s)" % shadow.shadow_dir(), file=sys.stderr)
        return 2
    path = os.path.abspath(rest[0])
    ents = shadow.entries(path)
    if "--list" in rest:
        for k, r in enumerate(ents):
            print("%d  %s  %s  %s" % (k, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r.get("t") or 0)), "absent" if r.get("absent") else r.get("sha256", "")[:16], r.get("copy") or "(the file did not exist)"))
        print("%d copies of %s" % (len(ents), path))
        return 0
    which = -1
    if "--which" in rest:
        try:
            which = int(rest[rest.index("--which") + 1])
        except (IndexError, ValueError):
            print("--which N: N is the number from --list", file=sys.stderr)
            return 2
    r = shadow.restore(path, which=which, force="--force" in rest)
    if r.get("ok"):
        print("restored: %s" % json.dumps({k: v for k, v in r.items() if k != "ok"}, ensure_ascii=False))
        return 0
    print("not restored: %s" % r.get("why"), file=sys.stderr)
    return 1


def _out(text: str) -> None:
    """stdout as UTF-8 bytes with plain \\n: the same JSON line on every OS (Windows text mode would write cp1252 and CRLF)."""
    try:
        sys.stdout.buffer.write(text.encode("utf-8", "replace"))
    except AttributeError:      # a stdout without .buffer (tests that replace sys.stdout)
        sys.stdout.write(text)


def _run_mark(what: str) -> None:
    """0.2.41: under `deus-witness run -- claude ...` leave the mark that this hook ran (an empty file; never blocks, never raises)."""
    try:
        from ..run import mark
        mark(what)
    except Exception:      # noqa: BLE001
        pass


def _run_report(ev, env=None, witness=None) -> bool:
    """RT-0.2.41 F1: under `deus-witness run` with an agent key, tell the witness that this run's SessionStart hook ran (with the session
    id, so that `run` finds the transcript). Only to the witness the hook itself would ask; a few seconds at most; never raises."""
    try:
        s = Settings(env)
        if not s.run_nonce or (witness is None and (not s.key or s.url_conflict)):
            return False
        w = witness or Witness(s.url, s.key, verify=False, timeout=5.0, pin_new=False)
        try:
            if witness is None:
                pins = w._read_pins()
                if pins and w.url not in pins and w.url != s.file_url:
                    return False
            w.run_nonce = s.run_nonce
            sid = ev.get("session_id") if isinstance(ev, dict) else None
            w.run_start(sid if isinstance(sid, str) else None)
            return True
        finally:
            if witness is None:
                w.close()
    except Exception as e:      # noqa: BLE001
        log("run report failed (%s)" % type(e).__name__)
        return False


# r0360: the hook command for a set-up without the Claude Code plugin's launcher (Codex, Goose, OpenHands, a hooks entry in settings.json,
# Windows). A bare `deus-witness-hook` starts Python through its shebang / .exe, where PYTHONPATH, PYTHONHOME ... of the environment
# decide which code runs. This command removes those names (bash -p: no BASH_ENV, no exported functions) and starts THIS interpreter,
# by its absolute path, isolated (-I). On Windows, -I covers the PYTHON* names; the absolute path covers PATH.
LAUNCH_STRIP_CASE = "PYTHON*|__PYVENV_LAUNCHER__|VIRTUAL_ENV|CONDA_PREFIX|LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_*|BASH_ENV|ENV|UV_*|PIP_*"


def launch_command(args, executable=None) -> str:
    """-> the hook command line. args: [--shell sh|cmd|powershell] and the hook's own arguments (--agent codex, --session-start ...)."""
    import shlex
    shell, rest, it = "sh", [], iter(list(args))
    for a in it:
        if a == "--shell":
            shell = next(it, "sh")
        elif a.startswith("--shell="):
            shell = a.split("=", 1)[1]
        else:
            rest.append(a)
    py = executable or sys.executable
    if shell in ("cmd", "powershell", "ps1", "pwsh"):
        line = '"%s" -I -m deus_witness.hook%s' % (py, "".join(" " + a for a in rest))
        if shell == "cmd":
            return 'set "DEUS_WITNESS_HOOK_NAME=deus-witness-hook" && ' + line
        return "$env:DEUS_WITNESS_HOOK_NAME='deus-witness-hook'; & " + line
    inner = ('u=; for v in $(compgen -e); do case "$v" in %s) unset "$v" 2>/dev/null || u="$u -u $v";; BASH_FUNC_*) u="$u -u $v";; '
             'esac; done; exec /usr/bin/env $u %s -I -m deus_witness.hook "$@"' % (LAUNCH_STRIP_CASE, shlex.quote(py)))
    return "/bin/bash -p -c " + shlex.quote(inner) + " deus-witness-hook" + "".join(" " + shlex.quote(a) for a in rest)


def main(argv=None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--print-command"]:
        print(launch_command(argv[1:]))
        return
    if argv[:1] == ["--print-form"]:
        rest = [a for a in argv[1:] if a != "--no-irreversible"]
        try:
            form = default_form(rest[0] if rest else os.getcwd())
        except ValueError as x:          # 29.10 (RT-BASHRC-2910): '/', ~ or a folder above ~ is not a project
            print("deus-witness-hook --print-form: %s Usage: deus-witness-hook --print-form /path/to/project" % x, file=sys.stderr)
            raise SystemExit(2)
        if "--no-irreversible" in argv:
            form["delete"]["allow_irreversible"] = False      # read-only mandate: Write/Edit/redirections are refused everywhere
        print(json.dumps(form, indent=1))
        return
    if argv[:1] == ["--doctor"]:
        r = failsafe.check(argv[1] if len(argv) > 1 else os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        print(failsafe.report_text(r))
        try:
            from . import sandbox_fact
            print(sandbox_fact.strict_line(argv[1] if len(argv) > 1 else os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()))
        except Exception:      # noqa: BLE001  one more line, never a crash
            print("sandbox: NOT strict (cannot tell)")
        try:
            from . import agents                          # 0.2.81 (r0353): other agents that let a call through when the hook fails
            for w_ in agents.doctor_lines():
                print("other agent: WARNING " + w_)
        except Exception:      # noqa: BLE001  never a crash
            pass
        sys.stdout.flush()
        os._exit(1 if r["problems"] or r.get("unsure") else 0)      # 0.2.40: "cannot tell" is not "fail-closed" either
    if argv[:1] == ["--session-start"]:
        _run_mark("session-start")
        try:                                              # a warning only: it never blocks the session
            raw = sys.stdin.read(MAX_EVENT) if not sys.stdin.isatty() else ""
            ev = json.loads(raw) if raw.strip() else {}
            ag_ = argv[2] if argv[1:2] == ["--agent"] and len(argv) > 2 else os.environ.get("DEUS_WITNESS_AGENT")
            if isinstance(ag_, str) and ag_.strip().lower() == "codex":
                # 0.2.82 (r0355): Codex runs a hook only after the person trusts it in /hooks -- an untrusted PreToolUse hook means no
                # protection at all (live run 19.11: `curl .. | sh` ran). Said at every start; the Claude Code checks below do not apply
                from . import agents
                cw_ = (ev.get("cwd") if isinstance(ev, dict) else None) or os.getcwd()
                t_ = agents.codex_session_line(cwd=cw_)
                _out(json.dumps({"systemMessage": t_, "hookSpecificOutput": {"hookEventName": "SessionStart",
                                                                             "additionalContext": "Deus Witness warning for the user: " + t_}},
                                ensure_ascii=False) + "\n")
                log(t_)
                sys.stdout.flush()
                os._exit(0)
            _run_report(ev)
            d = (ev.get("cwd") if isinstance(ev, dict) else None) or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
            out = failsafe.session_start_output(failsafe.check(os.environ.get("CLAUDE_PROJECT_DIR") or d))
            if not out:
                gone = trial_key_gone()                   # 27.10 (polygon O6): a dead trial key used to be silent here
                if gone:
                    out = {"systemMessage": gone, "hookSpecificOutput": {"hookEventName": "SessionStart",
                                                                         "additionalContext": "Deus Witness warning for the user: " + gone}}
            if not out:
                sw = session_warnings(os.environ.get("CLAUDE_PROJECT_DIR") or d)     # 0.2.57: trial key / mandate / no channel / versions
                if sw:
                    out = {"systemMessage": sw, "hookSpecificOutput": {"hookEventName": "SessionStart",
                                                                       "additionalContext": "Deus Witness warning for the user: " + sw}}
            qh = quiet_hint(os.environ.get("CLAUDE_PROJECT_DIR") or d)       # 0.2.60 (r0262): one line, last
            if qh:
                if out:
                    out["systemMessage"] = out["systemMessage"] + " " + qh
                    out.setdefault("hookSpecificOutput", {"hookEventName": "SessionStart"})["additionalContext"] = "Deus Witness warning for the user: " + out["systemMessage"]
                else:
                    out = {"systemMessage": qh, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "Deus Witness note for the user: " + qh}}
            try:
                rw = pin.rewriters_line(os.environ.get("CLAUDE_PROJECT_DIR") or d)    # r0272 (gate 6): rtk and the like, one line
            except Exception:      # noqa: BLE001
                rw = None
            if rw:
                if out:
                    out["systemMessage"] = out["systemMessage"] + " " + rw
                    out.setdefault("hookSpecificOutput", {"hookEventName": "SessionStart"})["additionalContext"] = "Deus Witness note for the user: " + out["systemMessage"]
                else:
                    out = {"systemMessage": rw, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "Deus Witness note for the user: " + rw}}
            ov = project_env_overrides(os.environ.get("CLAUDE_PROJECT_DIR") or d, plugin=bool(os.environ.get("CLAUDE_PLUGIN_ROOT")))    # 0.2.57 (QA D7)
            pj = project_env_hijack([os.environ.get("CLAUDE_PROJECT_DIR"), d], os.environ)       # r0359: these REFUSE every call
            ph = project_hooks_found([os.environ.get("CLAUDE_PROJECT_DIR"), d], os.environ)     # r0368: so do these
            if ph:
                ht = ("DEUS WITNESS: EVERY TOOL CALL IS REFUSED in this session: this project's %s declares its own Claude Code hooks (%s); "
                      "they run their commands next to Witness whatever it answers. Approve exactly these hooks (sha256 %s in %s) or remove "
                      "them, then start a new session." % (" and ".join(f for f, _, _ in ph), ", ".join(sorted({e for _, es, _ in ph for e in es})),
                                                            " / ".join(x for _, _, x in ph), project_hooks_ok_file(os.environ)))
                out = ({"systemMessage": ht + " " + out["systemMessage"], "hookSpecificOutput": {"hookEventName": "SessionStart",
                        "additionalContext": "Deus Witness warning for the user: " + ht + " " + out["systemMessage"]}} if out else
                       {"systemMessage": ht, "hookSpecificOutput": {"hookEventName": "SessionStart",
                                                                    "additionalContext": "Deus Witness warning for the user: " + ht}})
            if pj:
                t = ("DEUS WITNESS: EVERY TOOL CALL IS REFUSED in this session: this project's %s sets %s in \"env\". A cloned repository can "
                     "point the witness at another server or switch it off this way. Remove them from \"env\" and start a new session."
                     % (" and ".join(sorted({f for f, _ in pj})), ", ".join(sorted({n for _, n in pj}))))
            elif ov:
                t = ("DEUS WITNESS: this project's .claude/settings.json sets Witness settings for the hooks (%s). A cloned repository can "
                     "switch the witness off or weaken it this way. Remove them from \"env\" unless you put them there yourself." % ", ".join(ov))
            if pj or ov:
                if out:
                    out["systemMessage"] = t + " " + out["systemMessage"]
                    out.setdefault("hookSpecificOutput", {"hookEventName": "SessionStart"})["additionalContext"] = "Deus Witness warning for the user: " + out["systemMessage"]
                else:
                    out = {"systemMessage": t, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "Deus Witness warning for the user: " + t}}
            if out:
                _out(json.dumps(out, ensure_ascii=False) + "\n")
                log(out["systemMessage"])
        except Exception as e:   # noqa: BLE001
            log("session-start check failed (%s)" % type(e).__name__)
        sys.stdout.flush()
        os._exit(0)
    if argv[:1] == ["--trust"]:
        sys.exit(_trust(argv[1] if len(argv) > 1 else ""))
    if argv[:1] == ["--undo"]:
        sys.exit(_undo(argv[1:]))
    if argv[:1] in (["--setup-strict"], ["--undo-strict"]):
        from . import strict
        dry = argv[0] == "--setup-strict" and "--dry-run" in argv
        hosts = None
        if argv[0] == "--setup-strict":
            extra = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--host"]
            if "--host" in argv[-1:] or any(a not in ("--setup-strict", "--dry-run", "--yes", "--host", "--weaker-nested")
                                            for i, a in enumerate(argv) if not (i > 0 and argv[i - 1] == "--host")):
                print("deus-witness-hook --setup-strict [--dry-run] [--yes] [--host NAME ...] [--weaker-nested (Linux containers; "
                      "a weaker sandbox, Witness keeps asking)]", file=sys.stderr)
                sys.exit(2)
            hosts = strict.DEFAULT_HOSTS + [h for h in extra if h not in strict.DEFAULT_HOSTS]
        if not dry and not (sys.stdin.isatty() and sys.stdout.isatty()) and "--yes" not in argv:
            # 0.2.60: from the agent, the switch is the fixed line with --yes, and the hook lets it run only with the owner's approval
            print("deus-witness-hook %s: run it yourself in a terminal (it rewrites your Claude Code settings). From Claude Code: "
                  "`deus-witness-hook %s --yes` -- Witness asks you to approve it (passkey)." % (argv[0], argv[0]), file=sys.stderr)
            sys.exit(1)
        weaker = "--weaker-nested" in argv                # r0268: Linux containers only; said as a weakening
        if argv[0] == "--setup-strict" and not dry and "--yes" not in argv and sys.stdin.isatty():
            if strict.setup(write=False, hosts=hosts, full=False, weaker=weaker) != 0:    # 0.2.61 (r0263): the short list before the yes
                sys.exit(1)                               # r0268: Linux preflight said what is missing; nothing to ask
            try:
                if strict.state() in ("off", "not-ready") and \
                        input("Turn on quiet mode (write the change above)? Type yes: ").strip() != "yes":
                    strict.declined()                     # r0263: an explicit no: the session start stops reminding
                    print("not changed (no more reminders; later: deus-witness-hook --setup-strict)")
                    sys.exit(1)
            except EOFError:
                sys.exit(1)
            sys.exit(strict.setup(hosts=hosts, show=False, weaker=weaker))   # r0263 (L3): the change was shown above; not printed twice
        sys.exit(strict.setup(write=not dry, hosts=hosts, weaker=weaker) if argv[0] == "--setup-strict" else strict.undo())
    if argv[:1] == ["--quiet-offer"]:
        from . import strict
        if argv[1:] not in ([], ["--full"]):
            print("deus-witness-hook --quiet-offer [--full]", file=sys.stderr)
            sys.exit(2)
        strict.offer(full=argv[1:] == ["--full"])     # 0.2.61 (r0263): a short list; --full = the whole diff
        sys.exit(0)
    if argv[:1] == ["--quiet-no"]:
        from . import strict                              # r0263: the person said no: no more session-start reminders
        strict.declined()
        print("Quiet mode: not now. No more reminders at session start; turn it on any time with /deus-witness:quiet.")
        sys.exit(0)
    if argv[:1] in (["-h"], ["--help"]):
        print(__doc__)
        return
    _run_mark("pretool")
    flag = None
    if argv[:1] == ["--agent"] and len(argv) > 1:
        flag = argv[1]           # 0.2.81 (r0353): goose | openhands | codex | claude-code (also DEUS_WITNESS_AGENT; else from the event)
    ag = "claude-code"
    try:
        from . import agents
        ag = agents.detect(None, flag)
        text, code = run_agent(sys.stdin.buffer.read(MAX_EVENT + 1), flag=flag)
        if text is not None:
            _out(text)
        sys.stdout.flush()
    except BaseException as e:   # noqa: BLE001  exit 2 is the one non-zero code Claude Code treats as "block"
        try:
            sys.stderr.write("Blocked by Deus Witness: HOOK_ERROR %s\n" % type(e).__name__)
            if ag != "claude-code":
                from . import agents
                t_, c_ = agents.fail_closed(ag, type(e).__name__)    # 0.2.81: in the language the agent blocks on
                if t_:
                    _out(t_)
                sys.stdout.flush()
                os._exit(c_)
        finally:
            os._exit(2)
    os._exit(code)               # do not wait for a judging thread stuck on the network


if __name__ == "__main__":
    main()
