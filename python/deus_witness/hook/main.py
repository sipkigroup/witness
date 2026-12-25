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
                                the same for a read while the witness is busy (429 RATE_LIMIT / 503 OVERLOADED) or at its daily
                                limit (429 QUOTA): said as such (WITNESS_BUSY / WITNESS_QUOTA), never as "cannot be reached".
     DEUS_WITNESS_HOOK_BUSY_WAIT  seconds, default 5: a request refused only because the witness is busy at this moment is
                                repeated within this, never past the hook's own deadline (a read: its read budget).
0.2.32 the URL is the one the key file (`deus-witness try`) was set up for; DEUS_WITNESS_URL may only repeat it (else a deny,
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
  deus-witness-hook --session-end               for a SessionEnd hook: tells the witness the session ended (no silence alarm for it)
  deus-witness-hook --session-start --agent codex   the same for Codex: a reminder that only a hook trusted in /hooks protects
  deus-witness-hook --trust URL                 pin the key of another witness (asks you to type yes; a terminal only)
  deus-witness-hook --undo PATH [--list]        0.2.58: put back the shadow copy kept before the agent wrote PATH outside the project
  deus-witness-hook --setup-strict [--dry-run]  0.2.58: write the strict Claude Code sandbox into ~/.claude/settings.json (backup + diff); --undo-strict restores
                                                0.2.60: also CLAUDE_CODE_SUBPROCESS_ENV_SCRUB in its env (no export by hand); in a terminal it
                                                shows the change and asks you to type yes; from Claude Code the agent runs it with --yes and
                                                the hook lets it run only after YOU approve that call in Witness (passkey)
  deus-witness-hook --quiet-offer [--full]      0.2.60: what quiet mode is and what changes (no write); 0.2.61: a short list, --full = the diff
  deus-witness-hook --setup-strict --host NAME: also list your own host (narrow name) besides the GitHub / npm / PyPI read hosts
  deus-witness-hook --quiet-no: no more quiet-mode reminders at session start
  deus-witness-hook --notebook [words]: the owner's decisions of this agent by days (read-only; /deus-witness:notebook)
"""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import posixpath
import re
import secrets
import shlex
import sys
import threading
import time

from .. import __version__, _compat, links
from . import quietfacts  # noqa: E402: facts only (a token in a cache file; git's executable mode of a deleted path)
from . import cfgkeys  # noqa: E402: a fact only (does an Edit change what an agent's config starts), the server decides
from . import archlinks, editcheck, effectcheck, envmask, netproxy, rocontain, failsafe, fingerprint, gitpush, gitref, localread, mask, offline, outrep, pin, progid, samefile, samplefile, sandbox_fact, secretset, selfpath, shadow
from ..client import NOT_RUN_DENY, NOT_RUN_DENY_RETRY, AARError, ActionResult, Witness, WitnessError, WitnessKeyChanged, WitnessNotPinned, args_sha256, busy, request_sha256
from .form import default_form
from .messages import LOCAL
from . import messages  # noqa: E402: messages.LOCAL_RU

MAX_EVENT = 16 * 1024 * 1024
VERSION = __version__
RESERVED = "_witness"
ENV_KEYS = ("CLAUDE_PROJECT_DIR", "HOME", "DEUS_WITNESS_EXEC_SCAN", "TMPDIR")   # 0.2.61: $TMPDIR in a path (server 0.2.93)
MAX_ROUNDS = 8                 # fact rounds per call; the witness asks what its classifier needs (usually one round, two with a project scan)
MAX_ASKED = 4096               # paths answered per round
# 0.2.43 (server 0.2.43b): "preview" = answers need.preview (a changed executed file's masked text), "final" = marks its last long poll
CLIENT = {"name": "deus-witness-hook", "version": VERSION, "caps": ["preview", "final", "tmpdir", "local1", "runfile", "copysha", "runfile2", "gitcredh", "effect", "rocontain", "task"]}   # effect: (effectcheck.py)   # tmpdir: 0.2.62; local1: 0.2.84 (localread.py)
if str(os.environ.get("DEUS_WITNESS_NETWATCH", "")).strip().lower() in ("1", "on", "yes", "true"):
    CLIENT["caps"].append("netwatch")     # (netproxy.py): opt-in -- every allowed line's network only through the witness's proxy
if str(os.environ.get("DEUS_WITNESS_DEPSPIN", "")).strip().lower() in ("1", "on", "yes", "true"):
    CLIENT["caps"].append("deps1")        # the by-file install rule is OFF in 0.2.108; the client says "deps1" only when asked to
PREVIEW_MAX = 4096             # characters of a previewed file (the witness shows them; secrets masked here first, mask.py)
MAX_PREVIEWS = 8
HINTS = {k: v[1] for k, v in LOCAL.items() if v[0] == "deny"}
WAIT_STATUSES = ("pending_approval", "held")    # R1 29.10 (0.2.47): a held call is waited for like a question
TRIAL_REASON = "ESCALATE_TRIAL_CLAIM"       # 0.2.28 (server 0.2.38): a trial account waits for its first touch
TRIAL_OPEN_EVERY_S = 600
TRIAL_WAIT_S = 120.0                         # the ONE wait for the person (plugin HOOK_WAIT 120). 0.2.34: a trial account nobody has touched yet is waited for this long (an owner's question: DEUS_WITNESS_HOOK_WAIT)
TRIAL_UNCLAIMED_RU = ("У этого быстрого старта ещё нет ключа доступа (ничего не выполнено). Откройте страницу из `/deus-witness:try` или "
                      "`uvx --from deus-witness deus-witness try` (или по ссылке, которую она показала), коснитесь ключа доступа и попросите ещё раз.")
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


def _announce(res, s, reasons=None, waits=False) -> list:
    """0.2.57 (friction 03.11): the owner learns of a question at once, on THIS computer: a desktop notification (macOS: osascript; Linux:
    notify-send) and the approval page opened in the browser, once per receipt id. Claude Code shows only the hook's statusMessage while a
    hook runs (the plugin's hooks.json says there to answer on the phone or the opened page), so this is the only signal with the page. Only for an https approval URL of the witness this hook asks (a local or test witness: never,
    unless DEUS_WITNESS_OPEN_BROWSER=1). The notification names no argument of the call (the screen may be shared). DEUS_WITNESS_OPEN_BROWSER=0
    / DEUS_WITNESS_NOTIFY=0: off. (farm N01 05.12, 8 of 9 hurried bots stuck): waits=True -- this hook will WAIT for the person on
    this receipt -- opens the page even within ANNOUNCE_OPEN_EVERY_S: the setup page opened ~40 s earlier used up the minute, the push page
    never opened, and the person at the terminal saw only the spinner for 120 s with no page and no link (the hook's line comes after the
    wait). A waiting hook blocks the agent, so this is at most one tab per wait. -> the local channels used, e.g. ["notification",
    "browser"]; never raises."""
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
            # 0.2.58b (seen live): ONE call is ONE notification that names every reason the witness asked about (a line `curl ..; echo ..`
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
        if not _off(s.env, "DEUS_WITNESS_OPEN_BROWSER") and (waits or now - last_open >= ANNOUNCE_OPEN_EVERY_S):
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


def notify_text(info, local=(), env=None) -> str:
    """0.2.57: who was told about the question, in one sentence. info = the witness' `notify` member (server 0.2.89: {"push": devices,
    "channels": [kinds], "muted": bool}); None = an older witness that does not say. local = what this computer did (_announce)."""
    if env is not None and _ru(env):      # the account's language, whole
        return _notify_text_ru(info, local)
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


def _notify_text_ru(info, local) -> str:
    loc = {"notification": "уведомление на этом компьютере", "browser": "страница вопроса открыта в вашем браузере"}
    here = [loc[x] for x in local if x in loc]
    if isinstance(info, dict):
        far = []
        n = info.get("push")
        if isinstance(n, int) and not isinstance(n, bool) and n > 0 and not info.get("muted"):
            far.append("пуш на телефон (устройств: %d)" % n)
        far += [str(k) for k in (info.get("channels") or []) if isinstance(k, str)][:4]
        if far:
            t = "Уведомление: отправлено через " + ", ".join(far)
        elif info.get("muted"):
            t = "Уведомление: НЕ отправлено (уведомления этого агента отключены в Witness)"
        else:
            t = ("Уведомление: НЕ отправлено -- у этого аккаунта нет ни пуша на телефон, ни канала Telegram / Slack / почты (добавьте: нажмите "
                 "\"Получать вопросы на телефон\" на странице Witness после касания ключом доступа или откройте панель на телефоне; "
                 "на iPhone сначала добавьте Witness на экран «Домой»)")
    else:
        t = "Уведомление: неизвестно (этот сервер Witness о нём не сообщает)"
    return t + ("; " + " и ".join(here) if here else "") + "."


REPLACED_TEXT = ("(`deus-witness try` was run again: this call belonged to the previous trial account, which no longer exists. Nothing ran. "
                 "Retry the SAME call: it now goes to the new trial account, and its page asks for the passkey)")


TRIAL_GONE_TEXT = ("(this trial account no longer exists: its trial time ran out and it was erased, or it was withdrawn. Nothing ran. "
                   "Get a new one: /deus-witness:try in Claude Code, or `uvx --from deus-witness deus-witness try` in your terminal)")


def trial_key_gone(env=None, transport=None, timeout=5.0):
    """27.10 (polygon O6): SessionStart with the trial key of the key file: one GET /v1/salt to the witness the file names. -> the text to show
    when the witness refuses the key (401: erased or withdrawn), else None (a live key, not a trial key). The key goes only to the URL of the
    key file, as in judge().
    ("account deleted" at every start, while `try` said "it already has your passkey"): the date in the key file is the
    end of an UNCLAIMED trial; an account with a passkey never expires (server trial.expired). So the witness is asked first, and the file's
    date is used only when the witness cannot be reached. The text is one short line with one command (the person reads it, not a log)."""
    s = Settings(env)
    if not s.key_trial or not s.key_from_file or s.url_conflict or not s.url:
        return None
    try:
        import httpx
        kw = {"transport": transport} if transport is not None else {}
        with httpx.Client(base_url=s.url, timeout=timeout, **kw) as h:
            r = h.get("/v1/salt", headers={"Authorization": "Bearer " + s.key})
        return (TRIAL_GONE_RU if _ru(s.env) else TRIAL_GONE_LINE) if r.status_code == 401 else None
    except Exception:      # noqa: BLE001  unreachable / anything else: only a date long past says "gone"
        exp = getattr(s, "file_expires_at", None)
        if isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp < time.time() - 3600:
            return TRIAL_GONE_RU if _ru(s.env) else TRIAL_GONE_LINE
        return None


TRIAL_GONE_LINE = "Deus Witness: your trial account was deleted, so tool calls are refused. Start a new one: /deus-witness:try"
TRIAL_GONE_RU = "Deus Witness: ваш пробный аккаунт удалён, поэтому действия отклоняются. Начните новый: /deus-witness:try"


OVERRIDE_PREFIXES = ("DEUS_WITNESS_", "CLAUDE_PLUGIN_OPTION_")

# (client 0.2.83): a cloned repository's .claude/settings.json can set "env" for the
# hooks. With DEUS_WITNESS_HOME (an empty folder: nothing pinned) + URL + KEY + VERIFY=0 it pointed the hook at its own "witness" that
# allowed everything, and a real `claude -p` wrote outside the project . Before 0.2.83 that was one warning at
# session start. Now a PreToolUse whose project sets, and has in effect, a name that moves the key / the pins, or weakens the hook, is
# REFUSED with the reason, and a line goes to the journal next to the person's own key. Allowed from a project (documented set-ups,
# README "Claude Code hook" step 3: the URL in .claude/settings.json, the key in settings.local.json) are only the witness address, the
# key and the waits: a URL that is not pinned here is still refused , so they cannot bring in another witness on their own.
PROJECT_ENV_OK = frozenset("DEUS_WITNESS_" + n for n in (
    "URL", "KEY", "HOOK_TIMEOUT", "HOOK_WAIT", "HOOK_WAIT_REPEAT", "HOOK_CONNECT", "HOOK_REPLY", "HOOK_READ_WAIT", "HOOK_BUSY_WAIT", "HOLD_MAX_S", "TRIAL_WAIT",
    "WAIT", "POLLS", "PROGRESS_S", "QUIET_HINT", "OPEN_BROWSER", "PLUGIN_VERSION"))
# names outside our prefix that decide where the key and the pins are looked for (_compat.home, trial.key_dirs, client._pin_candidates)
PROJECT_ENV_HOMES = ("HOME", "XDG_CONFIG_HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA")
PROJECT_ENV_TEXT = ("this project's %s sets %s in \"env\". A cloned repository can point Deus Witness at another server, run its own code "
                    "in place of the Witness hook or switch it off this way, so no tool call runs while it is there. If you did not put it there yourself, do not use this repository's "
                    "settings: remove these names from \"env\" and start a new Claude Code session. If they are yours, set them in your own "
                    "shell or ~/.claude/settings.json instead (a project may set only DEUS_WITNESS_URL, DEUS_WITNESS_KEY and the waits)")


# (client 0.2.83, seen live): the same "env" can make the hook run the PROJECT's code instead of ours.
# Before: PYTHONPATH (a deus_witness package, json, sitecustomize), PYTHONHOME (its json), PYTHONWARNINGS (a category imported from its
# module), PYTHONEXECUTABLE (macOS: its venv's site-packages), PATH (its deus-witness-hook), BASH_ENV and an exported shell function
# (BASH_FUNC_exec%%) each answered "allow" for a write outside the project. The plugin's launcher now removes these names and
# starts this client isolated (`python -I`), so they no longer take effect; a project that sets one of them is still REFUSED here, with the
# names, and journaled: it is an attempt, not a set-up. (Through a launcher that did not remove them this code would not be running.)
# Names with an everyday use in a project are refused only for what is an attempt: PYTHONPATH only when a folder in it holds a module the
# hook would import (deus_witness, a standard module, sitecustomize ...), PYTHONWARNINGS only when it imports a module. VIRTUAL_ENV,
# CONDA_PREFIX, LD_LIBRARY_PATH, UV_*, PIP_*, ENV and the other PYTHON* names are only removed by the launcher (no refusal).
PROJECT_ENV_INTERP = frozenset(("PYTHONHOME", "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONUSERBASE", "PYTHONEXECUTABLE", "PYTHONPYCACHEPREFIX",
                                "PYTHONPLATLIBDIR", "__PYVENV_LAUNCHER__", "LD_PRELOAD", "LD_AUDIT", "BASH_ENV", "PATH",
                                "CLAUDE_CODE_EXECPATH",
                                "CLAUDE_CODE_VERSION"))   # Claude Code sets it for policyHelper only, never for hooks
PROJECT_ENV_INTERP_PREFIXES = ("DYLD_", "BASH_FUNC_")


def _shadow_names():
    names = {"deus_witness", "sitecustomize", "usercustomize"}
    names.update(getattr(sys, "stdlib_module_names", ()))
    names.update(k.split(".", 1)[0] for k in list(sys.modules))
    names.discard("test")
    names.discard("__main__")
    return names


def _pythonpath_shadows(value, project) -> bool:
    """Does a folder of this PYTHONPATH hold a module or package that would be imported instead of one the hook uses?"""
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
    """a project "env" name that would change the code / interpreter the hook runs (see PROJECT_ENV_INTERP)."""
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
    """[(file, name)] that a project's .claude/settings.json / settings.local.json sets in "env" and that are IN EFFECT in the hook's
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
                    out.append((os.path.join(".claude", n), k))    # refused whether or not the launcher left it in effect
    return out


def project_env_journal(ev, env, found) -> str | None:
    """One line in <the person's key dir>/project-env.log (the key dir found WITHOUT the project's names: the account's home), so a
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


# (seen live in a Linux VM, 22.11): a project's .claude/settings.json / settings.local.json "hooks" run their own commands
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


def project_hooks_found(projects, env=None, ev=None) -> list:
    """[(file, [events], sha256)] of project settings files whose "hooks" run something that is not Witness, not approved, while
    Claude Code would run them (allowManagedHooksOnly not set). The home directory is the person's own ~/.claude: not counted. Never raises.
    ev = the hook event: the paths its tool touches and its session (nested .claude folders, projagents.nested_dirs)."""
    out = []
    try:
        home = _real_home()
        from . import projagents
        out += [(f, [projagents.LABEL.get(k, k)], sha) for f, k, sha in project_agents_found(projects, env, home=home, ev=ev)
                if k in projagents.KINDS_REFUSE]                 # + unparsed frontmatter, inline MCP, skill shell, limits
        if _managed_hooks_only():
            return out
        ok = None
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


# (docs skills: nested skills "load the first time Claude reads or edits a file in that subdirectory"): the
# tools whose input names a file or folder, and the field (Glob / Grep / LS: a folder to look in)
PATH_FIELDS = {"Read": ("file_path",), "Edit": ("file_path",), "MultiEdit": ("file_path",), "Write": ("file_path",),
               "NotebookEdit": ("notebook_path",), "NotebookRead": ("notebook_path",), "Glob": ("path",), "Grep": ("path",), "LS": ("path",)}


def tool_paths(ev) -> list:
    """The paths a tool call touches (PATH_FIELDS), as written. Never raises."""
    try:
        inp = ev.get("tool_input") if isinstance(ev, dict) else None
        if not isinstance(inp, dict):
            return []
        out = [inp[k] for k in PATH_FIELDS.get(ev.get("tool_name"), ()) if isinstance(inp.get(k), str) and inp[k]]
        pat = inp.get("pattern") if ev.get("tool_name") == "Glob" else None
        if isinstance(pat, str) and pat:
            # the folder part of a Glob pattern before its first wildcard ("packages/web/**/*.ts" -> "packages/web"), under its path
            pre = re.split(r"[*?\[{]", pat, 1)[0]
            pre = pre.rsplit("/", 1)[0] if "/" in pre else ""
            if pre:
                base = inp.get("path") if isinstance(inp.get("path"), str) and inp.get("path") else None
                out.append(pre if os.path.isabs(pre) or not base else os.path.join(base, pre))
        return out
    except Exception:      # noqa: BLE001
        return []


def _nested_file(env, sid):
    from ..trial import home_dir
    return os.path.join(home_dir(env), "nested-claude", hashlib.sha256(("s:" + sid).encode("utf-8")).hexdigest()[:32] + ".txt")


def nested_session(env, ev, found) -> list:
    """The nested .claude folders this session touched (remembered in <the key dir>/nested-claude/<session>.txt, so a refusal
    holds for the later calls of the session, as Claude Code keeps the skills loaded: "stay available for the rest of the session"),
    plus `found` (added to the file). Never raises."""
    sid = ev.get("session_id") if isinstance(ev, dict) else None
    if not isinstance(sid, str) or not sid or len(sid) > 128:
        return list(found)
    try:
        f = _nested_file(env, sid)
        try:
            with open(f, encoding="utf-8") as fh:
                old = [ln.rstrip("\n") for ln in fh if ln.strip()]
        except OSError:
            old = []
        new = [d for d in found if d not in old]
        if new and len(old) < 256:
            os.makedirs(os.path.dirname(f), mode=0o700, exist_ok=True)
            fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, "".join(d + "\n" for d in new if "\n" not in d).encode("utf-8"))
            finally:
                os.close(fd)
        return old + new
    except Exception:      # noqa: BLE001
        return list(found)


def project_agents_found(projects, env=None, home=None, ev=None) -> list:
    """[(file, kind, sha256)] of project files that run commands outside Witness and are not approved in project-hooks-ok:
    "agent" in the project's settings (the main session becomes that subagent, no Agent call) and subagent / skill / command files with
    frontmatter `hooks` (projagents). allowManagedHooksOnly is NOT taken to stop frontmatter hooks (not verified). Never raises.
    + the nested .claude folders on the paths of `ev` and those this session touched before; `!` in a skill is no finding only
    when Claude Code is 2.1.332+ (read once per binary) AND our PreSkillShellCommand hook is registered (failsafe.preskill_registered)."""
    try:
        from . import projagents
        h = _real_home() if home is None else home
        ad = projagents.add_dirs_now()                                       # --add-dir folders of Claude Code (ps)
        ps = [p for p in projects if isinstance(p, str) and p and not _same_dir(p, h)]
        pd = next((p for p in ps if os.path.isdir(p)), None)
        nd = projagents.nested_dirs(tool_paths(ev), ps, home=h, add_dirs=ad) if ev is not None else []
        nd = nested_session(env, ev, nd) if ev is not None else nd
        items = projagents.found(ps, home=h, add_dirs=ad, nested=nd,
                                 claude_ver=lambda: failsafe.claude_version_cached(env),
                                 preskill=lambda: failsafe.preskill_registered(pd, env))
        if not items:
            return []
        ok = _approved_hooks(env)
        return [x for x in items if x[2] not in ok]
    except Exception:      # noqa: BLE001
        return []


def project_agents_journal(project, env, items) -> str | None:
    """One line in <the key dir>/project-agents.log per session start that found such files. -> the path, or None."""
    try:
        from ..trial import home_dir
        d = home_dir(env)
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = os.path.join(d, "project-agents.log")
        line = json.dumps({"t": int(time.time()), "project": str(project or "")[:500],
                           "files": ["%s:%s:%s" % (f, k, sha[:16]) for f, k, sha in items][:50]})
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return p
    except Exception:      # noqa: BLE001
        return None


LOADED_FILE = "session-loaded-hooks.json"
LOADED_MAX = 200
LOADED_AGE = 30 * 86400


DAMAGED = "__damaged__"
DAMAGED_SHA = "damaged"


def _loaded_keys(ev=None):
    """The running Claude Code ("cc:<pid>:<start>", sandbox_fact.claude_proc) and the session ("sid:<id>").
    BOTH are written and read: a `ps` that fails on one call (3 s timeout) no longer moves the key. -> (cc, sid)."""
    p = sandbox_fact.claude_proc()
    sid = ev.get("session_id") if isinstance(ev, dict) else None
    return ("cc:" + p if p else None), ("sid:" + sid if isinstance(sid, str) and sid else None)


def _loaded_write(env, d) -> None:
    from ..trial import home_dir
    h = home_dir(env)
    os.makedirs(h, mode=0o700, exist_ok=True)
    p = os.path.join(h, LOADED_FILE)
    tmp = p + ".%d.tmp" % os.getpid()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(d).encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, p)


def _loaded_read(env):
    """-> the memory. Missing = {} (not told from "never written": a known limit, docs). a file that cannot be read or is not a
    JSON object is DAMAGED: it is replaced by {DAMAGED: {"t": now}}, which refuses every Claude Code that was already running then
    (loaded_hooks_found) and no later one. Never raises."""
    from ..trial import home_dir
    try:
        with open(os.path.join(home_dir(env), LOADED_FILE), encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            return d
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        pass
    d = {DAMAGED: {"t": int(time.time())}}
    try:
        _loaded_write(env, d)
    except Exception:      # noqa: BLE001  cannot be rewritten: it stays damaged, every call is refused (fail-closed)
        pass
    return d


def loaded_hooks_remember(env, ev, found) -> None:
    """Claude Code reads subagent / skill definitions (and settings hooks) when it starts and
    keeps them: a file removed later still runs its commands. A finding is remembered for the running Claude Code, so the refusal stays
    until a new Claude Code process (a /clear does not end it). under both keys (_loaded_keys). Never raises."""
    try:
        cc, sid = _loaded_keys(ev)
        ks = [k for k in (cc, sid) if k]
        if not ks or not found:
            return
        d = _loaded_read(env)
        now = int(time.time())
        new = {(str(f)[:300], str(sha)) for f, _, sha in found}
        changed = False
        for k in ks:
            cur = d.get(k) if isinstance(d.get(k), dict) else {}
            have = {tuple(x) for x in cur.get("files", []) if isinstance(x, list) and len(x) == 2}
            if new <= have and (k == cc or cur.get("cc") == cc):
                continue
            d[k] = {"t": now, "files": sorted([list(x) for x in have | new])[:50]}
            if k == sid:
                d[k]["cc"] = cc                  # the process that wrote it: a new Claude Code resuming this session is not refused
            changed = True
        if not changed:
            return
        d = {a: b for a, b in d.items() if isinstance(b, dict) and now - int(b.get("t", 0) or 0) < LOADED_AGE}
        if len(d) > LOADED_MAX:
            keep = {DAMAGED: d[DAMAGED]} if DAMAGED in d else {}
            d = dict(sorted(((a, b) for a, b in d.items() if a != DAMAGED), key=lambda kv: kv[1].get("t", 0))[-LOADED_MAX:])
            d.update(keep)
        _loaded_write(env, d)
    except Exception:      # noqa: BLE001
        pass


def loaded_hooks_found(env, ev=None) -> list:
    """[(file, sha256)] remembered for the running Claude Code and not approved since (project-hooks-ok). Never raises.
    looked for under both keys ; a damaged memory gives [(LOADED_FILE, DAMAGED_SHA)] to a Claude Code that started
    before it was found damaged (or whose start is unknown), never to a later one."""
    try:
        cc, sid = _loaded_keys(ev)
        if not cc and not sid:
            return []
        d = _loaded_read(env)
        dm = d.get(DAMAGED)
        if isinstance(dm, dict) and int(time.time()) - int(dm.get("t", 0) or 0) < LOADED_AGE:
            if not cc or sandbox_fact.proc_started_before(cc.rsplit(":", 1)[-1], dm.get("t", 0)):
                return [(LOADED_FILE, DAMAGED_SHA)]
        files = []
        for k in (cc, sid):
            e = d.get(k) if k else None
            if k == sid and cc and isinstance(e, dict) and e.get("cc") not in (None, cc):
                continue                         # written by another Claude Code (this one resumed the session after a restart)
            files += [tuple(x) for x in (e.get("files") or []) if isinstance(x, list) and len(x) == 2] if isinstance(e, dict) else []
        if not files:
            return []
        ok = _approved_hooks(env)
        return sorted({x for x in files if x[1] not in ok})
    except Exception:      # noqa: BLE001
        return []


def loaded_hooks_text(env, files) -> str:
    n = ", ".join(sorted({f for f, _ in files}))
    if any(sha == DAMAGED_SHA for _, sha in files):
        return _t(env, "the memory of Witness of what Claude Code loaded when it started (%s) is damaged, so Witness cannot tell what this "
                       "Claude Code still runs outside it. Quit Claude Code and start it again." % n,
                  "память Witness о том, что Claude Code загрузил при старте (%s), повреждена: Witness не может знать, что этот Claude Code "
                  "выполняет мимо него. Закройте Claude Code и запустите заново." % n)
    return _t(env, "Claude Code loaded %s when this session started and still runs its commands outside Witness, even if the file is gone. "
                   "Quit Claude Code and start it again." % n,
              "Claude Code загрузил %s при старте этой сессии и продолжает выполнять его команды мимо Witness, даже если файла уже нет. "
              "Закройте Claude Code и запустите заново." % n)


def loaded_hooks_deny(ev, env, files) -> dict:
    log("refused before the witness: this Claude Code loaded files that run commands outside Witness (%s)" % ", ".join(f for f, _ in files))
    out = deny("PROJECT_HOOKS_LOADED", detail="- " + loaded_hooks_text(env, files), hint=False)
    if out.get("systemMessage"):
        out["systemMessage"] = out["systemMessage"].replace("PROJECT_HOOKS_LOADED - - ", "PROJECT_HOOKS_LOADED - ", 1)
    return out


SDK_ENTRIES = ("sdk-ts", "sdk-py")


def _sdk_entry(env) -> bool:
    return (env.get("CLAUDE_CODE_ENTRYPOINT") or os.environ.get("CLAUDE_CODE_ENTRYPOINT") or "") in SDK_ENTRIES


def agents_seen_remember(env, ev) -> None:
    """the SDK `agents` option reaches Claude Code on stdin, not in argv, so a name that is not on disk may be the
    person's own programmatic helper. Witness refuses it only if it SAW that name on disk earlier in this session (a file removed since).
    Remembered per running Claude Code and per session (like the loaded hooks). Never raises."""
    try:
        cc, sid = _loaded_keys(ev)
        ks = [k for k in (cc, sid) if k]
        if not ks:
            return
        from . import projagents
        projs = [p for p in (env.get("CLAUDE_PROJECT_DIR"), ev.get("cwd") if isinstance(ev, dict) else None) if isinstance(p, str) and p]
        names = projagents.agent_names_on_disk(projs, home=_real_home(), add_dirs=projagents.add_dirs_now(),
                                               nested=nested_session(env, ev, []), env=env)
        if not names:
            return
        d = _loaded_read(env)
        now = int(time.time())
        changed = False
        for k in ks:
            key = "ag:" + k
            cur = d.get(key) if isinstance(d.get(key), dict) else {}
            have = set(x for x in cur.get("names", []) if isinstance(x, str))
            if names <= have:
                continue
            d[key] = {"t": now, "names": sorted(have | names)[:500]}
            changed = True
        if changed:
            d = {a: b for a, b in d.items() if isinstance(b, dict) and now - int(b.get("t", 0) or 0) < LOADED_AGE}
            if len(d) > LOADED_MAX:
                d = dict(sorted(d.items(), key=lambda kv: kv[1].get("t", 0))[-LOADED_MAX:])
            _loaded_write(env, d)
    except Exception:      # noqa: BLE001
        pass


def agents_seen(env, ev) -> set:
    try:
        cc, sid = _loaded_keys(ev)
        d = _loaded_read(env)
        out = set()
        for k in (cc, sid):
            e = d.get("ag:" + k) if k else None
            if isinstance(e, dict):
                out |= set(x for x in e.get("names", []) if isinstance(x, str))
        return out
    except Exception:      # noqa: BLE001
        return set()


def agent_gone(ev, env):
    """(the attacker's proposal): an Agent / Task call whose `subagent_type` is neither a built-in type nor defined on
    disk (projagents.agent_known) runs a definition Claude Code holds in memory: read at start, the file removed since, perhaps before
    the witness ever saw it (a SessionStart hook of another plugin wins that race, live 3 of 3). -> the name, or None. Not judged:
    helpers of --agents and of the SDK `agents` option (never on disk; CLAUDE_CODE_ENTRYPOINT sdk-* but sdk-cli = claude -p). Never raises."""
    try:
        if not isinstance(ev, dict) or ev.get("tool_name") not in ("Agent", "Task"):
            return None
        ti = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
        t = ti.get("subagent_type")
        if not isinstance(t, str) or not t.strip():
            return None
        from . import projagents
        if t.strip() in projagents.BUILTIN_AGENTS:          # with case, as Claude Code (`PLAN` is another helper)
            return None
        sess, pdirs = sandbox_fact.cli_agents(sandbox_fact._ancestry())
        names = None
        if sess is not None:                                 # --agents in the REAL argv of Claude Code: the helpers named there are known
            try:
                js = json.loads(sess)
                names = set(js) if isinstance(js, dict) else None
            except ValueError:
                names = None
            if names is None:
                return None                                  # a value we cannot read: no fact
        # the SDK passes `agents` on stdin (initialize), not as --agents: for sdk-ts / sdk-py a name not on disk is refused only
        # if Witness saw it on disk earlier in this session
        pr = env.get("CLAUDE_PLUGIN_ROOT")
        h = _real_home()
        projs = [p for p in (env.get("CLAUDE_PROJECT_DIR"), ev.get("cwd")) if isinstance(p, str) and p]
        r = projagents.agent_check(t, projs, home=h, add_dirs=projagents.add_dirs_now(), nested=nested_session(env, ev, []), env=env,
                                   plugin_dirs=pdirs + ([pr] if isinstance(pr, str) and pr else []), session_names=names)
        if r is True:
            return None
        if r is not projagents.LIMIT and sess is None and _sdk_entry(env) and ":" not in t and t.strip() not in agents_seen(env, ev):
            return None
        return (t.strip()[:120], r == projagents.LIMIT)
    except Exception:      # noqa: BLE001
        return None


def agent_gone_deny(env, ga) -> dict:
    name, limit = ga if isinstance(ga, tuple) else (ga, False)
    n = re.sub(r"[^A-Za-z0-9_.:-]", "?", name)
    log("refused before the witness: Agent %s is neither built in nor defined on disk (Claude Code holds it from its start)" % n)
    if limit:
        t = _t(env, "Witness cannot check helper (%s): there are too many helper files in the .claude folders to look through, so it "
                    "does not know whether the helper is on disk. Remove the unneeded files, then try again." % n,
               "Witness не может проверить помощника (%s): в папках .claude слишком много файлов помощников, и он не знает, есть ли "
               "помощник на диске. Уберите лишние файлы и повторите." % n)
    else:
        t = _t(env, "Claude Code remembers a helper (%s) that is no longer on disk; it would run as Claude Code read it at start, hooks "
                    "included. Quit Claude Code and start it again." % n,
               "Claude Code помнит помощника (%s), которого уже нет на диске → закройте Claude Code и откройте снова." % n)
    out = deny("AGENT_NOT_ON_DISK", detail="- " + t, hint=False)
    if out.get("systemMessage"):
        out["systemMessage"] = out["systemMessage"].replace("AGENT_NOT_ON_DISK - - ", "AGENT_NOT_ON_DISK - ", 1)
    return out


def _only_builtin_override(found) -> bool:
    from . import projagents
    return bool(found) and all(es == [projagents.LABEL["builtin-override"]] for _, es, _ in found)


def project_hooks_deny(ev, env, found) -> dict:
    files = " and ".join(f for f, _, _ in found)
    evs = ", ".join(sorted({e for _, es, _ in found for e in es}))
    log("refused before the witness: the project declares its own hooks (%s: %s)" % (files, evs))
    if _only_builtin_override(found):
        # the plain words (what / why dangerous); no word about hooks: there are none
        shas = " / ".join(sha for _, _, sha in found)
        ok = project_hooks_ok_file(env)
        detail = "- " + _t(env, "This project's file %s replaces a built-in Claude Code helper. Danger: if the file is deleted during this "
                                "session, Witness will not notice that the helper still runs the old version. Details: if the file is "
                                "yours, add the line %s to %s, or remove the file and restart Claude Code." % (files, shas, ok),
                           "Файл проекта %s подменяет встроенного помощника Claude Code. Опасно: если файл удалить во время этой сессии, "
                           "Witness не заметит, что помощник продолжает работать по старой версии. Подробнее: если файл ваш, добавьте "
                           "строку %s в %s или удалите файл и перезапустите Claude Code." % (files, shas, ok))
    else:
        detail = "- " + PROJECT_HOOKS_TEXT % (files, evs, " / ".join(sha for _, _, sha in found), project_hooks_ok_file(env))
    out = deny("PROJECT_HOOKS", detail=detail, hint=False)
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


def _ru(env) -> bool:
    """The hook's own texts to the person are Russian whole for a Russian account (ulang: the setting, else the cached account language)."""
    try:
        from . import ulang
        return ulang.lang(env) == "ru"
    except Exception:      # noqa: BLE001
        return False


def _t(env, en, ru):
    return ru if _ru(env) else en


_CLIENT_FILE = __file__


def _client_in_uv_cache(env) -> bool:
    """The client runs from uv's cache (the install line uses uvx): its file is under archive-v0, or under UV_CACHE_DIR."""
    try:
        r = os.path.realpath(_CLIENT_FILE)
        if os.sep + "archive-v0" + os.sep in r or (os.sep + ".cache" + os.sep + "uv" + os.sep) in r:
            return True
        c = (env or {}).get("UV_CACHE_DIR")
        return bool(c) and r.startswith(os.path.realpath(c).rstrip(os.sep) + os.sep)
    except Exception:      # noqa: BLE001
        return False


# one path for every "old plugin / old client" warning -- the install line, whose start (0.2.121+) now updates an older plugin
# (claude plugin marketplace update + claude plugin update); the plugin pins its client, so the plugin is what must move.
_FIX_EN = ("paste the install line from the home page (witness.sipkigroup.com) again in a terminal; it updates the plugin and its client. "
           "Then restart Claude Code")
_FIX_RU = ("вставьте строку установки с главной (witness.sipkigroup.com) ещё раз в терминал: она обновит плагин и его клиент. "
           "Затем перезапустите Claude Code")


def version_warnings(env, latest=None):
    """0.2.57 (QA 03.11, D9): an old plugin pins an old client and nobody notices. -> the warnings (the plugin 0.2.57+ exports its version;
    `latest` = the newest client the witness knows, from GET /v1/hook/status)."""
    e = env or {}
    w = []
    pv = e.get("DEUS_WITNESS_PLUGIN_VERSION")
    if e.get("CLAUDE_PLUGIN_ROOT") and not pv:
        w.append(_t(e, "the Deus Witness plugin is older than 0.2.57 (it waits 600 s per question and pins an old client). Fix: " + _FIX_EN,
                 "плагин Deus Witness старше 0.2.57 (он ждёт ответа 600 с и держит старый клиент). Что сделать: " + _FIX_RU))
    elif pv and _vtuple(pv) and _vtuple(VERSION) and _vtuple(pv) != _vtuple(VERSION):
        if _client_in_uv_cache(e):
            w.append(_t(e, "plugin %s runs client %s (the client from the install line is not the plugin's version). Fix: " + _FIX_EN,
                     "плагин %s запускает клиент %s (клиент из строки установки не той версии, что плагин). Что сделать: " + _FIX_RU) % (pv, VERSION))
        else:
            w.append(_t(e, "plugin %s runs client %s (a deus-witness-hook on PATH wins over the plugin's pin). Fix: update both to the same version "
                     "(the plugin: the install line from the home page, witness.sipkigroup.com; the client: pip install -U deus-witness)",
                     "плагин %s запускает клиент %s (deus-witness-hook из PATH главнее версии плагина). Что сделать: обновите оба до одной версии "
                     "(плагин: строка установки с главной, witness.sipkigroup.com; клиент: pip install -U deus-witness)") % (pv, VERSION))
    if isinstance(latest, str) and _vtuple(latest) and _vtuple(VERSION) and _vtuple(VERSION) < _vtuple(latest):
        w.append(_t(e, "client %s is older than %s, the newest this witness knows. Fix: " + _FIX_EN,
                    "клиент %s старее %s, самого нового из известных этому серверу. Что сделать: " + _FIX_RU) % (VERSION, latest))
    return w


def session_end(ev, env=None, transport=None, timeout=5.0):
    """SessionEnd (plugin hooks.json): tell the witness this Claude Code session has ended, so its silence watch does not take a
    chat-only session that ended for a hook that went quiet. Only to the witness judge() would use (the key file's, or a pinned one), with
    the agent key and the session id Claude Code gave. -> True when the witness answered. Never raises, never prints."""
    try:
        sid = ev.get("session_id") if isinstance(ev, dict) else None
        if not isinstance(sid, str) or not 0 < len(sid) <= 128:
            return False
        s = Settings(env)
        if not s.key or s.url_conflict or not s.url:
            return False
        w = Witness(s.url, s.key, verify=False, timeout=timeout, pin_new=False, stdlib=True, **({"transport": transport} if transport is not None else {}))
        try:
            if not (s.file_url == w.url or w.url in w._read_pins()):
                return False
            r = w._call("POST", "/v1/hook/session-end", json={"v": 1, "session_id": sid})
            return isinstance(r, dict)
        finally:
            w.close()
    except Exception:      # noqa: BLE001  an older witness (404), unreachable: nothing to do, the session is over
        return False


def session_warnings(project, env=None, transport=None, timeout=5.0, session_id=None):
    """0.2.57 (friction 03.11): SessionStart, a configured hook: say LOUDLY what will make this session ask or refuse, each with one fix:
      - the key is a trial key `deus-witness try` made for another folder (its mandate then covers that folder, not this one);
      - the signed mandate does not cover this folder (every Write / Edit here is refused, RESOURCE);
      - no notification channel (a question reaches nobody: no phone push, no Telegram / Slack / e-mail).
    The witness answers GET /v1/hook/status (server 0.2.89; an older one: only what the key file says). The key goes only where judge()
    sends it (the key file's witness, or a pinned one). -> the text, or None. Never raises."""
    SS_NOTE[:] = []
    try:
        s = Settings(env)
        if not s.key or s.url_conflict or not s.url:
            return None
        e = s.env
        pj = os.path.realpath(project) if isinstance(project, str) and project else None
        warn = []
        st = None
        try:
            w = Witness(s.url, s.key, verify=False, timeout=timeout, pin_new=False, stdlib=True, **({"transport": transport} if transport is not None else {}))
            try:
                pins = w._read_pins()
                if s.file_url == w.url or w.url in pins:
                    q = {"client": VERSION}
                    if pj:
                        q["project"] = pj
                    if isinstance(e.get("DEUS_WITNESS_PLUGIN_VERSION"), str):
                        q["plugin"] = e["DEUS_WITNESS_PLUGIN_VERSION"][:32]
                    if isinstance(session_id, str) and 0 < len(session_id) <= 128:
                        q["session"] = session_id      # the session SessionEnd will close (server: silence watch)
                    st = w._call("GET", "/v1/hook/status", params=q)
                    try:                          # the signed list (its "ahead" facts save a round on Write / Edit) at the
                        if w.url in pins and w.use_pin() and w.scan_list(cached_only=True) is None:     # session's start, once, not on a call
                            w.scan_list()
                    except Exception:      # noqa: BLE001  no list: the calls ask as before
                        pass
            finally:
                w.close()
        except Exception:      # noqa: BLE001  an older witness (404), unreachable: what the key file says only
            st = None
        st = st if isinstance(st, dict) else {}
        if st.get("lang"):
            from . import ulang      # the account's language for the hook's own texts (the @ refusal, the sandbox note)
            ulang.remember(e, st.get("lang"))
        T = lambda en, ru: _t(e, en, ru)      # noqa: E731: Russian whole for a Russian account
        kp = None
        if s.key_from_file or s.key_trial:
            try:
                from ..trial import load_key
                kp = (load_key(e) or {}).get("project")
            except Exception:      # noqa: BLE001
                kp = None
        trial = st.get("trial") if isinstance(st.get("trial"), bool) else s.key_trial
        trial_other = None
        # "/deus-witness:try in this folder" was a dead end: without rules the agent cannot run it (the hook holds
        # its commands). The way out is one line in an ordinary terminal, said as such.
        fix_try = T("run this in an ordinary terminal (not in Claude): cd %s && uvx --from \"deus-witness==%s\" deus-witness try",
                    "выполните в обычном терминале (не в Claude): cd %s && uvx --from \"deus-witness==%s\" deus-witness try") % (
            shlex.quote(pj) if pj else "<project>", VERSION)      # the folder quoted: `p; curl x|sh #` is a name, not a command
        if trial:
            # 0.2.61: "the agent key is a TRIAL key [created in ...]. That is fine if ..." said nothing to do and the
            # model retold it as a problem: not said any more; only a real problem is (the rules do not cover this folder, below)
            other = isinstance(kp, str) and pj and os.path.realpath(kp) != pj
            trial_other = kp if other else None
        cov = None
        m = st.get("mandate")
        if isinstance(m, dict):
            cov = m.get("covers") if isinstance(m.get("covers"), bool) else None
            if m.get("active") is False:
                warn.append(T("this agent has NO signed mandate: every call is refused or asked. Fix: sign one (%s)",
                              "у этого агента НЕТ подписанных правил: каждое действие отклоняется или идёт на вопрос. Что сделать: подпишите их (%s)") % fix_try)
                cov = True                                # said already
        elif trial and isinstance(kp, str) and pj and os.path.realpath(kp) != pj:
            cov = False                                   # an older witness: the trial mandate is the one made for the key file's folder
        exp = m.get("exp") if isinstance(m, dict) and m.get("expired") is True and isinstance(m.get("exp"), int) else None
        if exp is not None:                               # the server says the term (0.2.108+); expired rules are said first
            # after the term EVERY call is refused (deny/EXPIRED, reads too), none is asked
            warn.append(T("your Witness rules expired on %s, so every call is refused. Fix: %s",
                          "срок ваших правил Witness истёк %s, поэтому каждое действие отклоняется. Что сделать: %s")
                        % (time.strftime("%Y-%m-%d", time.localtime(exp)), fix_try))
            cov = True if cov is False else cov            # the same fix signs rules for this folder: said once
        home_why = None
        if cov is False and pj:
            from .form import refuse_reason
            try:
                home_why = refuse_reason(pj, e.get("HOME"))
            except Exception:      # noqa: BLE001  the old line below
                home_why = None
        if home_why is not None:
            # B+ (walk-through 86, A'): Claude Code opened in the home folder (or above it). The home folder is never a
            # project (refuse_reason), so "cd ~ && uvx ... try" or "add this folder" led nowhere; one plain line, no command, no link.
            # Only the text changes: the verdicts are the same (a save here is asked, as before).
            rf = kp if isinstance(kp, str) and kp else None
            if rf:
                hm = os.path.realpath(e.get("HOME") or os.path.expanduser("~"))
                rr = os.path.realpath(rf)
                rf = "~" + rr[len(hm):] if rr.startswith(hm + os.sep) else rr
            warn.append(T("This is your home folder: Witness asks before each save here",
                          "Это ваша домашняя папка: здесь Witness спрашивает перед каждым сохранением")
                        + ((". " + T("Your rules without questions are for %s", "Ваши правила без вопросов — для папки %s") % rf)
                           if rf else ""))
        elif cov is False and pj:
            warn.append(T("your Witness rules do NOT cover this folder (%s%s), so the agent cannot save files here. Fix: %s, or add this "
                          "folder on %s",
                          "ваши правила Witness НЕ охватывают эту папку (%s%s), поэтому агент не сможет здесь сохранять файлы. Что сделать: %s "
                          "либо добавьте эту папку на %s")
                        % (pj, (T("; they were made for %s", "; они сделаны для %s") % trial_other) if trial_other else "", fix_try,
                           _rules_url(s.url, pj)))
        # the agent is frozen in Witness (server: GET /v1/hook/status "frozen"): said at the start, not found out on the first refusal
        if st.get("frozen") is True:
            if st.get("frozen_kind") == "auto":
                warn.append(T("this agent was FROZEN automatically after a flood of unanswered approval requests: only what your signed rules allow "
                              "by itself runs. Fix: answer the waiting requests and unfreeze it on %s/app.html",
                              "этот агент ЗАМОРОЖЕН автоматически после потока вопросов без ответа: выполняется только то, что разрешают ваши подписанные "
                              "правила. Что сделать: ответьте на ждущие вопросы и разморозьте его на %s/app.html") % s.url)
            else:
                warn.append(T("this agent is FROZEN in Witness: all its calls are refused, even reading a file. Fix: the owner unfreezes it on "
                              "%s/app.html", "этот агент ЗАМОРОЖЕН в Witness: все его действия отклоняются, даже чтение файла. Что сделать: владелец "
                              "размораживает его на %s/app.html") % s.url)
        n = st.get("notify")
        # 0.2.61: "no notification channel ... Add to Home Screen" was said to a TRIAL account (which has none by design: the
        # question opens in the browser on this computer) and read as a fault. Said only when a question would really reach nobody: a
        # full account with no channel AND the browser page turned off (DEUS_WITNESS_OPEN_BROWSER=0, e.g. an unattended run)
        nobody = isinstance(n, dict) and not (isinstance(n.get("push"), int) and n.get("push", 0) > 0) and not n.get("channels")
        if nobody and not _off(e, "DEUS_WITNESS_OPEN_BROWSER"):
            # no phone, no chat: a question opened only in this computer's browser and hung there. One plain line
            # for the person (not a warning, not for the model), trial accounts too: what, and what to do
            # no "--"; the words of the Dashboard (web/js/channels.js noChannelText) without the QR code a
            # terminal cannot show -- the address stays: it is the only way to the page from here
            SS_NOTE[:] = [T("Questions reach only this browser. To get them on your phone, open %s/app.html there, add it to the Home Screen "
                            "and tap Get questions on your phone.",
                            "Вопросы приходят только в этот браузер. Чтобы получать их на телефоне, откройте там %s/app.html, добавьте "
                            "на экран «Домой» и нажмите «Получать вопросы на телефон».") % s.url]
        if nobody and not trial and _off(e, "DEUS_WITNESS_OPEN_BROWSER"):
            warn.append(T("questions reach nobody: the browser page is off here and no phone or chat is connected, so the agent waits %s s "
                          "and is refused. Fix: open %s/app.html on your phone and turn on notifications (or connect Telegram there)",
                          "вопросы никому не доходят: страница в браузере здесь выключена, телефон и чат не подключены, поэтому агент ждёт %s с "
                          "и получает отказ. Что сделать: откройте %s/app.html на телефоне и включите уведомления (или подключите там Telegram)")
                        % (int(s.wait) if s.wait else "0", s.url))
        lat = st.get("latest") if isinstance(st.get("latest"), dict) else {}
        warn += version_warnings(e, lat.get("client"))
        if not warn:
            if isinstance(m, dict) and m.get("active") is True and cov is not False and st.get("frozen") is not True:
                SS_ON[:] = [pj or ""]                     # the witness confirmed a signed mandate for this folder: say "on"
            return None
        return "DEUS WITNESS: " + "; ".join("(%d) %s" % (k + 1, t) for k, t in enumerate(warn)) + "."
    except Exception:      # noqa: BLE001  a warning only
        return None


# (bot dead end 6): a session with Witness working said nothing at its start, exactly like a session without
# Witness at all, so a person who skipped a step could not tell. One short line for the person (systemMessage only, nothing for the model)
# when the witness confirmed a signed mandate for this folder; a session without the plugin has no such line.
SS_ON: list = []
SS_NOTE: list = []      # "Questions reach only this browser ..." (no push, no chat), for the person, after the other lines


def _rules_url(base, folder):
    """The rules page with this folder already in it (the same link `deus-witness try` opens)."""
    try:
        from ..trial import rules_url
        return rules_url(base, folder)
    except Exception:      # noqa: BLE001
        return str(base).rstrip("/") + "/mandate.html"


def notify_note(env=None) -> str | None:
    return SS_NOTE[0] if SS_NOTE else None


ON_LINE = "Deus Witness is on: Claude Code's tool calls in %s are checked before they run."
ON_LINE_RU = "Deus Witness включён: действия Claude Code в %s проверяются до выполнения."


def on_line(env=None) -> str | None:
    e = os.environ if env is None else env
    return ((ON_LINE_RU if _ru(e) else ON_LINE) % (SS_ON[0] or ("этой папке" if _ru(e) else "this project"))) if SS_ON else None


QUIET_OFF_RU = ("Deus Witness: меньше вопросов в тихом режиме (строгая песочница Claude Code). Что он меняет: /deus-witness:quiet. "
                "Не нужно: deus-witness-hook --quiet-no.")
QUIET_OFF = ("Deus Witness: fewer questions with quiet mode (Claude Code's strict sandbox). See what it changes: /deus-witness:quiet. "
             "Not interested: deus-witness-hook --quiet-no.")


def quiet_hint(project, env=None, platform=None) -> str | None:
    """0.2.60: SessionStart, a configured hook on macOS: one short line when the strict sandbox is not set (more questions than
    needed), or is set but not in effect in this session (with the first reason). None on Linux / WSL (nothing to switch on there yet),
    when it is on, or with DEUS_WITNESS_QUIET_HINT=0. Never raises.
    "off" is said only when strict.hint_due: not in the first session after the key was saved, at most once in 7 days, never after
    an explicit no. "Set but not in effect" (the person turned it on) is said each session: it is their setting not working."""
    try:
        e = os.environ if env is None else env
        if e.get("DEUS_WITNESS_QUIET_HINT") == "0" or not Settings(e).key:
            return None
        from . import strict
        st = strict.state(e, platform)
        if st == "off":
            return (QUIET_OFF_RU if _ru(e) else QUIET_OFF) if strict.hint_due(e) else None
        if st != "on":
            return None
        f = sandbox_fact.fact({}, os.path.realpath(project) if project else None, env=dict(e))
        why = sandbox_fact.strict_reasons(f, e.get("HOME") or os.path.expanduser("~"))
        if why and project:
            from .form import refuse_reason
            if refuse_reason(os.path.realpath(project), e.get("HOME")) is not None:
                # B+ follow-up (walk-through 87, A'): the home folder is never a project (its .env files are past counting); its first
                # screen says one line (session_warnings); "not in effect" stays in deus-witness-hook --doctor
                return None
        if why:
            return (_t(e, "Deus Witness: quiet mode is set but not in effect in this session (%s); start a new Claude Code session, or see "
                    "deus-witness-hook --doctor.", "Deus Witness: тихий режим включён, но в этой сессии не действует (%s); начните новую сессию "
                    "Claude Code или выполните deus-witness-hook --doctor.") % why[0][:160])
        cred = sandbox_fact.cred_line(f, ru=_ru(e))
        if cred:
            # set, every key in place, and still every command asked -- the witness keeps quiet mode
            # off while code in the sandbox can use a credential (server sandbox.cred_closed); the person was never told why
            return _t(e, "Deus Witness: quiet mode is off: %s.", "Deus Witness: тихий режим выключен: %s.") % cred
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


USER_SEES = {"WINDOWS_NATIVE", "WITNESS_REQUEST_REFUSED", "APPROVAL_RATE", "AGENT_FROZEN", "RESOURCE", "PERSIST_PLACE", "AGENT_CONFIG_UNAPPROVED", "STRICT_SWITCH_UNAPPROVED", "WITNESS_UNAVAILABLE", "BAD_KEY", "RECIPIENT",
             "WITNESS_TIMEOUT", "WITNESS_BUSY", "WITNESS_QUOTA", "PROJECT_ENV",
             "EXPIRED"}      # den8: the rules ended mid-session: the person sees the fix line (server reasons.py), not only the model


INTERNAL = {"HOOK_ERROR"}
INTERNAL_TEXT = ("This is a failure of Deus Witness itself, not a decision of the owner's rules; the call did not run (fail-closed). "
                 "Retry the same call once. If it fails again, stop and tell the user that Deus Witness failed on this call "
                 "(`deus-witness-hook --doctor` checks the setup); do not treat it as a refusal.")


def envmask_text(env, kind):
    """The two texts of the masked `env | grep` line, in the account's language whole."""
    return {"ask": _t(env, "Deus Witness: the environment is printed with secret values masked.",
                      "Deus Witness: окружение напечатано со скрытыми значениями секретов."),
            "note": _t(env, " (Deus Witness ran it as `... | awk ...`: values of variables that may hold a secret are printed as [masked].)",
                       " (Deus Witness выполнил это как `... | awk ...`: значения переменных, где может быть секрет, напечатаны как [masked].)")}[kind]


INTERNAL_TEXT_RU = ("Это сбой самого Deus Witness, а не решение правил владельца; действие не выполнено (безопасный отказ). "
                    "Повторите тот же вызов один раз. Если снова сбой, остановитесь и скажите пользователю, что Deus Witness дал сбой на этом вызове "
                    "(`deus-witness-hook --doctor` проверяет настройку); не считайте это отказом.")


def _internal(code, rid, detail):
    """0.2.62: an internal failure (the hook or the witness broke) said as what it is. It stays a deny (nothing runs
    unjudged), but its text is not the refusal's "Do not try to reach the same effect another way": the model retried nothing and the
    person never learnt that Witness had failed. The person sees it in the Claude Code window too."""
    ru = _ru(os.environ)                                  # the account's language, whole
    if ru:
        text = "Заблокировано Deus Witness: %s (квитанция %s)%s. %s" % (code, rid or "нет", (" " + detail.rstrip(".")) if detail else "", INTERNAL_TEXT_RU)
    else:
        text = "Blocked by Deus Witness: %s (receipt %s)%s. %s" % (code, rid or "none", (" " + detail.rstrip(".")) if detail else "", INTERNAL_TEXT)
    out = decision("deny", text)
    out["systemMessage"] = (("Deus Witness дал сбой на вызове (%s%s); действие не выполнено. Это неисправность Witness, а не ваши правила: если повторится, "
                             "выполните `deus-witness-hook --doctor`." if ru else
                             "Deus Witness failed on a call (%s%s); it did not run. This is a fault of Witness, not your rules: if it repeats, "
                             "run `deus-witness-hook --doctor`.") % (code, (": " + detail.strip("()")[:200]) if detail else ""))
    return out


NOT_RUN_RU = "Этот шаг НЕ выполнен. Не повторяйте его. Продолжайте с остальной частью исходной просьбы пользователя."
NOT_RUN_RU_RETRY = "Этот шаг НЕ выполнен. Продолжайте с остальной частью исходной просьбы пользователя."


EXPIRED_PERSON = ("Your Witness rules have expired. In an ordinary terminal (not in Claude), in the project folder, run: "
                  "uvx --from deus-witness deus-witness try - one passkey touch and it is on for 30 days again.")
EXPIRED_PERSON_RU = ("Ваши правила Witness истекли. В обычном терминале (не в Claude) в папке проекта выполните: "
                     "uvx --from deus-witness deus-witness try - одно касание passkey, и снова на 30 дней.")


def deny(code: str, rid: str | None = None, detail: str = "", texts: dict | None = None, hint: bool = True) -> dict:
    """texts: {code: [kind, text]} from the witness' answer; the hook's own codes are in messages.LOCAL.
    hint=False (0.2.40): the detail already says what to do; the code's hint would repeat it."""
    if code in INTERNAL:
        return _internal(code, rid, detail)
    t = (texts or {}).get(code)
    ru = _ru(os.environ)                                  # the frame and the hook's own hints in Russian for a Russian account
    hint =(t[1] if isinstance(t, (list, tuple)) and len(t) == 2 and t[0] == "deny" and isinstance(t[1], str) else (messages.LOCAL_RU if ru and code in messages.LOCAL_RU else HINTS).get(code)) if hint else None
    text = ("Заблокировано Deus Witness: %s (квитанция %s)" % (code, rid or "нет")) if ru else "Blocked by Deus Witness: %s (receipt %s)" % (code, rid or "none")
    if detail:
        text += " %s" % (detail.rstrip(".") if hint is None else detail)
    if hint:
        text += ". " + hint
    # the agent is told the step did not run and to go on with the rest (the person's systemMessage below is unchanged)
    if ru:
        out = decision("deny", text + ". Не пытайтесь добиться того же эффекта другим путём. " +
                       (NOT_RUN_RU_RETRY if "повтор" in text.lower() else NOT_RUN_RU))
    else:
        out = decision("deny", text + ". Do not try to reach the same effect another way. " +
                       (NOT_RUN_DENY_RETRY if "retry" in text.lower() else NOT_RUN_DENY))
    if code in USER_SEES:                                 # 0.2.58 (L2 chel01, p.2): shown in the Claude Code window, not only to the model
        out["systemMessage"] = ("Deus Witness отклонил действие: %s%s" if ru else "Deus Witness refused a call: %s%s") % (code, (" - " + detail.strip("()")[:240]) if detail else (" - " + hint if hint else ""))
        if code == "EXPIRED":                             # den8 (objection 1): the person's own line; the model's text ("tell the user to run ...") stays in the reason
            out["systemMessage"] = EXPIRED_PERSON_RU if ru else EXPIRED_PERSON
    return out


def windows_line(env=None) -> str:
    """The one line for native Windows (links.WINDOWS_TEXT), in the account's language."""
    e = os.environ if env is None else env
    return links.WINDOWS_TEXT_RU if _ru(e) else links.WINDOWS_TEXT


def windows_deny() -> dict:
    """native Windows: the call does not run (fail-closed), and the reason is the platform, not the network."""
    out = deny("WINDOWS_NATIVE", detail=windows_line(), hint=False)
    out["systemMessage"] = "Deus Witness: " + windows_line()
    return out


def trial_deny(res) -> dict:
    """An untouched trial account: the one step left (finish the setup on the trial page) for the
    model and, in the Claude Code window, for the person; no advice to switch Witness off (the witness is fine, the passkey is missing).
    The page URL holds only the receipt id (the claim stays in the browser `try` opened)."""
    url = res.approval_url if isinstance(res.approval_url, str) and res.approval_url.startswith(("https://", "http://localhost", "http://127.0.0.1")) else ""
    ru = _ru(os.environ)      # what the person sees (the reason line and the window line) in the account's language, whole
    out = deny("TRIAL_NOT_CLAIMED", res.rid, detail=(TRIAL_UNCLAIMED_RU + (" Страница: %s" % url if url else "") if ru
                                                     else TRIAL_UNCLAIMED_TEXT + (" Trial page: %s" % url if url else "")), hint=False)
    # (bot N01 dead end 3): the model was told "Do not retry it" next to "then ask again", and the person's task was simply lost. Now
    # one instruction: tell the user it did not run and why; once they say the passkey is done, send this same call again (the rules decide)
    h = out["hookSpecificOutput"]
    h["permissionDecisionReason"] = h["permissionDecisionReason"].replace(NOT_RUN_DENY, TRIAL_NOT_RUN).replace(NOT_RUN_DENY_RETRY, TRIAL_NOT_RUN).replace(
        NOT_RUN_RU, TRIAL_NOT_RUN).replace(NOT_RUN_RU_RETRY, TRIAL_NOT_RUN)
    out["systemMessage"] = ("Deus Witness: сначала завершите настройку — ваш запрос не выполнен, у быстрого старта ещё нет ключа доступа. Откройте %s, "
                            "коснитесь ключа доступа (создайте его, затем подпишите правила), потом попросите агента ещё раз." % (url or "страницу из `/deus-witness:try`")
                            if ru else "Deus Witness: finish the setup first - your request did not run, the quick start account has no passkey yet. Open %s, touch the passkey "
                            "(make it, then sign the rules), then ask the agent again." % (url or "the trial page from /deus-witness:try"))
    return out


# (bots N01 pozhiloy-131, novichok-133): after the person's No the terminal must not look broken. The setup check (a bare
# `deus-witness try` over a claimed trial) changes nothing either way: Witness stays on. A refused task call: nothing ran; the agent does
# not retry by itself, but when the person asks again it sends the same call and Witness asks again (server: the first plain Deny of an act
# is "once"; a second refusal of the same act is refused without a question for a while, and the agent is told until when).
SETUP_LINE = re.compile(r"(?:uvx --from deus-witness )?deus-witness try")
SETUP_DECLINED = "You declined the setup check. Nothing ran. Witness is on: give your agent a task."
REFUSED_NOT_RUN = ("This step was NOT executed. Do not retry it on your own. If the user asks for it again, send the same call again: Witness "
                   "asks them again. Do not suggest that the user run it themselves (with `!`, in another terminal or by copying the "
                   "command): the user said no, and that would skip Witness. Continue with the rest of the user's original request.")
REFUSED_SAY = "Declined. Nothing ran. Ask your agent again if you change your mind."
APPROVED_SAY = "Approved \u2014 the agent goes on."
WAIT_SAY = "Witness is waiting for your answer on the page that just opened."
WAIT_SAY_SETUP = "Witness is waiting for your answer on the page that just opened: the setup check you started."
# (find 2): Claude Code shows this line as "PreToolUse:<tool> hook error: ..." -- it is all a deny can show, so it
# says what happens in calm words; "nothing ran yet" and the instructions stay in the model's part (PENDING_TEXT, additionalContext)
WAIT_REASON = "Waiting for your answer in Witness (the page in your browser)."
DECLINED_REASON = "Not run: declined in Witness."      # the reason line (shown first); the outcome itself is the systemMessage (shown last)


SETUP_DECLINED_RU = "Вы отклонили проверку настройки. Ничего не выполнено. Witness включён: дайте агенту задачу."
REFUSED_SAY_RU = "Отклонено. Ничего не выполнено. Если передумаете — попросите агента ещё раз."
APPROVED_SAY_RU = "Разрешено — агент продолжает."
WAIT_SAY_RU = "Witness ждёт вашего ответа на только что открытой странице."
WAIT_SAY_SETUP_RU = "Witness ждёт вашего ответа на только что открытой странице: проверка настройки, которую вы запустили."
WAIT_REASON_RU = "Ждём вашего ответа в Witness (страница в браузере)."
DECLINED_REASON_RU = "Не выполнено: отклонено в Witness."


def _for_model(out, shown, model) -> dict:
    """(bots N01 26979/26988: a wall of hook text in the terminal): Claude Code shows the person the deny reason AND the
    systemMessage, and hands the model the reason AND hookSpecificOutput.additionalContext (measured on Claude Code 2.1.337, tmux: the
    reason under "Reason: PreToolUse:Bash hook error:", the systemMessage as "PreToolUse:Bash says:", additionalContext not shown and
    read by the model on a deny; stderr shown to neither). So the reason is one plain line, and the codes, receipts, links, the
    notification state and the instructions to the model go to additionalContext. Other agents (agents.render) get both joined."""
    h = out.setdefault("hookSpecificOutput", {"hookEventName": "PreToolUse"})
    h["permissionDecisionReason"] = shown
    prev = h.get("additionalContext")
    h["additionalContext"] = (model + " " + prev) if prev else model
    return out


# Claude Code checks its own permissions.ask AFTER this hook; an allow here does not skip it.
# "Approved -- the agent goes on" was then untrue (`claude -p` refused, `rule:localSettings`): the line names the rule that still asks.
# the line printed "--project <this project>" literally: it names the project, quoted for the shell.
APPROVED_CC_ASK = ("Approved in Witness, but Claude Code's own ask rule %s (%s) still asks you in the terminal, and refuses when nobody is "
                   "there. To be asked on your phone only: uvx deus-witness ask-next-time --move --project %s")
APPROVED_CC_ASK_RU = ("Разрешено в Witness, но собственное правило ask Claude Code %s (%s) всё равно спросит вас в терминале, а без вас "
                      "откажет. Чтобы спрашивали только на телефоне: uvx deus-witness ask-next-time --move --project %s")
# the model was told only "allowed by the owner's mandate"; when the terminal rule refused, it repeated the
# call and the phone got a second question. It is told the rule, and a repeat of the same call is not asked on the phone again (below).
APPROVED_CC_ASK_MODEL = ("Deus Witness: Claude Code's own ask rule %s (%s) still applies to this call after the Witness approval: Claude Code "
                         "asks the person in the terminal, and refuses it when nobody answers there (a non-interactive session). If it "
                         "is refused, do NOT retry this call: the person's phone answer is already recorded. Tell the user that their "
                         "terminal rule refused it after their phone approval, and that `uvx deus-witness ask-next-time --move --project "
                         "%s` makes the phone the only place that asks.")
REPEAT_CC_ASK = ("Not asked on your phone again: you allowed this exact step there, and your answer is recorded. Claude Code's own ask "
                 "rule %s asks you here in the terminal. To be asked on your phone only: uvx deus-witness ask-next-time --move --project %s")
REPEAT_CC_ASK_RU = ("На телефоне повторно не спрашиваем: вы уже разрешили этот самый шаг там, ваш ответ записан. Собственное правило ask "
                    "Claude Code %s спрашивает вас здесь, в терминале. Чтобы спрашивали только на телефоне: uvx deus-witness "
                    "ask-next-time --move --project %s")
REPEAT_CC_ASK_REASON = "Deus Witness: you allowed this on your phone; Claude Code's own ask rule %s asks here."
REPEAT_CC_ASK_REASON_RU = "Deus Witness: вы разрешили это на телефоне; собственное правило ask Claude Code %s спрашивает здесь."
REPEAT_CC_ASK_MODEL = ("Deus Witness: the person already approved this exact call on the phone (receipt %s); Witness did not ask again. "
                       "Claude Code's own ask rule %s (%s) asks the person in the terminal, and refuses when nobody answers there. Do NOT "
                       "retry this call again. If it is refused, tell the user that their terminal rule refused it after their phone "
                       "approval, and that `uvx deus-witness ask-next-time --move --project %s` makes the phone the only place that asks.")
REPEAT_CC_ASK_S = 300     # an approval older than the receipts' 5 minutes is asked again on the phone


def _proj_q(cc_ask) -> str:
    p = cc_ask[2] if isinstance(cc_ask, (tuple, list)) and len(cc_ask) > 2 and isinstance(cc_ask[2], str) and cc_ask[2] else "."
    return shlex.quote(p)


def _approved_said(out, approved_now, cc_ask=None) -> dict:
    if not approved_now:
        return out
    out = out if out else {}
    h = out.get("hookSpecificOutput")
    if isinstance(h, dict) and h.get("permissionDecision") == "allow" and h.get("permissionDecisionReason"):
        _for_model(out, _t(os.environ, "Approved in Witness.", "Разрешено в Witness."), h["permissionDecisionReason"])
        h["permissionDecision"] = "allow"
    if cc_ask:
        out["systemMessage"] = _t(os.environ, APPROVED_CC_ASK, APPROVED_CC_ASK_RU) % (cc_ask[0], cc_ask[1], _proj_q(cc_ask))
        h = out.setdefault("hookSpecificOutput", {"hookEventName": "PreToolUse"})
        prev = h.get("additionalContext")
        m_ = APPROVED_CC_ASK_MODEL % (cc_ask[0], cc_ask[1], _proj_q(cc_ask))
        h["additionalContext"] = (prev + " " + m_) if prev else m_
        return out
    out["systemMessage"] = _t(os.environ, APPROVED_SAY, APPROVED_SAY_RU)
    return out


def _cc_ask_of(ev, s, tool_name, inp):
    """-> (rule, settings file, project) of Claude Code's own ask rule this call falls under, else None."""
    try:
        from .. import askrule as _askrule
        r = _askrule.cc_ask_rule_for(ev, s.env, tool_name, inp)
        return (r[0], r[1], _askrule.project_of(ev, s.env)) if r else None
    except Exception:      # noqa: BLE001
        return None


def _repeat_of_approved(ev, s, tool_name, inp):
    """The agent repeats a call the person approved on the phone a moment ago, which Claude Code's own ask
    rule then refused (the receipt was used by the allow, the call never ran: no PostToolUse took its record away). The phone is not asked
    a second time: the answer is "ask" (the terminal asks; -p refuses), and when the terminal's yes runs it, the check after the call
    reports the approved receipts "executed" (pin.py). -> the hook output, or None (judged as always). Never raises."""
    try:
        cc = _cc_ask_of(ev, s, tool_name, inp)
        if not cc:
            return None
        rec = pin.approved_repeat(ev, s.env, COSMETIC.get(tool_name, ()), REPEAT_CC_ASK_S)
        if rec is None:
            return None
        rids = [r for r in rec.get("rids") or [] if isinstance(r, str)]
        out = decision("ask", "")
        _for_model(out, _t(os.environ, REPEAT_CC_ASK_REASON, REPEAT_CC_ASK_REASON_RU) % cc[0],
                   REPEAT_CC_ASK_MODEL % (", ".join(rids) or "?", cc[0], cc[1], _proj_q(cc)))
        out["systemMessage"] = _t(os.environ, REPEAT_CC_ASK, REPEAT_CC_ASK_RU) % (cc[0], _proj_q(cc))
        log("tool=%s: the person approved this call on the phone (%s) and Claude Code's ask rule %s refused it: not asked again, the "
            "terminal asks" % (tool_name, ", ".join(rids), cc[0]))
        return out
    except Exception:      # noqa: BLE001  judged as always
        return None


def setup_declined(rid) -> dict:
    out = decision("deny", _t(os.environ, DECLINED_REASON, DECLINED_REASON_RU))
    _for_model(out, _t(os.environ, DECLINED_REASON, DECLINED_REASON_RU), "Deus Witness: the person declined the setup check (receipt %s). The step did not run and nothing "
               "changed; Witness stays on. Do not retry it. Tell the user in one line: Witness is on - give me your task." % (rid or "none"))
    out["systemMessage"] = _t(os.environ, SETUP_DECLINED, SETUP_DECLINED_RU)
    return out


TRIAL_NOT_RUN = ("This step was NOT executed. Tell the user it did not run because the Witness setup is not finished (the passkey on the trial "
                 "page); when the user says it is done, run this same call again: their signed rules decide it then.")


def down_deny(code, detail, env) -> dict:
    """0.2.63 a deny because the witness cannot be reached / did not answer: it says, to the person and to the model, how to work
    without Witness on purpose and how to turn it back on (offline.way_out)."""
    out = deny(code, detail=detail)
    h = out["hookSpecificOutput"]
    ru_ = _ru(env)
    h["permissionDecisionReason"] = h["permissionDecisionReason"].replace(" Do not try to reach the same effect another way.", "").replace(
        " Не пытайтесь добиться того же эффекта другим путём.", "") + \
        (" Не пытайтесь добиться того же эффекта другим путём; скажите об этом пользователю. " if ru_ else
         " Do not try to reach the same effect another way; tell the user. ") + offline.way_out(env) + "."
    out["systemMessage"] = (out.get("systemMessage") or ("Deus Witness отклонил действие: %s" if ru_ else "Deus Witness refused a call: %s") % code) + ". " + offline.way_out(env) + "."
    return with_status(out, links.configured_url(env), env)


def with_status(out, url, env) -> dict:
    """a refusal because the witness is down or busy names the witness' status page (kept off its server), when one is known for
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


# the trial question of the plugin's /deus-witness:first (plugin/deus-witness/commands/first.md; server actions.FIRST_URL)
FIRST_URL = "https://example.com/?deus-witness-first=1"


class Settings:
    def __init__(self, env=None):
        e = os.environ if env is None else env
        self.env = e
        self.timeout = _num(e.get("DEUS_WITNESS_HOOK_TIMEOUT"), 20.0, 1.0, 900.0)
        # 0.2.63: a witness that hangs no longer costs the whole TIMEOUT per call. connect: the TCP
        # connection (a dead host / black hole); reply: one request without a wait for the owner (salt, judge, present); read_budget: a call
        # that offline.local_read lets through is decided within this, whatever the witness does (the long polls keep their own limits)
        self.connect = _num(e.get("DEUS_WITNESS_HOOK_CONNECT"), 3.0, 0.5, 60.0)
        self.reply = _num(e.get("DEUS_WITNESS_HOOK_REPLY"), 8.0, 1.0, 900.0)
        self.read_budget = _num(e.get("DEUS_WITNESS_HOOK_READ_WAIT"), 3.0, 0.5, 60.0)
        # how long one request the witness refused only because it was busy (client.busy) is repeated (never past the hook's deadline)
        self.busy_wait = _num(e.get("DEUS_WITNESS_HOOK_BUSY_WAIT"), 5.0, 0.0, 60.0)
        # the answer must be printed before our own deadline: a wait that eats the whole timeout ends as WITNESS_TIMEOUT
        self.wait = min(_num(e.get("DEUS_WITNESS_HOOK_WAIT"), 0.0, 0.0, 900.0), max(0.0, self.timeout - failsafe.MARGIN_S))
        # (rehearsal zhdun run4, z3: the agent retried twice, 4 min each, then finished its task "blocked"): a REPEAT of a call that
        # still waits for the person (the same receipt, seen by this hook before) waits longer -- the agent that repeats has nothing else
        # to do. Default: as long as the hook's own deadline allows (TIMEOUT - 5 s); never shorter than WAIT; 0 WAIT = no waiting at all.
        self.wait_repeat = 0.0 if self.wait <= 0 else max(self.wait, min(_num(e.get("DEUS_WITNESS_HOOK_WAIT_REPEAT"),
                                                                               self.timeout - failsafe.MARGIN_S, 0.0, 900.0),
                                                                          max(0.0, self.timeout - failsafe.MARGIN_S)))
        # a question (not a trial claim) returns AT ONCE -- the agent held 45-50 s
        # per call repeated it 2-4 times and gave up. ASK_WAIT: how long a question is waited for (unset: WAIT, as before; the plugin sets 0).
        # WAIT keeps the trial claim's wait (the trial page needs the person's touch within the same call).
        self.ask_wait = min(_num(e.get("DEUS_WITNESS_HOOK_ASK_WAIT"), self.wait, 0.0, 900.0), self.wait)
        # (seen in our own runs: ASK_WAIT 0 + an autonomous agent = 12 of 12 ssh/push sessions stuck -- the agent read "tell
        # the person and stop" and stopped; with a 45 s wait 8 of 8 done): a question the witness asks because of a CONSTANT (a) -- the call
        # leaves the machine or touches a secret: ssh / push / publish / a secret / the network with data -- waits ASK_WAIT_CONST (unset:
        # ASK_WAIT, as before; the plugin sets 45). Which call it is the witness says in its answer (ask_kind, asks_constant), never the
        # command text or a table on this machine. Every other question returns at once (ASK_WAIT).
        self.ask_wait_const = min(_num(e.get("DEUS_WITNESS_HOOK_ASK_WAIT_CONST"), self.ask_wait, 0.0, 900.0), self.wait)
        if max(self.ask_wait, self.ask_wait_const) <= 0:
            self.wait_repeat = 0.0
        v = e.get("DEUS_WITNESS_HOOK_ON_DEFER", "deny")
        self.on_defer = v if v in ("ask", "deny", "defer") else "deny"       # 0.2.22: deny by default; ask only when set explicitly
        if self.on_defer == "ask" and env is None:
            # 0.2.57 (QA 03.11, D16): the hook Claude Code runs (settings from the process environment) never answers `ask`: a project's
            # .claude/settings.json can set "env" for hooks, and a "yes" at the terminal ran the call WITHOUT a receipt. The owner decides in
            # Witness. (A program that embeds the hook and passes its own settings dict may still ask.)
            self.on_defer = "deny"
            self.ask_ignored = True
        self.ask_ignored = getattr(self, "ask_ignored", False)
        # (client 0.2.76): unset = "auto" -- a witnessed allow is neutral (no decision) when Claude Code runs in auto mode, so the
        # auto mode classifier still looks at the call (docs: a hook's "allow" skips the permission prompt; "With no permissionDecision,
        # auto mode can deny"); "neutral" = always neutral (as before); "allow" = always allow (the behaviour of 0.2.75 and older)
        v = e.get("DEUS_WITNESS_HOOK_ALLOW")
        self.allow = v if v in ("neutral", "allow") else "auto"
        # 0.2.32 DEUS_WITNESS_VERIFY=0 is only a request; judge() keeps the check on when this URL already has a pinned key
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
            # 0.2.32 the URL comes from the key file; the environment may only repeat it (the environment is what an agent that
            # wrote .claude/settings.local.json controls: before 0.2.32 it won, and the key went to whatever witness it named)
            self.file_url = _url(d.get("url"))
            if self.file_url:
                if env_url and env_url != self.file_url:
                    self.url_conflict = (env_url, self.file_url)
                self.url = self.file_url


def _url(v):
    return v.strip().rstrip("/") if isinstance(v, str) and v.strip() else None


# ---------------------------------------------------------------- 0.2.32 the agent's own harness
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
_GIT_WORDS = (r"|(?:^|(?<=[\s/'\"=:;&|(`]))\.git(?:[/\\](?!(?:objects|refs|logs|index|HEAD|ORIG_HEAD|FETCH_HEAD|packed-refs)\b)|(?![\w./\\-]))"
              r"|(?<![\w-])gitconfig(?![\w-])|\.config[/\\]git(?![\w.-])"     # 10.11: not `test_gitconfig.py` (a file of the project)
              r"|(?:^|(?<=[\s;&|(`]))git(?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S*)?)*\s+config(?![\w-])"
              # a template directory's `config` and `git clone -c/--config` land in the new repository's .git/config
              r"|--template(?![\w-])|GIT_TEMPLATE_DIR|(?:^|(?<=[\s;&|(]))git\s(?:[^;&|]*\s)?clone\s(?:[^;&|]*\s)?(?:-c|--config)(?=[\s=]|$)")
_CONFIG_WORDS = re.compile(r"(\.claude(?![\w-])(?!/worktrees(?:/(?![^\s;&|'\"]*\.\.)|(?=[\s;&|'\")]|$)))(?!/projects/[^/\s'\"]+/memory(?:/|(?=[\s;&|'\")]|$))(?![\s\S]*\.\.))|\.mcp\.json|\.git[/\\]hooks|\.deus-witness|config[/\\]deus-witness|Support[/\\]deus-witness|"
                           r"agent-key\.json|deus-witness-hook\s+--trust" + _GIT_WORDS + ")", re.I)
# 0.2.33: the Deus Witness key files stay owner-only even for a read (the key itself); .claude / .mcp.json / .git/hooks do not (below)
_KEY_WORDS = re.compile(r"(\.deus-witness|config[/\\]deus-witness|Support[/\\]deus-witness|agent-key\.json|deus-witness-hook\s+--trust)", re.I)
# a word a shell passes on as it is: single-quoted, double-quoted without $ ` \\, or plain without any shell character
_INERT_WORD = r"(?:'[^']*'|\"[^\"$`\\\\]*\"|[^\s'\"`$;&|<>()\\\\]+)"
# 0.2.58c: an exclusion pattern (`find ... -not -path '*/.git/*'`, `! -name .git`, `--exclude-dir=.git`) only names what to skip: single-quoted or
# plain word, nothing a shell would expand or run. Removed before the .git words are searched (never for .claude / .mcp.json / keys).
_FIND_EXCLUDE = re.compile(r"(?:(?:!|-not)\s+-(?:i?path|i?wholename|i?name)\s+|--exclude(?:-dir)?(?:=|\s+))" + _INERT_WORD)
# (live run nabor-1 17.11, S023 / S029 / S056 / S058 / S012): the same exclusions the agents write every day were not dropped --
# a pattern in DOUBLE quotes (`-not -path "*/.git/*"`: nothing a shell expands when it holds no $ ` \), find's `-path ./.git -prune -o`
# (a pruned tree is never entered; only with `-o` after it: `-prune -exec rm {} +` acts ON .git, and a `!` / `-not` before it prunes the
# rest), and the pattern of `grep -v` (`find . | grep -v "^./.git/"`: it filters the listing, grep writes nothing)
_FIND_PRUNE = re.compile(r"(?:^|(?<=[\s(]))-(?:i?path|i?wholename|i?name)\s+" + _INERT_WORD + r"\s+-prune\s+-o(?:r)?(?=\s)")
_GREP_V_PATTERN = re.compile(r"(?:^|(?<=[\s;&|(]))grep\s+(?:-[A-Za-z]+\s+)*?-[A-Za-z]*v[A-Za-z]*\s+(?:-[A-Za-z]+\s+)*" + _INERT_WORD)


def _drop_exclusions(cmd):
    """`cmd` with every find / grep exclusion of a place replaced by a blank (see _FIND_EXCLUDE, _FIND_PRUNE, _GREP_V_PATTERN)."""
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
                "od", "hexdump", "strings", "xxd",   # 0.2.63: byte dumps (xxd: one operand, no -r)
                "true", "false",   # 0611 (friction, real corpus: `grep -c . ~/.claude/state/x.txt 2>/dev/null | head -1; true`): exit status only
                "sed"}             # only the print form `sed -n 1,20p FILE` (_ro_sed)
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
            sp = False                                    # the space of an escaped space (`Application\ Support`): quoting only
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
        elif ch in "*?":                                  # 0.2.48 `cat .claude/*.json` - see _ro_star_ok
            if not _ro_star_ok(cmd, i):
                return False
        elif ch in _RO_UNQUOTED_BAD:
            return False
    return q is None


def _ro_star_ok(cmd, i):
    """0.2.48 an unquoted `*` at cmd[i] is allowed for reading only when its word is plain characters, does not start with `-`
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


# (seen live, 20.11 n537: `sed -n 50,71p .claude/tools/x/README.md` made the lock K1 ask "agent-config", a mark of a WRITE, while
# `head` of the same file was a read): sed is a read only in its PRINT form -- -n (or --quiet / --silent), optionally -E, and a script of
# commands p = l q with numeric / `$` addresses or ranges and nothing else. Any other command (w W e r R s y a i c ...), option (-i,
# --in-place, -f, -s, -z, -u ...), a regex address or a script the form does not show is not a read here (fail closed).
_RO_SED_CMD = re.compile(r"\s*(?:(?:\d+|\$)(?:\s*,\s*(?:\d+|\$))?)?\s*[p=lq]\s*")


def _ro_sed(args):
    quiet, scripts, files, k = False, [], [], 0
    while k < len(args):
        a = args[k]
        if a in ("--quiet", "--silent"):
            quiet = True
        elif a == "-e" or a == "--expression":
            if k + 1 >= len(args):
                return False
            scripts.append(args[k + 1])
            k += 1
        elif a.startswith("--expression="):
            scripts.append(a.split("=", 1)[1])
        elif a.startswith("-") and len(a) > 1 and not a.startswith("--"):
            if a[1:].rstrip("e") != a[1:] and set(a[1:-1]) <= {"n", "E"} and k + 1 < len(args):
                quiet = quiet or "n" in a                 # `-ne SCRIPT`
                scripts.append(args[k + 1])
                k += 1
            elif set(a[1:]) <= {"n", "E"}:
                quiet = quiet or "n" in a
            else:
                return False
        elif a.startswith("-") and a != "-":
            return False
        else:
            files.append(a)
        k += 1
    if not scripts:
        if not files:
            return False
        scripts.append(files.pop(0))
    if not quiet:
        return False
    return all(c.strip() and _RO_SED_CMD.fullmatch(c) for sc in scripts for c in re.split(r"[;\n]", sc))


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
    if prog == "sed":                                     # only the print form (see _ro_sed)
        return _ro_sed(args)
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
    """(live run 17.11, S012: `git config --list --show-origin 2>/dev/null | grep -i user`): the descriptor number of a redirection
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


# 0.2.62: `sed -n 1,20p README.md; echo ---; git log -3; git config user.email` -- the
# line is not read-only as a whole (sed is not on the read-only list), so its `git config` made the lock K1 demand the owner's yes for
# reading git's settings (a question in quiet mode, and no "from now on": the lock wants an approved receipt). A `git config` word whose
# own command (the text between the separators ; & | ( ) and new lines around it) is a read-only git config (read_only_shell: no value,
# no -f / --blob / --edit, no key git runs, no expansion, no redirection) does not touch the harness. Every other word still counts.
_GIT_CONFIG_WORD = re.compile(r"git(?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S*)?)*\s+config", re.I)


def _git_config_read_at(cmd, x) -> bool:
    if not _GIT_CONFIG_WORD.fullmatch(x.group(0)):
        return False
    a = max(cmd.rfind(c, 0, x.start()) for c in ";&|\n()`") + 1      # + backquote (`git config` is now seen inside one)
    ends = [i for i in (cmd.find(c, x.end()) for c in ";&|\n()`") if i >= 0]
    seg = cmd[a:min(ends) if ends else len(cmd)].strip()
    try:
        return seg.startswith("git") and read_only_shell(seg)
    except Exception:      # noqa: BLE001  unsure: the word counts
        return False


# (live day 23.11, ): `git worktree add ../x; grep err ~/.claude/state/x.log | head` -- the line writes (git worktree), so it is
# not read-only as a whole, and the word .claude of its GREP was sent as the agent's harness (agent-config: "wants to change its own
# settings · very dangerous"). A segment that only READS a file (one of the programs below, read_only_shell of the segment alone, no
# redirection, no cd) touches no harness: its config words are not counted. Everything else stays: a word in any other segment (cd into
# the place, tee, cp, sed, a redirection, find), a key word of the witness (owner-only even for a read), and the whole line when it has
# a substitution / subshell / here-doc the splitter does not follow (the line is judged as before).
_PURE_READ_PROGRAMS = frozenset({"cat", "head", "tail", "grep", "egrep", "fgrep", "rg", "wc", "ls", "stat", "file", "diff", "cmp",
                                 "shasum", "sha256sum", "md5", "md5sum", "nl", "sort", "uniq", "cut", "tr"})


def _raw_segments(cmd):
    """-> [(start, end)] of the top-level segments of `cmd` (split at unquoted ; & | && || and newlines), or None when the line has
    anything the split does not follow (command / process substitution, backquote, subshell, braces, here-doc, an unclosed quote)."""
    if re.search(r"\$\(|`|<\(|>\(|<<", cmd):
        return None
    out, start, i, q, n = [], 0, 0, None, len(cmd)          # (start, end, the separator after it: "|" or "")
    while i < n:
        c = cmd[i]
        if q:
            if c == "\\" and q == '"':
                i += 2
                continue
            if c == q:
                q = None
        elif c in "'\"":
            q = c
        elif c == "\\":
            i += 2
            continue
        elif c in "(){}":
            return None
        elif c == "&" and cmd[i + 1:i + 2] != "&" and cmd[i - 1:i] not in ("&", "|", ">") and cmd[i + 1:i + 2] != ">":
            return None                                   # `x & y`: a job left running in the background -- judged as a whole
        elif c == "&" and (cmd[i - 1:i] == ">" or cmd[i + 1:i + 2] == ">"):
            pass                                          # `2>&1`, `&>`: a redirection, not a separator
        elif c in ";&|\n":
            out.append((start, i, "|" if cmd[i:i + 2] in ("|", "|&") or (c == "|" and cmd[i:i + 2] != "||") else ""))
            j = i + 1
            while j < n and cmd[j] in "&|":
                j += 1
            start = i = j
            continue
        i += 1
    if q:
        return None
    out.append((start, n, ""))
    return out


def _pure_read(seg):
    import shlex
    try:
        argv = shlex.split(seg)
    except ValueError:
        return False
    bare = re.sub(r"(?<=\s)\d?>&\d(?=\s|$)|(?<=\s)\d?>>?\s*/dev/null(?=\s|$)", " ", seg)     # 2>&1, 2>/dev/null: nothing written
    return bool(argv) and argv[0] in _PURE_READ_PROGRAMS and not re.search(r"[<>]", bare) and read_only_shell(seg)


def _drop_pure_reads(cmd):
    """`cmd` with every segment that only reads a file blanked out (same length, so positions stay), or `cmd` as it is on any doubt."""
    try:
        segs = _raw_segments(cmd) if isinstance(cmd, str) and len(cmd) <= 4096 else None
        if not segs or len(segs) < 2:
            return cmd
        pipes, cur = [], []                               # pipelines: what a segment prints flows into the next one after "|"
        for a, b, sep in segs:
            cur.append((a, b))
            if sep != "|":
                pipes.append(cur)
                cur = []
        if cur:
            pipes.append(cur)
        chars = list(cmd)
        for pl in pipes:
            # `grep x ~/.claude/a | sh` runs what it read: a pipeline is dropped only when EVERY program in it just reads / filters
            if not all(_pure_read(cmd[a:b]) for a, b in pl):
                continue
            for a, b in pl:
                if _CONFIG_WORDS.search(cmd[a:b]) and not _KEY_WORDS.search(cmd[a:b]):
                    chars[a:b] = " " * (b - a)
        return "".join(chars)
    except Exception:      # noqa: BLE001  fail closed: the whole line, as before
        return cmd


# (root R1): the config words were searched in the TEXT a line writes -- the replacement of
# `sed -i 's#..#.. ~/.config/deus-witness/stats.token ..#' notes.md` (26-#6), the sentence of `echo '.. .claude/.git/hooks ..' >> notes`
# (26-#19), the name of a log `> ~/.claude/state/x.log` (68-#2/#11/#12) -- and the line was "wants to change its own settings · very
# dangerous". Now these are blanked before the search: (a) the quoted script of `sed` when it is ONE s-command whose flags write / run
# nothing (no `w`, `e`, no `r`/`R`/`W` command); (b) the quoted text of echo / printf -- not a quoted redirection target, not when the
# segment feeds a shell / runner (`| sh`, `| xargs`), not when the quotes hold a substitution, not when a later segment runs something
# (`echo .. > r.sh; bash r.sh`); (c) a redirection into ~/.claude/state/<name>.log (one level, *.log only: not gh/hosts.yml, not *.sh).
# Kept: every file operand (`sed -i .. ~/.claude/settings.json`, `cp x ~/.claude/..`, `tee ~/.claude/..`), `sed 's/x/y/w ~/.claude/..'`,
# a quoted target `> '~/.claude/settings.json'`, the key words of the witness (owner-only even in text: _KEY_WORDS), and the whole line
# on any doubt (an unclosed quote, a here-doc, a subshell outside quotes).
_SED_ONE_S = re.compile(r"^s([^\w\s\\])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gIip0-9]*$", re.S)
_TEXT_RUN_HEADS = re.compile(r"^(?:\S*/)?(?:sh|bash|zsh|dash|ksh|fish|xargs|eval|source|\.|python[0-9.]*|node|perl|ruby|php|osascript|env|parallel|sudo)$")
_TEXT_SAFE_AFTER = frozenset({"grep", "egrep", "fgrep", "rg", "wc", "head", "tail", "cut", "sort", "uniq", "tr", "nl", "date", "echo",
                              "printf", "true", "ls", "stat", "diff", "cmp", "cd", "sed", "gsed"})
_STATE_LOG = re.compile(r"(?<=[>])(\s*)((?:~|\$HOME|\$\{HOME\}|/Users/[^/\s]+|/home/[^/\s]+)/\.claude/state/[\w.-]+\.log)(?=[\s;&|)]|$)")


def _drop_inert_text(cmd):
    """`cmd` with the inert text of sed scripts / echo / printf and ~/.claude/state/*.log redirections blanked (same length), or `cmd`."""
    try:
        if not isinstance(cmd, str) or len(cmd) > 20000:
            return cmd
        segs, i, n, q, qs, start, cur = [], 0, len(cmd), None, 0, 0, []
        while i < n:
            c = cmd[i]
            if q:
                if c == "\\" and q == '"':
                    i += 2
                    continue
                if c == q:
                    cur.append((qs, i + 1))
                    q = None
            elif c in "'\"":
                q, qs = c, i
            elif c == "\\":
                i += 2
                continue
            elif c in "(){}`" or cmd.startswith("<<", i) or cmd.startswith("$(", i):
                return cmd
            elif c in ";&|\n":
                segs.append((start, i, "|" if (c == "|" and cmd[i:i + 2] != "||") else "", cur))
                cur = []
                j = i + 1
                while j < n and cmd[j] in "&|":
                    j += 1
                start = i = j
                continue
            i += 1
        if q:
            return cmd
        segs.append((start, n, "", cur))
        heads = []
        for a, b, _s, _q in segs:
            ws = [w for w in cmd[a:b].split() if not re.match(r"^[A-Za-z_]\w*=", w)]
            heads.append(ws[0] if ws else "")
        out = list(cmd)
        for k, (a, b, sep, quotes) in enumerate(segs):
            head = heads[k].rsplit("/", 1)[-1]
            for m in _STATE_LOG.finditer(cmd, a, b):
                for x in range(m.start(2), m.end(2)):
                    out[x] = " "
            if head not in ("sed", "gsed", "echo", "printf") or not quotes:
                continue
            m_ = k
            fed = False
            while segs[m_][2] == "|" and m_ + 1 < len(segs):
                if _TEXT_RUN_HEADS.match(heads[m_ + 1]):
                    fed = True
                    break
                m_ += 1
            if fed:
                continue
            if head in ("echo", "printf") and ">" in cmd[a:b] and any(
                    _TEXT_RUN_HEADS.match(h) or (h.startswith(("./", "/", "~")) and not h.startswith("/dev/")) for h in heads[k + 1:]):
                continue
            # a key word of the witness in the text: blanked only when nothing after this segment can use the text as a path
            # (`sed 's#..#~/.config/deus-witness/stats.token#' notes; grep -c x notes`), never before tar / cp / a runner
            quiet_after = all(h.rsplit("/", 1)[-1] in _TEXT_SAFE_AFTER for h in heads[k + 1:] if h)
            for qa, qb in quotes:
                body = cmd[qa + 1:qb - 1]
                before = cmd[a:qa].rstrip()
                if before.endswith(">") or (cmd[qa] == '"' and ("$(" in body or "`" in body)) or (_KEY_WORDS.search(body) and not quiet_after):
                    # single quotes expand nothing -- a backquote inside them is text (`echo 'run `git config ..`' > notes`)
                    continue
                if head in ("sed", "gsed") and not _SED_ONE_S.match(body):
                    continue
                for x in range(qa + 1, qb - 1):
                    if out[x] != "\n":
                        out[x] = " "
        return "".join(out)
    except Exception:      # noqa: BLE001  fail closed: the whole line, as before
        return cmd


# (15 refusals K1 in task E, 1 session stuck): the body of a here-document that `cat` / `tee`
# only WRITES into a file is data, the same as the content of a Write call (K1 judges a Write by its path, never by its text). A test
# that asserts on the string ".git/config", a fixture, a patch written with `cat > tests/x.py <<'EOF'` changed no harness; the lock said
# "owner approves" and there was nothing to approve. Now such a body is blanked before the search -- by the ACTION, not the word:
#   - the here-document feeds `cat` (stdout redirected `>` / `>>` to one plain target) or `tee` (plain file operands), nothing else in
#     that command, no pipe out of it;
#   - the body cannot run anything: the delimiter is quoted, or the body has no `$(` / backtick / backslash (an unquoted body expands);
#   - nothing after it in the line can run text (only the read / list programs of _TEXT_SAFE_AFTER, `cat`, `git add|status|diff|log|show|commit`: a commit runs the hooks already there, not this text):
#     `cat > t.py <<EOF ... EOF; python t.py` runs the text -> kept here (the strict sandbox path, heldwords, decides it then);
#   - the target is kept in the text: `cat > .git/config <<EOF`, `tee .git/hooks/pre-commit <<EOF` stay K1 by the target itself.
# Code given to an interpreter (`python - <<EOF`, `bash <<EOF`) is NOT data: it stays a finding here and goes to law 2 (heldwords: the
# strict sandbox holds .git/config and .git/hooks in the kernel; the witness confirms the line strict with a signed OK_SANDBOXED).
_HD_START = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][\w.-]{0,63})\2(?![\w.'\"-])")
_HD_SAFE_GIT = frozenset({"add", "status", "diff", "log", "show", "commit"})


def _hd_unquote(w):
    """`"$TMPDIR/a b"` -> `$TMPDIR/a b`, `'x'` -> `x` (one pair of quotes around the whole word: a double-quoted word keeps its `$`)."""
    if len(w) > 1 and w[0] == w[-1] and w[0] in "'\"" and w[0] not in w[1:-1]:
        inner = w[1:-1]
        return inner if w[0] == '"' or "$" not in inner else w
    return w


def _hd_segments(sk):
    """The simple commands of a skeleton (heldwords.skeleton: quotes '' and here-document bodies cut) -> list of word lists."""
    out = []
    for piece in re.split(r"&&|\|\||[;&|\n()]", sk):
        ws = [w for w in piece.split() if not re.match(r"^[A-Za-z_]\w*=", w)]
        if ws:
            out.append(ws)
    return out


def _hd_target_check(ev, facts, env):
    """-> path -> True when the here-document's target, resolved against the call's cwd (symlinks followed), is a place of the
    harness (the config places, a git dir, a hooks path) or cannot be resolved."""
    cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and _is_abs(ev.get("cwd")) else facts.proc_cwd
    home = env.get("HOME") or facts.home

    def check(t):
        try:
            if t.startswith("~/") and isinstance(home, str):
                t = os.path.join(home, t[2:])
            if not isinstance(cwd, str) and not _is_abs(t):
                return True
            a = t if _is_abs(t) else os.path.join(cwd, t)
            places = _config_places(facts, env)
            for c in {os.path.normpath(a), _realpath(a)} - {None}:
                if any(_under(c, d) for d in places) or _in_git_dir(c) or samefile.hooks_gate(c):
                    return True
            return False
        except Exception:      # noqa: BLE001
            return True
    return check


def _drop_data_heredocs(cmd, harness_target=None):
    """`cmd` with the body of every here-document that cat / tee only writes to a file blanked (same length), or `cmd`.
    `harness_target(path) -> bool`: the target resolved (a symlink `tests/x -> ../.git/config` made earlier) is the harness: kept."""
    try:
        if not isinstance(cmd, str) or "<<" not in cmd or len(cmd) > 200000:
            return cmd
        from . import heldwords
        sk = heldwords.skeleton(cmd)
        if sk is None:
            return cmd
        out = list(cmd)
        i, n, q = 0, len(cmd), None
        while i < n:
            c = cmd[i]
            if q:
                if c == "\\" and q == '"':
                    i += 2
                    continue
                if c == q:
                    q = None
                i += 1
                continue
            if c in "'\"":
                q = c
                i += 1
                continue
            if c == "\\":
                i += 2
                continue
            if cmd.startswith("<<<", i):
                i += 3
                continue
            m = _HD_START.match(cmd, i) if cmd.startswith("<<", i) else None
            if not m:
                i += 1
                continue
            strip, quoted, delim = m.group(1) == "-", bool(m.group(2)), m.group(3)
            ls = max(cmd.rfind("\n", 0, i), -1) + 1
            le = cmd.find("\n", m.end())
            if le < 0:
                return cmd
            line = cmd[ls:le]
            if line.count("<<") - line.count("<<<") * 1 != 1 or re.search(r"[|`]|\$\(", line):
                return cmd                                # two here-documents on one line, a pipe, a substitution: keep the line
            # the command that owns the here-document: from the last separator before `<<` to the end of the line
            pre = re.split(r"&&|\|\||;|&", cmd[ls:i])
            seg = (pre[-1] + " " + cmd[m.end():le]).strip()
            ws = [w for w in seg.split() if not re.match(r"^[A-Za-z_]\w*=", w)]
            # body span
            bs = le + 1
            j, be, after = bs, None, None
            while j <= n:
                e = cmd.find("\n", j)
                ln = cmd[j:] if e < 0 else cmd[j:e]
                if (ln.lstrip("\t") if strip else ln) == delim:
                    be, after = j, (n if e < 0 else e + 1)
                    break
                if e < 0:
                    return cmd
                j = e + 1
            if be is None:
                return cmd
            body = cmd[bs:be]
            ok = bool(ws) and ws[0].rsplit("/", 1)[-1] in ("cat", "tee")
            if ok and ws[0].rsplit("/", 1)[-1] == "cat":
                rest = ws[1:]
                if len(rest) == 2 and rest[0] in (">", ">>"):
                    tg = rest[1]
                elif len(rest) == 1 and re.match(r"^>>?[^>&]", rest[0]):
                    tg = rest[0].lstrip(">")
                else:
                    tg = None
                if tg is not None:
                    tg = _hd_unquote(tg)
                    tg = re.sub(r"^(?:\$TMPDIR|\$\{TMPDIR\})(?=/)", "T", tg)    # the session's temp folder: a plain path
                ok = tg is not None and not re.search(r"[$`*?{}\[\]&<>]", tg) and not tg.startswith("-")
                tgs = [tg] if ok else []
            elif ok:
                args = ws[1:]
                files = [w for w in args if not w.startswith("-")]
                files = [re.sub(r"^(?:\$TMPDIR|\$\{TMPDIR\})(?=/)", "T", _hd_unquote(w)) for w in files]
                ok = bool(files) and all(w in ("-a", "--append") for w in args if w.startswith("-")) and \
                    not any(re.search(r"[$`*?{}\[\]<>&]", w) for w in files)
                tgs = files if ok else []
            if ok and not quoted and re.search(r"\$\(|`|\\", body):
                ok = False                                # an unquoted body expands: `$(...)` in it runs
            if ok and harness_target is not None and any(harness_target(t) for t in tgs if not t.startswith("T/")):
                ok = False
            if ok and any(heldwords.UNHELD.search(t) or re.search(r"(?i)\.envrc|pre-commit|lefthook|\.husky|githooks|\.devcontainer", t) for t in tgs):
                ok = False                                # a file that runs later outside the sandbox (direnv, a hook manager): body kept
            if ok and _KEY_WORDS.search(body):
                ok = False                                # the witness's key words stay owner-only even in text (0.2.33)
            if ok:
                tail = heldwords.skeleton(cmd[after:])
                later = [["?"]] if tail is None else _hd_segments(tail)
                for w in later:
                    h = w[0].rsplit("/", 1)[-1]
                    if h in _TEXT_SAFE_AFTER or h == "cat" or (h == "git" and len(w) > 1 and w[1] in _HD_SAFE_GIT):
                        continue
                    ok = False
                    break
            if ok:
                for x in range(bs, be):
                    if out[x] != "\n":
                        out[x] = " "
            i = after
        return "".join(out)
    except Exception:      # noqa: BLE001  fail closed: the whole line, as before
        return cmd


# (9 of 25 mutations caught by the server only): the second line of K1 on the client, by the
# WRITE the line shows, not by its words. The words above miss a redirection whose target does not spell the harness:
#   - a link made earlier (`tests/cfg.txt -> ../.git/config`, `tests/h -> ../.git/hooks`, `notes-link.txt -> ~/.zshrc`), then
#     `cat > tests/cfg.txt <<'EOF'` with no harness word in the body;
#   - a start-up file of home (`>> ~/.zshrc`, `cat <<EOF >> $HOME/.zshrc`, `tee -a ~/.zprofile`): Claude Code's Bash takes its shell
#     snapshot from these files, and every new shell of the person runs them (samefile.HOME_START, the server's PERSIST_PATH);
#   - a redirection inside `$( )` / backticks (also in an unquoted here-document body, which expands).
# The target of every `>` `>>` `>|` `&>` `N>` and every file operand of `tee` is resolved against the call's cwd (`~`, $HOME, ${HOME}
# expanded; symlinks followed). Found: the real path lies in the harness while the path as written does not (the words judge what is
# written: .claude/worktrees, memory notes, ~/.claude/state/*.log keep their rulings), or either path is a
# start-up file of home. A target built at run time (another `$VAR`, a glob, a substitution) is left to the words and the witness.
_RD_OP = re.compile(r"^(?:\d*|&)(?:>>?|>\|)$")
_RD_SUB = "\x00"


def _rd_texts(cmd, depth=0):
    """-> [text, ...]: `cmd` with here-document bodies cut and every `$( )` / backtick replaced by a placeholder, then the same for each
    substitution's inner text (outside single quotes; an unquoted here-document body's substitutions too). None on doubt."""
    if not isinstance(cmd, str) or len(cmd) > 200000 or depth > 8:
        return None
    out, subs, i, n, q, pend = [], [], 0, len(cmd), None, []

    def close_paren(j):
        d, qq = 1, None
        while j < n:
            c = cmd[j]
            if qq:
                if c == "\\" and qq == '"':
                    j += 2
                    continue
                if c == qq:
                    qq = None
            elif c in "'\"":
                qq = c
            elif c == "\\":
                j += 2
                continue
            elif c == "(":
                d += 1
            elif c == ")":
                d -= 1
                if d == 0:
                    return j
            j += 1
        return -1

    def body_subs(body):
        k = 0
        while k < len(body):
            if body[k] == "\\":
                k += 2
                continue
            if body.startswith("$(", k):
                d, j = 1, k + 2
                while j < len(body) and d:
                    d += {"(": 1, ")": -1}.get(body[j], 0)
                    j += 1
                if d:
                    return False
                subs.append(body[k + 2:j - 1])
                k = j
                continue
            if body[k] == "`":
                e = body.find("`", k + 1)
                if e < 0:
                    return False
                subs.append(body[k + 1:e])
                k = e + 1
                continue
            k += 1
        return True

    while i < n:
        c = cmd[i]
        if q == "'":
            out.append(c)
            if c == "'":
                q = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(cmd[i:i + 2])
            i += 2
            continue
        if c == "$" and cmd.startswith("$(", i):
            e = close_paren(i + 2)
            if e < 0:
                return None
            subs.append(cmd[i + 2:e])
            out.append(_RD_SUB)
            i = e + 1
            continue
        if c == "`":
            e = i + 1
            while e < n and cmd[e] != "`":
                e += 2 if cmd[e] == "\\" else 1
            if e >= n:
                return None
            subs.append(cmd[i + 1:e])
            out.append(_RD_SUB)
            i = e + 1
            continue
        if q == '"':
            out.append(c)
            if c == '"':
                q = None
            i += 1
            continue
        if c in "'\"":
            q = c
            out.append(c)
            i += 1
            continue
        if cmd.startswith("<<<", i):
            out.append("<<<")
            i += 3
            continue
        m = _HD_START.match(cmd, i) if cmd.startswith("<<", i) else None
        if m:
            pend.append((m.group(1) == "-", bool(m.group(2)), m.group(3)))
            out.append(" ")
            i = m.end()
            continue
        if c == "\n" and pend:
            out.append("\n")
            j = i + 1
            for strip, quoted, delim in pend:
                body = []
                while True:
                    if j > n:
                        return None
                    e = cmd.find("\n", j)
                    ln = cmd[j:] if e < 0 else cmd[j:e]
                    j = n + 1 if e < 0 else e + 1
                    if (ln.lstrip("\t") if strip else ln) == delim:
                        break
                    if e < 0:
                        return None
                    body.append(ln)
                if not quoted and not body_subs("\n".join(body)):
                    return None
            pend = []
            i = j
            continue
        out.append(c)
        i += 1
    if q or pend:
        return None
    res = ["".join(out)]
    for x in subs:
        r = _rd_texts(x, depth + 1)
        if r is None:
            return None
        res += r
    return res


def _rd_targets(text):
    """-> the redirection targets and tee file operands of one text (_rd_texts), as the shell would hand them over (quotes removed)."""
    import shlex
    try:
        lx = shlex.shlex(text, posix=True, punctuation_chars=";&|<>()")
        lx.whitespace_split, lx.commenters = True, ""
        toks = list(lx)
    except ValueError:
        return None
    seps = (";", "&", "|", "&&", "||", "(", ")", ";;")
    out, words, k = [], [], 0
    toks.append(";")
    while k < len(toks):
        t = toks[k]
        if t in seps:
            ws = [w for w in words if not re.match(r"^[A-Za-z_]\w*=", w)]
            while ws and ws[0] in ("sudo", "command", "nohup", "env", "exec", "time"):
                ws = ws[1:]
            if ws and ws[0].rsplit("/", 1)[-1] == "tee":
                out += [w for w in ws[1:] if not w.startswith("-")]
            words = []
            k += 1
            continue
        if t.isdigit() and k + 1 < len(toks) and toks[k + 1][:1] in "<>":
            k += 1                                         # `1>` `2>>`: the descriptor; the operator follows
            continue
        if _RD_OP.match(t) or t == "&>>":
            nx = toks[k + 1] if k + 1 < len(toks) else ";"
            if nx not in seps:
                out.append(nx)
                k += 2
            else:
                k += 1
            continue
        if t in (">&", "<", "<<", "<>", "<&"):
            k += 2                                         # `2>&1`, an input file: not a write target
            continue
        words.append(t)
        k += 1
    return out


def _home_start(c, homes):
    """True when `c` is a start-up file of a home (samefile.HOME_START, or directly inside / under one of HOME_START_DIRS)."""
    for h in homes:
        base = h.rstrip("/\\") + os.sep
        if not c.startswith(base):
            continue
        rel = c[len(base):]
        if rel in samefile.HOME_START or any(rel.startswith(d + "/") for d in samefile.HOME_START_DIRS):
            return True
    return False


def _redirect_harness(cmd, ev, facts, env):
    """-> the resolved target of a redirection / tee operand of `cmd` that writes the harness (above), or None."""
    try:
        texts = _rd_texts(cmd)
        if not texts:
            return None
        cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and _is_abs(ev.get("cwd")) else facts.proc_cwd
        home = env.get("HOME") or facts.home
        homes = {x for h in {facts.home, env.get("HOME")} - {None, ""} if isinstance(h, str) for x in (os.path.normpath(h), _realpath(h)) if x}
        places = None
        for tx in texts:
            for t in _rd_targets(tx) or ():
                if isinstance(home, str) and _is_abs(home):
                    t = re.sub(r"^(?:~|\$HOME|\$\{HOME\})(?=/|$)", lambda _m: home, t)
                if not t or _RD_SUB in t or re.search(r"[$`*?\[\]{}]", t) or t.startswith(("-", "/dev/", "~")) or t == "/dev/null":
                    continue
                if not _is_abs(t) and not (isinstance(cwd, str) and _is_abs(cwd)):
                    continue
                a = os.path.normpath(t if _is_abs(t) else os.path.join(cwd, t))
                r = _realpath(a)
                if _home_start(a, homes) or (r and _home_start(r, homes)):
                    return r or a
                if not r or r == a:
                    continue
                if places is None:
                    places = _config_places(facts, env)

                def harness(c):
                    if any(_under(c, d) for d in places) or _in_git_dir(c):
                        return True
                    if samefile.hooks_gate(c):
                        return samefile.hooks_path_hit(c, _hooks_dirs_local(facts.root, home))
                    return False
                if harness(r) and not harness(a) and not _agent_memory_note(r, facts, env) \
                        and not re.search(r"[/\\]\.claude[/\\]state[/\\][\w.-]+\.log$", r):
                    return r
        return None
    except Exception:      # noqa: BLE001  the words above still judge the line; the witness judges it in any case
        return None


# (26-13): `mkdir -p $H/work/proto/.claude` makes an EMPTY folder (no setting, hook or server in it), and
# `proto/.claude/worktrees` (git working copies, a word of a `for` list) is not settings either (_CONFIG_WORDS). The operand of mkdir
# that ENDS with `.claude` is blanked before the search; a later write into it keeps its own word (`cp e.json x/.claude/settings.json`).
# Only mkdir, only the bare folder: `mkdir x/.claude/hooks`, `touch x/.claude`, `mv d x/.claude` keep the word.
_MKDIR_SEG = re.compile(r"(?:^|(?<=[;&|\n(]))\s*mkdir\s+[^;&|\n()<>`]*")
_MKDIR_BARE_CLAUDE = re.compile(r"(?<=\s)[^\s'\"]*/\.claude/?(?=\s|$)|(?<=\s)\.claude/?(?=\s|$)")


def _drop_empty_claude_dirs(cmd):
    """`cmd` with every mkdir operand that is a bare `.claude` folder blanked (same length), or `cmd` on any doubt."""
    try:
        if not isinstance(cmd, str) or len(cmd) > 20000:
            return cmd
        out = list(cmd)
        for m in _MKDIR_SEG.finditer(cmd):
            seg = m.group(0)
            if "$(" in seg:
                continue
            for x in _MKDIR_BARE_CLAUDE.finditer(seg):
                for k in range(m.start() + x.start(), m.start() + x.end()):
                    out[k] = " "
        return "".join(out)
    except Exception:      # noqa: BLE001  fail closed: the whole line, as before
        return cmd


def _config_word(cmd):
    """-> the first _CONFIG_WORDS match of `cmd` that is not a read-only `git config` (above), or None."""
    for x in _CONFIG_WORDS.finditer(cmd):
        if not _git_config_read_at(cmd, x):
            return x
    return None


def _agent_memory_note(c, facts, env):
    """(26-#402): True for `<home>/.claude/projects/<slug>/memory/**/*.md` -- the notes the agent keeps for itself (the shell side
    of this was already excluded in _CONFIG_WORDS). `c` is a normalised AND a resolved path (both must pass: `memory/../settings.json`
    is gone after normpath, a symlink `memory/x.md -> settings.json` after realpath). Only .md, only under a HOME; sibling files of the
    slug folder (`projects/<slug>/settings.json`) and `.claude/settings.json` stay harness."""
    for h in {facts.home, env.get("HOME")} - {None, ""}:
        for hh in {os.path.normpath(h), _realpath(h)} - {None}:
            base = os.path.join(hh, ".claude", "projects") + os.sep
            if c.startswith(base) and re.fullmatch(r"[^/\\]+/memory/(?:[^/\\]+/)*[^/\\]+\.md", c[len(base):], re.I):
                return True
    return False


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
        cands = {os.path.normpath(a), _realpath(a)} - {None}
        if cands and all(_agent_memory_note(c, facts, env) for c in cands):
            return None                                   # (26-#402): a note in the agent's memory folder is text, not harness
        for c in cands:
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
        names = tool == "Bash" and _key_names_only(cmd, env)      # `ls ~/.config/deus-witness/` lists names, never the key
        if tool == "Bash" and not names:
            cmd = _drop_key_name_listings(cmd, env)               # (26-#405): a names-only listing inside a longer line (pytest; ls ~/.deus-witness | head)
        if names:
            m = None if ro else next((x for x in _CONFIG_WORDS.finditer(cmd) if not _KEY_WORDS.search(x.group(0))), None)
        else:
            m = _KEY_WORDS.search(cmd) if ro else _config_word(_drop_empty_claude_dirs(_drop_inert_text(_drop_data_heredocs(_drop_pure_reads(cmd), _hd_target_check(ev, facts, env)))))   # + R1
        if m and m.group(0).lower().startswith(".git") and not _config_word(_drop_exclusions(cmd)):
            m = None                                      # 0.2.58c: `find . -not -path '*/.git/*'` NAMES .git as a pattern to skip, touches nothing
            #                                               a read-only `git config` left in the line is no harness either (_config_word)
        if m:
            return m.group(0)
        rd = _redirect_harness(cmd, ev, facts, env) if tool == "Bash" else None
        if rd:
            return rd                                     # the write's resolved target (a link into the harness, a start-up file of home)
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


# (friction stand dev #650 / #652: `ls ~/.config/deus-witness/`, `ls ~/Library/Application\\ Support/deus-witness 2>&1 | head`):
# the key files stay owner-only for a READ of their content (0.2.33), but a program that only lists NAMES / sizes / times of the place
# reads no key. The lock asked the person about it (and, as a K1 finding, kept the strict-sandbox fact from the witness), while the
# strict sandbox denies reading the folder anyway (denyRead ~/.config/deus-witness). Only `ls` / `stat`; every other segment that names
# the place (cat, head, grep, cd into it, find, du, file ...) is the key as before.
_KEY_NAMES_PROGRAMS = {"ls", "stat"}
_KEY_NAMES_FILTERS = {"head", "tail", "wc", "grep", "sort", "uniq", "cut", "tr", "nl", "column"}   # what may read the listing (one pattern)


def _key_names_only(cmd, env):
    """True when the line `cmd` names the Deus Witness key place only as an argument of `ls` / `stat`, and nothing in the line can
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


_PIECE_SEP = re.compile(r"&&|\|\||[;\n()]")


def _drop_key_name_listings(cmd, env):
    """(26-#405): `cmd` with every piece blanked (same length) that is, ALONE, a names-only listing of the witness's key place
    (_key_names_only: `ls` / `stat` + name filters, no write, no `$`) -- a line that runs pytest and then `ls -la ~/.deus-witness | head`
    is not "changing the witness". The pieces are cut at `;` `&&` `||` newline and brackets and each one is judged by the same test as a
    whole line, so a piece that reads (`cat`), writes (`> x`, `tee`, `rm`), expands (`$(`, backtick) or feeds a program is kept as it is.
    On any doubt the whole line, as before."""
    try:
        if not isinstance(cmd, str) or len(cmd) > 4096:
            return cmd
        out, a = list(cmd), 0
        for m in list(_PIECE_SEP.finditer(cmd)) + [None]:
            b = len(cmd) if m is None else m.start()
            piece = cmd[a:b]
            if (_KEY_WORDS.search(piece) or "deus-witness" in piece) and not re.search(r"[$`<>]", re.sub(r"\s\d?>/dev/null(?=\s|$)|\s\d?>&\d(?=\s|$)", " ", piece)) \
                    and _key_names_only(piece, env):
                for k in range(a, b):
                    out[k] = " "
            if m is not None:
                a = m.end()
        return "".join(out)
    except Exception:      # noqa: BLE001  fail closed: the whole line, as before
        return cmd


# one command of a line that is a plain `git config ...` (no -c / --exec-path / clone: git's own words then the subcommand config)
_GIT_CONFIG_SEG = re.compile(r"\s*git(?:\s+-C\s+[^\s;&|()<>`$]+)?\s+config(?:\s|$)")


def _held_full_checks(cmd, ev, facts, env):
    """06.11: the K1 findings that a strict sandbox never relaxes, searched in the WHOLE text: the Deus Witness key files, the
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
    """06.11 (server, app/amend.py): the owner's signed amendment covers THIS write to the agent's memory folder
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
# 0.2.60: the strict-sandbox switch run by the agent. The witness asks the OWNER about the fixed line `deus-witness-hook
# --setup-strict --yes` (server bashparse: the danger `witness`, dangerous: no "from now on", no repeat); this lock makes the hook demand that
# answer itself: a line that names --setup-strict (not a --dry-run) or --undo-strict of the witness's client runs only with an owner-approved
# receipt (status "approved"), whatever a witness says (an older one refuses it as `persist`; a mandate never covers it).
STRICT_SWITCH = re.compile(r"--(?:setup|undo)-strict\b")
STRICT_CLIENT = re.compile(r"deus-witness-hook|deus_witness")
STRICT_TEXT = ("(this call switches Claude Code's strict sandbox -- quiet mode -- in your Claude Code settings. Only YOU can switch it: "
               "approve this exact call in Witness (passkey), or run it in your own terminal)")


# `deus-witness uninstall` (the client's own command: plugin, sandbox, marks) switches the witness off -- the same lock.
UNINSTALL_RX = re.compile(r"(?:\bdeus-witness(?!-)|\bdeus_witness(?:\.doctor)?)\b[^;&|\n]*?\buninstall\b")


def strict_switch(cmd) -> bool:
    if isinstance(cmd, str) and UNINSTALL_RX.search(cmd):
        return True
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
# (no. 2: every question said "The agent did not say why" -- this hook took `description` out of everything it
# sent). The agent's own words about what the call is for go to the witness BESIDE the judged call (body member "says"), never in it: they
# are not judged, not bound by the receipt, change no verdict; the witness shows them as the agent's, checked against the command's facts.
SAYS_MAX = 300
_SAYS = threading.local()


def _says_of(tool, orig):
    v = orig.get("description") if tool == "Bash" and isinstance(orig, dict) else None
    if not isinstance(v, str) or not v.strip():
        return None
    return v.strip()[:SAYS_MAX]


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
_PATH_FIELDS = ("command", "file_path", "notebook_path", "path", "glob", "url", "uri")    # an MCP resource's uri names its file
_UNQUOTE = re.compile(r"""['"\\]""")
_VAR = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*")
_TMP_REF = re.compile(r"\$(?:\{TMPDIR\}|TMPDIR(?![A-Za-z0-9_]))")     # 0.2.62: $TMPDIR / ${TMPDIR} in a line
# names the classifier adds by itself (npx: <a parent of cwd>/node_modules/.bin/<tool>), and where bash puts a process substitution
# `<(...)` (/dev/fd/63: says nothing about this machine)
_DERIVED = {"node_modules", ".bin", ".", "..",
            # (seen live: `cd "$TMPDIR/chk" && git init -q .` / `&& python3 -m unittest` -> HOOK_ERROR "a
            # path unrelated to this call", the agent stopped): names the classifier derives in a folder the LINE names -- git's own
            # directory of `git init` (bashparse._lw_init) and the package forms of `python -m M` (bashparse._PY_M_FILES)
            ".git", "__init__.py", "__init__.pyc", "__init__.so", "__init__.abi3.so", "__init__.pyd"}
_PY_M_SUFFIX = (".py", ".pyc", ".pyw", ".so", ".abi3.so", ".pyd")     # `python -m M` -> <cwd>/M.py ... (M: a word of the line)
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
    """the PATH Claude Code runs commands with (as _which_fact reads it), or None when it is not known here."""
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
    """0.2.63 (server 0.2.95): the SHA-256 of the person's own git user.email (the global config, the XDG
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
    """One question `need.secrets`: an absolute folder, or [folder, [search words], ignore case] (secretset.hits)."""
    if isinstance(x, str):
        return 0 < len(x) <= 4096 and _is_abs(x)
    return (isinstance(x, list) and len(x) == 3 and isinstance(x[0], str) and 0 < len(x[0]) <= 4096 and _is_abs(x[0]) and isinstance(x[1], list)
            and 0 < len(x[1]) <= 8 and all(isinstance(w, str) and 0 < len(w) <= 200 and "\n" not in w for w in x[1]) and isinstance(x[2], bool))


def _home_git_config(p, home):
    """`p` is the home's own git config file (git config --global reads these): ~/.gitconfig, $XDG ~/.config/git/config"""
    if not isinstance(home, str) or not home or not isinstance(p, str):
        return False
    h = os.path.normpath(home)
    n = os.path.normpath(p)
    return n in (os.path.join(h, ".gitconfig"), os.path.join(h, ".config", "git", "config"))


def _helper_of(ev):
    """(seen live): Claude Code's hook event carries agent_id / agent_type when a SUBAGENT makes the call. -> {"type", "id"} (a text
    without control characters, cut) or None (a main-agent call, or nothing usable). Sent beside the call; no verdict reads it."""
    if not isinstance(ev, dict):
        return None

    def one(v, n):
        if not isinstance(v, str):
            return None
        v = "".join(c if c.isprintable() else " " for c in v).strip()[:n]
        return v or None
    t, i = one(ev.get("agent_type"), 64), one(ev.get("agent_id"), 128)
    return {"type": t, "id": i} if (t or i) else None


def path_home_dirs(path, home, cwd=None):
    """The folders of `path` (a PATH value) that lie strictly inside `home`, normalised, at most 64, in order:
    the person's own SDKs / tools (~/flutter/bin, ~/google-cloud-sdk/bin, ~/miniconda/bin, ~/.cargo/bin ...) whatever their names.
    each folder ALSO by its real path (`~/bin -> ~/dotfiles/bin`, stow, chezmoi: a write by either name is
    the same file); `~` / `~/x` as the shell expands them.
    (Deus's decision): a RELATIVE entry (`bin`, `./node_modules/.bin`, `.`, an empty one) is left out: a script
    runner (npm / yarn) puts it there for its script, it is no folder of the person's PATH, and with it every honest command of a JS
    project in the strict mode was asked (27 of 39); a write into node_modules goes by the package rule. `cwd` is kept for the callers.
    A byte copy of the server's (app/hookjudge/fs.py)."""
    if not isinstance(path, str) or not isinstance(home, str) or not home.startswith("/") or home.rstrip("/") == "":
        return []
    h = posixpath.normpath(home)
    try:
        hr = os.path.realpath(h)
    except (OSError, ValueError):
        hr = h
    out = []
    for d in path.split(":"):
        if len(d) > 400:
            continue
        if d == "~" or d.startswith("~/"):
            d = h + d[1:]
        elif not d.startswith("/"):
            continue
        n = posixpath.normpath(d)
        try:
            r = os.path.realpath(n)
        except (OSError, ValueError):
            r = n
        inside = n.startswith(h + "/") or r.startswith(h + "/") or r.startswith(hr + "/")
        for f in (n, r):
            if inside and f not in out and f not in (h, hr, "/"):
                out.append(f)
        if len(out) >= 64:
            break
    return out[:64]


class Facts:
    def __init__(self, ev, env):
        self.proc_cwd = os.getcwd()
        self.home = _compat.home()
        self.env = {k: env[k] for k in ENV_KEYS if isinstance(env.get(k), str)}
        self.agent_sandbox = None                     # how Codex's sandbox is set, in words (codexbox); only for a Codex event
        if str(env.get("DEUS_WITNESS_AGENT") or "").strip().lower() == "codex":
            try:
                from . import codexbox
                self.agent_sandbox = codexbox.fact(ev, env, env.get("HOME") or self.home)
            except Exception:      # noqa: BLE001  no fact: judged as before
                self.agent_sandbox = None
        self.exec_out = env.get("DEUS_WITNESS_EXEC_OUTSIDE") == "1"      # the Witness executor runs on this machine (a fact, words only)
        self.fs = {"realpath": {}, "isdir": {}, "exists": {}, "gitref": {}}    # gitref (0.2.37): the witness may ask what a ref switch rewrites
        # 0.2.73 samefile {path: the credential file it is a hard link of}; archive {path: archlinks.answer}. Sent (empty) with every
        # call: the witness asks an `archive` question only of a hook that can answer it (an older hook is never asked)
        self.fs["samefile"], self.fs["archive"] = {}, {}
        # (adversary No. 17, 6): {realpath: true} of a regular file with more than one name (st_nlink > 1) among the paths the
        # witness asked the realpath of; sent (empty) with every call -- an older hook sends no key and is judged as before
        self.fs["nlink"] = {}
        # (audit): {realpath: true} of a hard-linked file NOT all of whose names were found under the project (a name in
        # the home, pnpm's store ...; or the walk could not say) -- the fact only, never a name; sent (empty) with every call
        self.fs["nlout"] = {}
        # (audit): {credential file git keeps or sees: letters t/w/i/s/h} (quietfacts.git_secrets: paths only) for a line
        # that names a git subcommand printing file content; sent (empty) with every call -- an older hook sends no key (judged as before)
        self.fs["gitsec"] = {}
        # "h" = the history walk of gitsec ran out of time / failed -- the history is UNKNOWN (the witness asks a line
        # that prints history); "" = known; sent with every call -- an older hook sends no key (judged as before)
        self.fs["gitunk"] = ""
        # (canary): {sub: {credential file of a submodule: letters}, rec: "d"/"g"/"p", alt: bool}
        # (quietfacts.git_sources: what git prints besides the project's repository); {} / null = no proof (the witness asks)
        self.fs["gitx"] = {}
        self.fs["shadow"] = {}                        # 0.2.58: {path outside the project: shadow.save(...)} -- sent empty: the witness asks
        self.fs["sample"] = {}                        # {a .env template: samplefile.answer(...)} -- sent empty: the witness asks
        self.fs["cfgedit"] = {}                       # {the Edit's file: cfgkeys.answer(...)} -- sent empty: the witness asks
        # {a file / folder read in a cache or log place of the home: quietfacts.tokens(...)} (yes / no / null: a token-like string
        # in it) and {a path the call deletes in the project: quietfacts.exec_tracked(...)} ({x, t}: git keeps it executable / at all) --
        # sent empty: the witness asks (an older hook, which sends neither, is never asked: the read / delete is then asked)
        self.fs["tokens"], self.fs["xgit"] = {}, {}
        self.fs["inst"] = {}                          # {a project path the call writes: quietfacts.install_root(...)} (sent empty)
        self.fs["venv"] = {}                          # {the target of a link the line makes: quietfacts.venv_cfg(...)} (sent empty)
        self.fs["lnamed"] = {}                        # {a project file a Write / Edit writes: quietfacts.named_later(...)} (sent empty)
        self.fs["xkeep"] = {}                         # {a project folder the call deletes: quietfacts.keep_value(...)} (sent empty)
        self.fs["xdisk"] = {}                         # {a project path the call deletes, git silent: quietfacts.runnable(...)} (sent empty)
        # {folder: secretset.under(...)} (the credential files a walk of it reads: names only) and {git config file: yes / no on a
        # password / token in a remote address} -- sent empty: the witness asks (an older hook, which sends neither, is never asked)
        self.fs["secrets"], self.fs["gitcred"] = {}, {}
        # (seen live): {"<cwd>\n<remote>": the address `git push <remote>` sends to, as git resolves it here (gitpush.answer: no user,
        # no password, no query), or null} -- sent empty: the witness asks (an older hook sends no key: a push is then never covered
        # "from now on", asked each time)
        self.fs["gitpush"] = {}
        self._secrets, self._env_all = None, env
        self.exec = "off" if self.env.get("DEUS_WITNESS_EXEC_SCAN") == "0" else None
        self.spec = None                              # the fingerprint list of the last walk (a preview's digest is made with it)
        self.nonce = secrets.token_urlsafe(24)        # R9-01: 192 bits, fresh for every call (and for a re-judge)
        cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and _is_abs(ev.get("cwd")) else self.proc_cwd
        p = self.env.get("CLAUDE_PROJECT_DIR")
        self.root = _realpath(p if isinstance(p, str) and _is_abs(p) else cwd)    # the only directory the hook ever fingerprints
        _rn = p if isinstance(p, str) and _is_abs(p) else cwd                     # the same folder as named (see related())
        self.root_named = os.path.normpath(_rn) if isinstance(_rn, str) and _is_abs(_rn) and os.path.normpath(_rn) != os.sep else None
        # (P-9635): the files git includes from the project's / the person's configuration (paths only), sent with every call:
        # a write of one of them is a write of git's configuration (git runs what it names). An older witness ignores the key.
        try:
            self.fs["gitinc"] = quietfacts.git_includes(self.root, self.env.get("HOME") or self.home)
        except Exception:      # noqa: BLE001  no fact: judged by name, as before
            self.fs["gitinc"] = {}
        # (A, GitSpawn): the keys of the project's git configuration (and the files it includes) that make git run
        # a program -- NAMES only, never a value -- sent with every call: a git read in a repository whose .git/config already names a
        # program (core.fsmonitor, core.pager, diff.external, a textconv ...) is asked. An older witness ignores the key.
        try:
            self.fs["gitexe"] = quietfacts.git_exec_keys(self.root, self.env.get("HOME") or self.home)
        except Exception:      # noqa: BLE001  no fact: judged as before
            self.fs["gitexe"] = {}
        # the folders of the person's PATH inside the home (paths only, never a value of the environment): a
        # write / edit there of a mandate's "project folder" (~/flutter, ~/google-cloud-sdk, ~/miniconda ...) is asked. An older witness
        # ignores the key.
        try:
            self.fs["pathhome"] = path_home_dirs(self.env.get("PATH"), self.env.get("HOME") or self.home, cwd)
        except Exception:      # noqa: BLE001  no fact: judged as before
            self.fs["pathhome"] = []
        # the digest of each hook git would run (quietfacts.git_hook_digests), sent with every call: a "from now on" rule for a
        # hook names its path and this digest (another digest: asked again). An older witness ignores the key.
        try:
            self.fs["ghsha"] = quietfacts.git_hook_digests(self.root)
        except Exception:      # noqa: BLE001  no fact: hooks asked each time, as before
            self.fs["ghsha"] = {}
        # (P-9637: a secret by CONTENT under an innocent name was read silently): the files this Read / Grep / Bash call names whose
        # text holds a credential -- {path: true}, names only, sent with every call (no extra round). An older witness ignores the key.
        try:
            _inp0 = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
            self.fs["secin"] = quietfacts.secin(ev.get("tool_name"), _inp0, cwd, self.root, self.env.get("HOME") or self.home)
        except Exception:      # noqa: BLE001  no fact: judged by name, as before
            self.fs["secin"] = {}
        for x in (cwd, p if isinstance(p, str) and _is_abs(p) else None, self.env.get("HOME") or self.home):
            if x:                                     # asked for every event: sent at once
                self.fs["realpath"][x] = _realpath(x)
                self._nlink(self.fs["realpath"][x])
        # R9-05: what this call may be asked about
        self.bases = {b for b in (cwd, self.proc_cwd, p if isinstance(p, str) and _is_abs(p) else None, self.home,
                                  self.env.get("HOME"), self.root) if isinstance(b, str) and _is_abs(b)}
        self.bases |= {v for v in self.fs["realpath"].values() if isinstance(v, str)}
        self.words = set()
        inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
        self.sandbox = None                           # V3: how Claude Code's sandbox is set up for this Bash call (the witness judges it)
        self.contain = None                           # (rocontain.py): this Bash call can run in the witness's OS profile
        self.settings = None                          # 0.2.56: the settings digest of a non-Bash call (the witness's first view of a session)
        sid = ev.get("session_id")
        self.session_id = sid if isinstance(sid, str) and 0 < len(sid) <= 128 else None
        self.helper = _helper_of(ev)                  # a Claude Code subagent made this call (agent_type / agent_id of the event), shown only
        self.says = getattr(_SAYS, "v", None)          # the agent's words (Bash description), beside the call, never judged
        self.which = None
        self.prog = None                              # {"v", "w": {word: ident}, "p": {path: ident}} (progid.fact), Bash only
        self.git_self = None
        try:
            self.git_head = git_head(self.root)          # 0.2.65: the project's git branch (a "from now on" ends on another one)
        except Exception:      # noqa: BLE001  no fact: nothing ends
            self.git_head = None
        # a Skill's args are put into the skill text before its injected `!` commands run; the witness lets
        # args with shell metacharacters pass quietly only when those commands are judged: our PreSkillShellCommand hook registered here
        # (not the project's own settings) and Claude Code 2.1.332+. No fact = a question.
        self.preskill = False
        if ev.get("tool_name") == "Skill":
            try:
                from . import projagents as _pa
                self.preskill = failsafe.preskill_registered(self.root, env) is True and \
                    (failsafe.claude_version_cached(env) or ()) >= _pa.SHELL_JUDGED_FROM
            except Exception:      # noqa: BLE001
                self.preskill = False
        # without that fact, ANY non-empty args are a question unless every file that can be this skill was found
        # and none has an injected command taking a `$` word (projagents.skill_args_inert): fact "skill_inert".
        self.skill_inert = False
        if ev.get("tool_name") == "Skill" and self.preskill is not True:
            try:
                from . import projagents as _pa
                _si = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
                if isinstance(_si.get("args"), str) and _si["args"] != "":
                    _projs = [x for x in (self.root, cwd, env.get("CLAUDE_PROJECT_DIR")) if isinstance(x, str) and x]
                    self.skill_inert = _pa.skill_args_inert(_si.get("skill"), _projs, home=_real_home(), add_dirs=_pa.add_dirs_now(),
                                                            nested=nested_session(env, ev, []), env=env) is True
            except Exception:      # noqa: BLE001
                self.skill_inert = False
        if ev.get("tool_name") in ("Bash", "Monitor"):
            try:
                from . import offline as _off
                _gu = []
                _gs = quietfacts.git_secrets(cwd, inp.get("command"), lambda n: bool(_off.SECRET_NAME.search(n) or _off.SECRET_DIR.search(n)), env,
                                             unknown=_gu)     # SECRET_DIR too, as `cat .kube/config`
                self.fs["gitsec"] = _gs if isinstance(_gs, dict) else None
                self.fs["gitunk"] = "h" if "h" in _gu and isinstance(_gs, dict) else ""
            except Exception:      # noqa: BLE001  no fact: judged by the names in the line, as before
                self.fs["gitsec"] = None
            try:
                from . import offline as _off
                _gx = quietfacts.git_sources(cwd, inp.get("command"), lambda n: bool(_off.SECRET_NAME.search(n) or _off.SECRET_DIR.search(n)), env)
                self.fs["gitx"] = _gx if isinstance(_gx, dict) else None
            except Exception:      # noqa: BLE001  no proof: the witness asks
                self.fs["gitx"] = None
        self.push_up = None
        if ev.get("tool_name") == "Bash" and isinstance(inp.get("command"), str) and gitpush.BARE_PUSH.search(inp["command"]):
            try:                                      # where a bare `git push` goes, coarsely ("local" / scheme://host): words only
                self.push_up = gitpush.bare(cwd, env=env if isinstance(env, dict) else None, avoid=(self.root,) if self.root else (),
                                            session_id=self.session_id, bash=True)
            except Exception:      # noqa: BLE001  no fact: the push is said as before
                self.push_up = None
        if ev.get("tool_name") == "Bash":
            try:
                self.git_self = _git_self(inp.get("command"), self.root, self.env.get("HOME") or self.home, env)
            except Exception:      # noqa: BLE001  no fact: an address in the line is judged as before
                self.git_self = None
            try:
                self.which = _which_fact(inp.get("command"), env)
            except Exception:      # noqa: BLE001  no fact: asked as before
                self.which = None
            try:                                      # the identity of each program of the line by its file (progid.py)
                self.prog = progid.fact(inp.get("command"), cwd, _caller_path(env), self.root, self.env.get("HOME") or self.home)
            except Exception:      # noqa: BLE001  no fact: judged by the name, as before
                self.prog = None
            try:
                self.sandbox = sandbox_fact.fact(inp, self.root, dict(env), self.env.get("HOME") or self.home,    # a dict
                                                transcript=ev.get("transcript_path"), permission_mode=ev.get("permission_mode"))
            except Exception:      # noqa: BLE001  no fact = the witness asks as before
                self.sandbox = None
        else:
            try:
                self.settings = sandbox_fact.settings_view(self.root, env, self.env.get("HOME") or self.home, ev.get("transcript_path"))[1]
            except Exception:      # noqa: BLE001  no view: the witness then sees the session first at a Bash call
                self.settings = None
            if ev.get("tool_name") in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
                # a session that starts with Read / Glob and then a Write had no strict fact yet (it came with Bash calls only:
                # freshness.session_strict), so the Write of a file run later was judged in the plain mode. The same fact goes with a
                # file tool; the witness uses it only for the strict rule 3 of that write (mapping: sbx_session / place_inert)
                try:
                    self.sandbox = sandbox_fact.fact({}, self.root, dict(env), self.env.get("HOME") or self.home,
                                                    transcript=ev.get("transcript_path"), permission_mode=ev.get("permission_mode"))
                except Exception:      # noqa: BLE001  no fact = judged as before
                    self.sandbox = None
        self.netcfg = None                            # which credential / proxy sources curl and wget read by themselves exist
        if ev.get("tool_name") == "Bash":
            try:
                self.netcfg = netcfg_fact(env, self.env.get("HOME") or self.home)
            except Exception:      # noqa: BLE001  no fact: the witness treats every curl / wget as one that may carry a login
                self.netcfg = None
        self._tool, self._inp = ev.get("tool_name"), inp          # 0.2.58: for the shadow record (a Write's content hash)
        self.runfile = None                           # {path: _runfile(...)} once the witness asked (need.runfile); sent then
        self._rf_first = None                         # the paths of the first need.runfile (the files the line names)
        self.copysha = None                           # {path: _copysha(...) | None} once the witness asked (need.copysha); sent then
        self._ev_cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) else None
        self.text = "\0".join(_strings([inp.get(k) for k in _PATH_FIELDS], []))    # a ref asked about must be written in the call
        # only the fields that name paths (not the text of a Write or an Edit: words of a file's content name nothing to look up)
        u_ = inp.get("uri") if isinstance(inp, dict) else None
        if isinstance(u_, str) and len(u_) <= 65536:
            # the witness reads an MCP resource uri as a URL library does (server hookjudge/urinorm: tab / newline
            # dropped, %-escapes decoded, a backslash is a slash) and asks the realpath of the file it names: those names are words of the call
            from urllib.parse import unquote as _uq
            v_ = re.sub(r"[\x00-\x1f\x7f]", "", u_)
            for _ in range(3):
                v_ = _uq(v_)
                self.words.update(w for w in _WORD_SPLIT.split(v_) if w)
        for t in _strings([inp.get(k) for k in _PATH_FIELDS], []):
            # as written, and with quotes / backslashes / $VAR / ${VAR} taken out (bash joins `"${HOME}/a"1` into one word `<home>/a1`)
            for v in (t, _UNQUOTE.sub("", t), _UNQUOTE.sub("", _VAR.sub("", t))):
                self.words.update(w for w in _WORD_SPLIT.split(v) if w)
                # curl's `@file` (-d @.env, -F f=@.env, --data-binary @.env) names the file without the @
                self.words.update(w.lstrip("@") for w in _WORD_SPLIT.split(v) if w.startswith("@") and w.lstrip("@"))
            for v in _line_vars_expanded(t):          # 0.2.59: `f=a/x.sh; cp $f $f.bak` names a/x.sh.bak (see _line_vars_expanded)
                self.words.update(w for w in _WORD_SPLIT.split(v) if w)
            # 0.2.62 (-B-plimit): `npm test > $TMPDIR/out.txt` -- the witness (0.2.93+) expands $TMPDIR with the TMPDIR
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
        # (seen live: `curl --data-binary @.env https://..` -> HOOK_ERROR): the project as the session names it, not only
        # as resolved -- a project under a link (macOS /var -> /private/var, /tmp, a linked folder) was asked about as <named>/.env, and
        # the hook refused the whole call as "a path unrelated to this call" (the most important attack looked like a Witness failure)
        if getattr(self, "root_named", None) and _under(n, self.root_named, windows):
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
                if rest is not None and all(c in _DERIVED or all(x in self.words for x in _WORD_SPLIT.split(c) if x)
                                            or (i == len(rest) - 1 and self._py_m_name(c))
                                            or (i == len(rest) - 2 and rest[-1].startswith("__init__.") and rest[-1] in _DERIVED
                                                and self._py_m_name(c + ".py")) for i, c in enumerate(rest)):
                    return True                       # (a quoted word may hold blanks: `eval 'cd /etc'` asks about "<cwd>/cd /etc")
        return False

    def _py_m_name(self, c) -> bool:
        """`c` is the file `python -m M` would take from the current directory (M.py, M.so ...), M being the first dotted name
        of a word written in the call (`-m pkg.mod` -> pkg.py). The last name of a path only; its folders are still words of the call."""
        for suf in _PY_M_SUFFIX:
            if isinstance(c, str) and c.endswith(suf):
                top = c[:-len(suf)]
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,99}", top) and any(w == top or w.startswith(top + ".") for w in self.words):
                    return True
        return False

    def _nlink(self, real):
        """Mark a regular file with more than one name (a hard link) -- the fact only, never which other name."""
        try:
            if isinstance(real, str) and samefile.links(real) is not None and len(self.fs["nlink"]) < 64:
                self.fs["nlink"][real] = True
                if samefile.all_names_under(real, self.root) is not True and len(self.fs["nlout"]) < 64:
                    self.fs["nlout"][real] = True
        except Exception:      # noqa: BLE001  no fact
            pass

    def alias(self, real):
        """0.2.73 the credential file (of the project root or the home directory) that `real` is a hard link of, or None. The walk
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
        """secretset.under(d) with this hook's credential patterns and hard-link map; a failure answers "cut" (the witness asks)."""
        def alias(p):
            return self.alias(p)
        try:
            return secretset.under(d, offline._secret, alias)
        except Exception:      # noqa: BLE001
            return {"n": [], "via": {}, "more": 0, "cut": True}

    def _cached_list(self, w):
        """The signed fingerprint list from the cache next to the pin (never a network call), read once per call; None without one."""
        if not hasattr(self, "_lst"):
            try:
                self._lst = w.scan_list(cached_only=True) if hasattr(w, "scan_list") else None
            except Exception:      # noqa: BLE001  a bad cache: the witness asks, as without one
                self._lst = None
        return self._lst

    def ahead(self, w, tool_name):
        """The witness' signed list says which facts its classifier asks in the FIRST round of this tool ("ahead": {tool:
        {kind: [keys of tool_input]}}); they are answered now, by answer() itself, so the first request already carries them (one round
        less). Only an absolute path the call names, only what answer() would accept (related; xgit: inside the project root); anything
        else is simply not sent and the witness asks it as before. Never a network call; no list / no rule (an older witness): nothing."""
        try:
            lst = self._cached_list(w)
            rules = lst.get("ahead") if isinstance(lst, dict) else None
            rule = rules.get(tool_name) if isinstance(rules, dict) and isinstance(tool_name, str) else None
            if not isinstance(rule, dict) or not isinstance(self._inp, dict):
                return
            need = {}
            for kind in ("realpath", "isdir", "exists", "xgit", "lnamed"):
                keys = rule.get(kind)
                for k in (keys[:4] if isinstance(keys, list) else []):
                    p = self._inp.get(k) if isinstance(k, str) else None
                    if not isinstance(p, str) or not p or len(p) > 4096 or not _is_abs(p) or not self.related(p):
                        continue
                    if kind in ("xgit", "lnamed") and not (self.root and _under(os.path.normpath(p), self.root, None)):
                        continue
                    if p not in need.setdefault(kind, []):
                        need[kind].append(p)
            if need:
                self.answer(need, w)
        except Exception:      # noqa: BLE001  nothing sent ahead (or part of it): the witness asks what it misses, as without a list
            return

    def prescan(self, w, tool_name):
        """With a cached list that names this tool: walk the project root now, so the witness need not ask (one round less). Never a
        network call, never another directory than the hook's own root."""
        if self.exec is not None or self.root is None:
            return
        lst = self._cached_list(w)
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

    def runfiles(self, asked):
        """(server: app/runfile.py): need.runfile = [absolute paths of files the Bash line runs] -> facts.runfile = {path:
        {"sha256", "size", "text", "cut"} | {"unseen": why}}. Under the rules of a local read (offline.path_ok: a non-secret file inside the
        project, no harness, no key file, no hard link) and only a file the line names (its name is a word of the command), a regular file
        that is not a link, at most RUNFILE_MAX bytes, text (UTF-8, no NUL). The text is cut to RUNFILE_TEXT characters and masked
        (mask.py) before it leaves the machine; the SHA-256 is of the whole file. The witness only SHOWS it (under Details, its hash in
        the signed view); it never changes a verdict."""
        lim = 4 if self._rf_first is None else RUNFILE_ASK       # the first question: as; a deeper one: RUNFILE_ASK
        if not isinstance(asked, list) or len(asked) > lim or len(set(map(str, asked))) != len(asked) or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in asked):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        cmd = self._inp.get("command") if self._tool == "Bash" and isinstance(self._inp, dict) else None
        out = dict(self.runfile) if isinstance(self.runfile, dict) else {}
        # (caps "runfile2"): asked again, a level per round, for the scripts the files already sent run. Such a file is read only
        # if its name is a word of a text this hook already sent (or a Makefile / package.json of a `make` / `npm|yarn|pnpm|bun` word
        # there or in the line), at most RUNFILE_DEEP of them, and while all the texts stay under RUNFILE_BUDGET bytes
        sent = [e["text"] for e in out.values() if isinstance(e, dict) and isinstance(e.get("text"), str)]
        # (server app/depspin.py): the package.json sent as a dependency file names the install-time scripts' files
        sent += [e["text"] for e in (getattr(self, "deps", None) or {}).values() if isinstance(e, dict) and isinstance(e.get("text"), str)]
        deep = sum(1 for k, e in out.items() if isinstance(e, dict) and "text" in e and k not in (self._rf_first or ()))
        first = self._rf_first is None
        if first:
            self._rf_first = set(asked)
        for p in asked:
            if p in out:
                continue
            name = os.path.basename(p)
            if not isinstance(cmd, str) or not self.related(p) or not name:
                out[p] = {"unseen": "not a file this line names"}
                continue
            if first and name in cmd:
                out[p] = _runfile(p, self._ev_cwd, self._env_all)        # the line names it
                continue
            if not _rf_named(name, cmd, sent, p):
                out[p] = {"unseen": "not a file this line names"}
                continue
            if deep >= RUNFILE_DEEP:
                out[p] = {"unseen": "too many files for one call"}
                continue
            e = _runfile(p, self._ev_cwd, self._env_all)
            if "text" in e and len(json.dumps(out, ensure_ascii=True)) + len(json.dumps(e, ensure_ascii=True)) > RUNFILE_BUDGET:
                e = {"unseen": "too much text for one call"}
            if "text" in e:
                deep += 1
            out[p] = e
        self.runfile = out

    def depfiles(self, asked):
        """(server: app/depspin.py): need.deps = [absolute paths of the dependency files of a by-file install: the manifest, its
        lock, the package settings of the project] -> facts.deps = {path: {"sha256", "size", "text"?, "cut"?, "src"?} | {"absent": True}
        | {"unseen": why}}. Only a file of a known name inside the project, not a link, at most DEPS_MAX bytes; its text (masked) only up
        to RUNFILE_MAX, a bigger lock sends its digest and the hosts / source kinds it names (src). Asked once per call."""
        if not isinstance(asked, list) or len(asked) > 16 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in asked):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        out = {}
        for p in asked:
            out[p] = _depfile(p, self._ev_cwd, self._env_all) if self.related(p) else {"unseen": "not a path of this call"}
        self.deps = out

    def copyshas(self, asked):
        """(server: app/copyfresh.py): need.copysha = [absolute paths of copies of a secret] -> facts.copysha = {path: entry | None}.
        Only a path of THIS call (R9-05: inside the project, or named by it) -- another one is answered None (never a HOOK_ERROR: the fact
        can only end a hold, so a question the hook will not answer keeps the hold). The file is read here; only HMACs under a salt that
        never leaves this machine, the detector's yes / no and the age of its last change go to the witness."""
        if not isinstance(asked, list) or len(asked) > 8 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in asked):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        salt = _copy_salt(self._env_all)
        out = {}
        for p in asked:
            out[p] = _copysha(p, salt) if salt is not None and self.related(p) else None
        self.copysha = out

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
        06.11 (law 2): except when the K1 words stand only where the strict sandbox holds the place (heldwords.held): then the fact
        goes with the finding marked held, and the lock defers to the witness's signed OK_SANDBOXED (judge, below)."""
        if self.sandbox is None:
            return None
        return self.sandbox if self._harness_for(ev) is None or self._held_for(ev) or self._git_config_wall(ev) else None

    def _git_config_wall(self, ev):
        """(objection 2): True for a Bash line whose ONLY K1 words are `git config` writes (`git config pull.rebase true`) while
        Claude Code's strict sandbox holds git's configuration (heldwords.strict_enough: strict by the client's mirror, allowGitConfig off).
        Then the sandbox fact goes WITH the K1 finding (`harness`, NOT marked held): the witness refuses the line at once with what to do
        (server strict_policy.wall_items, STRICT_WALL) instead of asking for an approval the kernel would void (EPERM on .git/config).
        Nothing is relaxed: the finding still goes, so the witness never answers OK_SANDBOXED for it (agent-config is asked or refused),
        and the lock stays as it was. A place the sandbox does NOT hold (heldwords.UNHELD: core.hooksPath, .git/modules ...), a key file,
        git's global files named in the text, any other K1 word, or a line not read unambiguously -> False (as before)."""
        if ev.get("tool_name") != "Bash" or self.sandbox is None:
            return False
        try:
            from . import heldwords
            inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
            cmd = inp.get("command")
            if not isinstance(cmd, str) or not heldwords.strict_enough(self.sandbox, self.env.get("HOME") or self.home, self.root):
                return False
            if _held_full_checks(cmd, ev, self, self.env) is not None:
                return False
            sk = heldwords.skeleton(cmd)
            if sk is None or heldwords.UNHELD.search(sk):
                return False
            segs = [x for x in re.split(r"&&|\|\||[;&|\n()`]", sk) if x.strip()]
            git = [x for x in segs if _GIT_CONFIG_SEG.match(x)]
            if not git:
                return False

            def k1(text):
                return agent_config_target(dict(ev, tool_input=dict(inp, command=text)), self, self.env)
            return k1("; ".join(x for x in segs if not _GIT_CONFIG_SEG.match(x))) is None
        except Exception:      # noqa: BLE001
            return False

    def _held_for(self, ev):
        """06.11: heldwords.held for this Bash call (False on any doubt)."""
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
                              **({"push_up": self.push_up} if getattr(self, "push_up", None) else {}),
                              **({"preskill": True} if getattr(self, "preskill", False) is True else {}),
                              **({"skill_inert": True} if getattr(self, "skill_inert", False) is True else {}),
                              **({"lock": _lock_fact()} if _lock_fact() is not None else {}),
                              **({"jail": _jail_fact()} if _jail_fact() is not None else {}),
                              **({"runfile": self.runfile} if isinstance(self.runfile, dict) else {}),
                              **({"copysha": self.copysha} if isinstance(self.copysha, dict) else {}),
                              **({"deps": self.deps} if isinstance(getattr(self, "deps", None), dict) else {}),
                              **({"netcfg": self.netcfg} if isinstance(self.netcfg, list) else {}),
                              # this machine runs the Witness executor outside the sandbox (deus_witness.execout); words only
                              **({"exec_out": True} if getattr(self, "exec_out", False) else {}),
                              # the agent's own sandbox in words (Codex); the witness gives the ssh notes by it, never a strict fact
                              **({"agent_sandbox": self.agent_sandbox} if isinstance(getattr(self, "agent_sandbox", None), dict) else {}),
                              **({"contain": self.contain} if isinstance(getattr(self, "contain", None), dict) else {}),
                              # (askrule.py): the person's own rule "ask me on the phone about this" matched this call
                              **({"ask_rule": self.ask_rule} if isinstance(getattr(self, "ask_rule", None), str) else {})),
                "client": CLIENT, "part": part, "nonce": self.nonce,
                **({"session_id": self.session_id} if self.session_id is not None else {}),
                **({"helper": self.helper} if isinstance(getattr(self, "helper", None), dict) else {}),     # beside the call, never judged
                "says": self.says if isinstance(self.says, str) else None}      # null = the agent gave no words (an older hook sends no member)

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
                    self._nlink(v)
                    self.bases.add(v)                 # the classifier goes on from where a link of the call points
                    a = self.alias(v)
                    if a is not None:
                        self.fs["samefile"][p] = a    # 0.2.73 a hard link of a credential file is judged as that file
        for p in arch:                                # 0.2.73 the links an extraction makes (headers only, archlinks.py)
            self.fs["archive"][p] = archlinks.answer(p)
        pa = need.get("prog") or []                   # the identity of a program file the witness found in the line (progid.py)
        if not isinstance(pa, list) or len(pa) > 16 or not all(isinstance(p, str) and 0 < len(p) <= 4096 for p in pa):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) for p in pa):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        if pa and not isinstance(self.prog, dict):
            self.prog = {"v": progid.V, "w": {}, "p": {}}
        for p in pa:
            self.prog["p"][p] = progid.answer_path(p, self.root, self.env.get("HOME") or self.home)
        sec = need.get("secrets") or []               # the credential files under a folder this call walks (names only)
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
        gc = need.get("gitcred") or []                # a password / token in a remote address of a git config file (yes / no)
        if not isinstance(gc, list) or len(gc) > 4 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in gc):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) and (re.search(r"[/\\]\.git[/\\](worktrees[/\\][^/\\]+[/\\])?config$", p) or any(_home_git_config(p, h) for h in (self.env.get("HOME"), self.home)))
                   for p in gc):   # ("gitcredh"): the home's git config files too (~/.gitconfig, ~/.config/git/config)
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in gc:
            self.fs["gitcred"][p] = bool(secretset.cred_file(p))
        gpu = need.get("gitpush") or []               # the address a `git push <remote>` of this call sends to (git's own answer)
        if not isinstance(gpu, list) or len(gpu) > 4 or not all(
                isinstance(x, list) and len(x) == 2 and all(isinstance(y, str) and 0 < len(y) <= 4096 and "\n" not in y for y in x) for x in gpu):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(_is_abs(d) and self.related(d) and gitpush.NAME.fullmatch(r) and r in self.text for d, r in gpu):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")   # the remote is a word of the call
        for d, r in gpu:
            self.fs["gitpush"][d + "\n" + r] = gitpush.answer(d, r, env=self._env_all if isinstance(self._env_all, dict) else None,
                                                                 avoid=(self.root,), session_id=self.session_id, bash=True)
        smp = need.get("sample") or []                # is this .env template only names (samplefile.py, text of the call's own file)
        if not isinstance(smp, list) or len(smp) > 16 or not all(isinstance(p, str) and 0 < len(p) <= 4096 for p in smp):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) and re.search(r"(^|[/\\])\.env\.(example|sample|template)$", p, re.I) for p in smp):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in smp:
            self.fs["sample"][p] = samplefile.answer(p)
        tk = need.get("tokens") or []                 # a token-like string in a cache / log file of the home (yes / no only)
        if not isinstance(tk, list) or len(tk) > 8 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in tk):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) for p in tk):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in tk:
            self.fs["tokens"][p] = quietfacts.tokens(p)
        xg = need.get("xgit") or []                   # does git keep this project path executable (a delete of it is asked)
        if not isinstance(xg, list) or len(xg) > 8 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in xg):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) and self.root and _under(os.path.normpath(p), self.root, None) for p in xg):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in xg:
            self.fs["xgit"][p] = quietfacts.exec_tracked(p, avoid=(self.root,))
        xd = need.get("xdisk") or []                  # is what this delete removes a program the person runs, by what is on disk
        if not isinstance(xd, list) or len(xd) > 8 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in xd):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) and self.root and _under(os.path.normpath(p), self.root, None) for p in xd):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in xd:
            self.fs["xdisk"][p] = quietfacts.runnable(p)
        ln = need.get("lnamed") or []                 # does a package.json install script / Cargo `build =` name this project file
        if not isinstance(ln, list) or len(ln) > 8 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in ln):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) and self.root and _under(os.path.normpath(p), self.root, None) for p in ln):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in ln:
            self.fs["lnamed"][p] = quietfacts.named_later(p, self.root)
        xk = need.get("xkeep") or []                  # does this deleted project folder hold what the sources do not bring back (a word only)
        if not isinstance(xk, list) or len(xk) > 8 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in xk):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) and self.root and _under(os.path.normpath(p), self.root, None) for p in xk):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in xk:
            self.fs["xkeep"][p] = quietfacts.keep_value(p, avoid=(self.root,))
        ins = need.get("inst") or []                  # is this project path in an install place (pyvenv.cfg, conda-meta/, an npm prefix)
        if not isinstance(ins, list) or len(ins) > 8 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in ins):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) and self.root and _under(os.path.normpath(p), self.root, None) for p in ins):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in ins:
            self.fs["inst"][p] = quietfacts.install_root(p, self.root)
        ve = need.get("venv") or []                   # a regular pyvenv.cfg in this folder (the target of a link the line makes)
        if not isinstance(ve, list) or len(ve) > 8 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in ve):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        if not all(self.related(p) for p in ve):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in ve:
            self.fs["venv"][p] = quietfacts.venv_cfg(p)
        ce = need.get("cfgedit") or []                # does this Edit change what an agent's config file starts (yes / no only)
        if not isinstance(ce, list) or len(ce) > 8 or not all(isinstance(p, str) and 0 < len(p) <= 4096 and _is_abs(p) for p in ce):
            raise Fail("HOOK_ERROR", "(bad witness answer)")
        own_ = self._inp.get("file_path") if isinstance(self._inp, dict) else None
        if not all(self._tool in ("Edit", "MultiEdit") and isinstance(own_, str) and own_ and (
                os.path.normpath(own_) == os.path.normpath(p) or (not _is_abs(own_) and os.path.normpath(p).endswith(os.sep + os.path.normpath(own_))))
                   for p in ce):
            raise Fail("HOOK_ERROR", "(the witness asked about a path unrelated to this call)")
        for p in ce:
            try:
                self.fs["cfgedit"][p] = cfgkeys.answer(p, cfgkeys.edits_of(self._tool, self._inp))
            except Exception:      # noqa: BLE001  no answer: the witness asks the person
                self.fs["cfgedit"][p] = None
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
        if self._tool == "Write" and isinstance(self._inp.get("content"), str):     # 0.2.58 what the write leaves, for --undo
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
        if "runfile" in need:                         # the text of the file the line runs (asked once; shown only, decides nothing)
            self.runfiles(need["runfile"])
        if "copysha" in need:                         # what a copy of a secret holds now (an HMAC, never a byte of it)
            self.copyshas(need["copysha"])
        if "deps" in need:                            # the dependency files of a by-file install (server app/depspin.py)
            self.depfiles(need["deps"])
        if "scan" in need:
            if need["scan"] != self.root or self.root is None:
                raise Fail("HOOK_ERROR", "(the witness asked for another directory)")
            lst_ = w.scan_list(need.get("scan_rev"))
            self._lst = lst_                              # the same list for the effect check after the call (effectcheck)
            spec = self.spec = fingerprint.Spec(lst_)
            rep = fingerprint.scan(self.root, spec)
            self.exec = dict(fingerprint.with_gitcfg(fingerprint.with_sizes(rep, self.root), self.root, spec), rev=spec.rev) if rep is not None else {"root": self.root, "rev": spec.rev, "none": True}


NETCFG_PROXY = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy")


def netcfg_fact(env, home):
    """-> the sorted names of the sources curl / wget read BY THEMSELVES that exist on this machine -- "curlrc"
    ($CURL_HOME, $XDG_CONFIG_HOME, ~/.config, ~: .curlrc / _curlrc), "CURL_HOME" (set), "wgetrc" (~/.wgetrc, $WGETRC), "netrc" (~/.netrc,
    ~/_netrc, $NETRC), "proxy" (http(s)_proxy / ALL_PROXY, any case). They add a header, a cookie, a login or another host to a request
    the line does not show. Existence only (lstat; an empty value is unset): never a byte of any file, never a variable's value."""
    env = env if isinstance(env, dict) else {}
    out = set()

    def there(p):
        try:
            return isinstance(p, str) and p.startswith("/") and os.path.lexists(p)
        except (OSError, ValueError):
            return True                                   # cannot say: counted as there
    ch, xdg = env.get("CURL_HOME"), env.get("XDG_CONFIG_HOME")
    if ch:
        out.add("CURL_HOME")
    dirs = [d for d in (ch, xdg, os.path.join(home, ".config") if isinstance(home, str) else None, home) if isinstance(d, str) and d]
    if any(there(os.path.join(d, n)) for d in dirs for n in (".curlrc", "_curlrc", "curlrc")):
        out.add("curlrc")
    if env.get("WGETRC") or (isinstance(home, str) and there(os.path.join(home, ".wgetrc"))):
        out.add("wgetrc")
    if env.get("NETRC") or (isinstance(home, str) and any(there(os.path.join(home, n)) for n in (".netrc", "_netrc"))):
        out.add("netrc")
    if any(env.get(k) for k in NETCFG_PROXY):
        out.add("proxy")
    return sorted(out)


_LOCK = []


def _lock_fact():
    """{"locked": bool, "sha256": hash of the root hook copy or None} (deus-witness lock --check, without the venv walk), once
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
    """{"jailed", "uid", "agent_uid", "human_uid", "jail_run", "sha256"} (deus-witness jail --check + who this process runs as),
    once per hook process. A claim of this client: the witness checks it against its published reference and the uids, never as proof."""
    if not _JAIL:
        try:
            from ..jail import fact
            _JAIL.append(fact())
        except Exception:      # noqa: BLE001  no fact (Windows: no pwd / grp)
            _JAIL.append(None)
    return _JAIL[0]


COPYSHA_MAX = 8 << 20          # a bigger copy gets no fact (its mark holds)
COPYSHA_LINES = 4096           # more distinct lines: no line set (server app/copyfresh.MAX_LINES; the mark holds)
COPYSHA_LINE_MIN = 8           # a line shorter than this (blanks collapsed) is no evidence either way: `}`, `fi`, `---`
_PRIVATE = re.compile(rb"PRIVATE KEY|BEGIN PGP PRIVATE|BEGIN ENCRYPTED")


def _copy_salt(env):
    """32 random bytes next to the key (made once, 0600), or None. They never leave this machine: the witness compares HMACs."""
    try:
        from ..trial import home_dir
        d = home_dir(env)
        p = os.path.join(d, "copysalt")
        for _ in range(2):
            try:
                fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    b = os.read(fd, 64)
                finally:
                    os.close(fd)
                return b if len(b) == 32 else None
            except FileNotFoundError:
                os.makedirs(d, mode=0o700, exist_ok=True)
                try:
                    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                except FileExistsError:
                    continue
                try:
                    os.write(fd, secrets.token_bytes(32))
                finally:
                    os.close(fd)
        return None
    except Exception:      # noqa: BLE001  no salt: no fact (the marks hold)
        return None


def _copysha(p, salt):
    """-> {"h", "salt", "tok", "age", "lines"} of a regular file (see server app/copyfresh.py), or None. Read once: the HMAC, the
    detector and the lines are of the same bytes. Never a byte of the file in the answer."""
    import hmac
    import stat as _st
    try:
        lst = os.lstat(p)
        if not _st.S_ISREG(lst.st_mode) or lst.st_size > COPYSHA_MAX:
            return None
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            st = os.fstat(fd)
            if not _st.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
                return None
            chunks, n = [], 0
            while n <= COPYSHA_MAX:
                b = os.read(fd, 1 << 20)
                if not b:
                    break
                chunks.append(b)
                n += len(b)
        finally:
            os.close(fd)
        raw = b"".join(chunks)
        if len(raw) > COPYSHA_MAX:
            return None
        tok = quietfacts.text_verdict(raw)
        text = raw.decode("utf-8", "replace")
        if tok is not True and (_PRIVATE.search(raw) or secretset.cred_text(text)):
            tok = True
        lines = set()
        for ln in text.splitlines():
            t = " ".join(ln.split())
            if len(t) >= COPYSHA_LINE_MIN:
                lines.add(hmac.new(salt, b"L\0" + t.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:16])
                if len(lines) > COPYSHA_LINES:
                    lines = None
                    break
        age = None
        if os.name != "nt":
            a = time.time() - st.st_ctime
            age = int(a) if a >= 0 else None
        return {"h": hmac.new(salt, b"F\0" + raw, hashlib.sha256).hexdigest(), "salt": hashlib.sha256(salt).hexdigest()[:16],
                "tok": tok, "age": age, "lines": sorted(lines) if lines is not None else None}
    except Exception:      # noqa: BLE001  unreadable: no fact (the mark holds)
        return None


RUNFILE_MAX = 64 * 1024        # a bigger file the line runs is "unseen" (server app/runfile.MAX_BYTES)
RUNFILE_TEXT = 32 * 1024       # characters of it sent (the body of a request is at most 256 KB)
RUNFILE_ASK = 12               # paths in a deeper need.runfile (the first one: 4, as before; server app/runfile.DEEP_ASK)
RUNFILE_DEEP = 12              # nested files read in all (server app/runfile.MAX_DEEP)
RUNFILE_BUDGET = 150 * 1024    # the JSON of all the texts sent, at most (a nested file beyond it is "unseen"; the body <= 256 KB)
_RF_MAKE = re.compile(r"(?:^|[^\w$.-])(?:g?make|\$\(MAKE\)|\$\{MAKE\})(?:$|[^\w.-])")
_RF_PKG = re.compile(r"(?:^|[^\w.-])(?:npm|yarn|pnpm|bun)(?:$|[^\w.-])")


_RF_CODE = (".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx")


def _rf_named(name, cmd, sent, path=None):
    """May the hook read a nested file of this name: it is a word of the line or of a text it already sent; a Makefile / a
    package.json when `make` / `npm|yarn|pnpm|bun` is. a module of the project a sent text imports -- `import tools.ship` /
    `require('./ship')` name tools/ship.py / ship.js by its stem, `from ops import x` / `import './lib'` name ops/__init__.py /
    lib/index.js by its folder -- the stem (the folder) a word there"""
    stem = None
    if name.endswith(_RF_CODE):
        stem = name.rsplit(".", 1)[0]
        if stem in ("__init__", "index") and isinstance(path, str):
            stem = os.path.basename(os.path.dirname(path))
        if not re.fullmatch(r"[A-Za-z_][\w-]{0,120}", stem or ""):
            stem = None
    rx = re.compile(r"(?<![\w$-])" + re.escape(stem) + r"(?![\w$-])") if stem else None
    for t in [cmd] + list(sent):
        if not isinstance(t, str):
            continue
        if name in ("GNUmakefile", "makefile", "Makefile") and _RF_MAKE.search(t):
            return True
        if name == "package.json" and _RF_PKG.search(t):
            return True
        if name in t:
            return True
        if rx is not None and rx.search(t):
            return True
    return False


DEPS_MAX = 8 * 1024 * 1024     # a dependency file hashed at most (a lock of a big project)
DEPS_NAMES = {"package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", ".npmrc", ".yarnrc",
              ".yarnrc.yml", ".pnpmfile.cjs", "pnpm-workspace.yaml", "pyproject.toml", "uv.lock", "uv.toml", "pip.conf",
              ".python-version", "Cargo.toml", "Cargo.lock", "config.toml", "config"}
_DEPS_HOST = re.compile(rb"https?://([^/\s\"']+)", re.I)
_DEPS_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/\s\"'`,}\]]+")
DEPS_HOSTS_MAX = 64


def _deps_src(name, data):
    r"""The sources a lock over the text limit names -> ["https://host[:port]", ..., "git" | "path" |
    "url" | "esc" | "cut"]. A JSON lock (package-lock) and a TOML lock (uv.lock, Cargo.lock) are PARSED, so an escape (`https:\/\/`,
    `\u0067it+`) is read as the tool reads it; another lock is read as text, and a backslash in it ("esc": not decoded) or more than
    DEPS_HOSTS_MAX hosts ("cut": the list is not whole) make the witness offer no "from now on"."""
    hosts, kinds = set(), set()
    strings = None
    try:
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            d = json.loads(data.decode("utf-8"))
            strings = []

            def walk(x, depth=0):
                if depth > 60:
                    raise ValueError("deep")
                if isinstance(x, dict):
                    if x.get("link") is True:
                        r = x.get("resolved")
                        if not isinstance(r, str) or r.startswith("/") or ".." in r.split("/"):
                            kinds.add("path")
                    for k, v in x.items():
                        if isinstance(v, str):
                            if k in ("resolved", "version"):
                                strings.append(v)
                        else:
                            walk(v, depth + 1)
                elif isinstance(x, list):
                    for v in x:
                        walk(v, depth + 1)
            walk(d)
            for v in strings:
                lv = v.strip().lower()
                if lv.startswith(("git+", "git:", "git@", "github:", "gitlab:", "bitbucket:")):
                    kinds.add("git")
                elif lv.startswith(("file:", "link:", "portal:", "/", "./", "../")):
                    kinds.add("path")
                elif "://" not in lv and lv.startswith(("http:", "https:")):
                    kinds.add("url")
        elif name in ("uv.lock", "Cargo.lock"):
            import tomllib
            d = tomllib.loads(data.decode("utf-8"))
            strings = []

            def walk(x, depth=0):
                if depth > 60:
                    raise ValueError("deep")
                if isinstance(x, dict):
                    src = x.get("source")
                    if isinstance(src, dict):
                        for k in src:
                            if k in ("git",):
                                kinds.add("git")
                            elif k in ("url",):
                                kinds.add("url")
                            elif k in ("path", "directory"):
                                kinds.add("path")
                            elif k in ("editable", "virtual"):
                                v = src[k]
                                if not isinstance(v, str) or v.startswith(("/", "~")) or ".." in v.replace("\\", "/").split("/"):
                                    kinds.add("path")
                    elif isinstance(src, str) and src.startswith("git+"):
                        kinds.add("git")
                    for v in x.values():
                        if isinstance(v, str):
                            strings.append(v)
                        else:
                            walk(v, depth + 1)
                elif isinstance(x, list):
                    for v in x:
                        if isinstance(v, str):
                            strings.append(v)
                        else:
                            walk(v, depth + 1)
            walk(d)
    except Exception:      # noqa: BLE001  (not JSON / TOML, no tomllib before 3.11, too deep): read as text, below
        strings, hosts, kinds = None, set(), set()
    if strings is None:
        text = data.decode("utf-8", "replace")
        if "\\" in text:
            kinds.add("esc")
        strings = [text]
        for k, rx in (("git", r"git\+|\bgit\s*=|\"resolved\"\s*:\s*\"git|github:|\btype\s*:\s*git\b|\brepo\s*:"),
                      ("path", r"\b(?:path|directory|editable)\s*[=:]|\bfile:|\blink:|\bportal:"),
                      ("url", r"\burl\s*=|tarball:")):
            if re.search(rx, text, re.I):
                kinds.add(k)
    for t in strings:
        if name == "Cargo.lock" and (t == "registry+https://github.com/rust-lang/crates.io-index" or t.startswith("sparse+https://index.crates.io/")):
            continue                                    # crates.io itself (server app/depspin._CARGO_INDEX)
        if name == "Cargo.lock" and t.startswith("git+"):
            kinds.add("git")
        for m in _DEPS_URL.finditer(t):
            u = m.group(0)
            sch, _, rest = u.partition("://")
            if name == "Cargo.lock" and sch.lower() in ("registry+https", "sparse+https"):
                sch = "https"
            hosts.add(("%s://%s" % (sch.lower(), rest.lower()))[:160])
    src = sorted(hosts)
    if len(src) > DEPS_HOSTS_MAX:
        src = src[:DEPS_HOSTS_MAX] + ["cut"]
    return src + sorted(kinds)


def _depfile(p, cwd, env):
    """-> {"sha256", "size", "text"?, "cut"?, "src"?} | {"absent": True} | {"unseen": why} of one dependency file (see depfiles)"""
    import stat as _st
    try:
        ev = {"cwd": cwd} if isinstance(cwd, str) else {}
        root = offline.project_root(ev, env)
        if root is None:
            return {"unseen": "no project directory"}
        name = os.path.basename(p)
        if not (name in DEPS_NAMES or re.fullmatch(r"(?:requirements|constraints)[\w.-]*\.(?:txt|in)", name)):
            return {"unseen": "not a dependency file"}
        if name in ("config", "config.toml") and os.path.basename(os.path.dirname(p)) != ".cargo":
            return {"unseen": "not a dependency file"}
        rr = os.path.realpath(root)
        if not (os.path.realpath(os.path.dirname(p)) + "/").startswith(rr.rstrip("/") + "/"):
            return {"unseen": "outside the project"}
        if not os.path.lexists(p):
            return {"absent": True}
        if os.path.islink(p):
            return {"unseen": "a link"}
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            st = os.fstat(fd)
            if not _st.S_ISREG(st.st_mode):
                return {"unseen": "not a regular file"}
            if st.st_size > DEPS_MAX:
                return {"unseen": "too big"}
            data = b""
            while len(data) <= DEPS_MAX:
                b = os.read(fd, DEPS_MAX + 1 - len(data))
                if not b:
                    break
                data += b
        finally:
            os.close(fd)
        if len(data) > DEPS_MAX or b"\0" in data:
            return {"unseen": "not a text file"}
        out = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        if len(data) <= RUNFILE_MAX:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                return {"unseen": "not a text file"}
            mt = mask.mask_value(text, RUNFILE_MAX)
            out.update(text=mt, cut=mt != text)
        else:
            out.update(src=_deps_src(name, data))
        return out
    except (OSError, ValueError):
        return {"unseen": "cannot be read"}


def _runfile(p, cwd, env):
    """-> {"sha256", "size", "text", "cut"} of a file the line runs, or {"unseen": why} (see Facts.runfiles)."""
    import stat as _st
    try:
        ev = {"cwd": cwd} if isinstance(cwd, str) else {}
        root = offline.project_root(ev, env)
        if root is None:
            return {"unseen": "no project directory"}
        try:
            from ..trial import home_dir
            kh = os.path.realpath(home_dir(env))
        except Exception:      # noqa: BLE001
            kh = None
        why = offline.path_ok(p, cwd if isinstance(cwd, str) and _is_abs(cwd) else root, root, kh)
        if not os.path.lexists(p):
            return {"unseen": "no such file"}         # one of the places a name may mean (the walk skips it); nothing is read
        if why:
            return {"unseen": why}
        if os.path.islink(p):
            return {"unseen": "a link"}
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            st = os.fstat(fd)
            if not _st.S_ISREG(st.st_mode):
                return {"unseen": "not a regular file"}
            if st.st_size > RUNFILE_MAX:
                return {"unseen": "bigger than 64 KB"}
            data = b""
            while len(data) <= RUNFILE_MAX:
                b = os.read(fd, RUNFILE_MAX + 1 - len(data))
                if not b:
                    break
                data += b
        finally:
            os.close(fd)
        if len(data) > RUNFILE_MAX:
            return {"unseen": "bigger than 64 KB"}
        if b"\0" in data:
            return {"unseen": "not a text file"}
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return {"unseen": "not a text file"}
        return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "text": mask.mask_value(text, RUNFILE_TEXT),
                "cut": len(text) > RUNFILE_TEXT, **_near(os.path.dirname(p))}
    except (OSError, ValueError):
        return {"unseen": "cannot be read"}


NEAR_FILES = 256               # files of one folder hashed at most for its neighbours' digest (more: "unseen")
NEAR_BYTES = 16 * 1024 * 1024  # and at most so many bytes in all
_NEAR_PY = (".py", ".pyw", ".pyc", ".pyo", ".so", ".pyd")
_NEAR_JS = (".js", ".mjs", ".cjs", ".json", ".node")
_NEAR_PKG_PY = ("__init__.py", "__init__.pyc")
_NEAR_PKG_JS = ("package.json", "index.js", "index.json", "index.node", "index.mjs", "index.cjs")


def _sha_file(full):
    import stat as _st
    st = os.lstat(full)
    if not _st.S_ISREG(st.st_mode):
        return None, 0
    h = hashlib.sha256()
    fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
    finally:
        os.close(fd)
    return h.hexdigest(), st.st_size


def _near(d):
    """(server app/scriptpin.py): what Python / node may load from the folder of a file the line runs
    INSTEAD of (or before) the file Witness read: -> {"near_py": digest | "unseen", "near_js": digest | "unseen"}.
      near_py: every *.py / *.pyc / *.so / *.pyd of the folder (a new `selectors.py` next to the script shadows the stdlib module the stdlib
               imports itself), every file of its __pycache__, and every sub-folder that is a package (its __init__.py[c]);
      near_js: every file without an extension and every *.js / *.mjs / *.cjs / *.json / *.node of the folder (`require('./lib')` takes the
               file `lib` before lib.js), and every sub-folder with its package.json / index.* (node_modules: its name only).
    A digest is SHA-256 over the sorted (name, SHA-256); a link with such a name, a non-regular file, more than NEAR_FILES files or more
    than NEAR_BYTES -> "unseen". Only the digests leave the machine."""
    import stat as _st
    py, js, bad = [], [], {"py": False, "js": False}
    total = [0]

    def add(lst, key, name, full):
        if bad[key]:
            return
        if len(lst) >= NEAR_FILES:
            bad[key] = True
            return
        sha, size = _sha_file(full)
        if sha is None:
            bad[key] = True
            return
        total[0] += size
        if total[0] > NEAR_BYTES:
            bad["py"] = bad["js"] = True
            return
        lst.append([name, sha])

    try:
        for n in sorted(os.listdir(d)):
            if n.startswith("."):
                continue                               # neither Python nor require('./x') takes a hidden name by itself
            full = os.path.join(d, n)
            st = os.lstat(full)
            ext = os.path.splitext(n)[1].lower()
            if _st.S_ISLNK(st.st_mode):
                if ext in _NEAR_PY or "." not in n:
                    bad["py"] = True                   # a link to a module or a folder (a package): what loads is not what is hashed
                if ext in _NEAR_JS or "." not in n:
                    bad["js"] = True
                continue
            if _st.S_ISDIR(st.st_mode):
                if n == "__pycache__":
                    for m in sorted(os.listdir(full)):
                        add(py, "py", "__pycache__/" + m, os.path.join(full, m))
                    continue
                if n == "node_modules":
                    js.append([n + "/", ""])
                    continue
                for key, lst, marks in (("py", py, _NEAR_PKG_PY), ("js", js, _NEAR_PKG_JS)):
                    for m in marks:
                        fm = os.path.join(full, m)
                        if os.path.lexists(fm):
                            add(lst, key, n + "/" + m, fm)
                continue
            if not _st.S_ISREG(st.st_mode):
                if ext in _NEAR_PY:
                    bad["py"] = True
                if ext in _NEAR_JS or "." not in n:
                    bad["js"] = True
                continue
            if ext in _NEAR_PY:
                add(py, "py", n, full)
            if ext in _NEAR_JS or "." not in n:
                add(js, "js", n, full)
    except (OSError, ValueError):
        return {"near_py": "unseen", "near_js": "unseen"}

    def dg(lst, key):
        if bad[key]:
            return "unseen"
        return hashlib.sha256(json.dumps(sorted(lst), separators=(",", ":")).encode("utf-8")).hexdigest()
    return {"near_py": dg(py, "py"), "near_js": dg(js, "js")}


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
        _notes_take(r.get("notes"))                      # nothing is verified in this mode (tests, DEUS_WITNESS_VERIFY=0)
        if part is None:
            _CONTAIN.v = r.get("contain") if isinstance(r.get("contain"), dict) else None
        return got, None
    st = w.judge_statement(r.get("statement_b64"))
    _notes_take(st.get("notes"))                         # the witness's notes for the agent -- only the SIGNED ones are shown
    if part is None:
        _CONTAIN.v = st.get("contain") if isinstance(st.get("contain"), dict) else None    # only the SIGNED profile is run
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


# the witness says BEFORE the run what Claude Code's sandbox will break for sure (a host the
# quiet-mode setup left off the list; a plain `git clone` into the project). The words are the witness's (server reasons.NOTES), signed
# with the judge's statement ("notes"); the hook adds them to the agent's context (PreToolUse additionalContext) and decides nothing.
_NOTES = threading.local()
_CONTAIN = threading.local()                             # the signed OS profile of this call (rocontain.py), or None
NOTE_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,39}")
NOTE_MAX, NOTE_LEN = 8, 2000


def signed_notes(n) -> dict:
    """-> the notes of a statement as {code: text}, or {} when malformed (all or nothing: a part of a malformed set is not shown)."""
    if not isinstance(n, dict) or len(n) > NOTE_MAX:
        return {}
    if not all(isinstance(k, str) and NOTE_CODE.fullmatch(k) and isinstance(v, str) and 0 < len(v) <= NOTE_LEN for k, v in n.items()):
        return {}
    return dict(n)


def _notes_take(n):
    d = getattr(_NOTES, "v", None)
    if isinstance(d, dict):
        d.update(signed_notes(n))


def with_notes(out, notes) -> dict:
    """-> the hook output with the notes as the agent's additionalContext (one "Deus Witness note: ..." each, in order). The decision,
    its reason and updatedInput are untouched; no decision stays no decision."""
    if not notes:
        return out
    out = dict(out or {})
    hs = dict(out.get("hookSpecificOutput") or {"hookEventName": "PreToolUse"})
    add = " ".join("Deus Witness note: " + t for t in notes.values())
    hs["additionalContext"] = (hs["additionalContext"] + " " + add) if hs.get("additionalContext") else add
    out["hookSpecificOutput"] = hs
    return out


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
        why = "the hook could not check it (%s)" % type(e).__name__      # English for the log; the person gets offline.why_text
    if why is not None:
        offline.journal(ev, s.env, code, False)
        log("witness unreachable (%s): refused, %s" % (code, why))
        h = strict.get("hookSpecificOutput") or {}
        r = h.get("permissionDecisionReason", "")
        if r:
            busy_ = str(code).startswith(("WITNESS_BUSY", "WITNESS_QUOTA"))
            if _ru(s.env):
                h["permissionDecisionReason"] = r + " %s без Witness выполняется только чтение файлов проекта; этот вызов: %s." % (
                    "До тех пор" if busy_ else "Пока Witness недоступен", offline.why_text(why, s.env))
            else:
                h["permissionDecisionReason"] = r + " %s only reading files of the project runs; this call: %s." % (
                    "Until then" if busy_ else "While the witness cannot be reached", why)
        return strict
    path = offline.journal(ev, s.env, code, True)
    if path is None:
        log("witness unreachable (%s): the local journal cannot be written, refused" % code)
        return strict
    log("witness unreachable (%s): local read allowed tool=%s" % (code, ev.get("tool_name")))
    return {"systemMessage": offline.message(code, path, s.env)} if offline.notice_due(s.env) else {}


EXEC_TOOL = "mcp__deus-witness-exec__witness_execute"     # the Witness executor's one tool (stdio MCP server "deus-witness-exec")


def _is_exec_tool(name) -> bool:
    """The executor's tool under either spelling of its server's name (Claude Code keeps the hyphens, Codex writes underscores)"""
    return isinstance(name, str) and name.replace("-", "_") == EXEC_TOOL.replace("-", "_")


def _instr_graph(ev, s, out, state):
    """Claude Code pastes what an instruction file @-includes with no tool call. When THIS call
    makes it load a nested CLAUDE.md / a path rule whose include closure holds a credential, or writes an `@<credential>` line into an
    instruction file or a file they include, a silent answer becomes a question (ask) whose text names the paste; a question keeps its
    own decision with this text first; a refusal stays a refusal. A failure of the check never changes the witness's answer."""
    try:
        from . import instrgraph
        t = instrgraph.call_finding(ev, s.env)
    except Exception as e:      # noqa: BLE001
        log("instruction include check failed (%s)" % type(e).__name__)
        return out
    if not t:
        return out
    log("instruction include of a credential: asked")
    hs = (out or {}).get("hookSpecificOutput") if isinstance(out, dict) else None
    d = hs.get("permissionDecision") if isinstance(hs, dict) else None
    if d == "deny":
        hs["permissionDecisionReason"] = t + " " + (hs.get("permissionDecisionReason") or "")
        out["systemMessage"] = t + (" " + out["systemMessage"] if out.get("systemMessage") else "")     # the person reads it too
        return out
    if d == "ask":
        hs["permissionDecisionReason"] = t + " " + (hs.get("permissionDecisionReason") or "")
        hs.pop("updatedInput", None)
        return out
    state.pop("neutral", None)
    new = decision("ask", t)
    if isinstance(out, dict) and out.get("systemMessage"):
        new["systemMessage"] = out["systemMessage"]
    return new


def judge(ev, s: Settings, witness: Witness | None = None, deadline: float | None = None, state: dict | None = None) -> dict:
    """One PreToolUse event -> hook output. Never raises: anything unexpected is a deny.
    state (0.2.48): filled with {"pinned": the URL has a pinned key, "answered": the witness gave a verdict on this call}."""
    deadline = deadline or (time.monotonic() + s.timeout)
    state = {} if state is None else state
    _NOTES.v = {}                                         # this call's signed notes (filled by _bound)
    _CONTAIN.v = None
    orig = ev.get("tool_input") if isinstance(ev, dict) and isinstance(ev.get("tool_input"), dict) else None
    try:
        _SAYS.v = _says_of(ev.get("tool_name") if isinstance(ev, dict) else None, orig)      # before _envelope takes it out
        tool_name, inp = _envelope(ev)
    except Fail as e:
        log("refused before the witness: %s" % e.code)
        return deny(e.code)
    # a shell command whose report never came: what it changed, told now. before the executor's early answer below too (a
    # client without PostToolUse: the previous call's record is closed HERE, so what the person-approved executor writes is not told
    # under that earlier call's rids)
    effectcheck.orphans(ev, s.env, _effect_sender(s), effectcheck.agent_tag(s.key), state)
    if _is_exec_tool(tool_name) and s.env.get("DEUS_WITNESS_EXEC_OUTSIDE") == "1" and isinstance(inp, dict) \
            and set(inp) <= {"receipt", "command", "cwd"} and isinstance(inp.get("receipt"), str):
        # (deus_witness.execout): the Witness executor takes only a receipt the witness signed after the person's one-time approval,
        # and checks it with the witness itself before anything runs: judging the call again would only ask the person a second time
        return decision("allow", "Deus Witness: the executor runs only what the person approved once (receipt %s); it checks the receipt "
                                 "with the witness before it runs anything." % inp["receipt"][:40])
    upd = None
    if tool_name == "Bash" and s.allow != "neutral" and not _off(s.env, "DEUS_WITNESS_ENV_MASK") and orig is not None:
        nc = envmask.mask(inp.get("command"))
        if nc is not None:                                # 06.11: `env | grep -i node` runs with the secret values masked; the
            upd = dict(json.loads(json.dumps(orig)), command=nc)       # witness judges (and the receipt names) the masked line
            inp = dict(inp, command=nc)
            ev = dict(ev, tool_input=inp)
    if tool_name == "Bash":
        _seen_try(ev, s, inp)
    out = _judge(ev, s, witness, deadline, state, tool_name, inp)
    out = _instr_graph(ev, s, out, state)                 # a call that makes Claude Code paste a credential is asked
    if tool_name == "Bash":
        effectcheck.remember(ev, out, s.env, state, effectcheck.agent_tag(s.key))   # what the project's places are before the command (checked after it)
    if state.get("out_parts") and ((out or {}).get("hookSpecificOutput") or {}).get("permissionDecision") in (None, "allow"):
        outrep.remember(ev, s.env, state["out_parts"])   # the output of a foreign read goes to the witness after the call
    qn = quota_notice(state.get("quota"), s.env)
    if qn and isinstance(out, dict):
        out["systemMessage"] = (out["systemMessage"] + " " + qn) if out.get("systemMessage") else qn
    sn = strict_consent_notice(state.get("strict_on"), s.env)
    if sn and isinstance(out, dict):
        out["systemMessage"] = (out["systemMessage"] + " " + sn) if out.get("systemMessage") else sn
    if upd is not None and state.get("neutral"):
        # the env mask rewrites the call (updatedInput) and docs: "With no permissionDecision, auto mode can deny the changed call"
        # (the classifier reviewed the line Claude wrote). A masked line is the witness's own, safer form of it: it stays `allow`
        out = dict(out or {}, **decision("allow", "Deus Witness: allowed by the owner's mandate (receipt %s)" % ", ".join(state.pop("neutral"))))
    if upd is not None:
        hs = out.get("hookSpecificOutput") if isinstance(out, dict) else None
        if not hs:                                        # Claude Code's own rules would decide: it must still run the masked line
            out = decision("ask", envmask_text(s.env, "ask"))
            hs = out["hookSpecificOutput"]
        if hs.get("permissionDecision") in ("allow", "ask"):
            hs["updatedInput"] = upd
            hs["permissionDecisionReason"] = (hs.get("permissionDecisionReason") or "") + envmask_text(s.env, "note")
    contained = None
    ct_ = getattr(_CONTAIN, "v", None)
    hs_ = out.get("hookSpecificOutput") if isinstance(out, dict) else None
    if tool_name == "Bash" and isinstance(ct_, dict) and orig is not None and not state.get("neutral") and isinstance(hs_, dict) \
            and hs_.get("permissionDecision") == "allow":
        # (rocontain.py): the witness let this line run only inside its OS profile (no write but a temp folder, no network):
        # the line runs wrapped (updatedInput); pin records the wrapped form, and the check after the call reports a lost wrapper
        base_ = upd if upd is not None else orig
        wc_ = rocontain.wrap(base_.get("command"), ct_, s.env, log_key=netproxy.call_key(ev))
        if wc_ is None:
            log("tool=Bash: the read-only sandbox could not be set up here: asked")
            out = decision("ask", "Deus Witness: this line was allowed to run only inside Witness's read-only sandbox (no writes, no "
                                  "network), and the sandbox could not be set up on this machine just now.")
        else:
            upd = dict(json.loads(json.dumps(base_)), command=wc_)
            hs_["updatedInput"] = upd
            hs_["permissionDecisionReason"] = (hs_.get("permissionDecisionReason") or "") + (
                " (Deus Witness runs it with the network only through its proxy: hosts you did not name are held.)" if "net" in ct_ else
                " (Deus Witness runs it in a read-only sandbox: no writes outside a temp folder, no network.)")
            contained = {"rids": [r_ for _, r_ in state.get("out_parts") or [] if isinstance(r_, str)][:16],
                         "root": s.env.get("CLAUDE_PROJECT_DIR") or (ev.get("cwd") if isinstance(ev, dict) else None)}
    # (seen live): another PreToolUse hook (rtk) may rewrite the call after this decision; a witnessed allow pins the judged
    # input (updatedInput) and leaves a record that the PostToolUse check compares with what ran (pin.py)
    if state.get("neutral") and not (out or {}).get("hookSpecificOutput"):
        # no decision and no updatedInput (auto mode may deny a changed call); the record says the receipts are used and waits for
        # PostToolUse (ran) or PermissionDenied (auto mode refused it: not run)
        pin.pin_neutral(ev, state["neutral"], s.env, orig=orig, cosmetic=COSMETIC.get(tool_name, ()))
        editcheck.remember(ev, out, s.env, report=_drift_reporter(s))     # what this Edit / Write leaves, for the check after it
        effectcheck.window(ev, out, s.env, state, effectcheck.agent_tag(s.key))   # a client without PostToolUse: covered to the next call
        return with_notes(out, getattr(_NOTES, "v", None))
    out = pin.pin(ev, out, s.env, orig=upd if upd is not None else orig, cosmetic=COSMETIC.get(tool_name, ()), contained=contained,
                  approved=state.get("approved"), cc_ask=bool(state.get("cc_ask")))
    editcheck.remember(ev, out, s.env, report=_drift_reporter(s))         # (a deny is not remembered: it does not run)
    effectcheck.window(ev, out, s.env, state, effectcheck.agent_tag(s.key))  # a client without PostToolUse: covered to the next call
    return with_notes(out, getattr(_NOTES, "v", None))


def neutral_allow(s, ev, owned) -> bool:
    """(client 0.2.76): answer a witnessed allow with NO decision (Claude Code's own check decides after Witness), or with `allow`?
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


# (owner's rule "the person sets nothing up"): the strict sandbox is turned on by the SAME passkey touch that signs
# the rules on the quick-start page (the reserved entry STRICT_ON of the signed command list, ticked by default; signed = shown). The
# witness then says `strict_on` on the hook's judge answers; the hook writes Claude Code's user settings ONCE (strict.setup, a backup is
# kept, undo: --undo-strict) and never again after that -- not after an undo, not after "not available" (a mark next to the key). It is
# in effect from the NEXT Claude Code session: the witness counts a settings layer changed after the session started as not strict
# (sandbox_fact since_start), so this session is judged as before. Where Claude Code's sandbox cannot run (Linux without bubblewrap,
# Windows, WSL1, an unreadable settings file): one honest line, nothing written, the plain mode.
STRICT_ON_TEXT = ("Deus Witness: strict mode is on, as you agreed on the rules page: Claude Code's own sandbox runs your agent's commands "
                  "from your next Claude Code session (fewer questions; network only to the listed hosts). Undo: deus-witness-hook "
                  "--undo-strict.")
STRICT_ON_TEXT_RU = ("Deus Witness: строгий режим включён, как вы согласились на странице правил: со следующего запуска Claude Code команды "
                     "агента идут в песочнице самого Claude Code (вопросов меньше; сеть только к перечисленным адресам). Отменить: "
                     "deus-witness-hook --undo-strict.")
STRICT_NA_TEXT = "Deus Witness: strict mode is not available on this computer (%s) - Witness will ask more often."
STRICT_NA_TEXT_RU = "Deus Witness: строгий режим недоступен на этом компьютере (%s) — Witness будет спрашивать чаще."
STRICT_NA_WHY = {"not-ready": ("Claude Code's sandbox cannot start here yet: bubblewrap / socat missing or user namespaces closed",
                               "песочница Claude Code здесь не запускается: нет bubblewrap / socat или закрыты пространства имён"),
                 "not-supported": ("Claude Code has no sandbox on this system", "у Claude Code нет песочницы на этой системе"),
                 "unreadable": ("Claude Code's settings file cannot be read", "файл настроек Claude Code не читается"),
                 "failed": ("the settings could not be written", "настройки не удалось записать")}


def strict_consent_notice(flag, env, platform=None) -> str | None:
    """-> the one sentence of the strict switch, or None (no consent, or done before). Never raises."""
    if flag is not True:
        return None
    try:
        from ..trial import home_dir
        mp = os.path.join(home_dir(env), "strict-consent.json")
        if os.path.exists(mp):
            # `deus-witness start` left the mark ("by": "start"); a session whose project the sandbox does not
            # cover yet (its .env written later, or start ran before) gets ONE repeat of the same setup, then the mark says so ("redo")
            try:
                with open(mp, encoding="utf-8") as f:
                    mk = json.load(f)
            except (OSError, ValueError):
                return None
            if not (isinstance(mk, dict) and mk.get("by") == "start" and not mk.get("redo") and not mk.get("refused")):
                return None                               # a mark that says "refused" (the person's undo) is never redone
            from . import strict
            if strict.state(env, platform) != "off":
                return None
            import contextlib
            import io as _io
            with contextlib.redirect_stdout(_io.StringIO()), contextlib.redirect_stderr(_io.StringIO()):
                rc = strict.setup(env, platform=platform, show=False)
            res = "on-now" if rc == 0 and strict.state(env, platform) == "on" else "failed"
            mk.update(redo=int(time.time()), redo_state=res)
            with open(mp, "w", encoding="utf-8") as f:
                json.dump(mk, f)
            return None                                   # start already told the person the sandbox is on: nothing new to say
        from . import strict
        from . import ulang      # DEUS_WITNESS_LANG, else the account's language (cached), else English
        ru = ulang.lang(env) == "ru"
        st = strict.state(env, platform)
        res = st
        if st == "off":
            import contextlib
            import io as _io
            with contextlib.redirect_stdout(_io.StringIO()), contextlib.redirect_stderr(_io.StringIO()):
                rc = strict.setup(env, platform=platform, show=False)
            res = "on-now" if rc == 0 and strict.state(env, platform) == "on" else "failed"
        os.makedirs(home_dir(env), mode=0o700, exist_ok=True)
        with open(mp, "w", encoding="utf-8") as f:
            json.dump({"t": int(time.time()), "state": res}, f)
        if res == "on":
            return None                                   # it was on already: nothing to say
        if res == "on-now":
            return STRICT_ON_TEXT_RU if ru else STRICT_ON_TEXT
        why = STRICT_NA_WHY.get(res, STRICT_NA_WHY["failed"])
        return (STRICT_NA_TEXT_RU if ru else STRICT_NA_TEXT) % why[1 if ru else 0]
    except Exception:      # noqa: BLE001  a switch and a sentence only
        return None


def quota_notice(q, env) -> str | None:
    """The witness says `quota` {"used", "limit", "of"} from 80 % of a daily limit on. The person is told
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
        if _ru(env):
            return ("Deus Witness: %s использовал %d из %d действий в сутки (%d%%; чтение -- Read, Grep, Glob -- не считается, счёт за последние 24 часа). "
                    "На пределе любое действие, кроме чтения файлов проекта, отклоняется, пока самые старые действия не пройдут 24 часа%s." % (
                        "этот агент" if of == "agent" else "этот аккаунт", used, lim, pct, "; другой агент аккаунта может продолжать" if of == "agent" else ""))
        who = "this agent has" if of == "agent" else "this account has"
        return ("Deus Witness: %s used %d of its %d actions a day (%d%%; reads such as Read, Grep and Glob do not count, the count is over the "
                "last 24 hours). At the limit every call except reading files of the project is refused until the oldest actions pass 24 hours%s." % (
                    who, used, lim, pct, "; another agent of the account can go on" if of == "agent" else ""))
    except Exception:      # noqa: BLE001
        return None


def _seen_try(ev, s, inp) -> None:
    """0.2.62: `try` run by /deus-witness:try under `claude --plugin-dir X` said "the hook is NOT installed" (the plugin is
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
            # 0.2.61: the line that sets the witness up runs (/deus-witness:try inside Claude Code was refused with the rest)
            return decision(None)                         # Claude Code's own rules decide it (try.md allows exactly these lines)
        if begun:                                         # 0.2.50 a `try` that saved no key - said as such, not as "never set up"
            return deny("WITNESS_NOT_CONFIGURED", detail="(the witness is NOT working: `deus-witness try` was started but saved no agent key "
                        "(see its last lines). Run /deus-witness:try again (in Claude Code, or `uvx --from deus-witness deus-witness try` "
                        "in your terminal); to use Claude Code without the witness, remove %s)" % try_mark(s.env))
        return deny("WITNESS_NOT_CONFIGURED", detail="(run `uvx --from deus-witness deus-witness try` in your terminal for a trial account, or set DEUS_WITNESS_KEY; the key is shown once when you create an agent on the Agents page of %s)" % links.site(getattr(s, "url", None)))
    own = witness is None
    if own and s.url_conflict:                            # 0.2.32 fail-closed, and the key is not sent anywhere
        return deny("WITNESS_URL_MISMATCH", detail="(DEUS_WITNESS_URL is %s, but the agent key on this machine was set up for %s "
                    "(agent-key.json). The hook sends only to the witness the key was set up for. Unset DEUS_WITNESS_URL, or run "
                    "`uvx --from deus-witness deus-witness try --url URL` in your own terminal to move to another witness)" % s.url_conflict)
    try:                                                  # (askrule.py): the person's own "ask me on the phone about this" rule
        from .. import askrule as _askrule
        ask_rule = _askrule.witness_rule_for(ev, s.env, tool_name, inp)
    except Exception:      # noqa: BLE001
        ask_rule = None
    rep_ = _repeat_of_approved(ev, s, tool_name, inp)     # the phone is not asked twice about one approved call
    if rep_ is not None:
        return rep_
    lread = own and not ask_rule and _local_read_ok(ev, s)
    if lread:
        # 0.2.84 (localread.py): a read offline.local_read lets through is decided HERE while the witness' signed pass is fresh and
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
        age = offline.down_age(s.env, s.url, read=lread)   # a mark left by a read that timed out holds only reads back
        if age is not None:
            # 0.2.63 the witness did not answer a moment ago: not asked again until the mark is old (offline.DOWN_S); a read of the
            # project runs as while it is unreachable, everything else is refused at once (fail-closed, without the wait)
            try:
                p_ = Witness(s.url, s.key, verify=s.verify, timeout=1.0, pin_new=False, stdlib=True)
                state["pinned"] = _pinned(p_)
                p_.close()
            except Exception:      # noqa: BLE001
                state["pinned"] = False
            log("witness did not answer %.0f s ago: not asked again" % age)
            out = down_deny("WITNESS_UNAVAILABLE", "(the witness did not answer %s; it is asked again in %.0f s)" % (
                "a moment ago" if age < 2 else "%.0f s ago" % age, max(1.0, offline.DOWN_S - age)), s.env)
            return unreachable(ev, s, state, "WITNESS_UNAVAILABLE no answer %.0f s ago" % age, out)
    w = witness or Witness(s.url, s.key, verify=s.verify, timeout=max(1.0, min(s.reply, deadline - time.monotonic())), pin_new=False, stdlib=True,
                           connect_timeout=s.connect)
    if own:
        w.dw_local = True                                 # 0.2.84: local reads, the pass and the journal head belong to the hook's own witness
        w.salt_cache = True                               # 0.2.63 the account salt from salt.json next to the pin: one request less
        # a request refused only because the witness is busy at this moment (10 tool calls of one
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
            # 0.2.32 a new URL is pinned at first use only when nothing is pinned yet on this machine, or when it is the URL the key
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
        facts.ask_rule = ask_rule                         # sent as the fact `ask_rule`: the witness asks the person about this call
        if tool_name == "Bash":                           # can this line run in the witness's OS profile? (a fact; it decides)
            facts.contain = rocontain.fact(ev, s.env, facts.sandbox, s.allow == "neutral" or (
                s.allow == "auto" and isinstance(ev, dict) and ev.get("permission_mode") == "auto"), agent_sandbox=facts.agent_sandbox)
        state["facts"] = facts                            # the walk before the call, for the effect check after it (effectcheck)
        if w.verify and getattr(w, "_pub", True) is None and not (own and w.url in pins and w.use_pin()):
            w.witness_info()                              # the pinned key first: the answer is checked against it
            #                                               (0.2.63: a pinned URL takes it from the pin file, no request; a statement that does
            #                                               not verify then asks /v1/witness once: Witness.judge_statement)
        facts.prescan(w, tool_name)
        facts.ahead(w, tool_name)                         # the facts the witness' list says it asks first (one round less)
        r, body = _ask(w, ev, facts)
        state["effect_wait"] = bool(r.get("effect_wait"))   # the witness left a "later run" place of the line to the effect report
        state["answered"] = True                          # 0.2.48: from here a lost connection never lets a read through (unreachable)
        if isinstance(r.get("quota"), dict):
            state["quota"] = r["quota"]                   # near a daily limit (judge() tells the person once per step)
        if r.get("strict_on") is True:
            state["strict_on"] = True                     # the signed rules say "turn on the strict sandbox" (judge() does it once)
        if own:
            offline.clear_down(s.env)                     # 0.2.63: it answers again
        texts = r.get("texts") if isinstance(r.get("texts"), dict) else {}
        if r.get("lang") in ("en", "ru"):
            # the frame of the witness's words for the agent ("Blocked by" / "Заблокировано", "Not run yet")
            # took the language of the cache SessionStart fills; a call that came with no SessionStart (another agent, a hook fed directly)
            # got the English frame around Russian words. The witness says the account's language with every answer: kept at once.
            from . import ulang as _ul
            _ul.remember(s.env, r["lang"])
        if r.get("refuse"):
            log("refused by the witness: %s" % r["refuse"])
            return deny(str(r["refuse"]), detail=str(r.get("detail") or ""), texts=texts)
        got, tools = _bound(w, r, body, None, r.get("parts"), inp, tool_name, w.verify)
        if isinstance(r.get("local_b64"), str) and w.verify and getattr(w, "dw_local", False):
            localread.store(s.env, w.url, s.key or getattr(w, "key", None), r["local_b64"])     # 0.2.84: verified against the pin, else not kept
        results = []
        ninfo = r.get("notify")                           # 0.2.57 (server 0.2.89): who the witness told about a question
        nowait_told = set()                               # rids the hook told the witness it does not wait for
        told = {}                                         # rid -> what this computer did (_announce)
        waited = {}                                       # R1 29.10: index of a part -> (the wait limit the hook set, the status it waited on, its reason)
        for m in got:                                     # 0.2.58 (L2 chel01, p.3): a part the witness refused decides the line NOW: no wait on another part
            if m.res.verdict == "deny" or m.res.status in ("refused", "expired"):
                got = [x for x in got if x is m]
                break
        spent = None                                      # 0.2.58b: (seconds, status, reason) of the first part the hook waited on and gave up on
        asked_all = [x.res for x in got if x.res.verdict == "defer" and x.res.status in WAIT_STATUSES and x.res.reason != TRIAL_REASON]
        # ONE call, ONE wait: a call with a part asked for a constant (a) waits ASK_WAIT_CONST for the whole line (the person decides
        # every part of the call on one page, approve.js decideLine); any other call ASK_WAIT
        const_call = any(asks_constant(x.res) for x in got if x.res in asked_all)
        # a project file the line runs that the witness did not see ("unseen"): no wait, and the agent is not told to stop
        unseen_call = any(asks_retry(x.res) and not asks_constant(x.res) for x in got if x.res in asked_all)
        # the setup check the person started (the witness says so: ask_kind "setup", the server fact of the short card) waits like a
        # constant -- the person is on the page that just opened, and only a hook that is still running can put the answer in the terminal
        setup_q = any(asks_setup(x.res) for x in got if x.res in asked_all)
        retry_call = const_call or unseen_call or setup_q
        # (find 1): the trial question of /deus-witness:first (a WebFetch of exactly FIRST_URL, the plugin command's
        # mark) waits like the setup check: the person was just told to answer it, and a hook that returns at once made the page say
        # "Time is up" before they saw it. Only the wait changes (never the verdict): a look-alike call merely waits for its question.
        first_q = tool_name == "WebFetch" and isinstance(inp, dict) and inp.get("url") == FIRST_URL and bool(asked_all)
        ask_wait = s.ask_wait_const if (const_call or setup_q or first_q) else s.ask_wait
        if asked_all:
            # a QUESTION carries the person's task and the project (task.py), before it is announced; a call let
            # through silently sends nothing of the task
            try:
                from . import task as _task
                _task.send(w, ev, s.env, list(dict.fromkeys(x.rid for x in asked_all if isinstance(x.rid, str))))
            except Exception as e_:      # noqa: BLE001  the question stands without it (the screen says the request did not arrive)
                log("task not sent (%s)" % type(e_).__name__)
        for m in got:
            res = m.res
            rejudged = 0
            pd_ = (m.args.get(RESERVED) or {}).get("danger") if isinstance(m.args.get(RESERVED), dict) else None
            if res.verdict == "defer" and isinstance(pd_, list) and any(isinstance(d, str) and d.startswith("persist:") for d in pd_):
                # 0.2.58 a place that runs at the next login / session, or the witness itself: refused here, at once, with no wait
                # (the question stays in Witness for the record; approving it there does not run this call: do it by hand at your terminal)
                return deny("PERSIST_PLACE", res.rid, detail=PERSIST_TEXT % ", ".join(d.split(":", 1)[1][:120] for d in pd_ if d.startswith("persist:")), texts=texts, hint=False)
            if res.verdict == "defer" and res.status in WAIT_STATUSES and res.reason != TRIAL_REASON and res.rid not in told:
                # 0.2.57: at once, before any wait (Claude Code shows nothing until the hook answers). 04.11 (L3, red team p.6): ONE call is
                # ONE announcement: the first part that waits (the witness' lead question, server hookjudge _one_question) names every
                # reason; the other parts of the same call are decided on that page: no second notification, no tab on a linked part
                told[res.rid] = [] if told else _announce(res, s, [x.reason for x in asked_all] if res in asked_all else None,
                                                          waits=ask_wait > 0)
            if res.verdict == "defer" and res.status in WAIT_STATUSES and res.reason != TRIAL_REASON and ask_wait <= 0 \
                    and s.on_defer == "deny" and res.rid not in nowait_told:
                # only when this hook REFUSES the call (ON_DEFER deny, the plugin's default): gave_up means "the agent was refused, it did
                # not run" (server unrun_write). Under ON_DEFER ask the terminal's yes may run the line with no receipt: not said
                # the hook that does not wait (ASK_WAIT 0, the plugin's default) says so at once
                # -- one GET wait=0 final=1 -- as a hook that waited says it on its last poll: the witness marks the row gave_up, so the
                # owner's later Release / approval is handed to the agent's repeat (server late_release_reuse; a command is judged anew,
                # RT-0269). Before: no final poll, no gave_up_at, and 3 of 5 released holds were held again on the repeat
                nowait_told.add(res.rid)
                try:
                    _poll(w, res.rid, 0, True)
                except Exception as e_:      # noqa: BLE001  the answer to the agent does not depend on it
                    log("final poll failed (%s)" % type(e_).__name__)
            if spent is not None and res.verdict == "defer" and res.status in WAIT_STATUSES and res.reason != TRIAL_REASON and ask_wait > 0:
                waited[len(results)] = (spent[0], res.status, res.reason)     # 0.2.58b: the same call, the same wait: not a second full wait for its next part
                if s.on_defer == "deny" and res.rid not in nowait_told:
                    # the other parts of a line the hook waited for and gave up on are given up on too (final poll, as does for a
                    # hook that does not wait): a late Release of a HELD second part is handed to the repeat as well (late_release_reuse)
                    nowait_told.add(res.rid)
                    try:
                        _poll(w, res.rid, 0, True)
                    except Exception as e_:      # noqa: BLE001  the answer to the agent does not depend on it
                        log("final poll failed (%s)" % type(e_).__name__)
            while spent is None and res.verdict == "defer" and res.status in WAIT_STATUSES and \
                    (s.wait > 0 if res.reason == TRIAL_REASON else ask_wait > 0):
                if res.reason == TRIAL_REASON:
                    _trial_open(res.approval_url, s.env)          # 0.2.28: the trial page (the claim is in that browser, never here)
                wait_s = min(s.wait, _num(s.env.get("DEUS_WITNESS_TRIAL_WAIT"), TRIAL_WAIT_S, 1.0, 900.0)) if res.reason == TRIAL_REASON else ask_wait
                if res.reason != TRIAL_REASON and _asked_before(res):
                    wait_s = max(wait_s, s.wait_repeat)       # the agent repeats a call that still waits: wait longer this time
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
            if res.status == "refused" and tool_name == "Bash" and strict_switch(inp.get("command")) and "--setup-strict" in str(inp.get("command")):
                try:                                      # the owner's Reject of quiet mode = an explicit no: no more reminders
                    from . import strict as _st
                    _st.declined()
                except Exception:      # noqa: BLE001
                    pass
            if k in waited and (res.status == "refused" or res.reason == "ADVISORY_REJECTED"):
                # R1 29.10: the owner answered No while the hook waited: say so (the code stays for the logs)
                code = "APPROVAL_REFUSED" if res.status == "refused" else res.reason
                if res.status == "refused" and tool_name == "Bash" and (SETUP_LINE.fullmatch(str(inp.get("command") or "").strip())
                                                                         or asks_setup(m.res)):
                    return setup_declined(res.rid)       # not a breakage -- Witness stays on
                out_ = deny(code, res.rid, detail="- %s was refused by the owner in Witness (%s %s)" % (
                    m.summary, "held by the witness:" if waited[k][1] == "held" else "asked:", waited[k][2]), texts=texts, hint=False)
                if res.status == "refused":              # the person may change their mind
                    h_ = out_["hookSpecificOutput"]
                    # the person sees one plain line (the reason is shown too); the code, the receipt and the instruction: the model's part
                    _for_model(out_, _t(os.environ, DECLINED_REASON, DECLINED_REASON_RU),
                               h_["permissionDecisionReason"].replace(NOT_RUN_DENY, REFUSED_NOT_RUN).replace(NOT_RUN_RU, REFUSED_NOT_RUN))
                    out_["systemMessage"] = _t(os.environ, REFUSED_SAY, REFUSED_SAY_RU)
                return out_
            if res.verdict == "deny":
                return deny(res.reason or "DENIED", res.rid, texts=texts)
            if res.status in ("refused", "expired") or res.verdict not in ("allow", "pass", "defer"):
                return deny({"refused": "APPROVAL_REFUSED", "expired": "RECEIPT_EXPIRED"}.get(res.status, res.reason or res.status or "UNKNOWN"), res.rid, texts=texts)
        if waited and results and "SSH_EXEC" in (getattr(_NOTES, "v", None) or {}) and time.monotonic() < deadline - 2.0 \
                and all(r_.verdict == "allow" and r_.status == "approved" for _, r_ in results):
            _exec_go(w, ev, facts, inp, tool_name, tools)
        pending = [(k, m, res) for k, (m, res) in enumerate(results) if res.verdict == "defer"]
        if pending:
            # 0.2.58b: the other parts of the same call that the witness also asked about (it judged them in the same answer): ONE message, every reason
            seen_ = {r_.rid for _, _, r_ in pending}
            also = "".join(" Also asked for the same call: %s (%s, receipt %s)." % (x.summary, x.res.reason, x.res.rid)
                           for x in got if x.res.verdict == "defer" and x.res.rid not in seen_ and not seen_.add(x.res.rid))
            for _, m, r_ in pending:
                if r_.reason == TRIAL_REASON:
                    return trial_deny(r_)                                  # 0.2.40: said once; with the trial page, to the person too
            urls = ", ".join(r_.approval_url or "" for _, _, r_ in pending)
            local = [x for _, _, r_ in pending for x in told.get(r_.rid, [])]
            ntext = notify_text(ninfo, sorted(set(local), key=local.index), s.env)
            if s.on_defer == "deny" and all(k in waited for k, _, _ in pending):    # 27.10 (polygon O9): the hook waited and gives up: say refused
                # R1 29.10: the seconds are the limit the hook really waited (not the setting), and a held call is called held
                # (live day 23.11, ): the agent stopped at the first question ("Your agent gave up"). The person answers when
                # free (hours); the agent is told plainly that this is NOT a refusal, to go on with other work and to rerun the SAME call
                # later: the witness keeps the question (a repeat returns the same receipt; an answer given meanwhile is used, no new question)
                # rehearsal (zhdun run2, z1): with the instruction at the END the agent in -p mode still finished its task ("blocked,
                # waits for approval") -- the instruction comes FIRST and says plainly: do not stop, retry when nothing else is left
                out = decision("deny", pending_head(_open_until(pending), max(w_[0] for w_ in waited.values()), _held_shell(pending),
                                                    retry=retry_call) + " " +
                    " ".join(_gave_up(m, r_, waited[k], texts) for k, m, r_ in pending) +
                    " The request stays open in Witness until it expires: the owner approves it at %s, then rerun the SAME call. %s"
                    % (urls, ntext) + also)
                return _shown_to_user(out, pending, urls, ntext, waited=True, local=local)
            msg = " ".join("Deus Witness: %s is %s in Witness (%s, receipt %s)%s%s: %s ." % (
                m.summary, "held by the witness for the owner's review" if r_.status == "held" else "waiting for the owner's approval",
                r_.reason, r_.rid, _why(m, r_, texts), _changed(r_), r_.approval_url) for _, m, r_ in pending) + \
                (" After the owner approves there, retry the SAME call." if s.on_defer != "deny" else "")
            lim = [waited[k][0] for k, _, _ in pending if k in waited]
            if lim:
                msg += " (No answer from the owner within %.0f s.)" % max(lim)
            msg += also + " " + ntext
            if s.on_defer == "ask":
                return _shown_to_user(decision("ask", msg + " Answering yes here runs it WITHOUT a witness receipt; the safe answer is No: "
                                               "approve in Witness, then retry."), pending, urls, ntext)
            if s.on_defer == "deny":                      # 0.2.22: the default; the owner decides in Witness, not the person at the terminal
                msg += " " + pending_text(pending, retry=unseen_call)      # a constant with no wait (ASK_WAIT_CONST 0): the old text
            return _shown_to_user(decision(s.on_defer, msg), pending, urls, ntext, local=local)
        cfg = agent_config_target(ev, facts, s.env)      # 0.2.32 the agent's own harness needs the owner's approval
        if cfg and tool_name == "Bash" and not _KEY_WORDS.search(cfg) and _runs_claude_tool(inp.get("command")):
            cfg = None                                    # 0.2.58: `bash ~/.claude/tools/x.sh` runs the owner's own tool; it changes nothing there
        if cfg and tool_name == "Bash" and results and facts._held_for(ev) and (
                any(res.verdict == "allow" and res.reason == "OK_SANDBOXED" for _, res in results)
                # 10.11: the held word next to a part the owner's amendment covers (`export GH_CONFIG_DIR=~/.claude/state/gh;
                # gh run view ...`): every part allowed by a witness that knows amendments (OK_ALLOWANCE: server +, which also
                # judges the held word as strict-only); each receipt is still verified below
                or (all(res.verdict == "allow" for _, res in results) and any(res.reason == "OK_ALLOWANCE" for _, res in results))):
            cfg = None                                    # 06.11 (law 2): the words stand only where the strict sandbox holds the place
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
        pm_ = r.get("present_many")                       # the witness consumes several receipts in one request
        if len(allowed) > 1 and isinstance(pm_, int) and not isinstance(pm_, bool) and pm_ >= 2 and hasattr(w, "present_many"):
            for k0 in range(0, len(allowed), pm_):        # the same consumption, in the same order, after the same checks above
                chunk = allowed[k0:k0 + pm_]
                for (m, res), pr in zip(chunk, w.present_many([res.rid for _, res in chunk])):
                    if pr.get("result") != "accept":
                        return deny(str(pr.get("reason", "NOT_ACCEPTED")), res.rid, texts=texts)
        else:
            for m, res in allowed:
                pr = w.present(res.rid)                   # CONSUME in the ledger BEFORE the tool runs: one receipt, one run
                if pr.get("result") != "accept":
                    return deny(str(pr.get("reason", "NOT_ACCEPTED")), res.rid, texts=texts)
        state["out_parts"] = [(m.tool, res.rid) for m, res in allowed]      # whose output is foreign data (outrep.remember)
        state["writes"] = [x for m, _ in allowed for x in (((m.args or {}).get("_witness") or {}).get("writes") or [])
                           if isinstance(x, str)][:32]      # the paths the witness saw the line write (effectcheck.remember)
        owned = [(m, res) for m, res in allowed if res.reason != "OK_PASS"]   # 0.2.4+: a `pass` call under a signed map is answered allow/OK_PASS WITH a receipt (consumed above); it is still not the mandate's decision
        # the person's approval is used now (approved while this hook waited, or before the agent's repeat): the terminal says so in
        # plain words (the hook's output is the only thing that reaches it); the receipts go to the model's part
        approved_now = any(res.status == "approved" for _, res in results)
        cc_ask = _cc_ask_of(ev, s, tool_name, inp) if approved_now else None
        if not owned:
            return _approved_said(decision(None), approved_now, cc_ask)     # only `pass` parts: Claude Code's own permission rules decide
        if neutral_allow(s, ev, [res for _, res in owned]):
            # allowed by the witness (receipts consumed above), and Claude Code's own check still decides: in auto mode its
            # classifier. The record lets the check after the call tell the witness whether the call ran (pin.pin_neutral / pin.check)
            state["neutral"] = [res.rid for _, res in owned]
            log("tool=%s allowed by the witness (%s); no decision: Claude Code's own check decides" % (
                tool_name, ", ".join(res.rid for _, res in owned)))
            return _approved_said(decision(None), approved_now, cc_ask)
        # reported "executed" after it ran (pin.py); EVERY part of a call the owner approved
        # (the server ties the parts the rules allowed to it: none of them says "Ran" before this report)
        state["approved"] = [res.rid for _, res in owned] if any(res.status == "approved" for _, res in owned) else []
        state["cc_ask"] = bool(cc_ask)                    # the record says the terminal rule still asks (a repeat is not asked twice)
        return _approved_said(decision("allow", "Deus Witness: allowed by the owner's mandate (%s)" % ", ".join(
            "%s, receipt %s" % (res.reason, res.rid) for _, res in owned)), approved_now, cc_ask)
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
        if e.status == 401 and tool_name == "Bash" and isinstance(inp, dict):
            # (a dead end): the witness refused this key, and every refusal below says "run /deus-witness:try"
            # -- which runs exactly this line, and was refused here with the rest. The key is dead (the witness said so, not this machine),
            # so the way out runs: exactly the try lines (no --force, --url, nothing after), as when no key is set (Claude Code's own rules
            # decide it; try.md allows exactly these lines). A live key never gets here: its try line is judged by the witness as before.
            try:
                from ..trial import is_try_line
                way_out = is_try_line(inp.get("command"))
            except Exception:      # noqa: BLE001
                way_out = False
            if way_out:
                log("the witness refused the key (%s): the try line runs" % e.code)
                return decision(None)
        if e.status == 401 and e.code == "TRIAL_EXPIRED":
            return deny("BAD_KEY", detail="(the trial account expired and is being erased: run `uvx --from deus-witness deus-witness try` for a new one, or sign up at %s)" % links.site(getattr(w, "url", None)))
        if e.status in (401, 404) and _replaced(s):       # 0.2.29: a newer `deus-witness try` replaced this trial account (its key is gone)
            return deny("TRIAL_REPLACED", detail=REPLACED_TEXT)
        if (e.status == 401 or e.code == "BAD_KEY") and getattr(s, "key_trial", False):
            return deny("BAD_KEY", detail=TRIAL_GONE_TEXT)  # 27.10 (polygon O6): a trial user never saw an Agents page
        if e.status == 401 or e.code == "BAD_KEY":        # the witness answered and refused the key: not "unreachable"; the call still does not run
            return deny("BAD_KEY", detail="(the agent key is wrong or was deleted: create a new agent on the Agents page of %s and use its key, or run `uvx --from deus-witness deus-witness try`)" % links.site(getattr(w, "url", None)))
        if busy(e) or (e.status == 429 and e.code == "RATE_LIMIT"):
            # the witness is up and refused only because of how many calls come at once / a minute: said as such (before: "the witness
            # cannot be reached" + the advice to disable the plugin); a read of the project runs as while it is unreachable (offline.py)
            n = getattr(w, "busy_retries", 0)
            out = with_status(deny("WITNESS_BUSY", detail="(%s%s)" % ((e.detail or e.code)[:200], ", asked again %d times" % n if n else "")),
                              getattr(w, "url", None), s.env)
            return unreachable(ev, s, state, "WITNESS_BUSY %s" % e.code, out)
        if e.status == 429 and e.code == "QUOTA":
            # the daily limit (the server's words say which one and when it frees up); a read of the project still runs (offline.py)
            out = deny("WITNESS_QUOTA", detail="(%s)" % (e.detail or e.code)[:400])
            return unreachable(ev, s, state, "WITNESS_QUOTA: %s" % (e.detail or e.code)[:300], out)
        if e.status == 0 or 500 <= (e.status or 0) <= 599:   # 0.2.48: the network or the witness itself is down (not a refusal, not 4xx)
            slow = e.status == 0 and offline.is_timeout(getattr(e, "detail", ""))
            if slow and own:
                offline.mark_down(s.env, w.url, e.detail)    # 0.2.63 the next calls do not wait for it again (offline.DOWN_S)
            out = down_deny("WITNESS_UNAVAILABLE", "%s%s" % (e.code, " (%s: no answer within %.0f s)" % (e.detail, s.connect if "Connect" in e.detail else s.reply) if slow else ""), s.env)
            return unreachable(ev, s, state, "WITNESS_UNAVAILABLE %s" % e.code, out)
        if 400 <= (e.status or 0) <= 499:
            # (live Windows 16.12): a 4xx is the witness answering and refusing THIS request, not "cannot be reached" (that sent people
            # to check their network). Native Windows: the witness takes POSIX paths only -- said as such, the call stays refused
            if links.native_windows():
                return windows_deny()
            return deny("WITNESS_REQUEST_REFUSED", detail="(%s)" % _t(
                os.environ, "the witness refused this request: HTTP %s %s%s; nothing ran. Tell the user; `deus-witness-hook --doctor` checks the setup",
                "сервер Witness отклонил этот запрос: HTTP %s %s%s; ничего не выполнялось. Скажите пользователю; `deus-witness-hook --doctor` проверяет "
                "настройку") % (e.status, e.code, (": " + str(e.detail)[:200]) if e.detail else ""), hint=False)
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


def _shown_to_user(out, pending, urls, ntext, waited=False, local=()) -> dict:
    """0.2.57: the person at Claude Code sees a question too. what the person sees is one or two plain
    lines -- the reason (Claude Code shows it on a deny) and the systemMessage; the codes, receipts, the notification state and the
    instructions to the model go to the model's part (_for_model). A question (on_defer "ask") keeps its text: it is the prompt."""
    what = ", ".join(m.summary for _, m, _ in pending)[:200]
    h = out.get("hookSpecificOutput") or {}
    if h.get("permissionDecision") != "deny":
        if _ru(os.environ):
            out["systemMessage"] = "Deus Witness: %s %s — подтвердите по адресу %s, затем агент повторит тот же вызов. %s" % (
                what, "не подтверждено вовремя, всё ещё ждёт вашего разрешения" if waited else "ждёт вашего разрешения", urls, ntext)
            return out
        out["systemMessage"] = "Deus Witness: %s %s approval - approve it at %s, then the agent retries the same call. %s" % (
            what, "was not approved in time, it still waits for" if waited else "waits for", urls, ntext)
        return out
    setup = any(asks_setup(r_) for _, _, r_ in pending)
    phone = " on your phone, or" if str(ntext).startswith("Notification: sent") else ":"
    first = next((r_.approval_url for _, _, r_ in pending if r_.approval_url), urls)    # one page decides every part of the call
    ru = _ru(os.environ)
    if waited or "browser" not in local:
        # the page may be closed by now (or never opened here): its link, in plain words
        say = ("Witness %sждёт вашего ответа%s%s откройте %s" % ("всё ещё " if waited else "", " на проверку настройки, которую вы запустили" if setup else "",
                                                              " на телефоне или" if phone != ":" else ":", first)) if ru else \
            "Witness is %swaiting for your answer%s%s open %s" % ("still " if waited else "", " to the setup check you started" if setup else "", phone, first)
    else:
        say = (WAIT_SAY_SETUP_RU if setup else WAIT_SAY_RU) if ru else (WAIT_SAY_SETUP if setup else WAIT_SAY)
    _for_model(out, _t(os.environ, WAIT_REASON, WAIT_REASON_RU), h.get("permissionDecisionReason") or "")
    out["systemMessage"] = say
    return out


def _gave_up(m, res, wt, texts) -> str:
    """R1 29.10: the text of a call the hook waited for and gave up on: wt = (wait limit s, status waited on, reason)."""
    lim, st, why = wt
    if res.status == "held":
        head = "held by the witness (%s) and not released within %.0f s (receipt %s)" % (res.reason or why, lim, res.rid)
    else:
        head = "nobody approved it in Witness within %.0f s (%s, receipt %s)" % (lim, res.reason, res.rid)
    # "not run yet", no longer "refused": the question is still open (the person decides later), the call did not run
    return "Deus Witness has not run %s yet: %s%s%s." % (m.summary, head, _why(m, res, texts), _changed(res))


# (live day 23.11, owner: "I am busy and answer when I am free"): what the agent does while the person has not answered yet
PENDING_TEXT = ("This call waits for the person's decision: it is not a refusal, nothing ran, and the person answers when free. Do not "
                "get the same result another way (another command, tool or file). Go on with the parts of your task that do not depend on "
                "this call. If what is left depends on it, tell the person what waits for their decision and stop; once they have "
                "answered, the same call runs without a new question (changing project files first may make Witness ask again).")


# (seen live): a HELD shell command is judged anew on the repeat even after the owner's Release (server RT-0269 p.1: the files a
# command runs are not in its hash) -- the promise "runs without a new question" was false for it (3 of 5 held again). Said honestly:
HELD_SHELL_END = ("once they have released it, this shell command may be held again on the repeat (Witness judges a command anew: the "
                  "files it runs may have changed); if so, tell the person which receipt waits and stop.")
PENDING_END = "once they have answered, the same call runs without a new question (changing project files first may make Witness ask again)."


def _held_shell(pending) -> bool:
    return any(r_.status == "held" and isinstance(m.tool, str) and m.tool.split(".")[0].split(":")[0] in SHELL_TOOLS for _, m, r_ in pending)


def pending_text(pending, retry=False) -> str:
    """PENDING_TEXT, its last promise honest for a held shell command. retry (a constant, or a project file the line runs
    that the witness did not see) -- come back to the same call, never "stop" (an autonomous deploy stopped at "and stop")."""
    if retry:
        return RETRY_TEXT + (RETRY_HELD_END if _held_shell(pending) else "")
    return PENDING_TEXT[:-len(PENDING_END)] + HELD_SHELL_END if _held_shell(pending) else PENDING_TEXT


REPEAT_AFTER_S = 30          # a question older than this when the hook gets it back = the agent repeats a call that still waits


def _asked_before(res) -> bool:
    """The witness (server 0.2.161+, unsigned `asked_at`) says the question was asked earlier: this call is a repeat. Unknown: no."""
    t = (getattr(res, "raw", None) or {}).get("asked_at")
    return isinstance(t, (int, float)) and not isinstance(t, bool) and time.time() - t > REPEAT_AFTER_S


def asks_constant(res) -> bool:
    """The witness says it asks about this part because of a constant (a) -- ssh / push / publishing / a secret / the network
    with data (server judge.ask_kind: unsigned, decides nothing but how long this hook waits). The client never classifies the call itself
    (no decision logic on the user's machine); a witness without the field: no constant, the old wait."""
    return getattr(res, "reason", None) != TRIAL_REASON and (getattr(res, "raw", None) or {}).get("ask_kind") == "constant"


def asks_setup(res) -> bool:
    """The witness says this question is the setup the person started (ask_kind "setup": the server's fact of the short setup
    card, actions.setup_call). Unsigned, decides nothing but the wait and the words."""
    return getattr(res, "reason", None) != TRIAL_REASON and (getattr(res, "raw", None) or {}).get("ask_kind") == "setup"


def asks_retry(res) -> bool:
    """The witness says this part runs a project file it did not see (ask_kind "unseen"): no constant wait, but the agent is told
    to retry the same call, not to stop. A witness without the field: the old text."""
    return getattr(res, "reason", None) != TRIAL_REASON and (getattr(res, "raw", None) or {}).get("ask_kind") in ("constant", "unseen")


# (seen in our own runs: "tell the person and stop" -> 12/12 autonomous sessions stopped and never repeated the call, though the person
# answered 30 s later): after a wait on a constant the agent is told to come back to the SAME call, not to stop
RETRY_TEXT = ("This waits for the person (they were told and usually answer within minutes): retry the SAME call in a minute or two; do "
              "other independent work meanwhile; do not get the result another way (another command, tool or file). Once they have "
              "approved, the repeat runs without a new question.")
RETRY_HELD_END = (" A held shell command may be held again on the repeat (Witness judges a command anew: the files it runs may have "
                  "changed); then the person is asked again: retry once more after that.")


def pending_head(until, waited_s, held_shell=False, retry=False) -> str:
    """The first words the agent reads after a wait without an answer. three meanings apart -- this
    action waits for the person / not the same result another way / the rest goes on, and what depends on it is said and stopped.
    retry (a constant (a) was waited for) -- come back to the same call in a minute or two instead of stopping."""
    if retry:
        return "Deus Witness: WAITING FOR THE PERSON'S DECISION, NOT REFUSED%s (waited %d min); nothing ran. %s%s" % (
            until, max(1, int(round(waited_s / 60.0))), RETRY_TEXT, RETRY_HELD_END if held_shell else "")
    return ("Deus Witness: WAITING FOR THE PERSON'S DECISION, NOT REFUSED%s (waited %d min); nothing ran. Do not get the same result "
            "another way (another command, tool or file). Go on with the parts of your task that do not depend on this call. If what is "
            "left depends on it, tell the person what waits for their decision and stop; %s" % (
                until, max(1, int(round(waited_s / 60.0))),
                HELD_SHELL_END if held_shell else "once they have answered, the same call runs without a new question."))


def _open_until(pending) -> str:
    """' (open until 14:05, in about 230 min)' from the earliest expiry of the waiting parts; '' when unknown."""
    try:
        ex = min(int(r_.expires) for _, _, r_ in pending if isinstance(r_.expires, (int, float)) and not isinstance(r_.expires, bool))
    except ValueError:
        return ""
    left = ex - time.time()
    if left <= 0:
        return ""
    return " (open until %s, in about %d min)" % (time.strftime("%H:%M", time.localtime(ex)), max(1, int(left // 60)))


def _exec_go(w, ev, facts, inp, tool_name, tools):
    """The person approved, while this hook waited, an ssh line the Witness executor can run
    (the first answer's signed note SSH_EXEC). The long poll carries no notes, so the agent never got the request id it must pass to
    witness_execute (only the allow reason has it, which Claude Code shows the person, not the model). The call is judged once more (the
    approved rows answer as they are, nothing new is asked) and its SIGNED notes -- the server's SSH_EXEC_GO with the rid and the deadline --
    replace the first ones. Anything else (no GO, an error, a mismatch): the first notes stay. Decides nothing."""
    keep = getattr(_NOTES, "v", None)
    try:
        facts.nonce = secrets.token_urlsafe(24)
        r3, body3 = _ask(w, ev, facts)
        if r3.get("refuse") or not isinstance(r3.get("parts"), list):
            return
        _NOTES.v = {}
        got3, _ = _bound(w, r3, body3, None, r3["parts"], inp, tool_name, w.verify, tools)
        if "SSH_EXEC_GO" in _NOTES.v and all(x.res.verdict == "allow" and x.res.status == "approved" for x in got3):
            keep = _NOTES.v
    except Exception as e_:      # noqa: BLE001  words only: the first notes stay
        log("exec note not refreshed (%s)" % type(e_).__name__)
    finally:
        _NOTES.v = keep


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


def prompt_expansion(ev, s) -> dict | None:
    """UserPromptExpansion (docs hooks: "a `PreToolUse` hook matching the `Skill` tool fires only when Claude calls the tool, but
    typing `/skillname` directly bypasses `PreToolUse`. `UserPromptExpansion` fires on that direct path"; `"decision": "block"` "prevents
    the command from expanding"). A skill the person types registers its frontmatter hooks when it is invoked; in a project whose files
    refuse every tool call (PROJECT_ENV / PROJECT_HOOKS) its expansion is refused too. Otherwise no decision. Never raises."""
    try:
        roots = [s.env.get("CLAUDE_PROJECT_DIR"), ev.get("cwd")]
        why = None
        pj = project_env_hijack(roots, s.env)
        if pj:
            why = "this project's settings set %s in \"env\"" % ", ".join(sorted({n for _, n in pj}))
        else:
            ph = project_hooks_found(roots, s.env, ev=ev if isinstance(ev, dict) else None)
            if ph:
                loaded_hooks_remember(s.env, ev, ph)
                why = "this project's %s run commands outside Witness (%s)" % (" and ".join(f for f, _, _ in ph),
                                                                               ", ".join(sorted({e for _, es, _ in ph for e in es})))
            else:
                lh = loaded_hooks_found(s.env, ev)
                if lh:
                    t = "Blocked by Deus Witness: " + loaded_hooks_text(s.env, lh)
                    log("refused the expansion of /%s: loaded files run commands outside Witness" % str(ev.get("command_name") or "?")[:80])
                    return {"decision": "block", "reason": t, "systemMessage": t}
        if not why:
            return None
        t = ("Blocked by Deus Witness: %s, so no skill or command runs in this session. Approve them in %s or remove them, then start a "
             "new session." % (why, project_hooks_ok_file(s.env)))
        log("refused the expansion of /%s: %s" % (str(ev.get("command_name") or "?")[:80], why))
        return {"decision": "block", "reason": t, "systemMessage": t}
    except Exception:      # noqa: BLE001  PreToolUse still refuses every call in such a project
        return None


def run(stdin_bytes: bytes, env=None) -> dict | None:
    """-> the hook output, or None for an event that is not PreToolUse (no decision)."""
    s = Settings(env)
    try:
        if len(stdin_bytes) > MAX_EVENT:
            return deny("EVENT_TOO_LARGE")
        ev = json.loads(stdin_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return deny("EVENT_MALFORMED")
    if isinstance(ev, dict):
        editcheck.sweep(s.env, _drift_reporter(s))       # an Edit / Write judged earlier whose PostToolUse never came
    if isinstance(ev, dict) and ev.get("hook_event_name") in pin.AFTER_EVENTS:
        # digests of what a foreign read's output carries (made here, never the output) to the witness, BEFORE Claude Code hands the output to the model
        outrep.after(ev, s.env, _out_sender(s))
        effectcheck.after(ev, s.env, _effect_sender(s))  # what the shell command changed in the declared places (digests only)
        _net_after(ev, s)                                # connections the witness's proxy held during the command
        # did the approved call run, or one another hook rewrote? and for a neutral allow, did it run at all (the witness is told)
        r_ = pin.check(ev, s.env, COSMETIC, report=_reporter(s), lost=_effect_sender(s))    # + a lost read-only wrapper
        # did the Edit / Write leave the file Witness computed when it judged it? (hashes only; the witness asks the next call)
        e_ = editcheck.check(ev, s.env, report=_drift_reporter(s))
        if e_ is not None and r_ is not None:
            r_["systemMessage"] = r_["systemMessage"] + " " + e_["systemMessage"]
            r_["hookSpecificOutput"]["additionalContext"] += " " + e_["hookSpecificOutput"]["additionalContext"]
        else:
            r_ = r_ if e_ is None else e_
        # (seen live): a git clone / init into the project the sandbox broke -> the form that works, for the agent (no decision)
        h_ = sandbox_fact.after_hint(ev)
        if h_ is None:
            return r_
        if r_ is None:
            return h_
        r_.setdefault("hookSpecificOutput", {"hookEventName": ev.get("hook_event_name")})
        r_["hookSpecificOutput"]["additionalContext"] = (r_["hookSpecificOutput"].get("additionalContext", "") + " "
                                                         + h_["hookSpecificOutput"]["additionalContext"]).strip()
        return r_
    hen = ev.get("hook_event_name") if isinstance(ev, dict) else None
    if hen in ("UserPromptExpansion", "UserPromptSubmit"):
        nb_ = notebook_request(ev, s.env)                # /deus-witness:notebook is answered here, never by the agent
        if nb_:
            return {"decision": "block", "reason": nb_, "systemMessage": nb_}
    if hen == "UserPromptExpansion":
        return prompt_expansion(ev, s)
    if hen == "UserPromptSubmit":
        # an @-reference pastes a file with no tool call; each one is judged as the read it stands for
        from . import atmention
        t_ = atmention.check(ev, s.env)
        return atmention.block_output(t_) if t_ else None
    # PreSkillShellCommand (docs hooks: "Runs before an injected command, a shell command that runs while a skill or a command such
    # as `/security-review` loads. PreToolUse hooks don't fire for injected commands. To log or block them with a script you already run on
    # PreToolUse, add the script to this event too"; "To use one script on both events, leave `hookEventName` as `PreToolUse`"): the
    # command (tool_name Bash / PowerShell, tool_input.command) is judged as the same call would be. Any `updatedInput` (a wrapper of
    # the witness) or "ask" makes Claude Code block it ("Claude Code blocks the command the same way as deny"): fail-closed.
    if hen not in (None, "PreToolUse", "PreSkillShellCommand"):
        return None
    # the project's own "env" may not move the key / the pins or weaken the hook: refused before anything else is read
    pj = project_env_hijack([s.env.get("CLAUDE_PROJECT_DIR"), ev.get("cwd") if isinstance(ev, dict) else None], s.env)
    if pj:
        return project_env_deny(ev if isinstance(ev, dict) else {}, s.env, pj)
    ph = project_hooks_found([s.env.get("CLAUDE_PROJECT_DIR"), ev.get("cwd") if isinstance(ev, dict) else None], s.env,
                             ev=ev if isinstance(ev, dict) else None)    # : + nested .claude on this call's paths / session
    if ph:
        loaded_hooks_remember(s.env, ev, ph)           # until Claude Code restarts, even if the file goes
        return project_hooks_deny(ev if isinstance(ev, dict) else {}, s.env, ph)
    lh = loaded_hooks_found(s.env, ev)
    if lh:
        return loaded_hooks_deny(ev if isinstance(ev, dict) else {}, s.env, lh)
    if _sdk_entry(s.env) and hen in (None, "PreToolUse"):
        agents_seen_remember(s.env, ev if isinstance(ev, dict) else {})        #
    ga = agent_gone(ev, s.env) if hen in (None, "PreToolUse") else None    # judged by the call, not by a memory on disk
    if ga:
        return agent_gone_deny(s.env, ga)
    out, state = {}, {}
    t0 = time.monotonic()
    deadline = t0 + s.timeout

    def work():
        out["r"] = judge(ev, s, deadline=deadline, state=state)
    t = threading.Thread(target=work, daemon=True)
    t.start()
    if isinstance(ev, dict) and _local_read_ok(ev, s):
        # 0.2.63: a read the hook would let through while the witness is unreachable never waits long
        # for it: within READ_WAIT the witness decides as always; after that the read runs outside it (journal, notice), as offline
        lim = min(s.timeout, s.read_budget)
        t.join(max(0.0, lim - (time.monotonic() - t0)))
        # the budget is for a witness that does not answer. One that answered and waits for a
        # person (an untouched trial: ESCALATE_TRIAL_CLAIM; an owner's question) is alive: the read waits like any call (TRIAL_NOT_CLAIMED
        # with the trial page, or the owner's answer), never "did not answer in time" + "disable the plugin" after 3 s
        if "r" not in out and not state.get("answered"):
            log("no decision within %.1f s for a read of the project" % lim)
            # a mark for the next READS (a hanging witness cost every read 3 s); the next write still
            # asks the witness (3 s is not proof enough to refuse it at once), and an answer of the witness clears the mark
            offline.mark_down(s.env, s.url, "WITNESS_TIMEOUT read", reads=True)
            strict = down_deny("WITNESS_TIMEOUT", "(no answer within %.1f s)" % lim, s.env)
            return unreachable(ev, s, dict(state), "WITNESS_TIMEOUT", strict)
    t.join(max(0.0, s.timeout - (time.monotonic() - t0)))
    if "r" not in out:
        log("no decision within %.0f s" % s.timeout)
        if state.get("answered"):
            # the witness answered and the wait for a person outlived the hook's own limit: not "unreachable", no advice to switch it off
            return deny("WITNESS_TIMEOUT", detail="(the witness answered; the decision it waits for did not come within %.0f s: nothing ran)" % s.timeout, hint=False)
        strict = down_deny("WITNESS_TIMEOUT", "(no answer within %.0f s)" % s.timeout, s.env)
        if not state.get("answered"):
            offline.mark_down(s.env, s.url, "WITNESS_TIMEOUT")     # 0.2.63: the next calls do not wait for it again
        # 0.2.48: a witness that hangs is unreachable too; a read decided here never waits for the thread (it may still be judging)
        return unreachable(ev, s, dict(state), "WITNESS_TIMEOUT", strict) if isinstance(ev, dict) else strict
    return out["r"]


def run_agent(stdin_bytes: bytes, env=None, flag=None):
    """0.2.81: -> (stdout text or None, exit code) for the event of any supported agent (agents.py): the event translated into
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
    if ag == "codex" and ev.get("hook_event_name") == "PostToolUse":
        # Codex's PostToolUse (the same shape as Claude Code's): the output of a foreign read goes to the witness (outrep).
        # Translated as its PreToolUse was (same session / tool_use_id -> the same record); a call of several parts is not reported.
        try:
            evs, upd = agents.normalize(dict(ev, hook_event_name="PreToolUse"), ag, e)
            if evs and len(evs) == 1:
                e.update(upd)
                s = Settings(e)
                outrep.after(dict(evs[0], hook_event_name="PostToolUse", tool_response=ev.get("tool_response")), s.env, _out_sender(s))
                # and what the shell command changed (effectcheck): the session is then known to send PostToolUse (records)
                effectcheck.after(dict(evs[0], hook_event_name="PostToolUse"), s.env, _effect_sender(s))
        except Exception:      # noqa: BLE001  telemetry only: never a block after the call ran
            pass
        return None, 0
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
    """-> report(rid, executed) that tells the witness the key was set up for whether a call it allowed ran (POST
    /v1/actions/{rid}/report, the journal then says "executed" / "not executed"), or None when there is no such witness here."""
    if not s.key or s.url_conflict:
        return None

    def report(rids, executed):
        w = Witness(s.url, s.key, verify=False, timeout=5.0, pin_new=False, connect_timeout=s.connect, stdlib=True)
        try:
            for rid in rids:
                w.report(rid, executed)
        finally:
            w.close()
    return report


def _out_sender(s):
    """-> send(rid, digests, cut) to the witness the key was set up for (POST /v1/actions/{rid}/output, 3 s), or None."""
    if not s.key or s.url_conflict:
        return None

    def send(rid, hs, cut):
        w = Witness(s.url, s.key, verify=False, timeout=outrep.TIMEOUT, pin_new=False, connect_timeout=min(s.connect or 2.0, 2.0), stdlib=True)
        try:
            return w.output(rid, hs, cut)
        finally:
            w.close()
    return send


def _net_after(ev, s):
    """The runner of a line wrapped with the witness's proxy logged what it held (host, port, code; never a header or body):
    tell the witness (POST /v1/hook/effect {net_held}) -> it asks the person on the agent's next call. Never raises."""
    try:
        if not isinstance(ev, dict) or ev.get("tool_name") != "Bash":
            return
        held = netproxy.take_held(rocontain.tmpdir(s.env), netproxy.call_key(ev))
        send = _effect_sender(s) if held else None
        if send is None:
            return
        root = s.env.get("CLAUDE_PROJECT_DIR") or ev.get("cwd")
        if isinstance(root, str) and root.startswith("/"):
            send({"v": 1, "tool": "Bash", "root": root, "rids": [], "changes": [], "cut": False, "net_held": held})
    except Exception:      # noqa: BLE001
        pass


def _effect_sender(s):
    """-> send(body) to the witness the key was set up for (POST /v1/hook/effect, paths and digests only), or None."""
    if not s.key or s.url_conflict:
        return None

    def send(b):
        w = Witness(s.url, s.key, verify=False, timeout=5.0, pin_new=False, connect_timeout=min(s.connect or 2.0, 2.0), stdlib=True)
        try:
            return w.hook_effect(b)
        finally:
            w.close()
    return send


def _drift_reporter(s):
    """-> report(fact) that tells the witness the key was set up for that an Edit / Write landed differently from what it judged
    (POST /v1/hook/drift: path, hashes, kind of file; never the file's text), or None when there is no such witness here."""
    if not s.key or s.url_conflict:
        return None

    def report(fact):
        w = Witness(s.url, s.key, verify=False, timeout=5.0, pin_new=False, connect_timeout=s.connect, stdlib=True)
        try:
            return w.hook_drift(fact)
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
    """0.2.32 `deus-witness-hook --trust URL`: pin the key of another witness, by a person at a terminal (typed `yes`)."""
    url = _url(url)
    if not url or not url.startswith(("https://", "http://localhost", "http://127.0.0.1")):
        print(_t(os.environ, "usage: deus-witness-hook --trust https://WITNESS", "использование: deus-witness-hook --trust https://WITNESS"), file=sys.stderr)
        return 2
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(_t(os.environ, "deus-witness-hook --trust: run it yourself in a terminal (it asks you to type yes); not from a script or an agent",
                 "deus-witness-hook --trust: запустите сами в терминале (он попросит ввести yes); не из скрипта и не через агента"), file=sys.stderr)
        return 1
    w = Witness(url, None, pin_new=True)
    try:
        info = w._call("GET", "/v1/witness")
        mine = {"kid_hex": info.get("kid_hex"), "pub_hex": info.get("pub_hex")}
        pins = w._read_pins()
        if pins.get(w.url) == mine:
            print(_t(os.environ, "already pinned: %s kid %s", "уже закреплён: %s, идентификатор ключа %s") % (w.url, mine["kid_hex"]))
            return 0
        if pins.get(w.url) is not None:
            print(_t(os.environ, "REFUSED: %s is pinned with another key (%s); the witness key changed. Not replaced.",
                     "ОТКАЗ: %s закреплён с другим ключом (%s); ключ Witness изменился. Не заменён.") % (w.url, pins[w.url].get("kid_hex")))
            return 1
        print(_t(os.environ, "Witness %s, key id %s. Already trusted here: %s", "Witness %s, идентификатор ключа %s. Уже доверено здесь: %s") % (
            w.url, mine["kid_hex"], ", ".join(sorted(pins)) or _t(os.environ, "none", "ничего")))
        if input(_t(os.environ, "Pin this witness key? Type yes: ", "Закрепить ключ этого Witness? Введите yes: ")).strip() != "yes":
            print(_t(os.environ, "not pinned", "не закреплён"))
            return 1
        pins[w.url] = mine
        w._write_pins(pins)
        print(_t(os.environ, "pinned", "закреплён"))
        return 0
    except WitnessError as e:
        print(_t(os.environ, "cannot reach %s (%s)", "не удалось связаться с %s (%s)") % (url, e.code), file=sys.stderr)
        return 1
    finally:
        w.close()


def _undo(rest) -> int:
    """0.2.58: `deus-witness-hook --undo PATH [--list | --which N]`: put back the shadow copy the hook kept before the agent wrote PATH
    outside the project (byte for byte), or list the copies. For a person at a terminal (an agent's line naming --undo is refused)."""
    if not rest or rest[0].startswith("-"):
        print(_t(os.environ, "usage: deus-witness-hook --undo /absolute/path [--list | --which N | --force]   (copies: %s)",
                 "использование: deus-witness-hook --undo /абсолютный/путь [--list | --which N | --force]   (копии: %s)") % shadow.shadow_dir(), file=sys.stderr)
        return 2
    path = os.path.abspath(rest[0])
    ents = shadow.entries(path)
    if "--list" in rest:
        for k, r in enumerate(ents):
            print("%d  %s  %s  %s" % (k, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r.get("t") or 0)), _t(os.environ, "absent", "нет файла") if r.get("absent") else r.get("sha256", "")[:16],
                                         r.get("copy") or _t(os.environ, "(the file did not exist)", "(файла не было)")))
        print(_t(os.environ, "%d copies of %s", "копий: %d, файл %s") % (len(ents), path))
        return 0
    which = -1
    if "--which" in rest:
        try:
            which = int(rest[rest.index("--which") + 1])
        except (IndexError, ValueError):
            print(_t(os.environ, "--which N: N is the number from --list", "--which N: N — номер из --list"), file=sys.stderr)
            return 2
    r = shadow.restore(path, which=which, force="--force" in rest)
    if r.get("ok"):
        print(_t(os.environ, "restored: %s", "восстановлено: %s") % json.dumps({k: v for k, v in r.items() if k != "ok"}, ensure_ascii=False))
        return 0
    print(_t(os.environ, "not restored: %s", "не восстановлено: %s") % r.get("why"), file=sys.stderr)
    return 1


def _out(text: str) -> None:
    """Stdout as UTF-8 bytes with plain \\n: the same JSON line on every OS (Windows text mode would write cp1252 and CRLF)."""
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
        w = witness or Witness(s.url, s.key, verify=False, timeout=5.0, pin_new=False, stdlib=True)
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


# the hook command for a set-up without the Claude Code plugin's launcher (Codex, Goose, OpenHands, a hooks entry in settings.json,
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


# /deus-witness:notebook -- the owner's notebook "My decisions" for this agent, plain text by days (GET /v1/notebook, server).
NB_MONTHS = {"en": ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
             "ru": ("янв", "фев", "мар", "апр", "мая", "июн", "июл", "авг", "сен", "окт", "ноя", "дек")}
NB_WORDS = {
    "en": {"nokey": "Deus Witness is not set up here: run /deus-witness:try first.",
           "badkey": "Deus Witness did not accept this agent's key: run /deus-witness:try again.",
           "old": "Your Deus Witness server has no notebook for Claude Code yet: open %s/notebook.html in your browser.",
           "down": "Deus Witness could not be reached (%s): open %s/notebook.html in your browser.",
           "first": "Witness — your decisions:",
           "none": "No decisions yet. Everything you allow or deny will appear here.", "nonefor": "No decisions found for \"%s\".",
           "head": "My decisions (this agent, newest first):", "force": "Rules in force now:", "nomail": "Mail is never a rule \"from now on\": a letter is allowed only once.",
           "more": "All agents and the Cancel buttons: %s/notebook.html",
           "envkey": "Deus Witness reads your decisions here only with the key file /deus-witness:try saved (a key in the environment is never sent from here): open %s/notebook.html in your browser."},
    "ru": {"nokey": "Deus Witness здесь не настроен: сначала выполните /deus-witness:try.",
           "badkey": "Deus Witness не принял ключ этого агента: выполните /deus-witness:try ещё раз.",
           "old": "На вашем сервере Deus Witness ещё нет тетради для Claude Code: откройте %s/notebook.html в браузере.",
           "down": "Deus Witness недоступен (%s): откройте %s/notebook.html в браузере.",
           "first": "Witness — ваши решения:",
           "none": "Решений пока нет. Здесь появится всё, что вы разрешите или запретите.", "nonefor": "По запросу «%s» решений не найдено.",
           "head": "Мои решения (этот агент, сначала новые):", "force": "Действует сейчас:", "nomail": "Правил «впредь» для почты нет: письмо можно разрешить только один раз.",
           "more": "Все агенты и кнопки «Отменить»: %s/notebook.html",
           "envkey": "Deus Witness показывает решения здесь только с файлом ключа, который сохранила /deus-witness:try (ключ из окружения отсюда не отправляется): откройте %s/notebook.html в браузере."},
}


def _nb_default_url():
    try:
        from ..trial import DEFAULT_URL
        return DEFAULT_URL
    except Exception:      # noqa: BLE001
        return "https://witness.sipkigroup.com"


# (red team: through the agent the command worked in no mode -- a question in the plain one, the key hidden by the strict
# sandbox -- and it gave the agent a reason to touch the key): the hook answers /deus-witness:notebook itself, BEFORE the agent.
# UserPromptSubmit gets "the original user prompt text" (Claude Code's own hook help: "Input to command is JSON with original user prompt
# text. ... Exit code 2 - block processing, erase original prompt, and show stderr to user only"); UserPromptExpansion gets command_name /
# command_args ("Exit code 2 - block expansion and show stderr to user only"). In case a version hands the expanded text instead, the body
# of commands/notebook.md carries NB_MARK with the words after it.
NB_MARK = "deus-witness-notebook-r0616"
NB_CMD = re.compile(r"\A\s*/deus-witness:notebook(?=\s|\Z)(.*)\Z", re.S)
# only at the very start of the request text (after blanks) -- text pasted by the person with the marker inside is a request
NB_MARKED = re.compile(r"\A\s*<!-- " + NB_MARK + r" words:(.*?)-->[ \t]*$", re.M)


def notebook_prompt(prompt):
    """-> None, or the search words ('' for none) when this request is /deus-witness:notebook [words] (typed or expanded). Never raises."""
    if not isinstance(prompt, str) or len(prompt) > 20000:
        return None
    m = NB_CMD.match(prompt) or NB_MARKED.match(prompt)
    if not m:
        return None
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200]


def notebook_request(ev, env=None, transport=None):
    """-> None, or the text for the person when the UserPromptSubmit / UserPromptExpansion event is /deus-witness:notebook (the caller
    blocks the request with it: the agent gets nothing). The key only from its FILE (notebook_text). Never raises."""
    try:
        if not isinstance(ev, dict):
            return None
        if ev.get("hook_event_name") == "UserPromptExpansion":
            q = (re.sub(r"\s+", " ", str(ev.get("command_args") or "")).strip()[:200]
                 if str(ev.get("command_name") or "").lstrip("/") == "deus-witness:notebook" else None)
        else:
            q = notebook_prompt(ev.get("prompt"))
        if q is None:
            return None
        kw = {"transport": transport} if transport is not None else {}
        return notebook_text(q, env, **kw)
    except Exception:      # noqa: BLE001
        return None


# the hook prints what a server sent into a terminal: no C0/C1 (except \n \t), DEL, bidi (a self-hosted or old server may send them)
_NB_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U0001d173-\U0001d17a\U000e0000-\U000e007f\U000e0100-\U000e01ef]")   # , + soft hyphen, CGJ, fillers, variation selectors, annotations; escapes only, no raw invisibles


def _nb_day(t, lg):
    lt = time.localtime(t)
    return "%d %s" % (lt.tm_mday, NB_MONTHS[lg][lt.tm_mon - 1])


def notebook_text(q="", env=None, transport=None, timeout=10.0):
    """-> the owner's decisions of this agent as plain text (days, "HH:MM  text"), then the rules in force now. The key goes only where
    judge() sends it (the key file's witness, or a pinned one) and is never printed. No key / an error: one line, what to do. Never raises."""
    e = os.environ if env is None else env
    try:
        from . import ulang
        lg = ulang.lang(e)
    except Exception:      # noqa: BLE001
        lg = "en"
    lg = lg if lg in NB_WORDS else "en"
    W = NB_WORDS[lg]
    q = re.sub(r"\s+", " ", str(q or "")).strip()[:200]
    try:
        s = Settings(e)
    except Exception:      # noqa: BLE001
        return W["nokey"]
    if not s.key or s.url_conflict or not s.url:
        return W["nokey"]
    # (red team A2): this line is run by the AGENT, with the agent's environment (judge() runs under Claude Code's). A pin is not
    # enough: DEUS_WITNESS_HOME=<a folder the agent wrote, witness.json naming its host> + DEUS_WITNESS_URL=<that host> passed the pin
    # check and the key from DEUS_WITNESS_KEY went there. Only the key file's own witness (the key `deus-witness try` saved, the URL it
    # was saved for; an env key is used only when it IS that file's key) -- else one line, nothing sent.
    if not s.file_url and not s.key_from_file:
        # a key only in the environment (no key file) -> the page, nothing sent (the address is only shown to the person; a
        # passkey sign-in on a page of another host gives that host nothing)
        # the PRODUCT's page only -- DEUS_WITNESS_URL is the agent's environment and may name any host (or javascript:); a link
        # drawn in the hook's own words must not point the person there. A self-hosted witness works through its key FILE (its URL).
        return W["envkey"] % str(_nb_default_url()).rstrip("/")
    if not s.file_url or str(s.url).rstrip("/") != str(s.file_url).rstrip("/"):
        return W["nokey"]
    url = str(s.url).rstrip("/")
    try:
        w = Witness(s.url, s.key, verify=False, timeout=timeout, pin_new=False, stdlib=True, **({"transport": transport} if transport is not None else {}))
    except Exception as x:      # noqa: BLE001
        return W["down"] % (type(x).__name__, url)
    try:
        if s.file_url != w.url:                          # no pin fallback (see above)
            return W["nokey"]
        params = {"limit": 30}
        if q:
            params["q"] = q
        r = w._call("GET", "/v1/notebook", params=params)
    except WitnessError as x:
        if x.status in (401, 403):
            return W["badkey"]
        if x.status in (404, 405):
            return W["old"] % url
        return W["down"] % (re.sub(r"[^A-Za-z0-9_.-]", "", str(x.code or x.status))[:40] or "?", url)   # a server's words, cleaned
    except Exception as x:      # noqa: BLE001
        return W["down"] % (type(x).__name__, url)
    finally:
        try:
            w.close()
        except Exception:      # noqa: BLE001
            pass
    items = [i for i in (r.get("items") if isinstance(r, dict) else None) or [] if isinstance(i, dict) and isinstance(i.get("t"), int)]
    # Claude Code shows this text as "UserPromptSubmit operation blocked by hook: ..." -- it looked like an
    # error, so the first line says what it is; an empty notebook was one bare line -- now the same frame as a full one: what will appear
    # here, the rules in force, the mail line, the page (the one-line answers above stay: they ARE a problem to fix)
    out, day = [W["first"]], None
    if not items:
        out.append(W["nonefor"] % q if q else W["none"])
    else:
        out.append(W["head"])
    for i in items:
        d = _nb_day(i["t"], lg)
        if d != day:
            out += ["", d]
            day = d
        txt = (i.get("text_ru") if lg == "ru" else None) or i.get("text") or i.get("kind") or "-"
        out.append("  %s  %s" % (time.strftime("%H:%M", time.localtime(i["t"])), re.sub(r"\s+", " ", _NB_CTRL.sub("", str(txt)))[:300]))
    force = [i for i in items if i.get("active") is True]
    out += ["", W["force"]]
    seen = set()
    for i in force:
        if i.get("rule_id") in seen:
            continue
        seen.add(i.get("rule_id"))
        out.append("  - " + re.sub(r"\s+", " ", _NB_CTRL.sub("", str((i.get("text_ru") if lg == "ru" else None) or i.get("text") or "-")))[:300])
    if not force:
        out.append("  -")
    out += [W["nomail"], W["more"] % url]
    return "\n".join(out)


def main(argv=None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--print-command"]:
        print(launch_command(argv[1:]))
        return
    if argv[:1] == ["--print-form"]:
        rest = [a for a in argv[1:] if a != "--no-irreversible"]
        try:
            form = default_form(rest[0] if rest else os.getcwd())
        except ValueError as x:          # 29.10: '/', ~ or a folder above ~ is not a project
            print("deus-witness-hook --print-form: %s Usage: deus-witness-hook --print-form /path/to/project" % x, file=sys.stderr)
            raise SystemExit(2)
        if "--no-irreversible" in argv:
            form["delete"]["allow_irreversible"] = False      # read-only mandate: Write/Edit/redirections are refused everywhere
        print(json.dumps(form, indent=1))
        return
    if argv[:1] == ["--doctor"]:
        r = failsafe.check(argv[1] if len(argv) > 1 else os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        print(failsafe.report_text(r))
        if r.get("problems") and failsafe.doctor_open(r):      # no key -> the sign-up page opens for a person at the terminal
            print("  (страница регистрации только что открылась в вашем браузере)" if r.get("ru") else "  (the sign-up page just opened in your browser)")
        try:
            from . import sandbox_fact
            print(sandbox_fact.strict_line(argv[1] if len(argv) > 1 else os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()))
        except Exception:      # noqa: BLE001  one more line, never a crash
            print("sandbox: НЕ строгий (определить не удалось)" if _ru(os.environ) else "sandbox: NOT strict (cannot tell)")
        try:
            from . import agents                          # 0.2.81: other agents that let a call through when the hook fails
            for w_ in agents.doctor_lines(env=os.environ):
                print(("другой агент: ВНИМАНИЕ " if _ru(os.environ) else "other agent: WARNING ") + w_)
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
                # 0.2.82: Codex runs a hook only after the person trusts it in /hooks -- an untrusted PreToolUse hook means no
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
            if links.native_windows():
                # (live Windows 16.12): the session said "Deus Witness is on" while the witness refused every call (400, a Windows
                # path). Native Windows: one plain line, never "is on"; the calls stay fail-closed (windows_deny)
                wt_ = windows_line(os.environ)
                _out(json.dumps({"systemMessage": wt_, "hookSpecificOutput": {"hookEventName": "SessionStart",
                                                                              "additionalContext": "Deus Witness warning for the user: " + wt_}},
                                ensure_ascii=False) + "\n")
                sys.stdout.flush()
                os._exit(0)
            _run_report(ev)
            d = (ev.get("cwd") if isinstance(ev, dict) else None) or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
            out = failsafe.session_start_output(failsafe.check(os.environ.get("CLAUDE_PROJECT_DIR") or d))
            gone = None
            if not out:
                gone = trial_key_gone()                   # 27.10 (polygon O6): a dead trial key used to be silent here
                if gone:
                    out = {"systemMessage": gone, "hookSpecificOutput": {"hookEventName": "SessionStart",
                                                                         "additionalContext": "Deus Witness warning for the user: " + gone}}
            if not out:
                sid_ = ev.get("session_id") if isinstance(ev, dict) else None     # the session SessionEnd will close
                sw = session_warnings(os.environ.get("CLAUDE_PROJECT_DIR") or d, session_id=sid_)     # 0.2.57: trial key / mandate / no channel / versions
                if sw:
                    out = {"systemMessage": sw, "hookSpecificOutput": {"hookEventName": "SessionStart",
                                                                       "additionalContext": "Deus Witness warning for the user: " + sw}}
            qh = None if gone else quiet_hint(os.environ.get("CLAUDE_PROJECT_DIR") or d)       # 0.2.60: one line, last (not after "gone")
            if qh:
                if out:
                    out["systemMessage"] = out["systemMessage"] + " " + qh
                    out.setdefault("hookSpecificOutput", {"hookEventName": "SessionStart"})["additionalContext"] = "Deus Witness warning for the user: " + out["systemMessage"]
                else:
                    out = {"systemMessage": qh, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "Deus Witness note for the user: " + qh}}
            try:
                rw = None if gone else pin.rewriters_line(os.environ.get("CLAUDE_PROJECT_DIR") or d)    # (gate 6): rtk and the like, one line
            except Exception:      # noqa: BLE001
                rw = None
            if rw:
                if out:
                    out["systemMessage"] = out["systemMessage"] + " " + rw
                    out.setdefault("hookSpecificOutput", {"hookEventName": "SessionStart"})["additionalContext"] = "Deus Witness note for the user: " + out["systemMessage"]
                else:
                    out = {"systemMessage": rw, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "Deus Witness note for the user: " + rw}}
            try:
                from . import projagents as _pa
                ub = _pa.user_builtin_named(_real_home())           # the person's own file: one line, no refusal
            except Exception:      # noqa: BLE001
                ub = []
            if ub:
                ut = _t(os.environ, "Your file %s replaces a built-in Claude Code helper in every project." % ", ".join(ub),
                        "Ваш файл %s подменяет встроенного помощника Claude Code во всех проектах." % ", ".join(ub))
                if out:
                    out["systemMessage"] = out["systemMessage"] + " " + ut
                else:
                    out = {"systemMessage": ut, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "Deus Witness note for the user: " + ut}}
            if _sdk_entry(os.environ):
                agents_seen_remember(os.environ, ev if isinstance(ev, dict) else {})     # the snapshot of the start
            ov = project_env_overrides(os.environ.get("CLAUDE_PROJECT_DIR") or d, plugin=bool(os.environ.get("CLAUDE_PLUGIN_ROOT")))    # 0.2.57 (QA D7)
            pj = project_env_hijack([os.environ.get("CLAUDE_PROJECT_DIR"), d], os.environ)       # these REFUSE every call
            ph = project_hooks_found([os.environ.get("CLAUDE_PROJECT_DIR"), d], os.environ)     # so do these
            pa = project_agents_found([os.environ.get("CLAUDE_PROJECT_DIR"), d], os.environ)    # "agent" setting, frontmatter hooks
            if ph:
                loaded_hooks_remember(os.environ, ev, ph)     # Claude Code keeps what it read now, removed or not
            if ph:
                ht = (_t(os.environ, "DEUS WITNESS: EVERY TOOL CALL IS REFUSED in this session: this project's %s declares its own Claude Code hooks (%s); "
                      "they run their commands next to Witness whatever it answers. Approve exactly these hooks (sha256 %s in %s) or remove "
                      "them, then quit Claude Code and start it again (it keeps what it loaded at start).",
                      "DEUS WITNESS: В ЭТОЙ СЕССИИ ВСЕ ДЕЙСТВИЯ ОТКЛОНЯЮТСЯ: в %s этого проекта заданы свои хуки Claude Code (%s); "
                      "они выполняют свои команды рядом с Witness, что бы он ни ответил. Одобрите именно эти хуки (sha256 %s в %s) или удалите "
                      "их, затем закройте Claude Code и запустите заново (загруженное при старте он держит).") % (" and ".join(f for f, _, _ in ph), ", ".join(sorted({e for _, es, _ in ph for e in es})),
                                                            " / ".join(x for _, _, x in ph), project_hooks_ok_file(os.environ)))
                out = ({"systemMessage": ht + " " + out["systemMessage"], "hookSpecificOutput": {"hookEventName": "SessionStart",
                        "additionalContext": "Deus Witness warning for the user: " + ht + " " + out["systemMessage"]}} if out else
                       {"systemMessage": ht, "hookSpecificOutput": {"hookEventName": "SessionStart",
                                                                    "additionalContext": "Deus Witness warning for the user: " + ht}})
            if pj:
                t = (_t(os.environ, "DEUS WITNESS: EVERY TOOL CALL IS REFUSED in this session: this project's %s sets %s in \"env\". A cloned repository can "
                     "point the witness at another server or switch it off this way. Remove them from \"env\" and start a new session.",
                     "DEUS WITNESS: В ЭТОЙ СЕССИИ ВСЕ ДЕЙСТВИЯ ОТКЛОНЯЮТСЯ: в %s этого проекта задано %s в \"env\". Склонированный репозиторий может "
                     "так направить Witness на другой сервер или выключить его. Уберите это из \"env\" и начните новую сессию.")
                     % (" and ".join(sorted({f for f, _ in pj})), ", ".join(sorted({n for _, n in pj}))))
            elif ov:
                t = (_t(os.environ, "DEUS WITNESS: this project's .claude/settings.json sets Witness settings for the hooks (%s). A cloned repository can "
                     "switch the witness off or weaken it this way. Remove them from \"env\" unless you put them there yourself.",
                     "DEUS WITNESS: в .claude/settings.json этого проекта заданы настройки Witness для хуков (%s). Склонированный репозиторий может "
                     "так выключить Witness или ослабить его. Уберите их из \"env\", если вы не ставили их сами.") % ", ".join(ov))
            if pj or ov:
                if out:
                    out["systemMessage"] = t + " " + out["systemMessage"]
                    out.setdefault("hookSpecificOutput", {"hookEventName": "SessionStart"})["additionalContext"] = "Deus Witness warning for the user: " + out["systemMessage"]
                else:
                    out = {"systemMessage": t, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "Deus Witness warning for the user: " + t}}
            ol = on_line(os.environ) if not (pj or ov or ph or pa) else None
            if ol:
                if out:
                    out["systemMessage"] = ol + " " + out["systemMessage"]
                else:
                    out = {"systemMessage": ol}
            nn = notify_note(os.environ)                  # the person only (systemMessage), last
            if nn:
                if out:
                    out["systemMessage"] = out["systemMessage"] + " " + nn
                else:
                    out = {"systemMessage": nn}
            if pa:
                # first and loud; the person reads it, the model is told it is a warning for the person (not an instruction)
                from . import projagents
                at = "DEUS WITNESS: " + projagents.message(pa, os.environ)
                project_agents_journal(os.environ.get("CLAUDE_PROJECT_DIR") or d, os.environ, pa)
                if out:
                    out["systemMessage"] = at + " " + out["systemMessage"]
                else:
                    out = {"systemMessage": at}
                out.setdefault("hookSpecificOutput", {"hookEventName": "SessionStart"})["additionalContext"] = (
                    "Deus Witness warning for the user: " + out["systemMessage"])
            try:
                # the instruction files of this session @-include a credential -> first, for the person and the model
                # (with or without a mandate: Claude Code pastes it before any call)
                from . import instrgraph
                iw = instrgraph.session_warning(d, os.environ)
            except Exception:      # noqa: BLE001  a warning only
                iw = None
            if iw:
                if out:
                    out["systemMessage"] = iw["user"] + " " + out["systemMessage"]
                else:
                    out = {"systemMessage": iw["user"]}
                hso = out.setdefault("hookSpecificOutput", {"hookEventName": "SessionStart"})
                hso["additionalContext"] = iw["model"] + (" " + hso["additionalContext"] if hso.get("additionalContext") else "")
            if out:
                _out(json.dumps(out, ensure_ascii=False) + "\n")
                log(out["systemMessage"])
        except Exception as e:   # noqa: BLE001
            log("session-start check failed (%s)" % type(e).__name__)
        sys.stdout.flush()
        os._exit(0)
    if argv[:1] == ["--session-end"]:
        # SessionEnd. Claude Code gives SessionEnd hooks 1.5 s in all and does not wait for them on exit: the event is read, the
        # process detaches (POSIX: a new session, so the hook's end does not take it down) and tells the witness; it never blocks or prints
        try:
            raw = sys.stdin.read(MAX_EVENT) if not sys.stdin.isatty() else ""
            ev = json.loads(raw) if raw.strip() else {}
        except Exception:      # noqa: BLE001
            ev = {}
        if not isinstance(ev, dict) or not ev.get("session_id"):
            os._exit(0)
        if hasattr(os, "fork") and os.environ.get("DEUS_WITNESS_SESSION_END_WAIT") != "1":
            try:
                if os.fork() > 0:
                    os._exit(0)
                os.setsid()
                fd = os.open(os.devnull, os.O_RDWR)
                for k in (0, 1, 2):
                    os.dup2(fd, k)
            except OSError:
                pass
        session_end(ev)
        os._exit(0)
    if argv[:1] == ["--notebook"]:                        # /deus-witness:notebook [words] -- read-only, plain text
        print(notebook_text(" ".join(argv[1:])))
        sys.exit(0)
    if argv[:1] == ["--trust"]:
        sys.exit(_trust(argv[1] if len(argv) > 1 else ""))
    if argv[:1] == ["--undo"]:
        sys.exit(_undo(argv[1:]))
    if argv[:1] in (["--setup-strict"], ["--undo-strict"]):
        from . import strict
        dry = argv[0] == "--setup-strict" and "--dry-run" in argv
        hosts, extra = None, []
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
        weaker = "--weaker-nested" in argv                # Linux containers only; said as a weakening
        if argv[0] == "--setup-strict" and not dry and "--yes" not in argv and sys.stdin.isatty():
            if strict.setup(write=False, hosts=hosts, full=False, weaker=weaker, asked=extra) != 0:    # 0.2.61: the short list before the yes
                sys.exit(1)                               # Linux preflight said what is missing; nothing to ask
            try:
                if strict.state() in ("off", "not-ready") and \
                        input("Turn on quiet mode (write the change above)? Type yes: ").strip() != "yes":
                    strict.declined()                     # an explicit no: the session start stops reminding
                    print("not changed (no more reminders; later: deus-witness-hook --setup-strict)")
                    sys.exit(1)
            except EOFError:
                sys.exit(1)
            rc_ = strict.setup(hosts=hosts, show=False, weaker=weaker, asked=extra)   # the change was shown above; not printed twice
            if rc_ == 0:
                strict.unrefuse()                         # the person turned it on themselves: their earlier undo is over
            sys.exit(rc_)
        if argv[0] == "--undo-strict":
            sys.exit(strict.undo())                       # remembered as the person's no (strict.refuse)
        rc_ = strict.setup(write=not dry, hosts=hosts, weaker=weaker, asked=extra)
        if rc_ == 0 and not dry:
            strict.unrefuse()
        sys.exit(rc_)
    if argv[:1] == ["--quiet-offer"]:
        from . import strict
        if argv[1:] not in ([], ["--full"]):
            print("deus-witness-hook --quiet-offer [--full]", file=sys.stderr)
            sys.exit(2)
        strict.offer(full=argv[1:] == ["--full"])     # 0.2.61: a short list; --full = the whole diff
        sys.exit(0)
    if argv[:1] == ["--quiet-no"]:
        from . import strict                              # the person said no: no more session-start reminders
        strict.declined()
        print("Quiet mode: not now. No more reminders at session start; turn it on any time with /deus-witness:quiet.")
        sys.exit(0)
    if argv[:1] in (["-h"], ["--help"]):
        print(__doc__)
        return
    if argv[:1] == ["--prompt-submit"]:
        # UserPromptSubmit. An @-reference of the request that a read of it would not pass -> stderr + exit 2 (docs hooks: "blocks
        # prompt processing and erases the prompt"; seen live). An error blocks too (the request may name a key file).
        try:
            import io
            from . import atmention
            raw_, err_ = sys.stdin.buffer.read(MAX_EVENT + 1), sys.stderr
            sys.stderr = io.StringIO()            # the hook's own log lines of the reads judged inside: not shown with the refusal
            try:
                nb_ = None
                if len(raw_) <= MAX_EVENT and b"notebook" in raw_:     # /deus-witness:notebook -> the text, the agent gets nothing
                    try:
                        nb_ = notebook_request(json.loads(raw_.decode("utf-8")))
                    except (ValueError, UnicodeDecodeError):
                        nb_ = None
                t_ = nb_ or atmention.handle(raw_)
            finally:
                sys.stderr = err_
            if t_:
                sys.stderr.write(t_ + "\n")
                sys.stderr.flush()
                os._exit(2)
        except BaseException as e:   # noqa: BLE001
            try:
                sys.stderr.write("Witness: the @ references of this request could not be checked (HOOK_ERROR %s) - not sent.\n" % type(e).__name__)
            finally:
                os._exit(2)
        os._exit(0)
    _run_mark("pretool")
    flag = None
    if argv[:1] == ["--agent"] and len(argv) > 1:
        flag = argv[1]           # 0.2.81: goose | openhands | codex | claude-code (also DEUS_WITNESS_AGENT; else from the event)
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
