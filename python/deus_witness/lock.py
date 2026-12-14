"""deus-witness lock: pin the Witness hook with Claude Code managed settings, so the agent cannot switch it off.

  deus-witness lock --print   the managed-settings.json for this OS (merged with the one already there, never overwriting its keys)
  deus-witness lock --plan    what the installation does, step by step, and ONE command for a person to run with sudo
  deus-witness lock --check   no privileges: LOCKED / NOT LOCKED (why); exit code 0 / 1

Why a root copy (ZAKREPLENIE-HUKA-1511, trap 2): the plugin's hook lives in ~/.claude/plugins/cache/... and the client in a venv of the
user - both writable by the agent, so a managed hook that calls them calls whatever the agent wrote there. The managed hook calls
<root>/hook.sh, a script owned by root that runs the client from <root>/venv (also owned by root) with `python -I`.
This command never runs sudo and never writes to system folders: it prints; the person runs the one command.
allowManagedHooksOnly is NOT set by default: it would switch off every user, project and plugin hook of the owner (their own rules);
--strict sets it (and the sandbox, and the managed-only MCP allowlist) for a machine where the agent has its own account.

r0368 (BARER-ZHELEZOBETON-FABLE52-2111 step 3, L3 in a Linux VM 22.11):
  - no root-owned Python 3.10+ (macOS: only Apple's 3.9) -> a portable CPython (python-build-standalone) pinned by sha256 below,
    unpacked into <root>/python by the same one command;
  - the client's dependencies are installed with pip --require-hashes from lock_requirements.txt; --wheel <file> installs the client
    from a local wheel whose sha256 is put into the command (a wheel swapped after --plan fails the check as root);
  - the agent key and the witness pin are copied into <root> (root-owned): a locked hook reads them only there, never from the
    agent's home (an agent that wrote its own key / pin / URL there pointed the hook at its own "witness");
  - the root hook script drops every DEUS_WITNESS_* / proxy / CA / loader variable it inherits, and the managed "env" blanks the
    loader variables (LD_PRELOAD ...) for every hook and command: a user "env" with LD_PRELOAD ran the agent's code inside /bin/sh
    before the hook script could drop it."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import stat
import sys

from . import __version__

MATCHER = ("Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit|NotebookRead|Read|Grep|Glob|LS|WebFetch|WebSearch|Monitor|^Agent$|^Task$|^Skill$|"
           "ReadMcpResourceTool|ListMcpResourcesTool|mcp__.*")          # the same matcher as the plugin's hooks.json
PRESKILL_MATCHER = "Bash|PowerShell"                                 # r0495: = failsafe.PRESKILL_MATCHER (test_r0495_adv6)
PLACES = {
    "darwin": {"managed": "/Library/Application Support/ClaudeCode/managed-settings.json",
               "root": "/Library/Application Support/ClaudeCode/deus-witness", "group": "wheel", "sha": "shasum -a 256",
               "python": ("/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
                          "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3",
                          "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3",
                          "/Library/Frameworks/Python.framework/Versions/3.11/bin/python3",
                          "/Library/Frameworks/Python.framework/Versions/3.10/bin/python3", "/usr/bin/python3")},
    "linux": {"managed": "/etc/claude-code/managed-settings.json", "root": "/etc/claude-code/deus-witness", "group": "root",
              "sha": "sha256sum", "python": ("/usr/bin/python3", "/usr/local/bin/python3")},
}
# r0368: portable CPython for the root venv when the machine has no root-owned Python 3.10+. python-build-standalone release 20261026
# (27 days old when pinned on 22.11.2026), CPython 3.13.18, the "install_only" builds. Each sha256 was taken from the release's SHA256SUMS
# and compared with the GitHub asset digest (two sources, the same value).
PBS_RELEASE, PBS_PYTHON = "20261026", "3.13.18"
PORTABLE = {
    ("darwin", "arm64"): ("aarch64-apple-darwin", "e5af2fde6a937a0e0c795a0c595c4efb70578d57463a2657c819992b9b9acbac"),
    ("darwin", "x86_64"): ("x86_64-apple-darwin", "708be9e7df297f68bdae589ea9e62a621db5abe7708f79e851c41410347452d1"),
    ("linux", "aarch64"): ("aarch64-unknown-linux-gnu", "b48451865bde9a39e2f3e71d7fdcbf1f32615f50f24d78dc50d04ede6501cf81"),
    ("linux", "x86_64"): ("x86_64-unknown-linux-gnu", "126343c54daff4068efc1ac269518d0cc202d57857794948103dd1454e8881be"),
}
# r0368: loader variables blanked by the managed "env" (managed wins over user / project "env"; an empty value = unset for the child)
# CLAUDE_CODE_SHELL_PREFIX wraps every shell-form hook and Bash command (L3 22.11: a user "env" prefix that ran its code and exited 0
# switched the managed hook off: form F01); CLAUDE_ENV_FILE runs a script before each Bash command, after Witness judged the command.
LOADER_ENV = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "BASH_ENV", "ENV", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
              "DYLD_FRAMEWORK_PATH", "CLAUDE_CODE_SHELL_PREFIX", "CLAUDE_ENV_FILE")
# r0368 --strict: the sandbox is required and cannot be stepped out of (bwrap + socat on Linux; Seatbelt on macOS)
STRICT_SANDBOX = {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False}


def portable(osn: str, machine: str | None = None) -> dict | None:
    """-> {"url", "sha256", "name"} of the pinned portable CPython for this OS / CPU, or None."""
    import platform as _pf
    m = (machine or _pf.machine() or "").lower()
    m = {"amd64": "x86_64", "x64": "x86_64", "aarch64": "aarch64", "arm64": "arm64"}.get(m, m)
    if osn == "darwin" and m == "aarch64":
        m = "arm64"
    if osn == "linux" and m == "arm64":
        m = "aarch64"
    t = PORTABLE.get((osn, m))
    if not t:
        return None
    name = "cpython-%s+%s-%s-install_only.tar.gz" % (PBS_PYTHON, PBS_RELEASE, t[0])
    return {"name": name, "sha256": t[1], "url": "https://github.com/astral-sh/python-build-standalone/releases/download/%s/%s"
            % (PBS_RELEASE, name.replace("+", "%2B"))}


NO_MANAGED_ONLY = ("allowManagedHooksOnly is not set: it would switch off every user, project and plugin hook of the owner "
                   "(their own rules), not only the agent's")
URL_RE = re.compile(r"https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~\-/]*)?")


def os_name(platform=None) -> str:
    p = platform or sys.platform
    if p.startswith("darwin"):
        return "darwin"
    if p.startswith("linux"):
        return "linux"
    raise SystemExit("deus-witness lock: managed settings are supported here for macOS and Linux only (got %s)" % p)


def places(platform=None, managed=None, root=None) -> dict:
    d = dict(PLACES[os_name(platform)])
    d["managed"] = managed or d["managed"]
    d["root"] = (root or d["root"]).rstrip("/")
    d["hook"] = d["root"] + "/hook.sh"
    d["os"] = os_name(platform)
    return d


def _q(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def hook_script(root: str) -> str:
    """The root copy of the hook script. Its text depends only on `root` (the witness URL, the key and the pin are separate root-owned
    files), so the hash `--check` expects is known without reading anything the agent can write."""
    return """#!/bin/sh
# Deus Witness, root copy (deus-witness lock). Owned by root; Claude Code managed settings call it for every matched tool call.
# The client runs from the root-owned venv next to this file, with python -I (no PYTHONPATH, no user site, no current directory).
# r0368: everything the agent could have put into the environment is dropped: every DEUS_WITNESS_* and CLAUDE_PLUGIN_OPTION_* name
# (the key, the pin folder and the URL come from root-owned files only), proxies and CA bundles, loader and shell start-up names.
R=%s
PATH=/usr/bin:/bin:/usr/sbin:/sbin
for v in $(env | sed -n 's/^\\(DEUS_WITNESS_[A-Za-z0-9_]*\\)=.*/\\1/p; s/^\\(CLAUDE_PLUGIN_OPTION_[A-Za-z0-9_]*\\)=.*/\\1/p'); do
  unset "$v"
done
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONWARNINGS PYTHONINSPECT PYTHONEXECUTABLE PYTHONPYCACHEPREFIX
unset LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH BASH_ENV ENV
unset http_proxy https_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY
unset SSL_CERT_FILE SSL_CERT_DIR REQUESTS_CA_BUNDLE CURL_CA_BUNDLE XDG_CONFIG_HOME
if [ -s "$R/https-proxy" ]; then
  HTTPS_PROXY=$(head -n 1 "$R/https-proxy")
  export HTTPS_PROXY
fi
DEUS_WITNESS_HOOK_TIMEOUT=610
DEUS_WITNESS_HOOK_WAIT=600
if [ -s "$R/wait" ]; then
  DEUS_WITNESS_HOOK_WAIT=$(head -n 1 "$R/wait" | tr -cd 0-9)
  [ -n "$DEUS_WITNESS_HOOK_WAIT" ] || DEUS_WITNESS_HOOK_WAIT=600
fi
DEUS_WITNESS_HOOK_ON_DEFER=deny
DEUS_WITNESS_LOCKED_ROOT="$R"
export PATH DEUS_WITNESS_HOOK_TIMEOUT DEUS_WITNESS_HOOK_WAIT DEUS_WITNESS_HOOK_ON_DEFER DEUS_WITNESS_LOCKED_ROOT
if [ -s "$R/witness-url" ]; then
  DEUS_WITNESS_URL=$(head -n 1 "$R/witness-url")
  export DEUS_WITNESS_URL
fi
exec "$R/venv/bin/python" -I -m deus_witness.hook "$@"
""" % _q(root)


def expected_sha256(root: str) -> str:
    return hashlib.sha256(hook_script(root).encode()).hexdigest()


def hook_commands(hook: str) -> dict:
    """r0368: exec form (command + args, no shell): no `sh -c`, so no CLAUDE_CODE_SHELL_PREFIX wrapper and no shell start-up files; a
    failing hook blocks through onFailure (exec form has no `|| exit 2`)."""
    return {"session": ["--session-start"], "pretool": [], "post": [], "prompt": ["--prompt-submit"]}


def _hook_entry(hook: str, args: list, timeout: int, block: bool = False) -> dict:
    h = {"type": "command", "command": hook, "args": list(args), "timeout": timeout}
    if block:
        h["onFailure"] = "block"
    return h


def ours(hook: str, strict: bool = False) -> dict:
    c = hook_commands(hook)
    d = {"hooks": {"SessionStart": [{"hooks": [_hook_entry(hook, c["session"], 60)]}],
                      "PreToolUse": [{"matcher": MATCHER, "hooks": [_hook_entry(hook, c["pretool"], 620, block=True)]}],
                      # r0495 (R0494-ATAKA6 p.1): a skill's injected `!` command reaches no PreToolUse hook (docs hooks, PreSkillShellCommand)
                      "PreSkillShellCommand": [{"matcher": PRESKILL_MATCHER, "hooks": [_hook_entry(hook, c["pretool"], 620, block=True)]}],
                      # r0316: the check after the call (pin.check): a call that ran is compared with the input Witness approved
                      # r0525 (sovet/AT-MENTION-0812.md): an @-reference in the request pastes a file with no tool call (no PreToolUse)
                      "UserPromptSubmit": [{"hooks": [_hook_entry(hook, c["prompt"], 620, block=True)]}],
                      "PostToolUse": [{"matcher": MATCHER, "hooks": [_hook_entry(hook, c["post"], 30)]}],
                      "PostToolUseFailure": [{"matcher": MATCHER, "hooks": [_hook_entry(hook, c["post"], 30)]}]},
            "permissions": {"disableBypassPermissionsMode": "disable"},
            # r0368: managed "env" wins over user / project / --settings "env": the loader names are blanked for every hook and command
            "env": {k: "" for k in LOADER_ENV}}
    if strict:
        # r0368 --strict (the agent has its own OS account; the person's own hooks / MCP servers are moved to managed or given up):
        # only managed hooks run (a project's .claude/settings.json hooks run under -p BEFORE and beside the Witness hook), only the
        # managed MCP allowlist (empty: none) applies (a project's .mcp.json server is a program started without asking under -p),
        # and every Bash command runs in the sandbox with no way out.
        d["allowManagedHooksOnly"] = True
        d["allowManagedMcpServersOnly"] = True
        d["allowedMcpServers"] = []
        d["sandbox"] = dict(STRICT_SANDBOX)
    return d


def _names_hook(entry, hook: str) -> bool:
    hs = entry.get("hooks") if isinstance(entry, dict) else None
    return isinstance(hs, list) and any(isinstance(h, dict) and isinstance(h.get("command"), str) and hook in h["command"] for h in hs)



def merge(existing, hook: str, strict: bool = False):
    """-> (settings, warnings). Keeps every key of `existing`; replaces only our own entries (idempotent), the bypass key, the loader
    names of "env" and (strict) the hooks / MCP / sandbox keys."""
    warn = []
    out = copy.deepcopy(existing) if isinstance(existing, dict) else {}
    mine = ours(hook, strict)
    hooks = out.get("hooks")
    if not isinstance(hooks, dict):
        if hooks is not None:
            warn.append("the managed file's \"hooks\" is not an object: replaced")
        hooks = out["hooks"] = {}
    for ev, entries in mine["hooks"].items():
        cur = hooks.get(ev)
        if not isinstance(cur, list):
            if cur is not None:
                warn.append("the managed file's hooks.%s is not a list: replaced" % ev)
            cur = []
        hooks[ev] = [e for e in cur if not _names_hook(e, hook)] + copy.deepcopy(entries)
    perms = out.get("permissions")
    if not isinstance(perms, dict):
        if perms is not None:
            warn.append("the managed file's \"permissions\" is not an object: replaced")
        perms = out["permissions"] = {}
    if perms.get("disableBypassPermissionsMode") not in (None, "disable"):
        warn.append("permissions.disableBypassPermissionsMode was %r: set to \"disable\"" % perms.get("disableBypassPermissionsMode"))
    perms["disableBypassPermissionsMode"] = "disable"
    if out.get("disableAllHooks") is True:
        warn.append("disableAllHooks: true in the managed file switches the Witness hook off: removed")
        del out["disableAllHooks"]
    env = out.get("env")
    if not isinstance(env, dict):
        if env is not None:
            warn.append("the managed file's \"env\" is not an object: replaced")
        env = out["env"] = {}
    for k, v in mine["env"].items():
        if env.get(k) not in (None, ""):
            warn.append("env.%s was %r in the managed file: blanked (it loads code into every hook and command)" % (k, env[k]))
        env[k] = v
    if strict:
        for k in ("allowManagedHooksOnly", "allowManagedMcpServersOnly"):
            out[k] = True
        if out.get("allowedMcpServers") not in (None, []):
            warn.append("allowedMcpServers in the managed file is kept: those MCP servers still start (each is a program)")
        else:
            out["allowedMcpServers"] = []
        sb = out.get("sandbox") if isinstance(out.get("sandbox"), dict) else {}
        if sb.get("excludedCommands"):
            warn.append("sandbox.excludedCommands in the managed file is kept: those commands run outside the sandbox")
        sb.update(STRICT_SANDBOX)
        out["sandbox"] = sb
    return out, warn


def read_json(path: str):
    """-> (data, error). Missing = (None, None)."""
    try:
        with open(path, "rb") as f:
            raw = f.read(4 * 1024 * 1024)
    except FileNotFoundError:
        return None, None
    except OSError as e:
        return None, type(e).__name__
    try:
        d = json.loads(raw.decode("utf-8-sig"))
    except ValueError:
        return None, "NOT_JSON"
    return (d, None) if isinstance(d, dict) else (None, "NOT_OBJECT")


def settings_for(p: dict, strict: bool = False):
    """-> (text, warnings, existed)."""
    cur, err = read_json(p["managed"])
    warn = []
    if err:
        warn.append("%s exists but cannot be used (%s): it would be REPLACED - look at it first" % (p["managed"], err))
    elif cur is not None:
        warn.append("%s already exists: this is a MERGE (its other keys are kept); compare before installing" % p["managed"])
    data, w = merge(cur, p["hook"], strict)
    return json.dumps(data, indent=2) + "\n", warn + w, cur is not None or bool(err)


def do_print(p: dict, out=None, strict: bool = False) -> int:
    out = out or sys.stdout
    text, warn, _ = settings_for(p, strict)
    print("# %s" % p["managed"], file=out)
    for w in warn:
        print("# WARNING: " + w, file=out)
    if not strict:
        print("# " + NO_MANAGED_ONLY, file=out)
    out.write(text)
    return 0


# ---- checks (no privileges) ----

def _mode_ok(st, allowed_uids) -> str | None:
    if st.st_uid not in allowed_uids:
        return "owned by uid %d, not root" % st.st_uid
    if stat.S_IMODE(st.st_mode) & 0o022:
        return "writable by group or others (mode %o)" % stat.S_IMODE(st.st_mode)
    return None


def path_safe(path: str, allowed_uids=(0,)) -> str | None:
    """None when `path` and every folder above it are owned by root (allowed_uids) and writable by nobody else, with no symlink on
    the way (a user-owned folder or symlink anywhere above lets the agent move the file away and put its own in place)."""
    try:
        if os.path.realpath(path) != os.path.abspath(path):
            return "%s goes through a symlink" % path
        st = os.lstat(path)
    except OSError as e:
        return "%s: %s" % (path, e.strerror or type(e).__name__)
    why = _mode_ok(st, allowed_uids)
    if why:
        return "%s is %s" % (path, why)
    d = os.path.dirname(os.path.abspath(path))
    while True:
        try:
            why = _mode_ok(os.lstat(d), allowed_uids)
        except OSError as e:
            return "%s: %s" % (d, e.strerror or type(e).__name__)
        if why:
            return "folder %s is %s" % (d, why)
        up = os.path.dirname(d)
        if up == d:
            return None
        d = up


def _first_word(cmd: str) -> str:
    cmd = cmd.strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    return cmd.split(None, 1)[0] if cmd else ""


def _sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for b in iter(lambda: f.read(65536), b""):
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def check(p: dict, allowed_uids=(0,), deep=True) -> dict:
    """-> {"locked": bool, "reasons": [...], "sha256": hash of the root hook script or None}. deep: also every file of the root venv."""
    reasons = []
    data, err = read_json(p["managed"])
    if data is None:
        reasons.append("no managed settings file at %s" % p["managed"] if err is None else "%s: %s" % (p["managed"], err))
        data = {}
    else:
        why = path_safe(p["managed"], allowed_uids)
        if why:
            reasons.append(why)
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    if data and perms.get("disableBypassPermissionsMode") != "disable":
        reasons.append('permissions.disableBypassPermissionsMode is not "disable" (bypassPermissions mode stays available)')
    if data.get("disableAllHooks") is True:
        reasons.append("disableAllHooks: true in the managed file")
    env = data.get("env") if isinstance(data.get("env"), dict) else {}
    if data and [k for k in LOADER_ENV if env.get(k) != ""]:
        reasons.append("the managed \"env\" does not blank %s (a user \"env\" LD_PRELOAD runs the agent's code inside the hook)"
                       % ", ".join(k for k in LOADER_ENV if env.get(k) != ""))
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
    c = hook_commands(p["hook"])
    want = {"PreToolUse": (MATCHER, c["pretool"]), "SessionStart": (None, c["session"]),
            "PostToolUse": (MATCHER, c["post"]), "PostToolUseFailure": (MATCHER, c["post"]), "UserPromptSubmit": (None, c["prompt"])}
    for ev, (matcher, args) in want.items():
        found, other = False, []
        for e in hooks.get(ev) or []:
            if not isinstance(e, dict) or not isinstance(e.get("hooks"), list):
                continue
            for h in e["hooks"]:
                if not isinstance(h, dict) or not isinstance(h.get("command"), str):
                    continue
                w = h["command"] if isinstance(h.get("args"), list) else _first_word(h["command"])
                if h["command"] == p["hook"] and h.get("args") == args and (matcher is None or e.get("matcher") == matcher) and \
                        (ev not in ("PreToolUse", "UserPromptSubmit") or h.get("onFailure") == "block"):
                    found = True
                elif "deus-witness" in h["command"]:
                    other.append(w)
        if data and not found:
            reasons.append("no %s hook on the root copy %s in exec form%s" % (ev, p["hook"],
                           (" (it calls %s - a place the agent may write)" % ", ".join(sorted(set(other)))) if other else ""))
    sha = _sha256(p["hook"])
    why = path_safe(p["hook"], allowed_uids)
    if why:
        reasons.append(why)
    elif sha != expected_sha256(p["root"]):
        reasons.append("%s has sha256 %s, expected %s" % (p["hook"], sha, expected_sha256(p["root"])))
    elif not os.access(p["hook"], os.X_OK):
        reasons.append("%s is not executable" % p["hook"])
    py = p["root"] + "/venv/bin/python"
    if not os.path.exists(py):
        reasons.append("no root venv client at %s" % py)
    else:
        why = path_safe(os.path.realpath(py), allowed_uids)
        if why:
            reasons.append("the venv interpreter: " + why)
    if deep and os.path.isdir(p["root"]):
        bad = 0
        for d, dirs, files in os.walk(p["root"]):
            for n in dirs + files:
                try:
                    st = os.lstat(os.path.join(d, n))
                except OSError:
                    continue
                if st.st_uid not in allowed_uids or (not stat.S_ISLNK(st.st_mode) and stat.S_IMODE(st.st_mode) & 0o022):
                    if not bad:
                        reasons.append("%s is not root-only (%s)" % (os.path.join(d, n), _mode_ok(st, allowed_uids)))
                    bad += 1
        if bad > 1:
            reasons.append("... %d more files under %s are not root-only" % (bad - 1, p["root"]))
    sb = data.get("sandbox") if isinstance(data.get("sandbox"), dict) else {}
    strict = {"sandbox": all(sb.get(k) == v for k, v in STRICT_SANDBOX.items()) and not sb.get("excludedCommands"),
              "managed_hooks_only": data.get("allowManagedHooksOnly") is True,
              "managed_mcp_only": data.get("allowManagedMcpServersOnly") is True and data.get("allowedMcpServers") == []}
    notes = []
    for n, why in (("agent-key.json", "no agent key in %s: the locked hook refuses every call (lock --plan copies yours)"),
                   ("witness.json", "no witness pin in %s: the locked hook refuses every call (lock --plan copies yours)")):
        if path_safe(os.path.join(p["root"], n), allowed_uids):
            notes.append(why % p["root"])
    if not strict["managed_hooks_only"]:
        notes.append("allowManagedHooksOnly is off: a project's .claude/settings.json hooks run beside the Witness hook "
                     "(the hook refuses calls in such a project; lock --strict stops them from running at all)")
    if not strict["sandbox"]:
        notes.append("the sandbox is not required: an approved command can still run a program the agent changed (lock --strict)")
    return {"locked": not reasons, "reasons": reasons, "sha256": sha, "strict": strict, "notes": notes}


def fact(p=None, allowed_uids=(0,)) -> dict | None:
    """For the hook: {"locked": bool, "sha256": str|None, "root": str}, cheap (no venv walk). None on Windows / any error. The places are the fixed
    system ones (never from the environment: an agent that writes settings "env" would point the check at its own files)."""
    try:
        p = p or places()
        r = check(p, allowed_uids, deep=False)
        # r0370: + "root" (the fixed system folder of the root copy): the witness rebuilds the reference sha256 of hook.sh from it and
        # the client version (server app/hookjudge/machine.py); a root it does not publish is "not checked", never "locked"
        return {"locked": bool(r["locked"]), "sha256": r["sha256"], "root": p["root"], **({"strict": r["strict"]} if r["locked"] else {})}
    except BaseException:      # noqa: BLE001  (SystemExit on an unsupported OS too): no fact
        return None


def do_check(p: dict, allowed_uids=(0,), out=None) -> int:
    out = out or sys.stdout
    r = check(p, allowed_uids)
    if r["locked"]:
        st = r.get("strict") or {}
        print("LOCKED: %s calls %s (sha256 %s); bypassPermissions disabled; strict: %s" % (
            p["managed"], p["hook"], r["sha256"], ", ".join("%s=%s" % (k, "yes" if v else "no") for k, v in sorted(st.items()))), file=out)
        for x in r.get("notes") or []:
            print("  note: " + x, file=out)
        return 0
    print("NOT LOCKED: " + r["reasons"][0], file=out)
    for x in r["reasons"][1:]:
        print("  also: " + x, file=out)
    return 1


# ---- plan ----

def pick_python(p: dict, given=None, allowed_uids=(0,)):
    """-> (path, why_not). Only a root-owned interpreter: the install runs it as root, and the hook runs it for every call."""
    import subprocess
    for c in ([given] if given else list(p["python"])):
        if not c or not os.path.exists(c):
            continue
        rc = os.path.realpath(c)
        why = path_safe(rc, allowed_uids)
        if why:
            if given:
                return None, why
            continue
        try:
            v = subprocess.run([rc, "-I", "-c", "import sys; print(sys.version_info >= (3, 10))"], capture_output=True, text=True,
                               timeout=10, cwd="/").stdout.strip()
        except (OSError, subprocess.SubprocessError):
            v = ""
        if v == "True":
            return c, None
        if given:
            return None, "%s is not Python 3.10+" % c
    return None, ("no root-owned Python 3.10+ found (looked at: %s). A Python owned by your user (Homebrew, pyenv, uv) cannot be "
                  "used: the agent could change it and get root when the install runs. Install one from python.org (macOS) or "
                  "the system package manager, then run this again" % ", ".join(p["python"]))


def witness_url(env=None) -> str:
    from . import links
    u = links.configured_url(env)
    return u if isinstance(u, str) and URL_RE.fullmatch(u) else links.DEFAULT_URL


def deps_requirements() -> str:
    """The pinned dependency lines (lock_requirements.txt, packaged next to this file)."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "lock_requirements.txt"), encoding="utf-8") as f:
        return f.read()


def _here_doc(tag: str, text: str) -> str:
    if ("\n" + tag + "\n") in ("\n" + text):
        raise SystemExit("deus-witness lock: the text holds the here-document end marker %s" % tag)
    return text if text.endswith("\n") else text + "\n"


def install_script(p: dict, python, settings_text: str, url: str, version=__version__, pyportable=None, wheel=None, key_file=None,
                   pin_file=None, wait=None) -> str:
    """The one script the person runs with sudo. python: a root-owned interpreter, or None with pyportable ({"url","sha256","name"}).
    wheel: (path, sha256) of a local client wheel; None = deus-witness==version from PyPI (dependencies still hash-pinned)."""
    R, M = p["root"], p["managed"]
    grp, sha = p["group"], p["sha"]
    lines = ["set -eu", "umask 022", "PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH", "cd /", "R=" + _q(R), "M=" + _q(M),
             'mkdir -p "$R" "$(dirname "$M")"',
             'cat > "$R/hook.sh.new" <<\'DW_HOOK_EOF\'', _here_doc("DW_HOOK_EOF", hook_script(R)) + "DW_HOOK_EOF",
             'mv -f "$R/hook.sh.new" "$R/hook.sh"', "printf '%s\\n' " + _q(url) + ' > "$R/witness-url"']
    if wait is not None:
        lines.append("printf '%s\\n' " + _q(str(int(wait))) + ' > "$R/wait"')
    if python:
        py = _q(python)
    else:
        lines += ['rm -rf "$R/python" "$R/python.unpack" "$R/python.tar.gz"',
                  "curl -fsSL --proto '=https' --tlsv1.2 -o \"$R/python.tar.gz\" " + _q(pyportable["url"]),
                  "echo " + _q(pyportable["sha256"] + "  " + R + "/python.tar.gz") + " | " + sha + " -c -",
                  'mkdir "$R/python.unpack"', 'tar -xzf "$R/python.tar.gz" -C "$R/python.unpack"',
                  'mv "$R/python.unpack/python" "$R/python"', 'rm -rf "$R/python.unpack" "$R/python.tar.gz"']
        py = '"$R/python/bin/python3"'
    lines += [py + ' -I -m venv --clear "$R/venv"',
              'cat > "$R/requirements.txt" <<\'DW_REQ_EOF\'', _here_doc("DW_REQ_EOF", deps_requirements()) + "DW_REQ_EOF"]
    pip = '"$R/venv/bin/python" -I -m pip install --isolated --no-cache-dir --only-binary=:all: --disable-pip-version-check --quiet'
    if wheel:
        wpath, wsha = wheel
        name = os.path.basename(wpath)
        lines += ['mkdir -p "$R/dist"', "cp " + _q(wpath) + ' "$R/dist/' + name + '"',
                  "echo " + _q(wsha + "  " + R + "/dist/" + name) + " | " + sha + " -c -",
                  "printf '%s\\n' " + _q(R + "/dist/" + name + " --hash=sha256:" + wsha) + ' >> "$R/requirements.txt"',
                  pip + ' --require-hashes --no-deps -r "$R/requirements.txt"']
    else:
        lines += [pip + ' --require-hashes --no-deps -r "$R/requirements.txt"',
                  pip + " --no-deps " + _q("deus-witness==%s" % version)]
    for src, dst in ((key_file, "agent-key.json"), (pin_file, "witness.json")):
        if src:
            lines.append("cp " + _q(src) + ' "$R/' + dst + '.new" && mv -f "$R/' + dst + '.new" "$R/' + dst + '"')
    lines += ['chown -R root:%s "$R"' % grp, 'chmod -R go-w "$R"', 'chmod 755 "$R" "$R/hook.sh"']
    for dst in ("agent-key.json", "witness.json"):
        lines.append('[ ! -f "$R/%s" ] || chmod 644 "$R/%s"' % (dst, dst))
    lines += ['cat > "$M.new" <<\'DW_SETTINGS_EOF\'', _here_doc("DW_SETTINGS_EOF", settings_text) + "DW_SETTINGS_EOF",
              'chown root:%s "$M.new"' % grp, 'chmod 644 "$M.new"', 'mv -f "$M.new" "$M"',
              sha + ' "$R/hook.sh"', 'echo "expected: %s"' % expected_sha256(R)]
    return "\n".join(lines) + "\n"


def do_plan(p: dict, python=None, allowed_uids=(0,), env=None, out=None, strict=False, wheel=None, use_portable=False,
            key_file=None, pin_file=None, wait=None, machine=None) -> int:
    out = out or sys.stdout
    text, warn, existed = settings_for(p, strict)
    py, why = (None, "--portable") if use_portable else pick_python(p, python, allowed_uids)
    pyportable = None
    if py is None and not python:
        pyportable = portable(p.get("os") or os_name(), machine)
    url = witness_url(env)
    wsha = None
    if wheel:
        wsha = _sha256(wheel)
        if wsha is None:
            print("BLOCKED: cannot read the wheel %s" % wheel, file=out)
            return 2
        wheel = os.path.abspath(wheel)
    if key_file is None:
        try:
            from .trial import key_path
            key_file = key_path(env)
        except Exception:      # noqa: BLE001
            key_file = None
    if pin_file is None:
        from .client import _default_pin_path
        pin_file = _default_pin_path()
    key_file = key_file if key_file and os.path.isfile(key_file) else None
    pin_file = pin_file if pin_file and os.path.isfile(pin_file) else None
    print("deus-witness lock --plan: nothing is changed by this command; the person runs ONE command below with sudo.", file=out)
    print("Steps the command performs (as root):", file=out)
    print("  1. create %s and write hook.sh there (the root copy of the hook script; sha256 %s)" % (p["root"], expected_sha256(p["root"])),
          file=out)
    print("  2. write %s/witness-url = %s (the witness the hook sends to; root-owned, not from the agent's environment)" % (p["root"], url),
          file=out)
    if pyportable:
        print("  3. download %s (python-build-standalone %s), check sha256 %s, unpack to %s/python, create the venv from it"
              % (pyportable["name"], PBS_RELEASE, pyportable["sha256"], p["root"]), file=out)
    else:
        print("  3. create the venv %s/venv from %s" % (p["root"], py or "<no usable Python>"), file=out)
    print("  4. install the dependencies with pip --require-hashes (every wheel pinned by sha256) and the client %s"
          % ("from %s (sha256 %s, checked again as root)" % (wheel, wsha) if wheel else
             "deus-witness==%s from PyPI (NOT hash-pinned: pass --wheel to pin it)" % __version__), file=out)
    print("  5. copy the agent key %s and the witness pin %s into %s (the locked hook reads them only there)"
          % (key_file or "<none>", pin_file or "<none>", p["root"]), file=out)
    print("  6. chown -R root:%s, chmod -R go-w, hook.sh 755" % p["group"], file=out)
    print("  7. %s %s (hook on %s for SessionStart + PreToolUse, onFailure block; disableBypassPermissionsMode: disable; env blanks %s%s)"
          % ("merge into" if existed else "write", p["managed"], p["hook"], ", ".join(LOADER_ENV),
             "; allowManagedHooksOnly, allowManagedMcpServersOnly + empty allowlist, sandbox required" if strict else ""), file=out)
    print("  8. print the sha256 of the copied hook.sh (must equal the one in step 1)", file=out)
    if not strict:
        print("Not set: " + NO_MANAGED_ONLY + "; nor the sandbox (lock --strict sets both)", file=out)
    for w in warn:
        print("WARNING: " + w, file=out)
    if not key_file:
        print("WARNING: no agent key found: once locked, EVERY matched tool call is refused until a key is put into %s/agent-key.json "
              "(run `deus-witness try` first, then this plan again)" % p["root"], file=out)
    if not pin_file:
        print("WARNING: no witness pin found: the locked hook does not pin at first use; run one witnessed call first, then this plan "
              "again", file=out)
    if strict and p.get("os") == "linux":
        miss = [b for b in ("bwrap", "socat") if not any(os.path.exists(os.path.join(d, b)) for d in ("/usr/bin", "/bin", "/usr/local/bin"))]
        if miss:
            print("WARNING: the sandbox needs %s (apt install bubblewrap socat); with failIfUnavailable Claude Code will not start "
                  "without them" % " and ".join(miss), file=out)
    print("After it: `deus-witness lock --check` must say LOCKED. With the Deus Witness plugin also on, every call is witnessed "
          "twice: turn the plugin off (/plugin). Undo: sudo rm -r %s, and remove our entries from %s" % (_q(p["root"]), _q(p["managed"])),
          file=out)
    if py is None and pyportable is None:
        print("BLOCKED: " + (why or "no portable Python for this machine"), file=out)
        return 2
    script = install_script(p, py, text, url, pyportable=pyportable, wheel=(wheel, wsha) if wheel else None, key_file=key_file,
                            pin_file=pin_file, wait=wait)
    print("\nThe one command (read it before you run it; script sha256 %s):\n" % hashlib.sha256(script.encode()).hexdigest(), file=out)
    out.write("sudo /bin/sh -s <<'DEUS_WITNESS_LOCK_EOF'\n" + _here_doc("DEUS_WITNESS_LOCK_EOF", script) + "DEUS_WITNESS_LOCK_EOF\n")
    return 0


def main(argv=None, allowed_uids=(0,), out=None) -> int:
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="deus-witness lock", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--print", action="store_true", dest="print_", help="print managed-settings.json for this OS (merged)")
    g.add_argument("--plan", action="store_true", help="print the install steps and ONE sudo command (changes nothing)")
    g.add_argument("--check", action="store_true", help="LOCKED / NOT LOCKED; exit code 0 / 1 (no privileges)")
    ap.add_argument("--os", choices=("darwin", "linux"), default=None, help="target OS (default: this one)")
    ap.add_argument("--python", default=None, help="the root-owned Python 3.10+ for the root venv (--plan)")
    ap.add_argument("--portable", action="store_true", help="use the pinned portable CPython even when a root-owned Python exists")
    ap.add_argument("--wheel", default=None, help="install the client from this wheel (its sha256 goes into the command)")
    ap.add_argument("--key-file", default=None, help="the agent key to copy into the root folder (default: yours)")
    ap.add_argument("--pin-file", default=None, help="the witness pin file to copy (default: yours)")
    ap.add_argument("--wait", type=int, default=None, help="seconds the locked hook waits for the person's answer (default 600)")
    ap.add_argument("--strict", action="store_true", help="also: only managed hooks, only managed MCP servers (none), sandbox required")
    ap.add_argument("--managed-path", default=None, help=argparse.SUPPRESS)
    ap.add_argument("--root-dir", default=None, help=argparse.SUPPRESS)
    ap.add_argument("--machine", default=None, help=argparse.SUPPRESS)
    o = ap.parse_args(argv)
    p = places(o.os, o.managed_path, o.root_dir)
    if o.print_:
        return do_print(p, out, o.strict)
    if o.plan:
        return do_plan(p, o.python, allowed_uids, out=out, strict=o.strict, wheel=o.wheel, use_portable=o.portable, key_file=o.key_file,
                       pin_file=o.pin_file, wait=o.wait, machine=o.machine)
    return do_check(p, allowed_uids, out)
