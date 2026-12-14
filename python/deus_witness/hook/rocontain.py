"""r0443 (П2, server app/rocontain.py): run a quiet "read" line inside the OS profile the witness declared, through updatedInput.

The witness decides; the hook only says it CAN wrap (fact `contain` {os}: macOS has /usr/bin/sandbox-exec, Linux has bwrap; Claude Code's
own sandbox is not set to run this line -- a Seatbelt profile cannot be applied inside another one, sandbox_apply: Operation not
permitted; not in a neutral allow, where auto mode reviews the line Claude wrote). When the signed answer carries `contain`, the hook
fills in two places of the declared profile -- its own temp folder (@TMP@) and the home (@HOME@) -- and runs

    /usr/bin/env TMPDIR=<tmp> /usr/bin/sandbox-exec -p <profile> <shell> -c '<trap: pwd into tmp/cwd-<n> at exit>; <the line>'
    ; then the outer shell moves into the directory the line ended in (Claude Code keeps the working directory between calls), removes
    that file and returns the line's own exit code.

Linux: bwrap <declared args> -- <shell> -c '...' (bwrap keeps the working directory).
The profile text is the witness's: the hook never adds or removes a rule (thin client law). Never raises: None = could not wrap."""
from __future__ import annotations

import os
import secrets
import shlex
import shutil
import sys

CAP = "rocontain"
SBX = "/usr/bin/sandbox-exec"
SAFE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"
SHELLS = ("bash", "zsh", "sh")
MAX_PROFILE = 16384
# r0518 (Dictator L2 08.12: `ls -la ~/.ssh` ran in this profile and the agent saw a bare "Operation not permitted", no word of Witness):
# when the contained line ends with an error, one line on stderr says the read-only sandbox is Witness's. A line that ends well: nothing.
# r0605 (bot world L3 12.12: `git commit` ran here, "Read-only file system", the agent took "do not work around it" for done-as-intended):
# the note names that error too and says plainly that what the line had to write was NOT done (the exit code stays the line's own).
BLOCKED_NOTE = ("Deus Witness: this line ran in Witness's read-only sandbox and ended with an error. If it says \"Operation not permitted\" "
                "or \"Read-only file system\", that is Witness protecting this computer (a write, the network or a private folder such as "
                "~/.ssh is closed there), not a fault: what the line had to write or send was NOT done. Do not work around it; tell the "
                "user what was blocked and what is left undone.")
BLOCKED_NOTE_RU = ("Deus Witness: эта строка выполнялась в песочнице Witness только для чтения и закончилась ошибкой. «Operation not "
                   "permitted» или «Read-only file system» значит, что Witness защитил компьютер (запись, сеть или закрытая папка вроде "
                   "~/.ssh там недоступны), это не сбой: то, что строка должна была записать или отправить, НЕ сделано. Не обходите, "
                   "скажите человеку, что было заблокировано и что осталось несделанным.")


def blocked_note(env) -> str:
    """r0520: the note in the client's language (DEUS_WITNESS_LANG=ru*, the client's own setting, as the project-agent notes); else English."""
    from . import ulang      # r0541: else the account's language the witness said (cached), else English
    return BLOCKED_NOTE_RU if ulang.lang(env) == "ru" else BLOCKED_NOTE


def off(env) -> bool:
    return str((env or {}).get("DEUS_WITNESS_RO_CONTAIN", "")).strip().lower() in ("0", "off", "no", "false")


def os_kind(platform=None):
    p = platform or sys.platform
    return "darwin" if p == "darwin" else "linux" if p.startswith("linux") else None


PROBE_TIMEOUT = 5.0
PROBE_TTL = 3600
PROBE_ARGS = ("--ro-bind", "/", "/", "--dev", "/dev", "true")
_BW_PROBE = {}


def _probe(bw):
    """r0452: bwrap found != bwrap works (Ubuntu 24.04 without an AppArmor profile: "setting up uid map: Permission denied"). One real
    start of the smallest profile; the answer is kept for the process and (an hour) in the hook's private folder, so a session probes
    once, not on every call. Any doubt (no start, rc != 0, timeout) = does not work = as before r0443 (no `contain`, no wrapper)."""
    import subprocess
    import time
    try:
        key = "%s\t%s" % (bw, int(os.stat(bw).st_mtime))
    except OSError:
        return False
    if key in _BW_PROBE:
        return _BW_PROBE[key]
    cache = None
    try:
        cache = os.path.join(tmpdir(os.environ), "bwrap-probe")
        with open(cache) as f:
            k, ok, ts = f.read().strip().split("|")
        if k == key and time.time() - float(ts) < PROBE_TTL and ok in ("0", "1"):
            _BW_PROBE[key] = ok == "1"
            return _BW_PROBE[key]
    except Exception:      # noqa: BLE001
        pass
    try:
        r = subprocess.run([bw, *PROBE_ARGS], stdin=subprocess.DEVNULL, capture_output=True, timeout=PROBE_TIMEOUT)
        ok = r.returncode == 0
    except Exception:      # noqa: BLE001
        ok = False
    _BW_PROBE[key] = ok
    try:
        if cache:
            with open(cache, "w") as f:
                f.write("%s|%d|%s" % (key, 1 if ok else 0, time.time()))
    except Exception:      # noqa: BLE001
        pass
    return ok


def bwrap_path():
    bw = shutil.which("bwrap", path=SAFE_PATH)
    return bw if bw and _probe(bw) else None


def fact(ev, env, sandbox, neutral, platform=None, agent_sandbox=None):
    """-> {"os": ...} when this Bash call can run in the witness's profile, else None. `sandbox`: Claude Code's sandbox fact of the call
    (sandbox_fact.fact; unknown = None -> no claim); `agent_sandbox`: another agent's own sandbox (Codex: Seatbelt too) -> no claim."""
    try:
        if off(env) or neutral or not isinstance(ev, dict) or ev.get("tool_name") != "Bash" or agent_sandbox is not None:
            return None
        if not isinstance(sandbox, dict):
            return None
        inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
        if inp.get("dangerouslyDisableSandbox") not in (None, False):
            return None
        if isinstance(sandbox, dict) and sandbox.get("enabled") is not None and sandbox.get("enabled") is not False:
            return None                                   # Claude Code's sandbox runs it (or may): a profile cannot nest
        k = os_kind(platform)
        if k == "darwin" and os.access(SBX, os.X_OK):
            return {"os": "darwin"}
        if k == "linux" and bwrap_path():
            return {"os": "linux"}
    except Exception:      # noqa: BLE001
        return None
    return None


def _plain(p) -> bool:
    return isinstance(p, str) and p.startswith("/") and len(p) <= 1024 and not any(c in p for c in '"\\\n\r\0()')


def tmpdir(env):
    base = (env or {}).get("TMPDIR") or "/tmp"
    d = os.path.join(base, "dw-ro-%d" % os.getuid())
    os.makedirs(d, mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if st.st_uid != os.getuid() or (st.st_mode & 0o077):
        raise OSError("dw-ro folder not private")
    return os.path.realpath(d)


def shell(env):
    s = (env or {}).get("SHELL")
    if isinstance(s, str) and s.startswith("/") and os.path.basename(s) in SHELLS and os.access(s, os.X_OK):
        return s
    return "/bin/bash"


def wrap(command, spec, env, home=None, log_key=None):
    """-> the wrapped line, or None (the hook then does not let the line run as if contained)."""
    try:
        if not isinstance(command, str) or not isinstance(spec, dict):
            return None
        tmp = tmpdir(env)
        home = os.path.realpath(home or (env or {}).get("HOME") or os.path.expanduser("~"))
        if not _plain(tmp) or not _plain(home):
            return None
        sh = shell(env)
        cwdf = os.path.join(tmp, "cwd-" + secrets.token_hex(8))
        # the functions and aliases of the session's shell (Claude Code sources its snapshot of the person's shell before the line: `rg`
        # is such a function) go into the inner shell first, so the line means there what it means outside
        inner = ("\n[ -n \"$BASH_VERSION\" ] && shopt -s expand_aliases\ntrap 'pwd -P >| %s 2>/dev/null' EXIT\neval %s"
                 % (shlex.quote(cwdf), shlex.quote(command)))      # eval: parsed after the aliases exist (as Claude Code runs it)
        defs = '__dw_defs="$(typeset -f 2>/dev/null; alias -L 2>/dev/null || alias -p 2>/dev/null)"; '
        body = '"$__dw_defs"' + shlex.quote(inner)
        if spec.get("os") == "darwin" and isinstance(spec.get("sbpl"), str) and len(spec["sbpl"]) <= MAX_PROFILE \
                and isinstance(spec.get("net"), dict):
            # r0444 (П3, server app/netwatch.py): the line's network goes only through the witness's proxy; the runner (netproxy.py,
            # outside the sandbox) starts the proxy, fills in its port and runs the line in the profile
            from . import netproxy
            py = sys.executable
            if not (isinstance(py, str) and _plain(py) and os.access(py, os.X_OK) and os.access(SBX, os.X_OK)):
                return None
            import base64
            import json
            b = base64.urlsafe_b64encode(json.dumps({"sbpl": spec["sbpl"], "net": spec["net"]}, sort_keys=True).encode()).decode()
            log = netproxy.log_path(tmp, log_key)
            if log is None:
                return None
            run = defs + "/usr/bin/env TMPDIR=%s %s -I %s --spec-b64 %s --log %s -- %s -c %s" % (
                shlex.quote(tmp + "/"), shlex.quote(py), shlex.quote(os.path.abspath(netproxy.__file__)), b, shlex.quote(log),
                shlex.quote(sh), body)
        elif spec.get("os") == "darwin" and isinstance(spec.get("sbpl"), str) and len(spec["sbpl"]) <= MAX_PROFILE:
            prof = spec["sbpl"].replace("@TMP@", tmp).replace("@HOME@", home)
            run = defs + "/usr/bin/env TMPDIR=%s %s -p %s %s -c %s" % (shlex.quote(tmp + "/"), SBX, shlex.quote(prof), shlex.quote(sh), body)
        elif spec.get("os") == "linux" and isinstance(spec.get("bwrap"), list) and all(isinstance(a, str) for a in spec["bwrap"]):
            bw = bwrap_path()
            if not bw:
                return None
            args = [a.replace("@TMP@", tmp).replace("@HOME@", home) for a in spec["bwrap"]]
            run = defs + "/usr/bin/env TMPDIR=%s %s %s -- %s -c %s" % (shlex.quote(tmp + "/"), shlex.quote(bw),
                                                                       " ".join(shlex.quote(a) for a in args), shlex.quote(sh), body)
        else:
            return None
        q = shlex.quote(cwdf)
        return '%s; __dw_rc=$?; [ -s %s ] && cd -- "$(cat %s)"; rm -f %s; [ $__dw_rc -ne 0 ] && printf "%%s\\n" %s >&2; (exit $__dw_rc)' % (
            run, q, q, q, shlex.quote(blocked_note(env)))
    except Exception:      # noqa: BLE001
        return None
