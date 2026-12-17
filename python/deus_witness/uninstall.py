"""r0656 (OBHOD-L2-1512, screen 25): `deus-witness uninstall` -- one command that leaves Claude Code as it was before Witness.

1. The sandbox Witness wrote (quiet mode): the settings keys it changed go back to the newest settings.json.bak-strict-* (strict.undo:
   `sandbox`, `env`, our permissions.deny rules; every other key stays as it is now). The undo is remembered (strict.refuse), so a hook
   still running cannot write the sandbox again.
2. The plugin and its marketplace: `claude plugin uninstall deus-witness@sipkigroup`, `claude plugin marketplace remove sipkigroup`.
3. The marks next to the agent key (strict-consent.json, quiet-hint.json) -- only after the plugin is gone (with the plugin still there
   the refusal mark is what keeps the sandbox off).
The agent key stays (the account's receipts stay readable; a new install reuses it) unless --forget-key; the backups stay (the person's
way back). From the agent (no terminal) it needs --yes, and the hook lets that line run only with the owner's approval (main.strict_switch).
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys

from . import links, trial
from .hook import strict

PLUGIN = "deus-witness@sipkigroup"
MARKET = "sipkigroup"
MARKS = ("strict-consent.json", "quiet-hint.json")


def _say(out, s):
    print(s, file=out, flush=True)


def sandbox_ours(env) -> bool:
    """True = the settings still hold what --setup-strict changed (undoing would change the file)."""
    p = strict.settings_path(env)
    d = os.path.dirname(p)
    baks = sorted(x for x in os.listdir(d) if x.startswith(os.path.basename(p) + ".bak-strict-")) if os.path.isdir(d) else []
    if not baks:
        return False
    try:
        with open(os.path.join(d, baks[-1]), encoding="utf-8") as f:
            raw = f.read()
        old = json.loads(raw) if raw.strip() else {}
        with open(p, encoding="utf-8") as f:
            cur = json.load(f)
    except (OSError, ValueError):
        return False
    return isinstance(old, dict) and isinstance(cur, dict) and strict.merge_back(old, cur) != cur


def _remove_folder(d):
    """The key folder, bottom up (files, then folders); a link is removed, never followed. Never raises."""
    for root, dirs, files in os.walk(d, topdown=False):
        for n in files + [x for x in dirs if os.path.islink(os.path.join(root, x))]:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(root, n))
        for n in dirs:
            with contextlib.suppress(OSError):
                os.rmdir(os.path.join(root, n))
    with contextlib.suppress(OSError):
        os.rmdir(d)


def _claude(claude, args, env, runner):
    try:
        r = runner([claude] + args, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.SubprocessError) as x:
        return False, type(x).__name__
    txt = ((r.stdout or "") + (r.stderr or "")).strip()
    gone = any(w in txt.lower() for w in ("not found", "not installed", "no marketplace", "does not exist"))
    return r.returncode == 0 or gone, txt


def run(argv=None, env=None, out=None, runner=subprocess.run, isatty=None, ask=None) -> int:
    e = dict(os.environ if env is None else env)
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="deus-witness uninstall", description=__doc__.split("\n\n")[0])
    ap.add_argument("--yes", action="store_true", help="do not ask (from a script; from Claude Code Witness asks you to approve it)")
    ap.add_argument("--forget-key", action="store_true", help="also delete the agent key folder (%s)" % trial.home_dir(e))
    o = ap.parse_args(argv)
    tty = (sys.stdin.isatty() and sys.stdout.isatty()) if isatty is None else isatty
    if not o.yes:
        if not tty:
            _say(out, "deus-witness uninstall: run it yourself in a terminal. From Claude Code: `deus-witness uninstall --yes` -- Witness "
                      "asks you to approve it (passkey). Nothing changed.")
            return 1
        _say(out, "This removes Deus Witness from Claude Code: its sandbox settings go back to your backup, the plugin and its "
                  "marketplace are removed. Your other Claude Code settings stay.")
        try:
            yes = str((ask or input)("Remove Deus Witness? Type yes: ")).strip().lower() == "yes"
        except EOFError:
            yes = False
        if not yes:
            _say(out, "Nothing changed.")
            return 1
    rc = 0
    site = links.configured_url(e)                    # before step 3 may delete the key file that names it
    # 1. the sandbox
    if sandbox_ours(e):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            r1 = strict.undo(e)
        if r1 == 0:
            _say(out, "1/3 Sandbox: off. %s is back as it was before Witness (only the sandbox, env and Witness's deny rules changed back)."
                 % strict.settings_path(e))
        else:
            rc = 1
            _say(out, "1/3 Sandbox: could not be undone: %s" % buf.getvalue().strip()[-400:])
    else:
        if os.path.isdir(trial.home_dir(e)):
            strict.refuse(e)                          # a hook still running must not turn it on while the plugin goes
        _say(out, "1/3 Sandbox: nothing of Witness's in %s." % strict.settings_path(e))
    # 2. the plugin
    claude = shutil.which("claude", path=e.get("PATH"))
    plugin_gone = False
    if not claude:
        rc = 1
        _say(out, "2/3 Plugin: `claude` is not on PATH; remove it in Claude Code: /plugin uninstall %s" % PLUGIN)
    else:
        ok1, t1 = _claude(claude, ["plugin", "uninstall", PLUGIN], e, runner)
        ok2, t2 = _claude(claude, ["plugin", "marketplace", "remove", MARKET], e, runner)
        plugin_gone = ok1
        if ok1 and ok2:
            _say(out, "2/3 Plugin: removed (and its marketplace).")
        else:
            rc = 1
            _say(out, "2/3 Plugin: `claude plugin %s` failed:\n%s" % ("uninstall" if not ok1 else "marketplace remove", (t1 if not ok1 else t2)[-600:]))
    # 3. the marks / the key
    d = trial.home_dir(e)
    if plugin_gone:
        for m in MARKS:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(d, m))
        if o.forget_key and os.path.isdir(d):
            _remove_folder(d)
            _say(out, "3/3 Witness files: %s deleted (agent key too)." % d)
        elif os.path.isdir(d):
            _say(out, "3/3 Witness files: marks removed; your agent key stays in %s (delete it: deus-witness uninstall --forget-key, "
                      "or rm -rf %s)." % (d, d))
        else:
            _say(out, "3/3 Witness files: none.")
    else:
        _say(out, "3/3 Witness files: kept until the plugin is removed (the mark keeps the sandbox off).")
    p = strict.settings_path(e)
    pd = os.path.dirname(p)
    baks = [x for x in os.listdir(pd) if x.startswith(os.path.basename(p) + ".bak-strict-")] if os.path.isdir(pd) else []
    if baks:
        _say(out, "Kept: %d backup file(s) %s.bak-strict-* (delete them when you no longer need them)." % (len(baks), p))
    if rc == 0:
        _say(out, "Done: Claude Code runs as it did before Witness (start a new Claude Code session).")
    # r0665: removing the client does not touch the server (the trust page says so); the one line that tells where to delete the rest
    _say(out, "Your account and its journal stay on the server until you delete the account: %s/devices.html (Delete account)." % site)
    _say(out, links.help_line("cli-uninstall"))      # r0665h (owner 17.12): support is one tap away, the answer comes right away
    return rc


def main() -> None:
    sys.exit(run(sys.argv[1:]))
