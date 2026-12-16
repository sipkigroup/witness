"""deus-witness start: the newcomer's one command (PUT-NOVICHKA-SPEKA-1512 No. 1). Run it in your project's folder, in your own terminal:

  deus-witness start [--url URL] [--project DIR] [--no-launch] [--wait SECONDS]

It does, in this order, saying one line per step:
  1. adds the Witness plugin to Claude Code (`claude plugin marketplace add sipkigroup/witness`, `claude plugin install
     deus-witness@sipkigroup`), unless the plugin is already there;
  2. makes a trial account (as `deus-witness try`) and opens the rules page in your browser;
  3. waits until you have touched your passkey twice on that page (GET /v1/trial/status: the account is yours and the rules are signed);
  4. if you left "sandbox" ticked on the page (macOS), writes Claude Code's strict sandbox into ~/.claude/settings.json (a backup is kept;
     undo: deus-witness-hook --undo-strict) BEFORE Claude Code starts, so the very first session already runs in it (no /exit);
  5. starts Claude Code in the project with /deus-witness:first: one harmless trial question you answer with one touch.

Nothing here can approve anything: only your passkey on the page does. The link that claims the account goes only to the browser (as with
`try`); this command never prints it."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time

from . import trial

MARKETPLACE = "sipkigroup/witness"
PLUGIN = "deus-witness@sipkigroup"
FIRST = "/deus-witness:first"
MIN_CLAUDE = (2, 1, 295)
ONE_LINE = '/bin/bash -c "$(curl -fsSL https://witness.sipkigroup.com/go)"'   # what the home page, go and the hook all name


def _say(out, s):
    print(s, file=out, flush=True)


def claude_version(claude, run=subprocess.run):
    try:
        r = run([claude, "--version"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", r.stdout or "")
    return tuple(int(x) for x in m.groups()) if m else None


def add_plugin(claude, env, out, run=subprocess.run) -> bool:
    """`claude plugin marketplace add` + `claude plugin install`, non-interactive (checked 15.12 under a clean HOME: no question, rc 0,
    writes only ~/.claude/settings.json and ~/.claude/plugins). DEUS_WITNESS_MARKETPLACE: another source (a folder; our own tests)."""
    src = env.get("DEUS_WITNESS_MARKETPLACE") or MARKETPLACE
    for argv in ([claude, "plugin", "marketplace", "add", src], [claude, "plugin", "install", PLUGIN]):
        try:
            r = run(argv, capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL, env=env)
        except (OSError, subprocess.SubprocessError) as x:
            _say(out, "Could not run %s: %s" % (" ".join(argv[1:4]), type(x).__name__))
            return False
        if r.returncode != 0 and not (argv[2] == "marketplace" and "already" in ((r.stdout or "") + (r.stderr or "")).lower()):
            _say(out, "`claude %s` failed:\n%s" % (" ".join(argv[1:]), ((r.stderr or "") + (r.stdout or "")).strip()[-800:]))
            return False
    return True


def status(env, transport=None, project=None):
    """-> the JSON of GET /v1/trial/status for the saved key, or None. r0651: `project` = the folder start runs for (its rules must
    cover it), else the folder the key was made for."""
    k = trial.load_key(env)
    if not k or not isinstance(k.get("key"), str):
        return None
    import httpx
    try:
        with httpx.Client(base_url=(k.get("url") or trial.DEFAULT_URL).rstrip("/"), timeout=15.0, transport=transport) as h:
            r = h.get("/v1/trial/status", headers={"Authorization": "Bearer " + k["key"]},
                      params={"project": project or k.get("project")} if (project or k.get("project")) else None)
        j = r.json() if r.status_code == 200 else None
        return j if isinstance(j, dict) else None
    except (httpx.HTTPError, ValueError):
        return None


def ready(st) -> bool:
    """claimed, the rules signed and in force, and (r0651, VYKHOD-DIKTATOR T-3) covering this folder: the line pasted in a SECOND project
    folder said "Done" and started Claude Code, and every write there was refused (RESOURCE). Now it opens the rules page for that folder
    (trial.run, r0637) and waits for the one touch."""
    m = st.get("mandate") if isinstance(st, dict) else None
    return bool(isinstance(st, dict) and st.get("claimed") is True and isinstance(m, dict) and m.get("active") is True
                and m.get("covers") is not False)


def wait_ready(env, out, wait_s, transport=None, sleep=time.sleep, clock=time.time, project=None):
    end = clock() + wait_s
    while True:
        st = status(env, transport, project)
        if ready(st):
            return st
        if clock() >= end:
            return None
        sleep(2)


def sandbox_on(env, out, platform=None) -> str:
    """Write Claude Code's strict sandbox now (the person ticked it on the page and signed it). -> 'on-now' | 'on' | why not.
    Leaves the hook's mark (strict-consent.json) so the hook does not do it again in the session."""
    from .hook import strict
    plat = platform or sys.platform
    if strict.refused(env):
        return "refused"                              # r0656: the person turned it off (--undo-strict / uninstall): not again by itself
    st = strict.state(env, plat)
    res = st
    if st == "off":
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = strict.setup(env, platform=plat, show=False)
        res = "on-now" if rc == 0 and strict.state(env, plat) == "on" else "failed"
    try:
        d = trial.home_dir(env)
        os.makedirs(d, mode=0o700, exist_ok=True)
        with open(os.path.join(d, "strict-consent.json"), "w", encoding="utf-8") as f:
            json.dump({"t": int(time.time()), "state": res, "by": "start"}, f)
    except OSError:
        pass
    return res


def run(argv=None, env=None, transport=None, opener=None, out=None, runner=subprocess.run, execvp=os.execvp, isatty=None,
        sleep=time.sleep, clock=time.time, platform=None) -> int:
    e = dict(os.environ if env is None else env)
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="deus-witness start", description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=e.get("DEUS_WITNESS_URL") or trial.DEFAULT_URL)
    ap.add_argument("--project", default=os.getcwd(), help="project directory (default: current)")
    ap.add_argument("--no-launch", action="store_true", help="do not start Claude Code at the end")
    ap.add_argument("--wait", type=int, default=900, help="seconds to wait for the two passkey touches (default 900)")
    ap.add_argument("--internal", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--invite", default=None, help="an invitation code (from the ad or the message that brought you), if you have one")
    ap.add_argument("--cohort", default=None, help=argparse.SUPPRESS)
    o = ap.parse_args(argv)
    for k in ("invite", "cohort"):
        v = getattr(o, k)
        if v is not None and not trial.COHORT_RX.fullmatch(v):
            _say(out, "--%s takes letters, digits, _ and - (up to 64). Nothing changed." % k)
            return 2
    proj = os.path.realpath(o.project)
    plat = platform or sys.platform
    claude = shutil.which("claude", path=e.get("PATH"))
    if not claude:
        _say(out, "Claude Code is not installed (no `claude` on PATH). Install it (https://docs.claude.com/en/docs/claude-code/setup), "
                  "then run the same line again.")
        return 2
    v = claude_version(claude, runner)
    if v is not None and v < MIN_CLAUDE:
        _say(out, "Claude Code %s is too old for Witness (needs 2.1.295+): run `claude update`, then the same line again." % ".".join(map(str, v)))
        return 2
    # 1. the plugin
    if trial.hook_installed(proj, e) is True:
        _say(out, "1/4 Witness plugin: already in Claude Code.")
    else:
        if not add_plugin(claude, e, out, runner):
            return 1
        _say(out, "1/4 Witness plugin: added to Claude Code.")
    # 2. the trial account (its own texts only when something went wrong)
    st = status(e, transport, proj) if trial.load_key(e) else None
    if not ready(st):
        _say(out, "    By continuing you agree to the Terms and Privacy: %s/terms.html, %s/privacy.html" % (o.url.rstrip("/"), o.url.rstrip("/")))
        buf = io.StringIO()
        targs = ["--project", proj, "--url", o.url] + (["--internal"] if o.internal else []) + \
            sum((["--" + k, getattr(o, k)] for k in ("invite", "cohort") if getattr(o, k)), [])
        rc = trial.run(targs, env=e, transport=transport, opener=opener, out=buf)
        text = buf.getvalue()
        if rc not in (0, 2) or (rc == 2 and trial.load_key(e) is None):
            _say(out, text.rstrip())
            return rc
        if "Next: sign new rules" in text or "Next: open " in text:    # r0637: expired rules / another folder: the rules page opened
            _say(out, text.rstrip())
        _say(out, "2/4 A page opened in your browser. There: press the button and touch Touch ID twice (make your passkey, sign the rules).")
        _say(out, "3/4 Waiting for you on that page... (Ctrl-C stops waiting; the page keeps working)")
        try:
            st = wait_ready(e, out, o.wait, transport, sleep, clock, proj)
        except KeyboardInterrupt:
            _say(out, "\nStopped waiting. Finish on the page, then run the same line again.")
            return 130
        if st is None:
            _say(out, "Nothing signed on the page yet. Finish there, then run the same line again.")
            return 1
    _say(out, "    Done: the account is yours and your rules are signed.")
    # 4. the sandbox the person ticked (signed with the rules)
    m = st.get("mandate") or {}
    if m.get("strict") is True and plat == "darwin":
        res = sandbox_on(dict(e, CLAUDE_PROJECT_DIR=proj), out, plat)   # r0651b (R0651-ATAKA N2): the project's .env is closed too
        if res in ("on-now", "on"):
            _say(out, "4/4 Sandbox: on (Claude Code's own; fewer questions). Undo: uvx --from deus-witness deus-witness-hook --undo-strict")
        elif res == "refused":
            _say(out, "4/4 Sandbox: off, as you chose (--undo-strict). Turn it on again: uvx --from deus-witness deus-witness-hook --setup-strict")
        else:
            _say(out, "4/4 Sandbox: could not be turned on here (%s); Witness will ask more often." % res)
    else:
        _say(out, "4/4 Sandbox: off (not ticked on the page%s)." % ("" if plat == "darwin" else ", or not macOS"))
    # 5. Claude Code with the trial question
    tty = (sys.stdin.isatty() and sys.stdout.isatty()) if isatty is None else isatty
    if o.no_launch or not tty:
        _say(out, "Next: in this folder run   claude \"%s\"   (one trial question, one touch), then work as usual." % FIRST)
        return 0
    _say(out, "Starting Claude Code with one trial question: answer it on the page with one touch.")
    out.flush()
    try:
        os.chdir(proj)
    except OSError:
        pass
    execvp(claude, [claude, FIRST])
    return 0


def main(argv=None) -> None:
    sys.exit(run(argv))
