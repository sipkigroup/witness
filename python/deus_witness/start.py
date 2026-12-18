"""deus-witness start: the newcomer's one command (PUT-NOVICHKA-SPEKA-1512 No. 1). Run it in your project's folder, in your own terminal:

  deus-witness start [--url URL] [--project DIR] [--no-launch] [--wait SECONDS]

It does, in this order, saying one line per step:
  1. adds the Witness plugin to Claude Code (`claude plugin marketplace add sipkigroup/witness`, `claude plugin install
     deus-witness@sipkigroup`), unless the plugin is already there;
  2. makes a trial account (as `deus-witness try`) and opens the rules page in your browser;
  3. waits until you have touched your passkey twice on that page (GET /v1/trial/status: the account is yours and the rules are signed);
  4. if you left "sandbox" ticked on the page (macOS, Linux, WSL2), writes Claude Code's strict sandbox into ~/.claude/settings.json (a backup is kept;
     undo: deus-witness-hook --undo-strict) BEFORE Claude Code starts, so the very first session already runs in it (no /exit);
  5. starts Claude Code in the project with /deus-witness:first: one harmless trial question you answer with one touch.

On Linux / WSL2, when the sandbox is ticked but this machine needs a one-time sudo step first (bubblewrap / socat missing, Ubuntu
24.04's AppArmor rule, user namespaces off), step 4 prints the exact lines to paste and exits with 3 without starting Claude Code;
run the same line again afterwards. Exit: 0 done, 1 / 2 a problem (said), 3 that sudo step, 130 interrupted.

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
NOT_READY = 3     # r0669b: Linux / WSL2, the sandbox ticked on the page needs a one-time sudo step first (the lines are printed)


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


FIRST_RUN = ("Claude Code has not finished its first start on this computer yet. Type claude and press Enter, finish its first screens "
             "(sign-in or API key), type /exit, then paste the same line again (your account and rules are kept).")
# r0670b (L3 18.12, Claude Code 2.1.352, signed in): `claude "<prompt>"` in a new folder shows only the trust screen ("No, exit" first);
# after "Yes, I trust this folder" the prompt is NOT lost: it is sent and answered. So an untrusted folder no longer stops start.
TRUST_LINE = 'Claude Code may ask whether to trust this folder: choose "Yes, I trust this folder" (arrow up, then Enter).'
MOVED = "DEUS_WITNESS_MOVED"     # set to 1 by web/go when it left the home folder for another one: then no "here" / "this folder"


def _claude_json(env):
    d = env.get("CLAUDE_CONFIG_DIR")
    return os.path.join(d, ".claude.json") if d else os.path.join(env.get("HOME") or os.path.expanduser("~"), ".claude.json")


def _state(env):
    try:
        with open(_claude_json(env), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def onboarding_done(env) -> bool:
    """r0663c (L3 Ubuntu 16.12): Claude Code's own first screens (text style, sign-in / API key) came up over the trial question start
    launched; the Enter meant for the question closed Claude Code. True when Claude Code's state file (~/.claude.json, or
    $CLAUDE_CONFIG_DIR/.claude.json) says hasCompletedOnboarding and, with ANTHROPIC_API_KEY set, that key was answered already.
    Unreadable / absent / another shape: False (one line, no launch)."""
    d = _state(env)
    if d is None or d.get("hasCompletedOnboarding") is not True:
        return False
    k = env.get("ANTHROPIC_API_KEY")
    if isinstance(k, str) and len(k) >= 20:
        # L3 16.12: a key in the environment that Claude Code has not been asked about yet brings "Detected a custom API key ... Do you want
        # to use this API key?" ("No (recommended)" first), also after the onboarding; the answer is kept as the key's last 20 characters
        # in customApiKeyResponses.approved / .rejected (checked on the VM: the stored entry == key[-20:]). Only compared, never printed.
        r = d.get("customApiKeyResponses")
        if not (isinstance(r, dict) and any(isinstance(r.get(x), list) and k[-20:] in r[x] for x in ("approved", "rejected"))):
            return False
    return True


def trusted(env, proj) -> bool:
    """The trust dialog accepted for this folder or a folder above it (L3 16.12, Claude Code 2.1.351: a subfolder of a trusted folder
    opens with no dialog, a new folder shows it; declining or leaving it writes nothing)."""
    d = _state(env)
    ps = d.get("projects") if d else None
    if not isinstance(ps, dict):
        return False
    p = os.path.realpath(proj)
    while True:
        v = ps.get(p)
        if isinstance(v, dict) and v.get("hasTrustDialogAccepted") is True:
            return True
        up = os.path.dirname(p)
        if up == p:
            return False
        p = up


def first_run_done(env, proj) -> bool:
    """Both: the first screens done and this folder (or one above) trusted, i.e. Claude Code opens straight on the question."""
    return onboarding_done(env) and trusted(env, proj)


def _tilde(p, env):
    h = os.path.realpath(env.get("HOME") or os.path.expanduser("~"))
    return "~" + p[len(h):] if p == h or p.startswith(h + os.sep) else p


def sandbox_on(env, out, platform=None, problems=None) -> str:
    """Write Claude Code's strict sandbox now (the person ticked it on the page and signed it). -> 'on-now' | 'on' | why not.
    Leaves the hook's mark (strict-consent.json) so the hook does not do it again in the session.
    r0663: Linux / WSL2 too -- strict.state / strict.setup run their own preflight (strict.linux_problems); problems: its test arguments."""
    from .hook import strict
    plat = strict._platform(platform)
    if strict.refused(env):
        return "refused"                              # r0656: the person turned it off (--undo-strict / uninstall): not again by itself
    st = strict.state(env, plat, problems=problems)
    res = st
    if st == "off":
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = strict.setup(env, platform=plat, show=False, problems=problems)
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
        sleep=time.sleep, clock=time.time, platform=None, problems=None) -> int:
    """r0665h (owner 17.12): every run ends with one line naming the support bot -- help-cli-start when it went through, help-cli-error
    when it stopped on a problem or was interrupted. Before Claude Code replaces this process (execvp) the line is printed first."""
    out = out or sys.stdout
    said = []

    def _help(place):
        if not said:
            said.append(place)
            from . import links
            _say(out, links.help_line(place))
    try:
        rc = _run(argv, env, transport, opener, out, runner, execvp, isatty, sleep, clock, platform, problems, _help)
    except KeyboardInterrupt:
        _say(out, "\nStopped.")
        _help("cli-error")
        return 130
    except SystemExit as x:                            # argparse: --help (0) or a wrong option (2)
        if x.code not in (0, None):
            _help("cli-error")
        raise
    except BaseException:
        _help("cli-error")
        raise
    _help("cli-start" if rc == 0 else "cli-error")
    return rc


def _run(argv, env, transport, opener, out, runner, execvp, isatty, sleep, clock, platform, problems, _help) -> int:
    e = dict(os.environ if env is None else env)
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
    from . import links
    if links.native_windows(platform):                # r0663f (live Windows 16.12): nothing is made for a platform the witness cannot judge
        _say(out, links.WINDOWS_TEXT + " Nothing changed.")
        return 2
    proj = os.path.realpath(o.project)
    where = _tilde(proj, e) if e.get(MOVED) == "1" else "this folder"   # r0670b: web/go moved here; the person's terminal did not
    from .hook import strict
    plat = strict._platform(platform)                  # r0663: darwin | linux | wsl2 | wsl1 | sys.platform (sandbox_fact.os_kind)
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
        opened = []                                   # r0669b: "a page opened" only when the browser said it did

        def _open(u, new=0):
            import webbrowser
            r = bool((opener or webbrowser.open)(u, new=new))
            opened.append(r)
            return r
        rc = trial.run(targs, env=e, transport=transport, opener=_open, out=buf, platform=plat)
        text = buf.getvalue()
        if rc not in (0, 2) or (rc == 2 and trial.load_key(e) is None):
            _say(out, text.rstrip())
            return rc
        if "Next: sign new rules" in text or "Next: open " in text:    # r0637: expired rules / another folder: the rules page opened
            _say(out, text.rstrip())
        how = trial.passkey_how(plat)
        if opened and opened[-1]:
            _say(out, "2/4 A page opened in your browser. There: press the button and confirm with %s twice (make your passkey, sign the "
                      "rules)." % how)
        else:                                         # the claim link went to this terminal only (trial: /dev/tty), never to this output
            _say(out, "2/4 Open the link shown above in your browser (on this computer or another one). There: press the button and "
                      "confirm with %s twice (make your passkey, sign the rules)." % how)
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
    why = None
    if m.get("strict") is True and plat in ("darwin",) + strict.LINUX_FAMILY:
        res = sandbox_on(dict(e, CLAUDE_PROJECT_DIR=proj), out, plat, problems)   # r0651b (R0651-ATAKA N2): the project's .env is closed too
        if res == "not-ready":                        # r0663: Linux / WSL2 -- the same preflight --setup-strict runs, in its own words
            fix = []
            why = strict.linux_problems(plat, cmds=fix, **(problems or {}))
            if why and fix:                           # r0669b (clean Ubuntu 24.04, 17.12): a known fix -> stop BEFORE Claude Code covers it
                _say(out, "4/4 Sandbox: this machine is not ready for it yet, so Claude Code is not started now. " + why[0])
                for w in why[1:]:
                    _say(out, "    " + w)
                _say(out, "    Paste these lines into this terminal as they are (one command; sudo asks for your password):\n")
                _say(out, strict.paste_block(fix) + "\n")
                _say(out, "Then run the same line again. (To go on without the sandbox instead, Witness asking more often: "
                          "run   claude \"%s\"   in %s.)" % (FIRST, where))
                return NOT_READY
        if res in ("on-now", "on"):
            _say(out, "4/4 Sandbox: on (Claude Code's own; fewer questions).")
        elif res == "refused":
            _say(out, "4/4 Sandbox: off, as you chose earlier.")
        elif why:
            _say(out, "4/4 Sandbox: off, this machine is not ready for it (Witness will ask more often): " + why[0])
            for w in why[1:]:
                _say(out, "    " + w)
        else:
            _say(out, "4/4 Sandbox: could not be turned on here (%s); Witness will ask more often." % res)
    elif m.get("strict") is True:
        _say(out, "4/4 Sandbox: off. " + (strict.WSL1 if plat == "wsl1" else
                                          "Claude Code's sandbox runs only on macOS, Linux and WSL2, not on this system (%s); "
                                          "Witness will ask more often." % plat))
    else:
        _say(out, "4/4 Sandbox: off (not ticked on the page).")
    # 5. Claude Code with the trial question
    tty = (sys.stdin.isatty() and sys.stdout.isatty()) if isatty is None else isatty
    if o.no_launch or not tty:
        _say(out, "Next: in %s run   claude \"%s\"   (one trial question, one touch), then work as usual." % (where, FIRST))
        return 0
    if not onboarding_done(e):
        _say(out, FIRST_RUN)                          # r0663c: the trial question would be lost under Claude Code's first screens
        return 0
    if not trusted(e, proj):                          # r0670b: only the trust screen comes; the question survives "Yes, I trust"
        _say(out, TRUST_LINE)
    _say(out, "Starting Claude Code with one trial question: answer it on the page with one touch.")
    _help("cli-start")                                 # r0665h: before execvp, which never returns
    out.flush()
    try:
        os.chdir(proj)
    except OSError:
        pass
    execvp(claude, [claude, FIRST])
    return 0


def main(argv=None) -> None:
    sys.exit(run(argv))
