"""deus-witness start: the newcomer's one command ("one touch"). Run by the one line in any terminal, in any folder:

  deus-witness start [--url URL] [--project DIR] [--wait SECONDS]

It does, in this order, saying one line per step:
  1. adds the Witness plugin to Claude Code for your user (`claude plugin marketplace add sipkigroup/witness`, `claude plugin install
     deus-witness@sipkigroup`), unless the plugin is already there: it works in every project, no folder is opened or trusted; an
     installed plugin OLDER than this line is updated (`claude plugin marketplace update`, `claude plugin update`), a newer one
     is left as it is;
  2. makes your account (as `deus-witness try`) with the rules for the project folder (the current one; from the home folder, web/go
     passes the folder where Claude Code ran last, or else ~/witness-trial it made) and opens the page in your browser;
  3. waits until you have confirmed with your passkey on that page (GET /v1/trial/status: the account is yours and the rules are signed);
  4. turns on Claude Code's own sandbox (macOS, Linux, WSL2) in ~/.claude/settings.json, keeping a backup of your settings (undo:
     deus-witness-hook --undo-strict) -- unless you turned it off yourself before, your organization manages it, or the page did not sign it;
  5. says in one line that Witness is connected; the page shows Installed -> Connected -> Active (the first real call of Claude Code
     that went through Witness). Pasted in a project folder, it does NOT start Claude Code (open it there as usual). Pasted in the home
     folder (web/go sets DEUS_WITNESS_MOVED=1 and names the folder), it starts plain `claude` in that folder in this terminal -- no
     prompt, no trial question. Signed out: Claude Code's own `claude auth login` first (the browser). The ~/witness-trial web/go made
     is marked trusted in Claude Code's state file (no trust screen); a folder Claude Code knows is not touched. With no terminal there,
     it names the folder in one line instead. Pasted in the home folder without web/go (no folder known): one line, nothing made.

On Linux / WSL2, when this machine needs a one-time sudo step for the sandbox first (bubblewrap / socat missing, Ubuntu 24.04's AppArmor
rule, user namespaces off), step 4 prints the exact lines to paste and exits with 3; run the same line again afterwards.
Exit: 0 done, 1 / 2 a problem (said), 3 that sudo step, 130 interrupted. (--launch, hidden: the old way, Claude Code started with the
trial question /deus-witness:first; kept for our own tests only.)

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
CONNECTED = ("Witness is connected. Open Claude Code and work as usual: a risky step waits for your %s on the page. "
             "The page shows Installed, Connected, then Active after the first step of Claude Code goes through Witness.")
# (walk-through 18.12, L2): pasted in the home folder, the person is still in ~ when the line ends; "Open Claude Code" there opens it in
# ~, which the rules do not cover. B+: with a terminal, start opens Claude Code in the folder itself (STARTING_IN); without
# one, this line names the folder.
CONNECTED_IN = ("Witness is connected for %s. Open Claude Code there (%s, then claude) and work as usual: a risky step waits for your %s on "
                "the page. The page shows Installed, Connected, then Active after the first step of Claude Code goes through Witness.")
STARTING_IN = ("Starting Claude Code in %s (your Witness rules are for this folder). Work as usual: a risky step waits for your %s on the "
               "page.")
NO_PROJECT = ("Witness is added to Claude Code. To connect it, open Claude Code once in your project (type claude there), "
              "then paste the same line again: it finds that folder by itself.")
SANDBOX_KEPT_OFF = "4/4 Sandbox: left off, because you switched it off in Claude Code's settings yourself (Witness will ask more often)."
SANDBOX_MANAGED = "4/4 Sandbox: not changed, your organization manages Claude Code's settings on this computer."
# the signed rules do not ask for the sandbox (mandate.strict is not true): they were signed on a page that does not offer it -- the
# rules page (mandate.html) has no sandbox field, and the trial page shows the sandbox line only where it runs (?os= of the client, or a Mac
# browser for an older client). There is no box to tick any more , so "not ticked" was not true.
SANDBOX_NOT_SIGNED = ("4/4 Sandbox: off. The rules signed for this folder do not turn it on (the page they were signed on does not offer it), "
                      "so Witness will ask more often. To turn it on: uvx --from deus-witness deus-witness-hook --setup-strict")
# said BEFORE the first change, not found out afterwards on the trial page
SETTINGS_NOTE = ("Before anything changes: this sets up Claude Code for your user, in every project (~/.claude/settings.json): it adds the "
                 "Witness plugin, whose hook runs in every project, and turns on Claude Code's own sandbox when your signed rules include it "
                 "(a backup of the file first). To undo all of it: uvx deus-witness uninstall")
NOT_READY = 3     # Linux / WSL2, the sandbox ticked on the page needs a one-time sudo step first (the lines are printed)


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


def _vt(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except (TypeError, ValueError):
        return None


def plugin_versions(env) -> list:
    """The versions of Deus Witness plugin installs as Claude Code recorded them (2.1.353, checked 21.12): installed_plugins.json
    {"plugins": {"deus-witness@<mkt>": [{"scope", "installPath", "version"}]}}; the install's .claude-plugin/plugin.json when "version" is
    missing. -> [(scope, version)], versions as strings; [] when none is recorded (a settings.json hook, or nothing). Never raises."""
    from .hook import failsafe
    found = []
    try:
        with open(os.path.join(failsafe.user_config_dir(env), "plugins", "installed_plugins.json"), encoding="utf-8") as f:
            d = json.load(f)
        for pid, insts in (d.get("plugins") or {}).items():
            if not isinstance(pid, str) or pid.split("@", 1)[0] != failsafe.PLUGIN_NAME or not isinstance(insts, list):
                continue
            for i in insts:
                if not isinstance(i, dict):
                    continue
                v = i.get("version")
                if not _vt(v) and isinstance(i.get("installPath"), str):
                    try:
                        with open(os.path.join(i["installPath"], ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
                            v = json.load(f).get("version")
                    except (OSError, ValueError, AttributeError):
                        v = None
                if _vt(v):
                    found.append((i.get("scope") or "user", str(v)))
    except (OSError, ValueError, AttributeError, TypeError):
        return found
    return found


def update_plugin(claude, env, run=subprocess.run, cwd=None) -> str:
    """(the window kept the plugin 0.2.118, so the client 0.2.118 it pins, while the line was 0.2.120): bring an
    OLDER installed plugin up to this client's version; never downgrade a newer one. `claude plugin install` on an installed plugin does
    not update it (2.1.353, 21.12); `claude plugin marketplace update <mkt>` refreshes the catalog, `claude plugin update <id> -s <scope>`
    re-records the install (both rc 0, non-interactive, same check). -> the text after "1/4 Witness plugin: "."""
    from . import __version__ as mine
    vs = plugin_versions(env)
    if not vs:
        return "already in Claude Code."
    older = [(sc, v) for sc, v in vs if _vt(v) < _vt(mine)]
    if not older:
        newer = sorted({v for _, v in vs if _vt(v) > _vt(mine)}, key=_vt)
        if newer:
            return "already in Claude Code (%s, newer than this line's %s; left as it is)." % (newer[-1], mine)
        return "already in Claude Code."
    was = min((v for _, v in older), key=_vt)
    fix = "Claude Code keeps using the plugin %s (and its client): run `claude plugin update %s`, then restart Claude Code." % (was, PLUGIN)
    mkt = PLUGIN.split("@", 1)[1]
    steps = [[claude, "plugin", "marketplace", "update", mkt]] + \
        [[claude, "plugin", "update", PLUGIN, "-s", sc] for sc in sorted({sc for sc, _ in older})]
    for argv in steps:
        try:
            r = run(argv, capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL, env=env, cwd=cwd)
        except (OSError, subprocess.SubprocessError) as x:
            return "could not update (%s: %s). %s" % (" ".join(argv[1:4]), type(x).__name__, fix)
        if r.returncode != 0:
            why = ((r.stderr or "") + (r.stdout or "")).strip().splitlines()
            return "could not update (`claude %s`: %s). %s" % (" ".join(argv[1:]), (why[-1] if why else "rc %s" % r.returncode)[-200:], fix)
    left = [v for _, v in plugin_versions(env) if _vt(v) < _vt(mine)]
    if left:
        return "could not update (it still says %s). %s" % (min(left, key=_vt), fix)
    return "updated to %s (was %s). A Claude Code window already open picks it up after a restart." % (mine, was)


def status(env, transport=None, project=None):
    """-> the JSON of GET /v1/trial/status for the saved key, or None. `project` = the folder start runs for (its rules must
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
    """claimed, the rules signed and in force, and (VYKHOD-DIKTATOR T-3) covering this folder: the line pasted in a SECOND project
    folder said "Done" and started Claude Code, and every write there was refused (RESOURCE). Now it opens the rules page for that folder
    (trial.run) and waits for the one touch."""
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
# (seen live, Claude Code 2.1.352, signed in): `claude "<prompt>"` in a new folder shows only the trust screen ("No, exit" first);
# after "Yes, I trust this folder" the prompt is NOT lost: it is sent and answered. So an untrusted folder no longer stops start.
TRUST_LINE = 'Claude Code may ask whether to trust this folder: choose "Yes, I trust this folder" (arrow up, then Enter).'
MOVED = "DEUS_WITNESS_MOVED"     # set to 1 by web/go when it left the home folder for another one: then no "here" / "this folder"


SIGN_IN = "Claude Code needs you to sign in first: a browser page opens; sign in, then come back here."
NOT_SIGNED = ("Claude Code is still not signed in. Run   claude auth login   (or type claude and use /login), then paste the same line "
              "again (your account and rules are kept).")


def signed_in(claude, env, run=subprocess.run):
    """(`claude "/deus-witness:first"` answered "Not logged in · Please run /login", and the person did
    not know to type /deus-witness:first after /login). `claude auth status` (Claude Code 2.1.352, checked 18.12): prints JSON with
    "loggedIn"; rc 0 when signed in (also with ANTHROPIC_API_KEY set: "API key: ANTHROPIC_API_KEY", rc 0), rc 1 + "loggedIn": false
    under a fresh HOME. True / False; None when the answer cannot be read (an older Claude Code, a timeout): then start goes on as before."""
    try:
        r = run([claude, "auth", "status"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    try:
        d = json.loads(r.stdout or "")
    except ValueError:
        return None
    if not isinstance(d, dict) or not isinstance(d.get("loggedIn"), bool):
        return None
    return d["loggedIn"]


def sign_in(claude, env, out, run=subprocess.run) -> bool:
    """Claude Code's own `claude auth login` (opens the browser, waits; prints a link and takes a pasted code when no browser opened),
    in this terminal, then asks `claude auth status` again. Nothing of the sign-in passes through Witness."""
    _say(out, SIGN_IN)
    out.flush()
    try:
        run([claude, "auth", "login"], env=env)
    except (OSError, subprocess.SubprocessError):
        pass
    return signed_in(claude, env, run) is not False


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
    """(L3 Ubuntu 16.12): Claude Code's own first screens (text style, sign-in / API key) came up over the trial question start
    launched; the Enter meant for the question closed Claude Code. True when Claude Code's state file (~/.claude.json, or
    $CLAUDE_CONFIG_DIR/.claude.json) says hasCompletedOnboarding and, with ANTHROPIC_API_KEY set, that key was answered already.
    Unreadable / absent / another shape: False (one line, no launch)."""
    d = _state(env)
    if d is None or d.get("hasCompletedOnboarding") is not True:
        return False
    k = env.get("ANTHROPIC_API_KEY")
    if isinstance(k, str) and len(k) >= 20:
        # seen live: a key in the environment that Claude Code has not been asked about yet brings "Detected a custom API key ... Do you want
        # to use this API key?" ("No (recommended)" first), also after the onboarding; the answer is kept as the key's last 20 characters
        # in customApiKeyResponses.approved / .rejected (checked on the VM: the stored entry == key[-20:]). Only compared, never printed.
        r = d.get("customApiKeyResponses")
        if not (isinstance(r, dict) and any(isinstance(r.get(x), list) and k[-20:] in r[x] for x in ("approved", "rejected"))):
            return False
    return True


def trusted(env, proj) -> bool:
    """The trust dialog accepted for this folder or a folder above it (seen live, Claude Code 2.1.351: a subfolder of a trusted folder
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


TRIAL_MARK = ".deus-witness-trial"    # web/go: the mark in the ~/witness-trial folder it made itself


def trust_trial_folder(env, proj) -> bool:
    """(seen live, 2.1.352: the trust screen opens on "No, exit", a lone Enter closes Claude Code). Only for the folder web/go
    made itself (~/witness-trial with its mark): record Claude Code's own "Yes, I trust this folder" (projects[<path>].hasTrustDialogAccepted
    in ~/.claude.json, or $CLAUDE_CONFIG_DIR/.claude.json) -- the folder holds nothing but the mark. Atomic (a temp file in the same folder,
    then rename), everything else in the file and its mode kept. Unreadable / not a JSON object / not our folder: nothing written, False."""
    p = os.path.realpath(proj)
    if not os.path.isfile(os.path.join(p, TRIAL_MARK)):
        return False
    f = _claude_json(env)
    try:
        with open(f, encoding="utf-8") as fh:
            d = json.load(fh)
        mode = os.stat(f).st_mode & 0o7777
    except (OSError, ValueError):
        return False
    if not isinstance(d, dict):
        return False
    ps = d.get("projects")
    if ps is None:
        ps = d["projects"] = {}
    if not isinstance(ps, dict):
        return False
    v = ps.get(p)
    if v is None:
        v = ps[p] = {}
    if not isinstance(v, dict):
        return False
    v["hasTrustDialogAccepted"] = True
    tmp = "%s.dw-%d.tmp" % (f, os.getpid())
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=2)
        os.chmod(tmp, mode)
        os.replace(tmp, f)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        return False
    return True


NOT_SIGNED_MOVED = ("Claude Code is not signed in yet. It opens now: type /login there and finish in the browser "
                    "(your Witness account and rules are kept).")


def _tilde(p, env):
    h = os.path.realpath(env.get("HOME") or os.path.expanduser("~"))
    return "~" + p[len(h):] if p == h or p.startswith(h + os.sep) else p


# Claude Code's managed settings (an organization's). A "sandbox" key there wins over the user's file,
# so the user's file is not touched and the person is told so. Paths: Claude Code's docs (settings, managed settings); a list for the tests.
MANAGED_PATHS = ("/Library/Application Support/ClaudeCode/managed-settings.json", "/etc/claude-code/managed-settings.json")


def _json_file(p):
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def sandbox_choice(env, managed=None) -> str | None:
    """A1: why the sandbox must NOT be written by start, or None. 'managed': an organization's managed settings name the sandbox;
    'off-by-you': the person's own ~/.claude/settings.json says sandbox.enabled false (their choice, kept; never overwritten)."""
    for p in (MANAGED_PATHS if managed is None else managed):
        d = _json_file(p)
        if d is not None and "sandbox" in d:
            return "managed"
    from .hook import strict
    d = _json_file(strict.settings_path(env))
    sb = d.get("sandbox") if d else None
    if isinstance(sb, dict) and sb.get("enabled") is False:
        return "off-by-you"
    return None


def sandbox_on(env, out, platform=None, problems=None) -> str:
    """Write Claude Code's strict sandbox now (the person ticked it on the page and signed it). -> 'on-now' | 'on' | why not.
    Leaves the hook's mark (strict-consent.json) so the hook does not do it again in the session.
    Linux / WSL2 too -- strict.state / strict.setup run their own preflight (strict.linux_problems); problems: its test arguments."""
    from .hook import strict
    plat = strict._platform(platform)
    if strict.refused(env):
        return "refused"                              # the person turned it off (--undo-strict / uninstall): not again by itself
    why = sandbox_choice(env)
    if why:
        return why                                    # A1: an organization's settings, or the person's own "enabled": false -- kept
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


def _in_uv_cache(path, env, realpath=os.path.realpath) -> bool:
    """An environment uv made for one run (uvx / uv tool run): it lives in uv's cache (archive-v0/<id>, or under UV_CACHE_DIR)."""
    r = realpath(path).rstrip(os.sep) + os.sep
    if os.sep + "archive-v0" + os.sep in r:
        return True
    c = env.get("UV_CACHE_DIR")
    return bool(c) and r.startswith(realpath(c).rstrip(os.sep) + os.sep)


def own_env_off(env, prefix=None, base_prefix=None, realpath=os.path.realpath) -> dict:
    """(robot 19.12, T1): the line runs under uvx, and uvx puts ITS environment's bin (~/.cache/uv/archive-v0/<id>/bin, with
    deus-witness-hook of the /go pin) first on PATH. Claude Code started from here inherited it, and the plugin's script takes the first
    `deus-witness-hook` on PATH over its own pin -> the newcomer's first screen was "plugin X runs client Y ... Fix: update both".
    Returns a copy of env for `claude`: this client's own environment's bin (sys.prefix/bin, every copy, as given or resolved) is taken
    off PATH, unless the person activated that environment themselves (VIRTUAL_ENV names it and it is not in uv's cache); VIRTUAL_ENV is
    dropped with it when it named that environment. Not a venv (prefix == base_prefix: a system Python, /usr/bin) -> nothing changes.
    The rest of PATH (order, relative and empty entries) and every other variable stay the person's. (uvx also sets UV=<its uv>: kept,
    it names the person's own uv and is not looked at by the plugin.)"""
    e = dict(env)
    prefix = sys.prefix if prefix is None else prefix
    base_prefix = sys.base_prefix if base_prefix is None else base_prefix
    rp = realpath(prefix)
    if rp == realpath(base_prefix):
        return e
    venv = e.get("VIRTUAL_ENV")
    named = bool(venv) and realpath(venv) == rp
    if named and not _in_uv_cache(prefix, e, realpath):
        return e
    own = {realpath(os.path.join(prefix, d)) for d in ("bin", "Scripts")}
    if "PATH" in e:
        parts = e["PATH"].split(os.pathsep)
        e["PATH"] = os.pathsep.join(p for p in parts if not (os.path.isabs(p) and realpath(p) in own))
    if named:
        e.pop("VIRTUAL_ENV", None)
    return e


def run(argv=None, env=None, transport=None, opener=None, out=None, runner=subprocess.run, execvp=None, isatty=None,
        sleep=time.sleep, clock=time.time, platform=None, problems=None) -> int:
    """Every run ends with one line naming the support bot -- help-cli-start when it went through, help-cli-error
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
    e = own_env_off(os.environ if env is None else env)     # uvx's own bin never reaches `claude`
    ap = argparse.ArgumentParser(prog="deus-witness start", description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=e.get("DEUS_WITNESS_URL") or trial.DEFAULT_URL)
    ap.add_argument("--project", default=os.getcwd(), help="project directory (default: current)")
    ap.add_argument("--no-launch", action="store_true", help=argparse.SUPPRESS)      # A1: Claude Code is never started (kept: old lines)
    ap.add_argument("--launch", action="store_true", help=argparse.SUPPRESS)         # A1: the old way (trial question), our tests only
    ap.add_argument("--wait", type=int, default=900, help="seconds to wait for the two passkey touches (default 900)")
    ap.add_argument("--internal", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--invite", default=None, help="an invitation code (from the ad or the message that brought you), if you have one")
    ap.add_argument("--cohort", default=None, help=argparse.SUPPRESS)
    # where the person came from (`deus-witness review` prints `start --from review`): one fixed word, nothing review found
    ap.add_argument("--from", dest="came_from", default=None, help="where you came from (review), if a command told you to add it")
    o = ap.parse_args(argv)
    for k in ("invite", "cohort"):
        v = getattr(o, k)
        if v is not None and not trial.COHORT_RX.fullmatch(v):
            _say(out, "--%s takes letters, digits, _ and - (up to 64). Nothing changed." % k)
            return 2
    if o.came_from is not None and o.came_from not in trial.FROM_PLACES:
        _say(out, "--from takes one of: %s. Nothing changed." % ", ".join(trial.FROM_PLACES))
        return 2
    from . import links
    if links.native_windows(platform):                # (live Windows 16.12): nothing is made for a platform the witness cannot judge
        _say(out, links.WINDOWS_TEXT + " Nothing changed.")
        return 2
    proj = os.path.realpath(o.project)
    where = _tilde(proj, e) if e.get(MOVED) == "1" else "this folder"   # web/go moved here; the person's terminal did not
    from .hook import strict
    plat = strict._platform(platform)                  # darwin | linux | wsl2 | wsl1 | sys.platform (sandbox_fact.os_kind)
    claude = shutil.which("claude", path=e.get("PATH"))
    if claude:
        claude = os.path.abspath(claude)              # exec'd after chdir(proj); a relative PATH entry must not move it
    if not claude:
        _say(out, "Claude Code is not installed (no `claude` on PATH). Install it (https://docs.claude.com/en/docs/claude-code/setup), "
                  "then run the same line again.")
        return 2
    v = claude_version(claude, runner)
    if v is not None and v < MIN_CLAUDE:
        _say(out, "Claude Code %s is too old for Witness (needs 2.1.295+): run `claude update`, then the same line again." % ".".join(map(str, v)))
        return 2
    _say(out, SETTINGS_NOTE)
    # 1. the plugin
    from .hook.form import refuse_reason
    no_project = refuse_reason(proj, e.get("HOME")) is not None    # A1: pasted in ~ with no folder Claude Code knows: no folder is made
    if trial.hook_installed(proj, e) is True:
        _say(out, "1/4 Witness plugin: " + update_plugin(claude, e, runner, proj))   # an older plugin is brought up
    else:
        if not add_plugin(claude, e, out, runner):
            return 1
        _say(out, "1/4 Witness plugin: added to Claude Code.")
    if no_project:
        _say(out, NO_PROJECT)
        return 1
    # 2. the trial account (its own texts only when something went wrong)
    st = status(e, transport, proj) if trial.load_key(e) else None
    if not ready(st):
        _say(out, "    By continuing you agree to the Terms and Privacy: %s/terms.html, %s/privacy.html" % (o.url.rstrip("/"), o.url.rstrip("/")))
        buf = io.StringIO()
        targs = ["--project", proj, "--url", o.url] + (["--internal"] if o.internal else []) + \
            sum((["--" + k, getattr(o, k)] for k in ("invite", "cohort") if getattr(o, k)), []) + \
            (["--from", o.came_from] if o.came_from else [])
        opened = []                                   # "a page opened" only when the browser said it did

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
        if "Next: sign new rules" in text or "Next: open " in text:    # expired rules / another folder: the rules page opened
            _say(out, text.rstrip())
        how = trial.passkey_how(plat)
        if opened and opened[-1]:
            _say(out, "2/4 A page opened in your browser: press the button there and touch %s when it asks (your passkey, then your "
                      "rules)." % how)
        else:                                         # the claim link went to this terminal only (trial: /dev/tty), never to this output
            _say(out, "2/4 Open the link shown above in your browser (on this computer or another one): press the button there and "
                      "touch %s when it asks (your passkey, then your rules)." % how)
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
        res = sandbox_on(dict(e, CLAUDE_PROJECT_DIR=proj), out, plat, problems)   # the project's .env is closed too
        if res == "not-ready":                        # Linux / WSL2 -- the same preflight --setup-strict runs, in its own words
            fix = []
            why = strict.linux_problems(plat, cmds=fix, **(problems or {}))
            if why and fix:                           # (clean Ubuntu 24.04, 17.12): a known fix -> stop BEFORE Claude Code covers it
                _say(out, ("4/4 Sandbox: this machine is not ready for it yet, so Claude Code is not started now. " if o.launch else
                           "4/4 Sandbox: this machine is not ready for it yet. ") + why[0])
                for w in why[1:]:
                    _say(out, "    " + w)
                _say(out, "    Paste these lines into this terminal as they are (one command; sudo asks for your password):\n")
                _say(out, strict.paste_block(fix) + "\n")
                if o.launch:
                    _say(out, "Then run the same line again. (To go on without the sandbox instead, Witness asking more often: "
                              "run   claude \"%s\"   in %s.)" % (FIRST, where))
                else:                                 # A1: Witness is already connected; only the sandbox waits for that step
                    _say(out, "Then run the same line again. Witness is already connected and works without the sandbox meanwhile "
                              "(it asks more often).")
                return NOT_READY
        if res in ("on-now", "on"):
            _say(out, "4/4 Sandbox: on (Claude Code's own; fewer questions).")
        elif res == "managed":
            _say(out, SANDBOX_MANAGED)
        elif res == "off-by-you":
            _say(out, SANDBOX_KEPT_OFF)
        elif res == "refused":
            _say(out, "4/4 Sandbox: off, as you chose earlier.")
        elif why:
            _say(out, "4/4 Sandbox: off, this machine is not ready for it (Witness will ask more often): " + why[0])
            for w in why[1:]:
                _say(out, "    " + w)
        else:
            _say(out, "4/4 Sandbox: could not be turned on here (%s); Witness will ask more often." % res)
    elif m.get("strict") is True or plat not in ("darwin",) + strict.LINUX_FAMILY:   # no sandbox here, whatever was signed
        _say(out, "4/4 Sandbox: off. " + (strict.WSL1 if plat == "wsl1" else
                                          "Claude Code's sandbox runs only on macOS, Linux and WSL2, not on this system (%s); "
                                          "Witness will ask more often." % plat))
    else:
        # the page that signed these rules (mandate.html) has no sandbox field; what Claude Code's settings hold is left as it is
        # and said as it is (before: "off" even when the person's sandbox was on)
        from .hook import strict as _strict
        _d = _json_file(_strict.settings_path(e))
        _sb = _d.get("sandbox") if _d else None
        if isinstance(_sb, dict) and _sb.get("enabled") is True:
            _say(out, "4/4 Sandbox: on in Claude Code's settings (these rules did not change it).")
        else:
            _say(out, SANDBOX_NOT_SIGNED)
    # 5. no trial question -- one line; the page shows Installed -> Connected -> Active. B+: from ~, claude opens there
    tty = (sys.stdin.isatty() and sys.stdout.isatty()) if isatty is None else isatty
    if o.came_from == "review":                       # review's terminal ask rules would still ask
        from . import review as _rv                   # in the terminal after an Allow on the phone: offered to move into Witness
        _rv.offer_move(proj, e, lambda t: _say(out, t), tty=tty)
    if not o.launch:
        if e.get(MOVED) != "1":                       # pasted in the project folder: the person opens Claude Code there as usual
            _say(out, CONNECTED % trial.passkey_how(plat))
            return 0
        t = _tilde(proj, e)
        if o.no_launch or not tty:                    # no terminal to open Claude Code in -> the folder is named
            cd = "cd " + t if re.fullmatch(r"[~A-Za-z0-9._/+-]+", t) else 'cd "%s"' % proj.replace('"', '\\"')
            _say(out, CONNECTED_IN % (t, cd, trial.passkey_how(plat)))
            return 0
        # B+ (owner: not one typed command): pasted in ~, Claude Code opens in the rules' folder here -- plain `claude`, no
        # prompt; its own sign-in / first screens / trust screen come by themselves (no auth status, no onboarding check)
        try:
            os.chdir(proj)
        except OSError:
            _say(out, CONNECTED_IN % (t, 'cd "%s"' % proj.replace('"', '\\"'), trial.passkey_how(plat)))
            return 0
        if signed_in(claude, e, runner) is False:    # / B+ follow-up: Claude Code's own sign-in here, before it opens
            try:
                ok = sign_in(claude, e, out, runner)
            except KeyboardInterrupt:
                ok = False
            if not ok:
                _say(out, NOT_SIGNED_MOVED)           # still opened: Claude Code shows "Not logged in · run /login" itself
        if not trusted(e, proj) and not trust_trial_folder(e, proj):
            _say(out, TRUST_LINE)
        _say(out, STARTING_IN % (t, trial.passkey_how(plat)))
        _help("cli-start")                             # before execvp, which never returns
        out.flush()
        _exec(execvp, claude, [claude], e)
        return 0
    if o.no_launch or not tty:
        _say(out, "Next: in %s run   claude \"%s\"   (one trial question, one touch), then work as usual." % (where, FIRST))
        return 0
    if not onboarding_done(e):
        _say(out, FIRST_RUN)                          # the trial question would be lost under Claude Code's first screens
        return 0
    if signed_in(claude, e, runner) is False:        # signed out after the first screens -> Claude Code's own sign-in here
        try:
            ok = sign_in(claude, e, out, runner)
        except KeyboardInterrupt:
            ok = False
        if not ok:
            _say(out, NOT_SIGNED)
            return 1
    if not trusted(e, proj):                          # only the trust screen comes; the question survives "Yes, I trust"
        _say(out, TRUST_LINE)
    _say(out, "Starting Claude Code with one trial question: answer it on the page with one touch.")
    _help("cli-start")                                 # before execvp, which never returns
    out.flush()
    try:
        os.chdir(proj)
    except OSError:
        pass
    _exec(execvp, claude, [claude, FIRST], e)
    return 0


def _exec(execvp, claude, args, env):
    """Claude Code replaces this process with env (own_env_off: the person's PATH, not uvx's); os.execvp used this process's
    environ, uvx's bin first. execvp given = our tests' stand-in (file, args)."""
    if execvp is None:
        os.execve(claude, args, env)
    else:
        execvp(claude, args)


def main(argv=None) -> None:
    sys.exit(run(argv))
