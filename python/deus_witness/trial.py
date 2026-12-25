"""deus-witness try: a trial account in one command, no sign-up form (server 0.2.38+, POST /v1/trial).

  deus-witness try [--url URL] [--project DIR] [--no-browser] [--force]

Run again, it REPLACES the previous trial account while that one has no passkey yet (the older page then says so), so the hook and the
page always talk about the same account. A trial account that already has your passkey is kept: `try` refuses to replace it (it is
yours; --force makes a new one anyway). The previous trial is erased only AFTER the new one exists (2710u, a witness with GET
/v1/trial/status): a refusal (the rate limit) leaves it working; with an older witness it is erased first, and a refusal says so.

What it does, in this order:
  1. asks the witness for a trial account: an agent key + the recommended mandate for THIS project as a draft (nothing is signed);
  2. prints what the hook will send to the witness (and links to the privacy summary and the coverage table) - only once it exists ;
  3. saves the agent key to <DEUS_WITNESS_HOME or ~/.config/deus-witness>/agent-key.json (mode 600); the hook and the Claude Code plugin
     read it when DEUS_WITNESS_KEY is not set;
  4. opens the witness page in your browser. When Claude Code first needs you, that page asks for two passkey touches (Touch ID / Windows Hello /
     your phone): it becomes your account's key, you sign the drafted mandate with it, and from then on the agent cannot approve anything
     itself.

The link that claims the account is a one-time secret. It goes ONLY to the browser (in the part of the URL after #, which is not sent to any
server) and is never printed, logged or saved by this command - an agent that reads this command's output or your files must not get it.
No browser here (SSH, a container)? The link is written to your terminal (/dev/tty) only, never to stdout or stderr; with no terminal either
(0.2.34), nothing is saved, the trial account is withdrawn (POST /v1/trial/retire) and the exit code is 3: run `deus-witness try` yourself in
a terminal (`uvx --from deus-witness deus-witness try`), not through the agent.
A quick start account nobody claims with a passkey and whose hook never calls is erased after 7 days; an account in use is kept (server:
erased only after 90 days with no hook call and no sign-in, with a push 14 days before). Free for individuals and teams up to 10; if this ever changes, existing
accounts stay free on the limits in force at that time, announced at least 30 days in advance. Before the account is made it prints one
line: using the witness means agreeing to its Terms and Privacy summary."""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import time


from . import __version__, _compat, links

DEFAULT_URL = "https://witness.sipkigroup.com"
KEY_FILE = "agent-key.json"
TRY_CMD = "uvx --from deus-witness deus-witness try"      # 0.2.40: what a person types; a uv user has no `deus-witness` on PATH
# the short form of docs/data.md, the one full list (a test keeps that page in step with the code).
SENT = ("the tool name and the full input of every call the hook sees (shell commands, file paths, URLs, the text of a Write/Edit)",
        "the working, project, home and temp directory paths (so your user name) and the Claude Code session id",
        "answers to the witness' questions about paths of that call, SHA-256 hashes of project files a command runs, and masked values "
        "of git settings that start programs",
        "for shell commands: a summary of your Claude Code sandbox settings, your permission mode, and the NAMES (never the values) of "
        ".env files and token-like environment variables",
        "the full list: {data}")          # links.data(url) (docs/data.md as a page on the witness), was a GitHub link


def key_dirs(env=None) -> list:
    """0.2.50 (found by a run that behaves like a person): where the agent key may live, in this order: DEUS_WITNESS_HOME (when set: only there), else
    $XDG_CONFIG_HOME/deus-witness, ~/.config/deus-witness, ~/Library/Application Support/deus-witness (macOS), ~/.deus-witness.
    A ~/.config that is not yours (root-owned after `sudo npm` / `sudo brew`) used to stop `try` with a Traceback after the page had opened;
    now the key goes to the next place, and `try` says where. The plugin's launcher and the hook look in the same places, in the same order."""
    e = os.environ if env is None else env
    if e.get("DEUS_WITNESS_HOME"):
        return [e["DEUS_WITNESS_HOME"]]
    home = _compat.home(e)
    out = []
    x = e.get("XDG_CONFIG_HOME")
    if x and os.path.isabs(x):
        out.append(os.path.join(x, "deus-witness"))
    out.append(os.path.join(home, ".config", "deus-witness"))
    if sys.platform == "darwin":
        out.append(os.path.join(home, "Library", "Application Support", "deus-witness"))
    out.append(os.path.join(home, ".deus-witness"))
    return list(dict.fromkeys(out))


def _found(env=None):
    """-> the key file in use: of the places that hold one, the newest (a later `try` that had to use another place wins over a key left
    where it could not write any more); equal times -> the first in key_dirs() order. None when there is none."""
    best = None
    for i, d in enumerate(key_dirs(env)):
        p = os.path.join(d, KEY_FILE)
        try:
            m = os.stat(p).st_mtime
        except OSError:
            continue
        if os.path.isfile(p) and (best is None or m > best[0]):
            best = (m, p)
    return best[1] if best else None


def home_dir(env=None) -> str:
    """The directory of the key in use (where the hook keeps its marks): the one that holds the key, else the first place."""
    e = os.environ if env is None else env
    if e.get("DEUS_WITNESS_HOME"):
        return e["DEUS_WITNESS_HOME"]
    f = _found(e)
    return os.path.dirname(f) if f else key_dirs(e)[0]


def key_path(env=None) -> str:
    e = os.environ if env is None else env
    lr = _compat.locked_root(e)
    if lr:                                         # locked: the root-owned copy only
        return os.path.join(lr, KEY_FILE)
    return e.get("DEUS_WITNESS_KEY_FILE") or _found(e) or os.path.join(key_dirs(e)[0], KEY_FILE)


def try_mark(env=None) -> str:
    """0.2.50 `try` leaves this mark when it starts and removes it once a key is saved (or one is already there). A mark with no key
    = a `try` that did not finish: the plugin's launcher and the hook then REFUSE calls with a loud message instead of letting them run
    unwitnessed. In the temp directory: the one place that is writable when no config place is."""
    import re
    import tempfile
    e = os.environ if env is None else env
    base = e.get("TMPDIR") or tempfile.gettempdir()
    # 0.2.61: one mark per place of the KEY, not per home: with DEUS_WITNESS_HOME set (a test, a second setup, the
    # L3 stand) the mark of an interrupted `try` elsewhere (a test run at 03:47 with the same HOME) blocked every call of this one. The
    # plugin's launcher builds the same name.
    who = re.sub(r"[^A-Za-z0-9]", "_", e.get("DEUS_WITNESS_HOME") or _compat.home(e))
    return os.path.join(base, "deus-witness-try-%s%s" % (os.getuid() if hasattr(os, "getuid") else "u", who))


def hook_seen_mark(env=None) -> str:
    """0.2.62: written by the hook when it sees the try line itself (hook.main._seen_try): the hook runs in this Claude Code session."""
    return try_mark(env) + ".hook"


def hook_seen(project, env, now=None, fresh_s=300):
    """-> the hook's mark ({"t", "project", "plugin_root"}) when the hook saw a try line for THIS project within `fresh_s`, else None."""
    try:
        with open(hook_seen_mark(env), encoding="utf-8") as f:
            d = json.load(f)
        t = d.get("t")
        now = time.time() if now is None else now
        if not isinstance(t, (int, float)) or not (now - fresh_s <= t <= now + 5):
            return None
        if d.get("project") != os.path.realpath(project):
            return None
        return d
    except (OSError, ValueError, AttributeError):
        return None


# 0.2.61: the lines that SET UP the witness (what /deus-witness:try runs). A broken `try` (a mark, no key) refuses every
# call, and refused the way out with it: `/deus-witness:try` inside Claude Code was "permission denied". These exact lines run.
_TRY_LINE = re.compile(r"(?:uvx(?: --quiet)? --from (?:\"deus-witness==[0-9][0-9.]*\"|'deus-witness==[0-9][0-9.]*'|deus-witness==[0-9][0-9.]*|deus-witness) )?"
                       r"deus-witness try")


# (rehearsal 09.12, step 1: 2 of 2 interactive, 1 of 7 `-p`): the model writes `deus-witness try 2>&1 || echo "__RC=$?"` or
# `command -v deus-witness && deus-witness try` and got "every tool call is BLOCKED" with advice to run the same thing again -- a circle.
# Harmless words around the line by a closed grammar (no other program, no variable but $?, no command substitution, no file written):
# a `command -v deus-witness` check before it; redirections to /dev/null or between stdout/stderr after it; one `echo` of plain words
# after `||` / `;` / `&&`. separators are [ \t] only and any line with \n / \r is not a try line. The grammar is the plugin's DW_TRY_RX (scripts/deus-witness-hook.sh) too; tests hold them equal.
_RDR = r"(?:[ \t]+(?:2>&1|1>&2|>/dev/null|1>/dev/null|2>/dev/null|&>/dev/null))*"
_WORD = r"(?:'[^']*'|\"(?:[^\"\\`$]|\$\?)*\"|[A-Za-z0-9_=:.,/@%+-]+)"
TRY_RX = (r"(?:command -v deus-witness" + _RDR + r"[ \t]*&&[ \t]*)?" + _TRY_LINE.pattern + _RDR
          + r"(?:[ \t]*(?:\|\||;|&&)[ \t]*echo(?:[ \t]+" + _WORD + r")*" + _RDR + r")?")
_TRY_LINE_X = re.compile(TRY_RX)


def is_try_line(cmd) -> bool:
    """True for `deus-witness try` or `uvx [--quiet] --from deus-witness[==X] deus-witness try` (no other words of `try`: no --force,
    --url), alone or with the harmless words of TRY_RX around it."""
    if not isinstance(cmd, str):
        return False
    c = cmd.strip()
    if "\n" in c or "\r" in c:       # a second line is a second command (regression)
        return False
    return _TRY_LINE_X.fullmatch(c) is not None


def _mark_try(env, project) -> None:
    try:
        with open(try_mark(env), "w", encoding="utf-8") as f:
            json.dump({"started": int(time.time()), "project": os.path.realpath(project)}, f)
    except OSError:
        pass


def _unmark_try(env) -> None:
    try:
        os.remove(try_mark(env))
    except OSError:
        pass


class KeyNotSaved(Exception):
    """No place in key_dirs() could hold the key; .tried = [(path, reason)]."""

    def __init__(self, tried):
        super().__init__("; ".join("%s (%s)" % t for t in tried))
        self.tried = tried


def _why(x) -> str:
    return {13: "permission denied", 30: "read-only file system", 28: "no space left", 1: "not permitted"}.get(getattr(x, "errno", None), type(x).__name__)


def writable_place(env=None, prefer=None):
    """-> (directory, [(path, reason) of places skipped before it]); KeyNotSaved when none can hold a file. Tried for real (a temp file is
    written and removed), BEFORE anything is made at the witness. DEUS_WITNESS_KEY_FILE: only its directory."""
    e = os.environ if env is None else env
    if e.get("DEUS_WITNESS_KEY_FILE"):
        cands = [os.path.dirname(e["DEUS_WITNESS_KEY_FILE"]) or "."]
    else:
        cands = key_dirs(e)
        if prefer and os.path.dirname(prefer) in cands:            # the place of the key that is there already comes first
            cands = [os.path.dirname(prefer)] + [c for c in cands if c != os.path.dirname(prefer)]
    tried = []
    for d in cands:
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            if hasattr(os, "getuid") and os.stat(d).st_uid != os.getuid():
                raise PermissionError(13, "owned by another user")
            t = os.path.join(d, ".write-test-%d" % os.getpid())
            fd = os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
            os.close(fd)
            os.remove(t)
            return d, tried
        except OSError as x:
            tried.append((d, x.strerror if x.strerror == "owned by another user" else _why(x)))
    raise KeyNotSaved(tried)


def _tilde(p, env=None) -> str:
    h = _compat.home(env)
    return "~" + p[len(h):] if h and (p == h or p.startswith(h.rstrip(os.sep) + os.sep)) else p


NOT_SAVED_TEXT = ("Nothing was made at the witness, and your calls are NOT witnessed. While this lasts the Claude Code plugin REFUSES the "
                  "calls it checks (so nothing runs unwitnessed by surprise). Fix: make one of these places yours and writable (for ~/.config "
                  "owned by root after `sudo npm` or `sudo brew`: sudo chown -R \"$USER\" ~/.config), or set DEUS_WITNESS_HOME to a writable "
                  "folder; then run `%s` again. To use Claude Code without the witness instead: rm %s")


def load_key(env=None) -> dict | None:
    """-> {"key", "url", ...} saved by `deus-witness try`, or None (no file, unreadable, not ours)."""
    try:
        with open(key_path(env), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or not isinstance(d.get("key"), str) or not d["key"].startswith("dwk_"):
        return None
    return d


def _save(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp%d" % os.getpid()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _to_tty(text: str) -> bool:
    """Write to the controlling terminal only (never stdout/stderr, which an agent may capture). -> False when there is none."""
    try:
        with open("/dev/tty", "w") as t:
            t.write(text)
        return True
    except OSError:
        return False


def _open_browser(url: str, opener=None) -> bool:
    try:
        import webbrowser
        return bool((opener or webbrowser.open)(url, new=2))
    except Exception:      # noqa: BLE001  no browser here
        return False


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _mark_opened(env) -> None:
    try:
        mark = os.path.join(home_dir(env), "trial-opened")
        os.makedirs(os.path.dirname(mark), exist_ok=True)
        with open(mark, "w") as f:
            f.write(str(int(time.time())))
    except OSError:
        pass


REPLACED_TEXT = ("deus-witness try: the previous trial account (no passkey yet) is replaced by a new one; an older trial page in your "
                 "browser will say so - use the new page.")


def _retire(old, url, transport, force, path, out, retired=None):
    """-> None to go on making the new trial, or the exit code. POST /v1/trial/retire with the previous trial key (server 0.2.39+).
    27.10 (polygon series 2, N3): the replacement is printed by run() only once the new account exists; `retired` (a list) gets True."""
    base = old.get("url") if isinstance(old.get("url"), str) and old.get("url") else url
    import httpx  # imported where used (the hook imports this module for key paths; httpx cost it ~14 ms)
    try:
        with httpx.Client(base_url=base.rstrip("/"), timeout=15.0, transport=transport) as h:
            r = h.post("/v1/trial/retire", json={}, headers={"Authorization": "Bearer " + old["key"]})
    except httpx.HTTPError:
        return None                            # cannot ask: the old one expires by itself
    try:
        j = r.json()
    except ValueError:
        j = {}
    if r.status_code == 200:
        if retired is not None:
            retired.append(True)
        return None
    if r.status_code == 409 and j.get("error") == "TRIAL_CLAIMED" and not force:
        _say_claimed(path, base, out)
        return 2
    return None                                # expired, unknown key, an older server (404): make the new one


CLAIMED_ON = "Deus Witness is on for this agent. Next: give your agent its task; Witness asks you only when a call needs your answer."
#            (bots N01 pozhiloy-122/123: after the setup card was approved this output ran, but said only "nothing changed" -- the
#            person kept looking for something still to approve and never gave the agent a task). The fact first, in one line.


def _say_claimed(path, base, out, env=None):
    print(CLAIMED_ON, file=out)
    print("deus-witness try: your trial account already has your passkey: it is yours, nothing changed (key: %s). Keep using it "
          "(the page: %s/trial.html). To make another trial account anyway: %s --force" % (path, base.rstrip("/"), TRY_CMD), file=out)
    if env is not None:
        quiet_offer(env, out)


QUIET_LATER = ("QUIET MODE: later. Fewer questions later: quiet mode (Claude Code's strict sandbox, macOS). After your first session, "
               "see what it changes and turn it on: /deus-witness:quiet (or in your terminal: deus-witness-hook --setup-strict).")
# 0.2.61: kept the offer out of `try` ("the person has not seen a question yet"). Measured 12.11 against that: L3 (real
# Claude Code, real model, prod): without quiet mode the FIRST call (`python -m pytest | tail`) was already a question, 4 questions in ~10
# calls, `pip install` / a venv / `npm install` "High risk"; the friction stand with the trial account's own mandate (TR_TRIAL=1), dev
# corpus, 2 days, "from now on" for everything harmless: 43 questions on day 1 and ~60 a day after WITHOUT quiet mode against 0-1 a day
# with it ("from now on" cannot cover an interpreter, an install or a sourced file: asked each time). So the offer comes where it costs
# least: in a terminal `try` asks once (yes -> quiet mode from the very first session; anything else -> later, reminders as before); run
# by the agent (/deus-witness:try) it prints one machine-plain line and try.md has the agent ask the person (the switch is then the
# owner's passkey question, as in /deus-witness:quiet).
QUIET_NOW = ("QUIET MODE: offer-now. Without quiet mode Witness asks about most commands (tests, installs, a venv); with it, only about "
             "what could leave this computer or cannot be undone. Turn it on now: /deus-witness:quiet (you approve it with your passkey; it "
             "starts with your next Claude Code session).")


def _tty(out):
    try:
        return sys.stdin.isatty() and out is sys.stdout and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def quiet_offer(env=None, out=None, platform=None, ask=None) -> str | None:
    """0.2.61: the end of `try` offers quiet mode (see QUIET_NOW above for why). ask: None = only in a terminal; a callable =
    the input function (tests); True / False = force. -> strict.state() after it ("on" when the person said yes and it was written), or
    None. Never raises. Linux / WSL2 too; where Claude Code's sandbox cannot start yet ("not-ready") or another system: nothing."""
    out = out or sys.stdout
    try:
        from .hook import strict
        st = strict.state(env, platform)
        if st == "on":
            print("QUIET MODE: on.", file=out)
            return st
        if st != "off":
            return st
        asking = _tty(out) if ask is None else bool(ask)
        if not asking:
            print("", file=out)
            print(QUIET_NOW, file=out)
            return st
        p = strict.settings_path(env)
        cur = strict._load(p)[0]
        print("", file=out)
        print("Quiet mode (recommended): " + strict.QUIET_LINE, file=out)
        print("It changes %s (all your projects; a backup is kept; undo: deus-witness-hook --undo-strict):" % p, file=out)
        plat = strict._platform(platform)
        print("\n".join(strict.summary(cur, strict.strict_settings(cur, strict.DEFAULT_HOSTS, env, plat=plat, homes=strict._homes(plat)))),
              file=out)
        inp = ask if callable(ask) else input
        try:
            yes = str(inp("Turn on quiet mode now? Type yes (Enter: later): ")).strip().lower() == "yes"
        except EOFError:
            yes = False
        if not yes:
            print(QUIET_LATER, file=out)              # later, not "no": the session start reminds from the 2nd session (strict.hint_due)
            return st
        import contextlib
        import io as _io
        buf = _io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = strict.setup(env, platform=platform, show=False)
        if rc == 0:
            strict.unrefuse(env)                      # the person typed yes: an earlier undo is over
        print(buf.getvalue().rstrip(), file=out)
        return strict.state(env, platform) if rc == 0 else st
    except Exception:      # noqa: BLE001  an offer only
        return None


def passkey_how(platform=None) -> str:
    """(clean Ubuntu 24.04, 17.12): how THIS machine's person confirms a passkey, in the words they see. macOS: Touch ID; WSL2: the
    browser is Windows' own, so Windows Hello; Linux: no Touch ID there, the browser offers the phone or a security key."""
    try:
        from .hook import strict
        plat = strict._platform(platform)
    except Exception:      # noqa: BLE001  a hint only
        plat = None
    return {"darwin": "Touch ID", "wsl2": "Windows Hello", "wsl1": "Windows Hello",
            "linux": "your phone or a security key"}.get(plat, "Touch ID / Windows Hello / phone")


def claim_link(url, platform=None) -> str:
    """The claim link with the platform of the machine that runs `try`/`start` (darwin | linux | wsl2 | wsl1 | win32 ...) as
    ?os=..., before the #c= part (the secret stays after the #, never sent). The page shows the quiet-mode line by it (web/js/trial.js)."""
    try:
        from .hook import strict
        plat = strict._platform(platform)
    except Exception:      # noqa: BLE001  a hint only
        return url
    if not isinstance(url, str) or "?" in url.split("#", 1)[0] or not re.fullmatch(r"[a-z0-9]{3,12}", str(plat)):
        return url
    head, sep, tail = url.partition("#")
    return head + "?os=" + str(plat) + sep + tail


def rules_url(base, folder) -> str:
    """The rules page with this folder already in it (mandate.html?folder=...; the page's sign-in keeps it: login.js `next` allows
    only [A-Za-z0-9_=&%.-], so every other character, "~" too, is percent-encoded)."""
    from urllib.parse import quote
    return "%s/mandate.html?folder=%s" % (base.rstrip("/"), quote(folder, safe="").replace("~", "%7E"))


def rules_problem(m, folder) -> str | None:
    """The one line that says why this folder is not covered, from GET /v1/trial/status "mandate", or None (no
    problem, or a witness that does not say)."""
    if not isinstance(m, dict) or not isinstance(m.get("active"), bool):
        return None
    if not m["active"]:
        return "You have no Witness rules yet."
    exp = m.get("exp") if isinstance(m.get("exp"), int) and m.get("expired") is True else None
    miss = m.get("covers") is False
    day = time.strftime("%Y-%m-%d", time.localtime(exp)) if exp is not None else None
    if day and miss:
        return "Your Witness rules expired on %s and do not cover %s." % (day, folder)
    if day:
        return "Your Witness rules expired on %s." % day
    if miss:
        return "Your Witness rules do not cover %s." % folder
    return None


def _say_rules(why, base, folder, out, opener=None, no_browser=False) -> None:
    """Instead of "it is yours, nothing changed": what is wrong (one line) and what to do (one line), with the rules page open."""
    link = rules_url(base, folder)
    opened = False if no_browser else _open_browser(link, opener)
    print(why, file=out)
    if opened:
        print("Next: sign new rules with one passkey touch on the page that just opened (%s)." % link, file=out)
    else:
        print("Next: open %s and sign new rules with one passkey touch." % link, file=out)


def _status(old, url, transport, project=None, info=None):
    """2710u (polygon series 2, proposal 1): GET /v1/trial/status with the previous trial key, BEFORE anything is made or erased.
    -> "claimed" (it has a passkey, or was kept), "unclaimed", "gone" (401: expired or withdrawn already), or None: a witness without this
    endpoint (older than 2710u: 404) or no answer -> the old order (retire first)."""
    base = old.get("url") if isinstance(old.get("url"), str) and old.get("url") else url
    import httpx  # imported where used (the hook imports this module for key paths; httpx cost it ~14 ms)
    try:
        with httpx.Client(base_url=base.rstrip("/"), timeout=15.0, transport=transport) as h:
            r = h.get("/v1/trial/status", headers={"Authorization": "Bearer " + old["key"]}, params={"project": project} if project else None)
    except httpx.HTTPError:
        return None
    if r.status_code == 401:
        return "gone"
    try:
        j = r.json()
    except ValueError:
        return None
    if r.status_code == 200 and isinstance(j, dict) and isinstance(j.get("claimed"), bool):
        if isinstance(info, dict) and isinstance(j.get("mandate"), dict):
            info["mandate"] = j["mandate"]             # the term of the signed rules and whether they cover `project`
        return "claimed" if j["claimed"] else "unclaimed"
    return None


def _long_past(exp, now=None) -> bool:
    """The key file's expires_at (the end of an UNCLAIMED trial) passed more than an hour ago."""
    return isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp < (time.time() if now is None else now) - 3600


def _backup(path):
    """a copy of the key file of a trial account that no longer exists, next to it (<name>.<time>.bak, mode 600). -> its path or None."""
    try:
        with open(path, "rb") as f:
            data = f.read()
        bak = "%s.%s.bak" % (path, time.strftime("%Y%m%d-%H%M%S"))
        fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return bak
    except OSError:
        return None


def _withdraw(key, url, transport) -> bool:
    """0.2.34: POST /v1/trial/retire for a trial account nobody can claim. -> True when the witness erased it."""
    import httpx  # imported where used (the hook imports this module for key paths; httpx cost it ~14 ms)
    try:
        with httpx.Client(base_url=url.rstrip("/"), timeout=15.0, transport=transport) as h:
            return h.post("/v1/trial/retire", json={}, headers={"Authorization": "Bearer " + key}).status_code == 200
    except httpx.HTTPError:
        return False                           # cannot ask: it expires by itself (7 days) and nothing holds its key


COHORT_RX = re.compile(r"[A-Za-z0-9_-]{1,64}")
FROM_PLACES = ("review",)                   # `--from`: where the person came from (`deus-witness review` prints `start --from review`)
TERMS_TEXT = "By continuing you agree to the Terms (%s/terms.html) and Privacy (%s/privacy.html)."


def install_how(url=None) -> str:
    """The quickstart link is on the witness this key is for (a self-hosted one serves the same page), not on ours."""
    return ("in Claude Code: /plugin marketplace add sipkigroup/witness, then /plugin install deus-witness@sipkigroup; or add the hook "
            "to settings.json - " + links.quickstart(url, "#hook"))


def hook_missing_text(url=None) -> str:
    return ("The hook is NOT installed yet, so nothing is checked: Claude Code runs every call as before. Install the plugin "
            "(in Claude Code: /plugin marketplace add sipkigroup/witness, then /plugin install deus-witness@sipkigroup) or add "
            "the hook to settings.json - " + links.quickstart(url, "#hook"))


INSTALL_HOW = install_how()                    # the default service's texts (kept for callers of 0.2.69 and older)
HOOK_MISSING_TEXT = hook_missing_text()


def hook_installed(project, env):
    """0.2.41: is a Witness hook installed for this project, found as the doctors find it: settings.json hooks (user, project, local,
    managed) and the Claude Code plugin as Claude Code registered it (installed_plugins.json + enabledPlugins; installed with the on/off
    state unknown counts as installed). -> True / False / None (could not tell). Read only; never raises."""
    try:
        from .hook import failsafe
        e = dict(env)
        e.pop("CLAUDE_PLUGIN_ROOT", None)
        prj = os.path.abspath(project)
        active, _, _ = failsafe.find_state(prj, e)
        if active:
            return True
        return any(p.get("enabled") is None for p in failsafe.plugin_state(prj, e))
    except Exception:      # noqa: BLE001
        return None


def hook_places(project, env) -> dict:
    """RT-0.2.41 F5: hook_installed() under each Claude Code configuration directory this shell can name: $CLAUDE_CONFIG_DIR (when set)
    and ~/.claude. -> {config dir: True / False / None}. Claude Code uses the CLAUDE_CONFIG_DIR of the shell that starts IT, which may not
    be this one."""
    from .hook import failsafe
    out = {}
    e = dict(env)
    out[failsafe.user_config_dir(e)] = hook_installed(project, e)
    if e.get("CLAUDE_CONFIG_DIR"):
        e.pop("CLAUDE_CONFIG_DIR")
        d = failsafe.user_config_dir(e)
        if d not in out:
            out[d] = hook_installed(project, e)
    return out


def run(argv=None, env=None, transport=None, opener=None, out=None, platform=None) -> int:
    e = dict(os.environ if env is None else env)
    out = out or sys.stdout
    if links.native_windows(platform):                # (live Windows 16.12): no trial account for a platform the witness cannot judge
        print("deus-witness try: " + links.WINDOWS_TEXT + " Nothing changed.", file=out)
        return 2
    ap = argparse.ArgumentParser(prog="deus-witness try", description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=e.get("DEUS_WITNESS_URL") or DEFAULT_URL)
    ap.add_argument("--project", default=e.get("CLAUDE_PROJECT_DIR") or os.getcwd(), help="project directory (default: current)")
    ap.add_argument("--no-browser", action="store_true", help="do not open a browser; write the link to this terminal only")
    ap.add_argument("--force", action="store_true", help="replace the saved agent key even if it belongs to a full account or to a "
                    "trial account that already has your passkey (default: refuse and change nothing)")
    ap.add_argument("--internal", action="store_true", help=argparse.SUPPRESS)       # our own test runs: never counted by the witness
    ap.add_argument("--profile", choices=("default", "auto"), default="default",
                    help="auto: ask only what cannot be undone (with Claude Code's auto mode); the trial page shows it ticked")
    # where the person came from ("invite", "cohort"): a label only, checked here and there
    ap.add_argument("--invite", default=None, help=argparse.SUPPRESS)
    ap.add_argument("--cohort", default=None, help=argparse.SUPPRESS)
    ap.add_argument("--from", dest="came_from", default=None, help=argparse.SUPPRESS)    # FROM_PLACES, a label only
    o = ap.parse_args(argv)
    for k in ("invite", "cohort"):
        v = getattr(o, k)
        if v is not None and not COHORT_RX.fullmatch(v):
            print("deus-witness try: --%s takes letters, digits, _ and - (up to 64); nothing changed." % k, file=out)
            return 2
    if o.came_from is not None and o.came_from not in FROM_PLACES:
        print("deus-witness try: --from takes one of: %s; nothing changed." % ", ".join(FROM_PLACES), file=out)
        return 2
    from .hook.form import default_form, refuse_reason
    why = refuse_reason(o.project, e.get("HOME"))    # 29.10: before anything is made or retired
    if why:
        print("deus-witness try: %s Run it inside the project's folder or pass --project /path/to/project; nothing changed." % why, file=out)
        return 2
    _mark_try(e, o.project)                    # 0.2.50 removed once a key is saved (or one is already there)
    path = key_path(e)
    old = load_key(e)
    if old is not None and not old.get("trial") and not o.force:
        _unmark_try(e)
        print("deus-witness try: %s already holds an agent key of a full account; nothing changed (use --force to replace it)." % path, file=out)
        return 2
    # 0.2.50 where the key will be saved is found BEFORE anything is made at the witness and before the page opens
    try:
        place, skipped = writable_place(e, prefer=path if old is not None else None)
    except KeyNotSaved as x:
        print("deus-witness try: could not save the agent key anywhere: %s." % "; ".join("%s (%s)" % (_tilde(d, e), w) for d, w in x.tried), file=out)
        print(NOT_SAVED_TEXT % (TRY_CMD, try_mark(e)), file=out)
        return 1
    old_path = path
    if not e.get("DEUS_WITNESS_KEY_FILE"):
        path = os.path.join(place, KEY_FILE)
    url = o.url.rstrip("/")
    retired = []
    later = False                              # 2710u: retire the previous trial only once the new one exists and its link was shown
    gone = False                               # the previous trial account no longer exists (the witness refused its key)
    if old is not None and old.get("trial"):
        # 0.2.39: the same person runs `try` again: the previous trial account goes if it has no passkey yet (else an older page could
        # claim an account the hook no longer uses: the hook would wait for nobody). 2710u: a refusal must not cost the working one, so
        # with a witness that says the state first, nothing is erased before the new account exists.
        info = {}
        st = _status(old, url, transport, os.path.realpath(o.project), info)
        if st == "claimed" and not o.force:
            _unmark_try(e)
            why = rules_problem(info.get("mandate"), os.path.realpath(o.project))
            if why:                            # expired rules / another folder: the rules page for THIS folder, one touch
                _say_rules(why, old.get("url") or url, os.path.realpath(o.project), out, opener, o.no_browser)
                return 0
            _say_claimed(key_path(e), old.get("url") or url, out, e)
            return 2
        if st in ("claimed", "unclaimed"):
            later = True
        elif st == "gone":                     # erased or withdrawn (401): a new one is made, no --force (its key is backed up)
            gone = True
        elif st is None and _long_past(old.get("expires_at")):
            gone = True                        # the witness cannot say, and the date of an unclaimed trial is long past
        elif st is None:                       # an older witness: the old order (retire first), with the honest text on a refusal
            rc = _retire(old, url, transport, o.force, old_path, out, retired)
            if rc is not None:
                return rc
    kept = later                               # the previous trial is still there (and its page works) until the retire below
    body = {"form": default_form(o.project, home=e.get("HOME"), profile=o.profile), "client": {"name": "deus-witness", "version": __version__}}
    if o.internal or e.get("DEUS_WITNESS_INTERNAL") == "1":
        body["internal"] = True
    for k in ("invite", "cohort"):
        if getattr(o, k):
            body[k] = getattr(o, k)
    if o.came_from:
        body["from"] = o.came_from                  # one fixed word (FROM_PLACES); the server counts the step, nothing else
    # (TERMS-REVIEW #1): the notice of the terms comes BEFORE the account is made, in one line, with the links of this witness
    print(TERMS_TEXT % (url, url), file=out)
    import httpx  # imported where used (the hook imports this module for key paths; httpx cost it ~14 ms)
    try:
        with httpx.Client(base_url=url, timeout=30.0, transport=transport) as h:
            r = h.post("/v1/trial", json=body)
    except httpx.HTTPError as x:
        print("deus-witness try: cannot reach %s (%s)" % (url, type(x).__name__), file=out)
        if load_key(e) is not None:
            _unmark_try(e)                     # a working key is still there: nothing to warn about
        return 1
    try:
        j = r.json()
    except ValueError:
        j = {}
    if r.status_code != 200 or not isinstance(j.get("api_key"), str) or not isinstance(j.get("claim_url"), str):
        ra = (j.get("retry_after") if isinstance(j.get("retry_after"), int) else _int(r.headers.get("retry-after"))) if r.status_code == 429 else None
        # 27.10 (polygon O8): with retry_after the witness' own text (UTC) is not repeated: one line below, in local time
        print("deus-witness try: the witness refused: %s %s" % (j.get("error", r.status_code), "" if ra else j.get("detail", "")), file=out)
        if r.status_code == 429:
            if ra and retired:             # N3 (27.10): the previous trial is already erased: its page does not keep working
                print("deus-witness try: your previous trial account (no passkey yet) was erased before this refusal, so its page no longer "
                      "works. You can make the next trial account in %d min (at %s)." % ((ra + 59) // 60, time.strftime("%H:%M", time.localtime(time.time() + ra))), file=out)
            elif ra:
                # 2710z: the "page keeps working" sentence is said once: below when the old account is kept, here when it is not
                print("deus-witness try: you can make the next trial account in %d min (at %s)." % ((ra + 59) // 60, time.strftime("%H:%M", time.localtime(time.time() + ra))) +
                      ("" if kept else " A trial page already open in your browser keeps working: press its button again."), file=out)
        if retired and not (r.status_code == 429 and ra):
            print("deus-witness try: your previous trial account (no passkey yet) was erased before this refusal; run this again later.", file=out)
        if kept:                               # 2710u: nothing was erased
            print("deus-witness try: your previous trial account is kept as it was (key: %s); its page keeps working%s" % (old_path, ": press its button again." if ra and not retired else "."), file=out)
        if load_key(e) is not None:
            _unmark_try(e)
        return 1
    # N4 (27.10): what the hook sends is said once there is an account to send it to
    print("Deus Witness trial. The hook will send to %s:" % url, file=out)
    for s in SENT:
        print("  - " + s.replace("{data}", links.data(url)), file=out)
    print("  Privacy: %s/privacy.html   What is checked: %s/dl/docs/coverage.html" % (url, url), file=out)
    link = claim_link(j["claim_url"], platform)   # + ?os=<platform of THIS machine>: the page offers the sandbox line by the client, not the browser
    opened = shown = False if o.no_browser else _open_browser(link, opener)
    if not shown:
        shown = _to_tty("\nOpen this link in YOUR browser (do not paste it into the agent; it is shown once):\n  %s\n\n" % link)
    del link
    j.pop("claim", None)                       # nothing below may print it
    if not shown:
        # 0.2.34: nobody can see the link, so nobody can claim this account: do NOT keep its key (the hook would wait up to 600 s on every
        # call for a touch that cannot come), delete a key file that is already there, and withdraw the account (its claim link dies with it)
        _withdraw(j["api_key"], url, transport)
        if old is not None and old.get("trial") and not kept:
            try:
                os.remove(old_path)
            except OSError:
                pass
        _unmark_try(e)                         # nothing was saved on purpose and it says so: the hook keeps "not set up"
        print("No browser here, and no terminal to show the link in (the link claims the account: it is shown only to a person, never "
              "to this output). Nothing was saved and the trial account was withdrawn, so your calls are not held. Run `%s` "
              "yourself in a terminal (SSH is fine: the link is shown there, and you can open it on your phone or laptop)." % TRY_CMD, file=out)
        if kept:
            print("Your previous trial account is kept as it was (key: %s)." % old_path, file=out)
        return 3
    if later:
        rc = _retire(old, url, transport, o.force, old_path, out, retired)
        if rc is not None:                     # its passkey was made meanwhile (on the older page): that one is the person's
            _withdraw(j["api_key"], url, transport)
            print("The page that just opened belongs to a new trial account that was withdrawn again: close it.", file=out)
            return rc
    bak = _backup(old_path) if gone else None   # the old key is not lost, even though its account is (the person may ask)
    try:
        _save(path, {"key": j["api_key"], "url": url, "agent_id": j.get("agent_id"), "trial": True, "expires_at": j.get("expires_at"),
                     "project": os.path.realpath(o.project), "created_at": int(time.time())})
    except OSError as x:                       # 0.2.50 the place changed after the check: say it, withdraw, no Traceback
        _withdraw(j["api_key"], url, transport)
        print("deus-witness try: could not save the agent key to %s (%s); the trial account was withdrawn, and the page that opened "
              "no longer works (close it)." % (_tilde(path, e), _why(x)), file=out)
        print(NOT_SAVED_TEXT % (TRY_CMD, try_mark(e)), file=out)
        return 1
    _unmark_try(e)
    if opened:
        _mark_opened(e)                        # 0.2.39: the hook does not open a second tab for the same account right away
    if retired:
        print(REPLACED_TEXT, file=out)         # N3 (27.10): said only now that the new account exists
    if gone:
        print("Your previous trial account no longer exists (the witness refused its key), so a new one was made." +
              (" Its old key file is kept as %s." % _tilde(bak, e) if bak else ""), file=out)
    print("Trial account ready (expires %s; %d calls a day)." % (time.strftime("%Y-%m-%d", time.gmtime(j.get("expires_at") or 0)), j.get("quota_per_day") or 0), file=out)
    print("Agent key saved to %s (mode 600). The Claude Code plugin and deus-witness-hook use it when DEUS_WITNESS_KEY is not set." % path, file=out)
    if skipped:                                # 0.2.50 said, never silent: where it could not go, and where it went
        print("Note: could not save it to %s, so it is in %s instead. The Claude Code plugin and deus-witness-hook (0.2.50 or newer) look "
              "there too; an older plugin does NOT (update it: /plugin update deus-witness)." % ("; ".join("%s (%s)" % (_tilde(d, e), w) for d, w in skipped),
                                                                                                 _tilde(os.path.dirname(path), e)), file=out)
    page = "the browser page that just opened" if opened else "the page at the link above"     # 0.2.40: --no-browser shows a link
    touches = (page + " asks for two passkey touches (%s): one makes the passkey, one signs the rules - " % passkey_how(platform) +
               "nothing is allowed before that, and the agent cannot do it for you.")
    places = hook_places(o.project, e)
    vals = set(places.values())
    hooked = "mixed" if {True, False} <= vals else True if True in vals else False if False in vals else None
    if hooked == "mixed":                      # RT-0.2.41 F5: found under one config dir, not under another: never a flat "NOT installed"
        print("The hook may not be installed: it is there for Claude Code with config dir %s, but not with %s. Claude Code uses the "
              "CLAUDE_CONFIG_DIR of the shell you start it from: start it with the config dir that has the hook, or install it there too "
              "(%s)." % (", ".join(d for d, v in places.items() if v), ", ".join(d for d, v in places.items() if v is False), install_how(url)),
              file=out)
        print("Once the hook is there, the first call that needs you waits; " + touches, file=out)
        return 0
    seen = hook_seen(o.project, e) if hooked is False else None
    if seen is not None:                       # 0.2.62: the hook ran for this very command (claude --plugin-dir: not registered)
        pr = seen.get("plugin_root") if isinstance(seen.get("plugin_root"), str) else None
        print("The Witness hook is active in this Claude Code session: it saw this very command%s. It is not registered as an installed "
              "plugin (for example Claude Code was started with --plugin-dir), so a Claude Code started without that checks nothing; to have "
              "it always: %s." % ((" (plugin loaded from %s)" % _tilde(pr, e)) if pr else "", install_how(url)), file=out)
        hooked = True
    if hooked is False:                        # 0.2.41 (HN rehearsal 7): a key without a hook checks nothing - say it, never "as usual"
        print(hook_missing_text(url), file=out)
        print("(Checked the Claude Code config dir(s) %s. If you start Claude Code with another CLAUDE_CONFIG_DIR, run this with that "
              "one set to check there.)" % ", ".join(places), file=out)
        print("Once the hook is there, the first call that needs you waits; " + touches, file=out)
        return 0
    if hooked is None:
        print("Could not tell whether the Witness hook is installed: run `uvx --from deus-witness deus-witness-hook --doctor` to check.", file=out)
    print("Next: use Claude Code as usual. The first call that needs you waits; " + touches, file=out)
    quiet_offer(e, out)                        # 0.2.61: offered here (a terminal asks once)
    return 0


def main(argv=None) -> None:
    sys.exit(run(argv))
