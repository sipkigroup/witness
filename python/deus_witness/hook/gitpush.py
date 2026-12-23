"""r0667 (L2 17.12 on prod 0.2.113 / 0.2.209): the ADDRESS a `git push <remote> <branch>` sends to, as git itself resolves it. ONE file,
two copies kept byte-equal (server/app/hookjudge/gitpush.py and mcp/deus_witness/hook/gitpush.py; server/tests/test_r0667_push_adres.py
compares them): the thin hook runs it on the person's machine and sends the answer as a fact (facts.fs.gitpush), the server's LocalFS runs
it in tests.

The finding: the person's "Allow this from now on" for `git push origin main` was signed as "(publish) git push origin main" -- the NAME of
the remote. After `git remote set-url origin file:///other.git` the same words pushed to another repository without a question. The rule
now names the address; this module says what it is now.

  answer(cwd, remote, env=None, avoid=()) -> None    git could not say, or the push is not to exactly one plain address (fail closed:
                                                     the witness then asks, never covers)
                                           | str     the normalized push address (no user, no password / token, no query)

What git does, and so what is read (git's own `remote get-url --push`, `config --get-regexp`; no network, no hook, no pager, no fsmonitor):
  * `remote.<name>.pushurl` before `remote.<name>.url`; `url.<base>.pushInsteadOf` / `insteadOf` rewriting (git applies both in get-url);
  * the configuration files git reads (system, global, the repository's, `include` / `includeIf`), the `.git` file of a worktree / a
    linked `.git`: the same as the push, because the same git reads them in the same folder;
  * None when the push is not one plain address: more than one push URL, `remote.<name>.push` (a refspec that maps the branch to another
    one), `.mirror`, `.receivepack` (a program run for a local remote), `.vcs` (a remote helper program), a relative path, a query /
    fragment in the URL, a control character, a GIT_* variable in the environment that points git elsewhere (GIT_DIR, GIT_CONFIG_*,
    GIT_SSH_COMMAND ... : the push would read it, this answer would not).
r0667b (R0667-ATAKA-1712, the environment of the Bash tool is not the hook's): Claude Code runs each Bash command in a shell that first
applies the aliases / functions / PATH it captured from ~/.zshrc or ~/.bashrc (a snapshot, <config>/shell-snapshots/*.sh) and then RUNS
the session's CLAUDE_ENV_FILE (written by SessionStart / Setup / CwdChanged / FileChanged hooks, <config>/session-env/<session>/, or a
script the person set before launch) -- docs: code.claude.com/docs/en/tools-reference "Bash tool behavior", en/hooks "Persist environment
variables". The hook runs with Claude Code's own environment, so this answer would read git's configuration in another environment than
the push. Fail closed (None) when: CLAUDE_ENV_FILE is set and not empty, or a file of the session's session-env folder is not empty (any
variable may point git elsewhere: XDG_CONFIG_HOME, HOME, PATH, GIT_*); a snapshot defines `git` as an alias / function or exports a
variable other than PATH that git reads; the snapshots' PATH values do not all find the same git. Otherwise git is the one the snapshots'
PATH finds (the one the push will run). A line that sets anything itself is never judged here (amend.push_target: the push alone).
Normalized: `scheme://host[:port]/path` (scheme and host lower case, the user and password DROPPED -- the address, never a credential);
scp-like `user@host:path` -> `host:path`; a local path or file:// -> `file://<realpath>` (a link that is changed later points to another
repository: the realpath changes, so the rule stops covering)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess

TIMEOUT = 4
MAX_ADDR = 400
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,120}")
_KEEP = ("PATH", "HOME", "SYSTEMROOT", "LANG", "TMPDIR", "TEMP", "TMP", "USERPROFILE", "XDG_CONFIG_HOME")
# GIT_* variables that do not change where a push goes (who signs it, the editor, the prompt); any other GIT_* -> no answer
_GIT_HARMLESS = {"GIT_TERMINAL_PROMPT", "GIT_EDITOR", "GIT_PAGER", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE",
                 "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE", "GIT_ASKPASS", "GIT_SEQUENCE_EDITOR",
                 "GIT_MERGE_AUTOEDIT", "GIT_OPTIONAL_LOCKS", "GIT_PS1_SHOWDIRTYSTATE",
                 # r0668 (L2 17.12 on 0.2.114: no "Goes to", no "from now on" for any push under the strict sandbox): Witness's own
                 # sandbox profile puts GIT_TEMPLATE_DIR="" into Claude Code's settings env (hook/strict.py), so every hook saw it and
                 # answered None. It names the template folder `git init` / `git clone` copy from; a push never reads it
                 "GIT_TEMPLATE_DIR"}
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(.*)$", re.S)
_SCP = re.compile(r"^(?:[^@/:\s]+@)?([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\]):(.*)$", re.S)
_BAD = re.compile(r"[\x00-\x20\x7f]")


def _git_exe(env, avoid):
    """git from PATH, never from a relative entry or from inside the project (as gitref._git_exe)."""
    bad = [os.path.realpath(a) for a in avoid if a]
    dirs = []
    for d in (env.get("PATH") or os.defpath).split(os.pathsep):
        if not d or not os.path.isabs(d):
            continue
        r = os.path.realpath(d)
        if any(r == b or r.startswith(b.rstrip(os.sep) + os.sep) for b in bad):
            continue
        dirs.append(d)
    exe = shutil.which("git", path=os.pathsep.join(dirs)) if dirs else None
    if exe is not None and any(os.path.realpath(exe).startswith(b.rstrip(os.sep) + os.sep) for b in bad):
        return None
    return exe


def _run(exe, cwd, env, *args):
    r = subprocess.run([exe, "--no-pager", "-C", cwd, "-c", "core.fsmonitor=false"] + list(args),
                       capture_output=True, timeout=TIMEOUT, env=env, stdin=subprocess.DEVNULL)
    return r.returncode, r.stdout


def env_points_elsewhere(env) -> bool:
    """A GIT_* variable that changes what a push reads or where it connects (the push would see it; this answer does not use it)."""
    return any(isinstance(k, str) and k.upper().startswith("GIT_") and k.upper() not in _GIT_HARMLESS for k in (env or {}))


def normalize(url, cwd=None):
    """The push address in one spelling, without a user / password; None: not one plain address."""
    if not isinstance(url, str) or not url or len(url) > 2048 or _BAD.search(url):
        return None
    m = _SCHEME.match(url)
    if m:
        scheme, auth, rest = m.group(1).lower(), m.group(2), m.group(3)
        if "?" in rest or "#" in rest or "::" in url.split("://", 1)[0]:
            return None
        if scheme == "file":
            if auth not in ("", "localhost") or not rest.startswith("/"):
                return None
            return _local(rest)
        hostport = auth.rsplit("@", 1)[-1].lower()                 # the user and password are dropped: the address only
        if not hostport or not re.fullmatch(r"(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?", hostport):
            return None
        out = "%s://%s%s" % (scheme, hostport, rest or "/")
        return out if len(out) <= MAX_ADDR else None
    if "::" in url:
        return None                                                # `<helper>::<address>`: a remote helper program
    if url.startswith("/"):
        return _local(url)
    m = _SCP.match(url)
    if m and "/" not in url.split(":", 1)[0]:
        out = "%s:%s" % (m.group(1).lower(), m.group(2))
        return out if len(out) <= MAX_ADDR and m.group(2) else None
    return None                                                    # a relative path: where it points depends on git's folder


def _local(p):
    if not p.startswith("/") or "\x00" in p:
        return None
    out = "file://" + os.path.realpath(p)
    return out if len(out) <= MAX_ADDR else None


_SID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_GIT_DEF = re.compile(r"(?m)^[ \t]*(?:alias[ \t]+(?:--[ \t]+)?['\"]?git['\"]?=|function[ \t]+git(?![\w.-])|git[ \t]*\(\))")
_SNAP_EXPORT = re.compile(r"(?m)^[ \t]*(?:export|declare[ \t]+-[a-zA-Z]*x[a-zA-Z]*|typeset[ \t]+-[a-zA-Z]*x[a-zA-Z]*)[ \t]+([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_GIT_READS = re.compile(r"(?i)^(?:GIT_.*|XDG_CONFIG_HOME|HOME|PREFIX|SSH_.*|LD_.*|DYLD_.*|.*_PROXY|CURL_HOME|SSL_.*)$")
MAX_SNAP = 64


def _cfg_dir(env):
    c = env.get("CLAUDE_CONFIG_DIR")
    if isinstance(c, str) and os.path.isabs(c):
        return c
    h = env.get("HOME")
    return os.path.join(h, ".claude") if isinstance(h, str) and os.path.isabs(h) else None


def _nonempty_file(p):
    try:
        return os.path.isfile(p) and os.path.getsize(p) > 0
    except OSError:
        return True


def _as_shell(path, cwd, avoid):
    """The `git` a shell with this PATH finds in `cwd` (the first executable, a relative or empty entry taken from cwd, as the shell
    does); None when that one is relative or inside the project (`avoid`): the project's own `git` is not judged."""
    bad = [os.path.realpath(a) for a in avoid if a]
    for d in path.split(os.pathsep):
        rel = not d or not os.path.isabs(d)
        f = os.path.join(cwd, d, "git") if rel else os.path.join(d, "git")
        if os.path.isfile(f) and os.access(f, os.X_OK):
            r = os.path.realpath(f)
            if rel or any(r == b or r.startswith(b.rstrip(os.sep) + os.sep) for b in bad):
                return None
            return f
    return None


def bash_git(env, session_id, avoid):
    """r0667b: the git a Bash command of this session runs, as far as the hook can tell; None: the Bash environment may differ from the
    hook's in a way that changes where a push goes (the answer is then None: asked)."""
    ef = env.get("CLAUDE_ENV_FILE")
    if isinstance(ef, str) and ef and _nonempty_file(ef):
        return None
    cfg = _cfg_dir(env)
    if cfg is None:
        return None
    se = os.path.join(cfg, "session-env")
    if os.path.isdir(se):
        if isinstance(session_id, str) and _SID.fullmatch(session_id) and session_id not in (".", ".."):
            dirs = [os.path.join(se, session_id)]
        else:
            dirs = [os.path.join(se, x) for x in os.listdir(se)]        # no session: any session's file (fail closed)
        for d in dirs:
            if os.path.isdir(d) and any(_nonempty_file(os.path.join(d, f)) for f in os.listdir(d)):
                return None
    own = _as_shell(env.get("PATH") or os.defpath, avoid[0], avoid)
    sd = os.path.join(cfg, "shell-snapshots")
    snaps = []
    if os.path.isdir(sd):
        fs = [os.path.join(sd, f) for f in os.listdir(sd) if f.endswith(".sh")]
        fs = [f for f in fs if os.path.isfile(f)]
        if len(fs) > MAX_SNAP:
            return None
        snaps = fs
    exes = set()
    for f in snaps:
        with open(f, "r", encoding="utf-8", errors="replace") as fh:
            t = fh.read(4 * 1024 * 1024)
        if _GIT_DEF.search(t):
            return None                                            # `git` on a Bash line is not the program git
        paths = []
        for k, v in _SNAP_EXPORT.findall(t):
            if _GIT_READS.match(k) and k.upper() not in _GIT_HARMLESS:
                return None
            if k == "PATH":
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                if not v or re.search(r"[$`'\"\\]", v):
                    return None                                    # a PATH this reading cannot be sure of
                paths.append(v)
        if len(set(paths)) > 1:
            return None
        if paths:
            e = _as_shell(paths[0], avoid[0], avoid)
            if e is None:
                return None
            exes.add(os.path.realpath(e))
    if len(exes) > 1:
        return None
    if exes:
        return next(iter(exes))
    return own


def answer(cwd, remote, env=None, avoid=(), session_id=None, bash=False):
    """bash=True (the thin hook): the git of the session's Bash commands (bash_git), not the hook's own."""
    try:
        return _answer(cwd, remote, os.environ if env is None else env, (cwd,) + tuple(avoid), session_id, bash)
    except (OSError, ValueError, subprocess.SubprocessError, UnicodeDecodeError):
        return None


def _answer(cwd, remote, src_env, avoid, session_id=None, bash=False):
    if not isinstance(cwd, str) or not os.path.isabs(cwd) or not isinstance(remote, str) or not NAME.fullmatch(remote) or ".." in remote:
        return None
    if env_points_elsewhere(src_env) or not os.path.isdir(cwd):
        return None
    exe = bash_git(src_env, session_id, avoid) if bash else _git_exe(src_env, avoid)
    if exe is None:
        return None
    env = {k: v for k, v in src_env.items() if k in _KEEP}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    rc, out = _run(exe, cwd, env, "remote", "get-url", "--push", "--all", remote)
    if rc != 0:
        return None                                                # not a configured remote (git would take it as a path / URL)
    urls = [u for u in out.decode("utf-8").split("\n") if u]
    if len(urls) != 1:
        return None
    rc2, cfg = _run(exe, cwd, env, "config", "--get-regexp", r"^remote\.%s\.(push|mirror|receivepack|vcs)$" % remote.replace(".", r"\."))
    if rc2 == 0 and cfg.strip():
        return None                                                # the branch mapped elsewhere, a mirror, a program run
    if rc2 not in (0, 1):
        return None
    return normalize(urls[0], cwd)


# r0680 (walk of the old path 22.12, Р2): Claude Code writes a bare `git push` (the branch has an upstream) or `git push; git status -sb`;
# the address was read only for `git push <remote> <branch>`, so the question said "a server on the internet" for a folder on this
# computer. coarse() / bare(): where the CURRENT branch's push goes, said coarsely -- for the WORDS of the question only (it names no
# repository and no folder of the person: "local", "scheme://host[:port]" or "host"); never a "from now on" rule (that keeps the full
# address of `git push <remote> <branch>`, answer() above).
# a bare `git push` (no remote, no branch, no option) as its own part of the line: the only form bare() is read for
BARE_PUSH = re.compile(r"(?:^|[;&|(]\s*)git\s+push(?=\s*(?:$|[;&|)]))")
_HOSTPORT = re.compile(r"(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?")


def coarse(u):
    """a normalized push address -> "local" (a folder on this computer), "scheme://host[:port]", "host" (scp-like), or None."""
    if not isinstance(u, str) or not u:
        return None
    if u.startswith("file://"):
        return "local"
    m = _SCHEME.match(u)
    if m:
        h = m.group(2).rsplit("@", 1)[-1].lower()
        return "%s://%s" % (m.group(1).lower(), h) if _HOSTPORT.fullmatch(h) else None
    m = _SCP.match(u)
    if m and _HOSTPORT.fullmatch(m.group(1).lower()):
        return m.group(1).lower()
    return None


def bare(cwd, env=None, avoid=(), session_id=None, bash=False):
    """-> coarse() of where a bare `git push` run in `cwd` sends the current branch (git's own push remote of that branch: pushRemote,
    remote.pushDefault, the branch's remote; none set: origin, git's default), or None (detached HEAD, no such remote, git could not
    say). Words only: whether git pushes at all (an upstream, push.default) does not change WHERE it would go."""
    try:
        src = os.environ if env is None else env
        if not isinstance(cwd, str) or not os.path.isabs(cwd) or not os.path.isdir(cwd) or env_points_elsewhere(src):
            return None
        exe = bash_git(src, session_id, (cwd,) + tuple(avoid)) if bash else _git_exe(src, (cwd,) + tuple(avoid))
        if exe is None:
            return None
        e = {k: v for k, v in src.items() if k in _KEEP}
        e.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
        rc, out = _run(exe, cwd, e, "symbolic-ref", "-q", "--short", "HEAD")
        b = out.decode("utf-8").strip() if rc == 0 else ""
        if not b or _BAD.search(b):
            return None
        rc, out = _run(exe, cwd, e, "for-each-ref", "--format=%(push:remotename)", "refs/heads/" + b)
        r = (out.decode("utf-8").strip() if rc == 0 else "") or "origin"   # none set for the branch: git's default remote is origin
        if not NAME.fullmatch(r) or ".." in r:
            return None
        return coarse(answer(cwd, r, env=src, avoid=avoid, session_id=session_id, bash=bash))
    except (OSError, ValueError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
