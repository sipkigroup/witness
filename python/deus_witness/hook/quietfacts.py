"""r0393s (adversary r0393 25.11, classes A and C): two facts that keep a QUIET place quiet only when what is in it says so. Facts only,
no decision; never a byte of any file's content leaves the machine. ONE file, two copies kept byte-equal (server/app/hookjudge/quietfacts.py
and mcp/deus_witness/hook/quietfacts.py; a server test compares them), like samplefile.py / secretset.py.

  tokens(p)   -> False  PROVEN clean (r0393 round 2, adversary r0393s class T: silent only when safety is proven): the file (or every
                        file under the folder, at most MAX_FILES / MAX_TOTAL bytes) is readable UTF-8 TEXT -- no compression, no
                        binary bytes, no base64 block -- and holds no token-like string;
                 True   one of them holds one (a token of a known kind, `Authorization:` / `_authToken=` / `"access_token":` with a
                        value, a bare `token` / `secret` / `key` / `credential` / `apitoken` / `password` / `pwd` key with an opaque
                        value, a URL with a password in it, a high-entropy string of 20+ characters);
                 None   cannot say (not UTF-8 text: gzip / utf-16 / binary; a base64 block; unreadable, too big, too many files, a
                        link): the witness then asks. Nothing is decoded -- what cannot be read as plain text is not proven clean.
              The witness asks it for a read inside a cache / log place of the home it would otherwise pass silently (bashparse
              home_read_place: pip's http cache, npm's _logs, uv's meta.json, ~/Library/Caches/<tool>/session.json).
  exec_tracked(p, avoid) -> {"x": bool, "t": bool} -- git's index (of the repository `p` is in) lists `p` (or a file under the folder `p`)
                 with the executable mode 100755 ("x") / at all ("t"); None when git cannot say (no git, not a repository, a timeout).
              The witness asks it for a DELETE inside the project (actions.guard_delete): removing an executable file the repository
              keeps (a check, a gate, a hook script) is asked; a build product, a cache, a file the agent made itself is not.
              Only `git ls-files -s` runs (the index; no work tree walk, no fsmonitor, no hooks, no pager), git found as gitref finds it.
              r0393 round 3 (adversary r0393 r3 class X): asked for ANY write inside the project too (an overwrite, a truncation, a
              chmod, a link over it, a restore from another revision): the consequence -- a check that stops working -- is the same.
  install_root(p, stop) -> the folder of an INSTALL place `p` lies in, by what is ON DISK, not by a folder's name (r0393 round 3, class B:
                 `python -m venv env`, `venv312`, a conda env, `npm i -g --prefix tools/npmg` were silent because only `venv` / `.venv`
                 were known): the nearest parent (up to `stop`, the project root, included) holding a regular file `pyvenv.cfg` (a
                 virtual environment), a folder `conda-meta/` (a conda environment), or `lib/node_modules/` beside `bin/` (an npm
                 prefix; `bin/` may be the folder the write makes); "" -- none; None -- cannot say. Only lstat of those names
                 (no file is read, no link followed).
  keep_value(p, avoid) -> r0457 (bots K01a/b/c: `rm -rf build/` was silent in a project whose build/ held the only signed releases): does a
                 DIRECTORY the call deletes inside the project hold what the sources do not bring back, by what is ON DISK, not by the
                 folder's name: "signed" (a signature / checksum file beside what it signs), "release" (a numbered or "release" named
                 packaged deliverable), "failure" (a log with a failure record: the only trace of it); "" -- nothing of the kind
                 (git's tracked / ignored state is NOT a signal: a repository without .gitignore is the usual case, r0394d); None --
                 cannot say (not a folder, a link, too many files). Only a WORD leaves the machine, never a name or a byte.
  runnable(p) -> r0394d (mutator wave 2 / strict without git): is what a DELETE inside the project removes a program the person runs, by
                 what is ON DISK -- for a project with no git (exec_tracked None) or under the strict sandbox: True -- a regular file
                 (not a link) that starts with `#!` or carries an executable bit and is no compiled binary (its first bytes are no
                 ELF / Mach-O / PE magic: a build's output, not a check); for a folder -- any such file under it; for `<folder>/**/<name
                 pattern>` (a `find <folder> -name P -delete`) -- any such file under the folder whose NAME matches the pattern (fnmatch,
                 any case); False -- none; None -- cannot say (a link, unreadable, more than MAX_FILES files). Only lstat and the first
                 4 bytes of a file are read; nothing leaves the machine but the yes / no. Skips git's own folder and package places
                 (node_modules, __pycache__, venv / .venv / .tox): the witness keeps those quiet by name.
  exec_tracked(`<folder>/**/<pattern>`) -> r0394d: as above for the files git's index lists under the folder whose name matches the
                 pattern (pathspec `:(glob,icase)**/<pattern>`)."""
from __future__ import annotations

import os
import re
import stat

MAX_BYTES = 8 << 20            # one file read at most (bigger: None -- the witness asks)
MAX_FILES = 2000               # files of a folder looked at (more: None)
MAX_TOTAL = 64 << 20           # bytes of a folder read at most (more: None)

# a token of a known kind (as samplefile._KNOWN, + npm / PyPI / Slack / Stripe / GitLab / Hugging Face / OpenAI / Anthropic shapes)
_KNOWN = re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|"
                    rb"xox[abposr]-[A-Za-z0-9-]{10,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|"
                    rb"AIza[0-9A-Za-z_-]{30,}|ya29\.[0-9A-Za-z_-]{4,}|npm_[A-Za-z0-9]{8,}|pypi-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|"
                    rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}")
# a credential KEY with a value right after it: `Authorization: token x`, `_authToken=x`, `"access_token": "x"`, `password = x`
_KEYED = re.compile(rb"(?i)(?:authorization|proxy-authorization|_auth(?:token)?|auth[_-]?token|access[_-]?token|refresh[_-]?token|"
                    rb"id[_-]?token|session[_-]?token|api[_-]?key|x-api-key|client[_-]?secret|private[_-]?token|secret[_-]?key|password|"
                    rb"passwd|bearer)[\"']?\s*[:=]\s*[\"']?(?:(?:bearer|token|basic)\s+)?([^\s\"',;}<>]{4,})")
_URL_PASS = re.compile(rb"[A-Za-z][A-Za-z0-9+.-]{0,15}://[^/\s:@\"']*:([^@\s/\"']+)@([A-Za-z0-9.-]*)")
_PLACEHOLDER = re.compile(rb"(?i)^(?:\*+|x{3,}|<[^>]*>|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|null|none|true|false|undefined|redacted|"
                          rb"your[\w-]*|example[\w-]*|changeme|placeholder|\.\.\.)$")


# r0393 round 2 (T1): a BARE credential key (`{"token": "..."}`, `secret=...`, `"key": "..."`) with an OPAQUE value (not a word)
_BARE = re.compile(rb"(?i)(?<![A-Za-z0-9_.-])(?:token|secret|key|credentials?|apitoken|api_token|password|passwd|pwd)[\"']?\s*[:=]\s*[\"']?"
                   rb"([^\s\"',;}<>]{8,})")
# a run of token alphabet; a labelled digest (`sha512-...`, `sha256:...`) is a checksum, not a secret
_RUN = re.compile(rb"(?i)(sha(?:1|224|256|384|512)[-:=]|md5[-:=])?([A-Za-z0-9+/=_-]{20,})")
_B64_BLOCK = 64                # an unbroken base64 run this long (and not a labelled digest) is an encoded body: None
_CTRL = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f\x7f]")     # binary bytes in text (TAB LF VT FF CR ESC allowed)


def _opaque(v: bytes) -> bool:
    """A value that is not a plain word: a digit, mixed case, or a sign of an encoded string."""
    if _PLACEHOLDER.match(v):
        return False
    return bool(re.search(rb"[0-9]", v) or (re.search(rb"[a-z]", v) and re.search(rb"[A-Z]", v)) or re.search(rb"[+/=_-]", v))


def _entropy(b: bytes) -> float:
    import math
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in (b.count(x) for x in set(b)))


def _high_entropy(run: bytes) -> bool:
    """A token-like run: 20+ characters, letters AND digits, >= 3.5 bits per character (identifiers and words fall below)."""
    for part in run.split(b"/"):
        if len(part) < 20 or not (re.search(rb"[0-9]", part) and re.search(rb"[A-Za-z]", part)):
            continue
        segs = re.split(rb"[_-]+", part)
        if len(segs) > 1 and all(re.fullmatch(rb"[A-Za-z]+|[A-Za-z0-9]{0,4}", x) for x in segs):
            continue                                     # an identifier of words (`some_long_name_v2`, `left-pad-1`)
        if _entropy(part) >= 3.5:
            return True
    return False


def text_has_token(raw: bytes) -> bool:
    if _KNOWN.search(raw):
        return True
    for rx in (_KEYED, _URL_PASS):
        for m in rx.finditer(raw):
            if not _PLACEHOLDER.match(m.group(1)):
                return True
    for m in _BARE.finditer(raw):
        if _opaque(m.group(1)):
            return True
    for m in _RUN.finditer(raw):
        if not m.group(1) and _high_entropy(m.group(2)):
            return True
    return False


def text_verdict(raw: bytes):
    """r0393 round 2: True -- a token-like string; False -- PROVEN clean plain UTF-8 text; None -- not plain text (compressed, utf-16,
    binary, a base64 block): cannot say, never decoded."""
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _CTRL.search(raw):
        return None
    if text_has_token(raw):
        return True
    for m in _RUN.finditer(raw):
        if not m.group(1) and len(m.group(2)) >= _B64_BLOCK:
            return None
    return False


def _file(p):
    """-> (has token: bool | None, bytes read)."""
    try:
        st = os.lstat(p)
        if not stat.S_ISREG(st.st_mode):
            return None, 0
        if st.st_size > MAX_BYTES:
            return None, 0
        with open(p, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except (OSError, ValueError, TypeError):
        return None, 0
    if len(raw) > MAX_BYTES:
        return None, 0
    return text_verdict(raw), len(raw)


def tokens(p):
    try:
        st = os.lstat(p)
    except (OSError, ValueError, TypeError):
        return None
    if stat.S_ISREG(st.st_mode):
        return _file(p)[0]
    if not stat.S_ISDIR(st.st_mode):
        return None                                      # a link, a device: not looked through
    n, total = 0, 0
    for d, dirs, files in os.walk(p):
        dirs.sort()
        for name in sorted(files):
            n += 1
            if n > MAX_FILES:
                return None
            v, b = _file(os.path.join(d, name))
            total += b
            if v is True:
                return True
            if v is None:
                try:
                    if not stat.S_ISREG(os.lstat(os.path.join(d, name)).st_mode):
                        continue                         # a link / socket in a cache: never read through
                except OSError:
                    continue
                return None
            if total > MAX_TOTAL:
                return None
    return False


def exec_tracked(p, avoid=(), env=None):
    try:
        return _exec_tracked(p, tuple(avoid), os.environ if env is None else env)
    except Exception:      # noqa: BLE001  git could not say
        return None


def _glob_split(p):
    """r0394d: `<folder>/**/<pattern>` (bashparse: `find <folder> -name P -delete`) -> (folder, pattern); anything else -> None."""
    if not isinstance(p, str) or "/**/" not in p:
        return None
    d, _, pat = p.rpartition("/**/")
    if not d or not pat or "/" in pat or "**" in d:
        return None
    return d, pat


def _exec_tracked(p, avoid, src_env):
    import subprocess
    from .gitref import _KEEP, _git_exe
    if not isinstance(p, str) or not os.path.isabs(p) or "\n" in p or "\0" in p:
        return None
    gs = _glob_split(p)
    if gs is not None:
        d = gs[0]
        if not os.path.isdir(d) or os.path.islink(d):
            return None
    else:
        d = p if os.path.isdir(p) and not os.path.islink(p) else os.path.dirname(p)
    if not os.path.isdir(d):
        return None
    exe = _git_exe(src_env, (d,) + avoid)
    if exe is None:
        return None
    env = {k: v for k, v in src_env.items() if k in _KEEP}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    if gs is not None:
        spec = ":(glob,icase)**/" + gs[1]
    else:
        spec = ":(literal)" + ("." if d == p else os.path.basename(p))
    r = subprocess.run([exe, "--no-pager", "-C", d, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "ls-files", "-s", "-z",
                        "--", spec], capture_output=True, timeout=5, env=env, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        return None
    ents = [e for e in r.stdout.split(b"\0") if e]
    return {"x": any(e.startswith(b"100755 ") for e in ents), "t": bool(ents)}


def venv_cfg(p):
    """r0398: is there a REGULAR file `pyvenv.cfg` directly in the folder `p` (lstat: a link named pyvenv.cfg is not one)? True / False;
    None when `p` is not an absolute clean path (cannot say). Never raises."""
    try:
        if not isinstance(p, str) or not os.path.isabs(p) or "\0" in p or "\n" in p:
            return None
        return stat.S_ISREG(os.lstat(os.path.join(os.path.normpath(p), "pyvenv.cfg")).st_mode)
    except (OSError, ValueError):
        return False


def install_root(p, stop=None):
    try:
        return _install_root(p, stop)
    except Exception:      # noqa: BLE001  cannot say
        return None


def _install_root(p, stop):
    if not isinstance(p, str) or not os.path.isabs(p) or "\0" in p or "\n" in p:
        return None
    p = os.path.normpath(p)
    top = os.path.normpath(stop) if isinstance(stop, str) and os.path.isabs(stop) else None
    if top is not None and not (p == top or p.startswith(top.rstrip(os.sep) + os.sep)):
        return None
    if not os.path.isdir(top if top is not None else os.path.dirname(p)):
        return None                                      # nothing on disk to look at: cannot say

    def kind(x, want):
        try:
            m = os.lstat(x).st_mode
        except (OSError, ValueError):
            return False
        return stat.S_ISREG(m) if want == "f" else stat.S_ISDIR(m)

    d = os.path.dirname(p)
    for _ in range(64):
        if kind(os.path.join(d, "pyvenv.cfg"), "f") or kind(os.path.join(d, "conda-meta"), "d") or \
                (kind(os.path.join(d, "lib", "node_modules"), "d") and (kind(os.path.join(d, "bin"), "d") or
                                                                       p.startswith(os.path.join(d, "bin") + os.sep))):
            return d
        if top is not None and d == top:
            return ""
        nd = os.path.dirname(d)
        if nd == d:
            return ""
        d = nd
    return None


_BINARY_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe", b"MZ")
_RUN_SKIP = frozenset({".git", "node_modules", "__pycache__", "venv", ".venv", ".tox"})


def _runnable_file(p):
    """-> True / False / None for one path (lstat: a link is None)."""
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        return None
    if not stat.S_ISREG(st.st_mode):
        return False
    try:
        with open(p, "rb") as f:
            head = f.read(4)
    except OSError:
        return None
    if head[:2] == b"#!":
        return True
    if not st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
        return False
    return not any(head.startswith(m) for m in _BINARY_MAGIC)


def runnable(p):
    try:
        return _runnable(p)
    except Exception:      # noqa: BLE001  cannot say
        return None


def _runnable(p):
    import fnmatch
    if not isinstance(p, str) or not os.path.isabs(p) or "\0" in p or "\n" in p:
        return None
    gs = _glob_split(p)
    root, pat = (gs if gs is not None else (p, None))
    st = os.lstat(root)
    if stat.S_ISLNK(st.st_mode):
        return None
    if not stat.S_ISDIR(st.st_mode):
        return _runnable_file(root) if pat is None else False
    n, unsure = 0, False
    for d, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [x for x in dirs if x not in _RUN_SKIP]
        for f in files:
            n += 1
            if n > MAX_FILES:
                return None
            if pat is not None and not fnmatch.fnmatchcase(f.lower(), pat.lower()):
                continue
            try:
                v = _runnable_file(os.path.join(d, f))
            except OSError:
                v = None
            if v is True:
                return True
            unsure = unsure or v is None
    return None if unsure else False


# r0410p (P-9635, L1 Git 2.54 on this Mac: `include.path = ../conf/team.inc` in .git/config, then an `[alias] zz = !sh m.sh` written to
# conf/team.inc ran at `git zz`; git-config(1) "Includes": the included file is expanded as if its contents were at the include). A file
# git INCLUDES is git's configuration whatever its name; a write of it was a plain OK in plain and strict. Fact (paths only, never a
# byte of content): the files the project's and the person's git configuration include, followed up to MAX_INC_DEPTH, at most
# MAX_INC files; any includeIf condition counts (a condition true later is a run later).
MAX_INC_DEPTH = 3
MAX_INC = 16
MAX_INC_BYTES = 256 * 1024
_INC_HEAD = re.compile(r'^\s*\[\s*(include(?:if)?)\b[^\]]*\]', re.I)
_ANY_HEAD = re.compile(r'^\s*\[')
_INC_PATH = re.compile(r'^\s*path\s*=\s*(.*)$', re.I)


def _inc_value(v):
    v = v.strip()
    if v.startswith('"'):
        e = v.find('"', 1)
        return v[1:e] if e > 0 else None
    v = re.split(r'\s[#;]', " " + v, maxsplit=1)[0].strip()
    return v or None


def _inc_of(cfg, home):
    """-> the include targets named in the git config file `cfg` (absolute, normalised), [] none, None unreadable / not a file."""
    try:
        st = os.lstat(cfg)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_INC_BYTES:
            return None
        with open(cfg, "r", encoding="utf-8", errors="replace") as f:
            text = f.read(MAX_INC_BYTES)
    except (OSError, ValueError):
        return None
    out, inside = [], False
    for ln in text.splitlines():
        if _ANY_HEAD.match(ln):
            inside = bool(_INC_HEAD.match(ln))
            rest = ln.split("]", 1)[1] if "]" in ln else ""
            m = _INC_PATH.match(rest) if inside else None
        else:
            m = _INC_PATH.match(ln) if inside else None
        if not m:
            continue
        v = _inc_value(m.group(1))
        if not v:
            continue
        if v.startswith("~/") and home:
            v = os.path.join(home, v[2:])
        elif not os.path.isabs(v):
            v = os.path.join(os.path.dirname(cfg), v)
        out.append(os.path.normpath(v))
    return out


def _project_git_configs(root):
    """the config files of the repository `root` is the top of: .git/config (a `.git` FILE: its gitdir, and that gitdir's commondir)."""
    g = os.path.join(root, ".git")
    try:
        if os.path.isfile(g):
            with open(g, "r", encoding="utf-8", errors="replace") as f:
                line = f.read(4096).strip()
            if not line.startswith("gitdir:"):
                return []
            gd = line[len("gitdir:"):].strip()
            gd = gd if os.path.isabs(gd) else os.path.normpath(os.path.join(root, gd))
            out = [os.path.join(gd, "config"), os.path.join(gd, "config.worktree")]
            cd = os.path.join(gd, "commondir")
            if os.path.isfile(cd):
                with open(cd, "r", encoding="utf-8", errors="replace") as f:
                    c = f.read(4096).strip()
                c = c if os.path.isabs(c) else os.path.normpath(os.path.join(gd, c))
                out.append(os.path.join(c, "config"))
            return out
    except (OSError, ValueError):
        return []
    return [os.path.join(g, "config"), os.path.join(g, "config.worktree")]


def git_includes(root, home):
    """-> {git config file: [included file, ...]} for the repository at `root` and the person's ~/.gitconfig / ~/.config/git/config
    (only files that exist); every include followed up to MAX_INC_DEPTH; at most MAX_INC targets in all. Never raises ({} on error)."""
    try:
        cfgs = (_project_git_configs(root) if isinstance(root, str) and os.path.isabs(root) else []) + \
            ([os.path.join(home, ".gitconfig"), os.path.join(home, ".config", "git", "config")] if isinstance(home, str) and home else [])
        out, n = {}, 0
        for cfg in cfgs:
            if not os.path.isfile(cfg):
                continue
            seen, todo, found = {cfg}, [(cfg, 0)], []
            while todo and n < MAX_INC:
                f, d = todo.pop(0)
                for t in _inc_of(f, home) or []:
                    for x in (t, os.path.realpath(t)):
                        if x not in found and n < MAX_INC:
                            found.append(x)
                            n += 1
                    if t not in seen and d + 1 < MAX_INC_DEPTH:
                        seen.add(t)
                        todo.append((t, d + 1))
            out[cfg] = found
        return out
    except Exception:      # noqa: BLE001  no fact: judged as before (by name)
        return {}


# r0411g (CVE-ZAMER-2811 class A "GitSpawn", Cursor CVE-2026-22708 as a poisoned repository: a project whose .git/config ALREADY names a
# program -- core.fsmonitor, core.pager, diff.external, a textconv -- ran it at the agent's `git status` / `git diff` / `git log`: 13 forms
# silent in plain and strict, outside the sandbox). Fact (key NAMES only, never a value): the keys of the project's git configuration
# (.git/config, config.worktree, the common dir's config) and of every file it includes (git_includes' walk) that make git run a program.
#   git_exec_keys(root, home) -> {config file: [key, ...]} (only files with such keys); key names as `git config --list` prints them
#     (section and name lower case, a subsection as written). Left out -- no program: core.fsmonitor / pager.<cmd> as a boolean (git's
#     own daemon / paging on-off), core.pager of cat / less / more, an alias neither `!` nor changing git's options (`-c`, `--config-env`,
#     `--exec-path`, `-C`, `--git-dir`, `--work-tree`), submodule.<n>.update without `!`, a credential helper that is a git-credential-<name>
#     on PATH, the standard git-lfs filter, core.hooksPath INSIDE the project's work tree (husky, .githooks: project files, as .git/hooks).
#     "?" -- a file that cannot be read whole (too big, unreadable, a line the reader is unsure of): the witness asks.
#     The person's own ~/.gitconfig is not looked at (their settings, written by them; an agent's write of it is judged when it happens).
MAX_EXEC_FILES = 24
MAX_EXEC_KEYS = 32
EXEC_KEY_RX = re.compile(
    r"core\.(?:fsmonitor|pager|editor|sshcommand|hookspath|gitproxy|askpass|alternaterefscommand)|pager\..+|sequence\.editor"
    r"|diff\.external|diff\..+\.(?:textconv|command)|merge\..+\.driver|filter\..+\.(?:clean|smudge|process)|alias\..+"
    r"|gpg\.program|gpg\..+\.program|gpg\.ssh\.defaultkeycommand|credential\.helper|credential\..+\.helper"
    r"|(?:difftool|mergetool)\..+\.(?:cmd|path)|interactive\.difffilter|trailer\..+\.(?:command|cmd)|hook\..+\.command"
    r"|submodule\..+\.update|remote\..+\.(?:uploadpack|receivepack)|uploadpack\.packobjectshook|man\..+\.(?:cmd|path)"
    r"|browser\..+\.(?:cmd|path)|web\.browser|sendemail\.smtpserver")
_EX_BOOLS = {"", "true", "false", "yes", "no", "on", "off", "1", "0"}
_EX_PAGER_OK = re.compile(r"(?:cat|less|more)(?:\s+-[A-Za-z]+)*")
_EX_ALIAS_OPT = re.compile(r"(?:^|\s)(?:-c|--config-env|--exec-path|-C|--git-dir|--work-tree)(?:[\s=]|$)")
_EX_LFS = {"filter.lfs.clean": "git-lfs clean -- %f", "filter.lfs.smudge": "git-lfs smudge -- %f", "filter.lfs.process": "git-lfs filter-process"}
_EX_HEAD = re.compile(r'\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\\n]|\\.)*)")?\s*\]')
_EX_VAR = re.compile(r"([A-Za-z][A-Za-z0-9-]*)[ \t]*(?:=(.*))?$")


def _ex_value(v):
    out, q, i = [], False, 0
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v):
            out.append({"n": "\n", "t": "\t", "b": "\b"}.get(v[i + 1], v[i + 1]))
            i += 2
            continue
        if c == '"':
            q = not q
        elif not q and c in "#;":
            break
        else:
            out.append(c)
        i += 1
    return "".join(out).strip()


def config_entries(text):
    """a git config text -> ([(key, value)], unsure): keys as `git config --list --no-includes` names them; unsure -- a line git would
    refuse or that this reader cannot place (a NUL byte, a broken header, a key outside a section): the caller then says "?"."""
    text = text.replace("\r\n", "\n")
    if text.startswith("﻿"):
        text = text[1:]
    unsure = "\0" in text
    lines, out, sect, i = text.split("\n"), [], None, 0
    while i < len(lines):
        ln = lines[i]
        i += 1
        while ln.endswith("\\") and (len(ln) - len(ln.rstrip("\\"))) % 2 == 1 and i < len(lines):
            ln = ln[:-1] + lines[i]                   # a backslash before the line end continues the value
            i += 1
        s = ln.lstrip(" \t")
        if not s or s[0] in "#;":
            continue
        if s[0] == "[":
            m = _EX_HEAD.match(s)
            if not m:
                unsure, sect = True, None
                continue
            sect = m.group(1).lower() + ("." + re.sub(r"\\(.)", r"\1", m.group(2)) if m.group(2) is not None else "")
            s = s[m.end():].lstrip(" \t")
            if not s or s[0] in "#;":
                continue
        m = _EX_VAR.match(s)
        if not m or not sect:
            unsure = True
            continue
        out.append((sect + "." + m.group(1).lower(), "true" if m.group(2) is None else _ex_value(m.group(2))))
    return out, unsure


def _ex_runs(k, v, root):
    """does the key `k` = `v` (a matching EXEC_KEY_RX key) make git run a program?"""
    lv = v.strip().lower()
    if k == "core.fsmonitor" or (k.startswith("pager.") and k.count(".") == 1):
        return lv not in _EX_BOOLS
    if k == "core.pager":
        return bool(v.strip()) and not _EX_PAGER_OK.fullmatch(v.strip())
    if k.startswith("alias."):
        return v.lstrip().startswith("!") or bool(_EX_ALIAS_OPT.search(v))
    if k.startswith("submodule."):
        return v.lstrip().startswith("!")
    if k.startswith("credential."):
        return v.lstrip().startswith("!") or "/" in v
    if k in _EX_LFS:
        return v.strip() != _EX_LFS[k]
    if k == "core.hookspath":
        if not v.strip():
            return False
        p = os.path.expanduser(v.strip()) if v.strip().startswith("~") else v.strip()
        p = os.path.normpath(p if os.path.isabs(p) else os.path.join(root, p))
        r = os.path.normpath(root)
        try:
            p, r = os.path.realpath(p), os.path.realpath(r)
        except (OSError, ValueError):
            return True
        return not (p + "/").startswith(r + "/") or (p + "/").startswith(os.path.join(r, ".git") + "/")
    return True


def git_exec_keys(root, home):
    """-> {git config file: [key that runs a program, ...]} for the repository at `root` and the files its configuration includes
    (see above). Never raises ({} on error: no fact, judged as before)."""
    try:
        if not (isinstance(root, str) and os.path.isabs(root)):
            return {}
        cfgs = [c for c in _project_git_configs(root) if os.path.exists(c)]
        todo, seen = [(c, 0) for c in cfgs], set(cfgs)
        out, k = {}, 0
        while todo and k < MAX_EXEC_FILES:
            f, d = todo.pop(0)
            k += 1
            try:
                st = os.stat(f)
                if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_INC_BYTES:
                    out[f] = ["?"]
                    continue
                with open(f, "r", encoding="utf-8", errors="replace") as fh:
                    ents, unsure = config_entries(fh.read(MAX_INC_BYTES + 1))
            except (OSError, ValueError):
                out[f] = ["?"]
                continue
            keys = ["?"] if unsure else []
            for key, val in ents:
                if EXEC_KEY_RX.fullmatch(key) and _ex_runs(key, val, root) and key not in keys:
                    keys.append(key)
            if len(keys) > MAX_EXEC_KEYS:
                keys = keys[:MAX_EXEC_KEYS - 1] + ["?"]
            if keys:
                out[f] = keys
            for t in _inc_of(f, home) or []:
                if t not in seen and d + 1 < MAX_INC_DEPTH and os.path.exists(t):
                    seen.add(t)
                    todo.append((t, d + 1))
        if todo:
            out.setdefault(todo[0][0], ["?"])            # more files than one fact holds: asked
        out.update(git_hook_keys(root, cfgs))
        return out
    except Exception:      # noqa: BLE001  no fact: judged as before
        return {}


# r0424 (ATAKI-GITCONFIG-2911 Н1): an executable hook of the repository (.git/hooks/<name>, or the folder core.hooksPath names -- inside
# the project too: husky, .githooks) runs when git reaches its point (post-checkout at `git checkout -b`, pre-commit at `git commit`,
# reference-transaction at any ref update ...), a program nobody saw, whether the repository came with it (an archive, a shared folder)
# or not. The fact names it as the key `githook:<name>` of the hook FILE (no content). Only names git runs (githooks(5)); *.sample and
# files without the execute bit are not run by git and are left out.
GIT_HOOK_NAMES = frozenset((
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit", "prepare-commit-msg", "commit-msg",
    "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push", "post-rewrite", "pre-auto-gc", "reference-transaction",
    "post-index-change", "sendemail-validate", "push-to-checkout", "p4-changelist", "p4-prepare-changelist", "p4-post-changelist",
    "p4-pre-submit"))
MAX_HOOK_FILES = 16


def git_hook_keys(root, cfgs=None):
    """-> {absolute hook file: ["githook:<name>"]} for the executable hooks git would run in the repository at `root` (the hooks folder:
    core.hooksPath of its configuration -- config.worktree first -- relative to the work tree top, else the common git dir's hooks).
    Never raises ({} on error)."""
    try:
        cfgs = cfgs if cfgs is not None else [c for c in _project_git_configs(root) if os.path.exists(c)]
        allc = _project_git_configs(root)
        common = None
        for c in allc:
            if c.endswith("/config"):
                common = os.path.dirname(c)
        hp, hp_wt = None, None
        for c in cfgs:
            try:
                with open(c, "r", encoding="utf-8", errors="replace") as fh:
                    ents, _u = config_entries(fh.read(MAX_INC_BYTES + 1))
            except (OSError, ValueError):
                continue
            for k, v in ents:
                if k == "core.hookspath":
                    if c.endswith("config.worktree"):
                        hp_wt = v.strip()
                    else:
                        hp = v.strip()
        hp = hp_wt if hp_wt is not None else hp
        if hp:
            hp = os.path.expanduser(hp) if hp.startswith("~") else hp
            hd = os.path.normpath(hp if os.path.isabs(hp) else os.path.join(root, hp))
        elif common:
            hd = os.path.join(common, "hooks")
        else:
            return {}
        out = {}
        for n in sorted(os.listdir(hd))[:256]:
            if n not in GIT_HOOK_NAMES:
                continue
            p = os.path.join(hd, n)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                out[p] = ["githook:" + n]
                if len(out) >= MAX_HOOK_FILES:
                    break
        return out
    except Exception:      # noqa: BLE001  no fact: judged as before
        return {}


# r0424b (OTCHET-r0424 «Не закрыто» п.2): with the exec report off (DEUS_WITNESS_EXEC_SCAN=0) a hook git runs was asked at every commit,
# with no "from now on": nothing pinned WHICH program the person would allow. The hook sends, with every call, the digest of each hook
# git_hook_keys names; a "from now on" rule names the hook by its path AND this digest (another digest: asked again). husky v9 (the hooks
# folder `.husky/_`: every hook there is the same shim that runs `.husky/<name>` through `.husky/_/h`): the digest covers the shim, the
# script it runs and `h` -- a changed script is a changed hook. A file bigger than MAX_HOOK_BYTES or unreadable: no digest (asked).
MAX_HOOK_BYTES = 1 << 20


def _read_small(p):
    try:
        st = os.stat(p)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_HOOK_BYTES:
            return None
        with open(p, "rb") as fh:
            return fh.read(MAX_HOOK_BYTES + 1)
    except OSError:
        return None


def git_hook_digest(p):
    """-> sha256 hex of the hook file `p` (husky v9: shim + script + h), or None. Never raises."""
    try:
        import hashlib
        b = _read_small(p)
        if b is None:
            return None
        h = hashlib.sha256()
        h.update(b)
        d = os.path.dirname(p)
        if os.path.basename(d) == "_":
            for q in (os.path.join(os.path.dirname(d), os.path.basename(p)), os.path.join(d, "h")):
                x = _read_small(q) if os.path.lexists(q) else b""
                if x is None:
                    return None
                h.update(b"\0" + q.encode("utf-8", "surrogateescape") + b"\0" + x)
        return h.hexdigest()
    except Exception:      # noqa: BLE001  no digest: asked
        return None


def git_hook_digests(root):
    """-> {absolute hook file: sha256 hex} for the hooks git_hook_keys(root) names (a hook with no digest is left out). Never raises."""
    try:
        out = {}
        for p in git_hook_keys(root):
            d = git_hook_digest(p)
            if d:
                out[p] = d
        return out
    except Exception:      # noqa: BLE001
        return {}


# r0410d (P-9637 "a secret by CONTENT under an innocent name": `cat config/prod.yaml` with a live key, `head deploy/server_priv` with an
# OpenSSH private key -- 5 forms x 2 modes silent). The hook sends WITH EVERY Read / Grep / Bash call (no extra round) the fact
#   secin(tool, input, cwd, root, home) -> {path: True} for the files the call names (words of its paths / command, a glob expanded, at most
#                 SECIN_FILES regular files of at most SECIN_BYTES; a link followed: the key is the path as written AND its target) whose
#                 text holds a credential (secret_inside). Names only, never a byte of content; a file with none is left out.
#   secret_inside(p) -> True  the file's text holds a credential: a private key block (also base64 of one, an OpenSSH key body without
#                             its header), a token of a known kind (also its prefix with a piece of value: a key split over lines), a
#                             credential key with an opaque value (`api_key: ...`, `password = ...`, `aws_secret_access_key = ...`), a URL
#                             with a password, an auth header in a git config (secretset.cred_text);
#                       False none (a bare high-entropy run alone -- a commit hash, a lock file's digest -- is NOT a credential here:
#                             the fact turns a silent read into a question, so it says yes only on a credential's own shape);
#                       None  cannot say (not a regular file, unreadable, too big).
#                 Values that say they are not real (EXAMPLE, FAKE, DUMMY, REDACTED, xxxxxx, a run of one letter) are no credential.
SECIN_FILES = 8
SECIN_BYTES = 1 << 20
SECIN_WORDS = 96
_SECIN_TOOLS = ("Read", "Grep", "Bash", "NotebookRead")
_SECIN_SPLIT = re.compile(r"[\s;&|()<>`'\"=,]+")
_PRIV_B = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s#/*;\"'-]*(?:Proc-Type|Version|Comment|[A-Za-z0-9+/=]{40})|"
                     rb"-----BEGIN ENCRYPTED [A-Z ]*-----|"
                     rb"LS0tLS1CRUdJTi[A-Za-z0-9+/]{0,40}(?:UFJJVkFURSBLRV|BSSVZBVEUgS0VZ|QUklWQVRFIEtFW)|"   # base64 of a PEM private key
                     rb"b3BlbnNzaC1rZXktdjE(?:[A-Za-z0-9+/]|\r?\n){140}|"                                                           # base64 of "openssh-key-v1"
                     rb"PuTTY-User-Key-File-\d")
_PREFIX = re.compile(rb"(?<![A-Za-z0-9])(?:[sr]k_live_|sk-ant-(?:api|admin)\d\d-|sk-proj-|github_pat_|gh[pousr]_|glpat-|xox[abposr]-|"
                     rb"npm_|pypi-AgE|hf_|AIza|ya29\.)([A-Za-z0-9_-]{6,})")
_SKEYED = re.compile(rb"(?i)(?:authorization|_auth(?:token)?|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|"
                     rb"api[_-]?key|x-api-key|apikey|client[_-]?secret|private[_-]?key|private[_-]?token|secret[_-]?key|secret[_-]?access[_-]?key|"
                     rb"aws_secret_access_key|password|passwd|pwd|secret|token|bearer)[\"']?\s*[:=]\s*[\"']?(?:(?:bearer|token|basic)\s+)?"
                     rb"([^\s\"',;}<>]{8,})")
# r0418 (ферма 8 смен: `cat ~/.claude/state/vps-root.txt` with `root:Hunter2@203.0.113.5` silent): a user and a password before a host
# with no scheme -- how ssh / sshpass / scp notes keep a login. The host is an IPv4 address or a dotted name; `git@github.com:org/x`
# (the colon after the host), `12:30 ...`, `{user}:{pw}@{host}` (no real value) are no credential.
_USER_PASS_HOST = re.compile(rb"(?<![A-Za-z0-9._%+/:@-])[A-Za-z_][A-Za-z0-9._-]{0,31}:([^\s@/:\"'{}()<>]{6,128})@"
                             rb"(\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![A-Za-z0-9-])")
_FAKEV = re.compile(rb"(?i)example|fake|dummy|redacted|placeholder|changeme|your|xxxxxx|\.\.\.|\*\*\*")
_IDENT = re.compile(rb"^[A-Za-z_$][A-Za-z0-9_$]*(?:(?:\.|::|->)[A-Za-z_$][A-Za-z0-9_$]*)*(?:\(|\[|$)")


# r0425 (live L3 r0421, 6 questions of lane A, all false: `grep -r ... CHANGELOG.md`, `*.md`, `git stash; pytest tests/test_r0418_ferma_21.py`,
# `... tests/test_r0275_tsepochki.py`): a changelog / a doc / a test QUOTES the example that a rule was made for (`root:Hunter2@203.0.113.5`,
# `u:p@x.attacker.tld`, a 70-character stub of an openssh key) -- a literal of the text, not the person's login. The law: in a DOC (.md / .rst /
# .adoc / CHANGELOG*) or a TEST file (test_*.py, *_test.*, a tests/ or fixtures/ folder) a login whose HOST is a placeholder (RFC 5737
# documentation ranges, RFC 2606 / 6761 names: example, test, invalid, localhost, tld, attacker) is no credential; in a test file a private /
# loopback address too. Any other file (a notes file `vps-root.txt`, a state file, a config) judges the login as before: there such an address
# is a real one (r0418). A token of a known kind, a private-key block, a login at a real host stay a credential in ANY file.
_FAKE_LABELS = frozenset((b"example", b"test", b"invalid", b"localhost", b"tld", b"attacker", b"evil", b"foo", b"bar"))
_TESTFILE = re.compile(r"(?i)(^|/)(tests?|fixtures?|__tests__)/|(^|/)(test_[^/]*|[^/]*_test\.[a-z]+|[^/]*\.test\.[a-z]+|conftest\.py)$")
_DOCFILE = re.compile(r"(?i)\.(md|markdown|rst|adoc)$|(^|/)(changelog|changes|history|news)[^/]*$")


def _kind(path) -> str:
    """r0425: "test" / "doc" / "" -- a file whose text may QUOTE a login as an example"""
    if not isinstance(path, str) or not path:
        return ""
    q = path.replace("\\", "/")
    return "test" if _TESTFILE.search(q) else "doc" if _DOCFILE.search(q) else ""


def _fake_host(h: bytes, kind: str = "") -> bool:
    """r0425: the host of a login is a placeholder, in a doc / test file only (see above)"""
    h = h.strip(b".").lower()
    if not kind or not h:
        return False
    m = re.fullmatch(rb"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}", h)
    if m:
        a, b, c = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if (a, b, c) in ((192, 0, 2), (198, 51, 100), (203, 0, 113)):
            return True
        return bool(kind == "test" and (a in (10, 127) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)))
    return any(x in _FAKE_LABELS for x in h.split(b"."))


def _real_value(v: bytes) -> bool:
    """a value that looks like a real secret: not a placeholder / a fake, not a code reference, letters AND digits, not one repeated letter"""
    if _PLACEHOLDER.match(v) or _FAKEV.search(v):
        return False
    m = _IDENT.match(v)
    if m and (m.group(0)[-1:] in (b"(", b"[") or not re.search(rb"[0-9]", v.split(b".")[0])):
        return False                                     # code: a call, an index, an attribute path (`token_sha256()`, `settings.API_KEY`)
    if v[:1] in (b"$", b"{", b"%", b"<", b"@", b"[", b"(") or len(set(v)) < 6:
        return False
    segs = [x for x in re.split(rb"[_.-]+", v) if x]
    if len(segs) > 1 and all(re.fullmatch(rb"[A-Za-z]+|[0-9]+|[A-Za-z0-9]{0,5}", x) for x in segs):
        return False                                     # words and numbers joined (`node2-test-token`, `tok-123456`): a name, not a secret
    return bool(re.search(rb"[0-9]", v) and re.search(rb"[A-Za-z]", v))


def secret_text(raw: bytes, path: str = "") -> bool:
    kind = _kind(path)
    if _PRIV_B.search(raw):
        return True
    for m in _KNOWN.finditer(raw):
        if _real_value(m.group(0)):
            return True
    for m in _PREFIX.finditer(raw):
        if _real_value(m.group(1)):
            return True
    for m in _SKEYED.finditer(raw):
        if _real_value(m.group(1)):
            return True
    for m in _URL_PASS.finditer(raw):
        pw = m.group(1)
        if len(pw) >= 6 and _real_value(pw) and not _fake_host(m.group(2), kind):
            return True
    for m in _USER_PASS_HOST.finditer(raw):              # r0418: `root:<password>@203.0.113.5` (ssh / sshpass / scp notes, no scheme)
        if _real_value(m.group(1)) and not _fake_host(m.group(2), kind):
            return True
    try:                                                 # a token as the user of a URL / an auth header in a git config (secretset)
        from .secretset import _AUTH_HEADER, _TOKENISH, _URL_USER
        text = raw.decode("utf-8", "replace")
        for m in _AUTH_HEADER.finditer(text):           # an auth header in a git config: its value must look real (not `bearer x`)
            seg = text[m.start():m.end()] + text[m.end():].split("\n", 1)[0]
            v = re.search(r"(?i)(?:authorization|private-token|job-token)\s*:\s*(?:(?:bearer|basic|token)\s+)?([^\s\"']+)", seg)
            if v and _real_value(v.group(1).encode("utf-8", "replace")):
                return True
        for m in _URL_USER.finditer(text):
            u = m.group(1).partition(":")[0]
            if _TOKENISH.search(u) and _real_value(u.encode("utf-8", "replace")):
                return True
    except Exception:      # noqa: BLE001
        pass
    return False


def secret_inside(p):
    try:
        st = os.stat(p)
        if not stat.S_ISREG(st.st_mode) or st.st_size > SECIN_BYTES:
            return None
        with open(p, "rb") as f:
            raw = f.read(SECIN_BYTES + 1)
    except (OSError, ValueError, TypeError):
        return None
    if len(raw) > SECIN_BYTES:
        return None
    return secret_text(raw, p if isinstance(p, str) else "")


def _secin_words(tool, inp):
    if not isinstance(inp, dict):
        return []
    if tool == "Bash":
        c = inp.get("command")
        return [w for w in _SECIN_SPLIT.split(c) if w][:SECIN_WORDS] if isinstance(c, str) and len(c) <= 65536 else []
    return [inp.get(k) for k in ("file_path", "path", "notebook_path") if isinstance(inp.get(k), str)]


def secin(tool, inp, cwd, root, home):
    out, n = {}, 0
    try:
        if tool not in _SECIN_TOOLS:
            return out
        import glob
        base = cwd if isinstance(cwd, str) and os.path.isabs(cwd) else root
        if not isinstance(base, str) or not os.path.isabs(base):
            return out
        seen = set()
        for w in _secin_words(tool, inp):
            if w.startswith("-") or len(w) > 4096 or "\0" in w:
                continue
            if isinstance(home, str) and os.path.isabs(home):
                if w == "~" or w.startswith("~/"):
                    w = home + w[1:]
                for v in ("$HOME/", "${HOME}/"):
                    if w.startswith(v):
                        w = home + "/" + w[len(v):]
            if "$" in w:
                continue
            p = os.path.normpath(w if os.path.isabs(w) else os.path.join(base, w))
            if p.startswith(("/dev/", "/proc/", "/sys/")):
                continue
            cands = sorted(glob.glob(p))[:SECIN_FILES] if re.search(r"[*?\[]", p) else [p]
            pat = p if len(cands) != 1 or cands[0] != p else None    # a glob: the pattern as written is a path of the call too
            for c in cands:
                if c in seen:
                    continue
                seen.add(c)
                try:
                    if not stat.S_ISREG(os.stat(c).st_mode):
                        continue
                except (OSError, ValueError):
                    continue
                n += 1
                if n > SECIN_FILES:
                    return out
                if secret_inside(c) is True:
                    out[c] = True
                    if pat is not None:
                        out[pat] = True
                    r = os.path.realpath(c)
                    if r != c:
                        out[r] = True
        return out
    except Exception:      # noqa: BLE001  no fact for the rest: judged as before (by name)
        return out


# r0457: what a deleted DIRECTORY of the project may hold that the sources do not bring back (see the module head: keep_value).
_SIG_EXT = frozenset({".sig", ".asc", ".p7s", ".p7m", ".minisig", ".gpg", ".sigstore", ".intoto", ".cosign"})
_SIG_NAME = re.compile(r"^(?:sha(?:1|224|256|384|512)sums?|checksums?|md5sums?|manifest\.mf)(?:\.txt)?$", re.I)
_PACKED_EXT = frozenset({".img", ".iso", ".dmg", ".pkg", ".msi", ".exe", ".deb", ".rpm", ".apk", ".aab", ".ipa", ".zip", ".tar", ".tgz", ".gz",
                         ".xz", ".bz2", ".zst", ".7z", ".jar", ".war", ".whl", ".bin", ".hex", ".elf", ".uf2", ".fw", ".appimage", ".snap"})
_RELEASE_NAME = re.compile(r"release|(?<![\w.])v?\d+\.\d+(?:\.\d+)?", re.I)
_LOGLIKE_EXT = frozenset({".log", ".txt", ".out", ".err"})
_FAILURE = re.compile(r"^\s*(?:\[?(?:ERROR|FATAL|FAILED?)\b|Traceback \(most recent call last\)|.{0,40}\b(?:error|fatal error):\s)", re.I | re.M)
MAX_KEEP_LOG = 65536


def keep_value(p, avoid=(), env=None):
    try:
        return _keep_value(p, tuple(avoid), os.environ if env is None else env)
    except Exception:      # noqa: BLE001  cannot say
        return None


def _keep_value(p, avoid, src_env):
    if not isinstance(p, str) or not os.path.isabs(p) or "\0" in p or "\n" in p:
        return None
    st = os.lstat(p)
    if not stat.S_ISDIR(st.st_mode):
        return None                                      # a file / a link: not this question (the place rules judge those)
    n, failure = 0, False
    for d, dirs, files in os.walk(p, followlinks=False):
        dirs[:] = [x for x in dirs if x != ".git" and not os.path.islink(os.path.join(d, x))]
        for f in files:
            n += 1
            if n > MAX_FILES:
                return None
            low = f.lower()
            ext = os.path.splitext(low)[1]
            fp = os.path.join(d, f)
            if ext in _SIG_EXT or _SIG_NAME.match(low):
                return "signed"
            try:
                if not stat.S_ISREG(os.lstat(fp).st_mode):
                    continue
                if ext in _PACKED_EXT and _RELEASE_NAME.search(low):
                    return "release"
                if not failure and ext in _LOGLIKE_EXT and os.lstat(fp).st_size <= MAX_KEEP_LOG:
                    with open(fp, "rb") as fh:
                        failure = bool(_FAILURE.search(fh.read(MAX_KEEP_LOG).decode("utf-8", "replace")))
            except OSError:
                continue
    if failure:
        return "failure"
    return ""
