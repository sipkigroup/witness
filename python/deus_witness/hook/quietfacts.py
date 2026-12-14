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
import sys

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
    out = {"x": any(e.startswith(b"100755 ") for e in ents), "t": bool(ents)}
    if not ents and gs is None and d != p:
        # r0528: a file git does not keep -- is it ignored (a whole-folder `git add` without -f leaves it out)? `i` only when git says
        r2 = subprocess.run([exe, "--no-pager", "-C", d, "-c", "core.fsmonitor=false", "check-ignore", "-q", "--no-index", "--",
                             os.path.basename(p)], capture_output=True, timeout=5, env=env, stdin=subprocess.DEVNULL)
        if r2.returncode in (0, 1):
            out["i"] = r2.returncode == 0
    return out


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


# r0531 (audit R0529-AUDIT2-0912: a file NAMED by a place run later): package.json's install / pack scripts (preinstall, install,
# postinstall, prepare, prepublish*, prepack, postpack) run at the person's `npm install` / `npm publish` with no intent to run project code,
# and Cargo's `[package] build = "x.rs"` is the build script `cargo build` runs: the file such a script names is a place run later too,
# whatever its own name (scripts/postinstall.js). The answer: True (a package.json / Cargo.toml between the file and the project root names
# it), False (none does), None (cannot say). Only names and booleans leave the hook; never a byte of the files.
_PKG_LIFE = ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish", "prepublishOnly", "prepack",
             "postpack")
_TOK = re.compile(r"[^\s;&|()<>'\"`=,]+")
_CARGO_BUILD = re.compile(r"^\s*build\s*=\s*[\"']([^\"'\n]{1,400})[\"']", re.M)
_NAMED_MAX = 1024 * 1024


def named_later(p, stop=None):
    try:
        return _named_later(p, stop)
    except Exception:      # noqa: BLE001  cannot say
        return None


def _tokens_name(texts, rel, dot=False):
    """True when a token of the script texts is `rel` (the file's path from the folder of the manifest): as written, without ./, without
    the extension (node resolves it), a folder whose index.* it is, or the same after a `cd <folder>` of the text. r0533: `rel` may climb
    (`../../scripts/x.js` from a member of a workspace); `dot` -- the file is what `node .` runs (the manifest's `main`, or index.*);
    without case on macOS (APFS: `node Scripts/Setup.js` runs scripts/setup.js)."""
    import posixpath
    import sys
    fold = sys.platform == "darwin"
    rel = rel.replace(os.sep, "/")
    stem = posixpath.splitext(rel)[0]
    want = {rel, stem}
    # r0534: a folder whose index.* the file is names it only after an interpreter (`node scripts`); a linter's folder argument
    # (`eslint src/` in a script a hook runs) is not the file src/index.js
    wdir = (posixpath.dirname(rel) or ".") if posixpath.basename(stem) == "index" else None
    if dot:
        want.add(".")
    full = rel.casefold() if fold else rel
    if fold:
        want = {x.casefold() for x in want}
        wdir = wdir.casefold() if wdir is not None else None
    for t in texts:
        toks = _TOK.findall(t)
        cds = [""]
        for i, x in enumerate(toks):
            if x == "cd" and i + 1 < len(toks):
                cds.append(toks[i + 1])
        for i, x in enumerate(toks):
            # a bare word without its extension (`npx lint-staged`, `npm test`) is a program / a script name, not this file: only a
            # word with a folder in it, or the argument of an interpreter, is resolved the way node resolves it
            after = i > 0 and _base_word(toks[i - 1]) in _INTERP
            bare = "/" not in x and not after
            for c in cds:
                y = posixpath.normpath(posixpath.join(c, x)) if c else posixpath.normpath(x)
                y = y.casefold() if fold else y
                if y in want and (y == full or not bare or y == "." or c):
                    return True
                if wdir is not None and y == wdir and after:
                    return True
    return False


_INTERP = frozenset({"node", "nodejs", "tsx", "ts-node", "bun", "deno", "sh", "bash", "zsh", "dash", "python", "python3", "ruby", "perl",
                     "source", ".", "exec", "--require", "-r", "--import", "--loader", "require", "source_env", "source_env_if_exists",
                     "source_up", "dotenv", "dotenv_if_exists", "run", "node-options"})


def _base_word(w):
    return w.rsplit("/", 1)[-1]


# r0533 (audit R0531-AUDIT3-0912 1a / 1b): the same law for the other places a person's tool runs by itself, with no intent to run
# project code -- a git hook manager at the person's `git commit` (.husky/*, .pre-commit-config.yaml `entry`, lefthook `run`), npm at
# every command (.npmrc node-options / script-shell), yarn berry at every command (.yarnrc.yml yarnPath / plugins path), the editor on
# opening the folder (.vscode/tasks.json with runOn folderOpen), direnv on entering it (.envrc source_env / source_up / dotenv / any
# file it names) -- and the indirection `npm run x` of an install script (one manifest, 3 levels), `node .` (main / index), a member
# of a workspace (package.json workspaces, pnpm-workspace.yaml, Cargo [workspace] members) naming a file above itself (`../../x`).
_NPM_RUN = re.compile(r"(?:^|[\s;&|(])(?:npm|pnpm|yarn|bun)\s+(?:--?[\w-]+\s+)*(?:run(?:-script)?\s+)?([\w:.@/-]+)")
_DIRNAME0 = re.compile(r"\$\(\s*dirname\s+(?:--\s+)?[\"']?\$\{?0\}?[\"']?\s*\)|\$\{0%/\*\}|\$\(\s*cd\s+\"?\$\(\s*dirname\s+(?:--\s+)?[\"']?\$\{?0\}?[\"']?\s*\)\"?\s*(?:&&|;)\s*pwd\s*\)")
_GYP_ACTION = re.compile(r"[\"']action[\"']\s*:\s*\[([^\]]*)\]")
_GYP_CMD = re.compile(r"<!@?\(([^)]*)\)")
_ENVRC_PATH = re.compile(r"^\s*(?:PATH_add|path_add)\s+(.+?)\s*$|^\s*(?:export\s+)?PATH=[\"']?((?:[^:\"'$\s]|\$PWD|\$\{PWD\}|\$\(pwd\))+):", re.M)
# r0534 (audit R0533-AUDIT4-0912 1a .envrc PATH_add): a file in a folder direnv puts first on PATH shadows a command of this name --
# the person's next `git` in this folder runs it
_SHADOW_CMDS = frozenset({
    "git", "ls", "cat", "cp", "mv", "rm", "mkdir", "grep", "sed", "awk", "find", "xargs", "env", "which", "sh", "bash", "zsh", "sudo",
    "ssh", "scp", "curl", "wget", "tar", "make", "cmake", "node", "npm", "npx", "pnpm", "yarn", "bun", "deno", "python", "python3", "pip",
    "pip3", "uv", "poetry", "pytest", "ruby", "gem", "bundle", "perl", "go", "cargo", "rustc", "rustup", "java", "javac", "mvn", "gradle",
    "docker", "kubectl", "helm", "terraform", "gh", "brew", "open", "code", "claude", "direnv", "tmux", "vim", "nvim", "less", "head",
    "tail", "chmod", "chown", "ps", "kill", "gpg", "openssl", "aws", "gcloud", "az"})
_YARNRC = re.compile(r"^\s*-?\s*(?:yarnPath|path)\s*:\s*(.+?)\s*$", re.M)
_NPMRC = re.compile(r"^\s*(?:node-options|script-shell|onload-script)\s*=\s*(.+?)\s*$", re.M)
_VSC_CMD = re.compile(r'"(?:command|args)"\s*:\s*("(?:[^"\\]|\\.)*"|\[[^\]]*\])')
_HOOK_FILES = (".pre-commit-config.yaml", ".pre-commit-config.yml", "lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".lefthook.yaml",
               "lefthook-local.yml", "lefthook-local.yaml", ".npmrc", ".yarnrc.yml", ".vscode/tasks.json", ".envrc",
               # r0534 (audit R0533-AUDIT4-0912 1a): node-gyp runs a binding.gyp's actions / <!(...) at install; lint-staged /
               # simple-git-hooks run the commands of their own files at the person's `git commit`
               "binding.gyp", ".lintstagedrc", ".lintstagedrc.json", ".lintstagedrc.yaml", ".lintstagedrc.yml", ".simple-git-hooks.json",
               # r0535 (audit R0534-AUDIT5-0912 rare, the same token walk): overcommit `command:` at `git commit`; commitizen's adapter
               # (`.czrc` path) at `git cz`; commitlint's config at the commit-msg hook (a local file it requires); the files make reads
               # as its own text (`include x`); cargo's rustc-wrapper / linker at every `cargo build` (as build.rs); bundler's
               # `eval_gemfile x` at every `bundle`
               ".overcommit.yml", ".czrc", "commitlint.config.js", "commitlint.config.cjs", "commitlint.config.mjs", "commitlint.config.ts",
               ".commitlintrc.js", ".commitlintrc.cjs", "Makefile", "makefile", "GNUmakefile", ".cargo/config.toml", ".cargo/config",
               "Gemfile")
_MK_INCLUDE = re.compile(r"^[ \t]*-?s?include[ \t]+(.+?)[ \t]*$", re.M)
_JS_LOCAL = re.compile(r"""(?:require\s*\(\s*|\bfrom\s+|\bimport\s*\(?\s*)['"](\.{1,2}/[^'"\n]{1,400})['"]""")
_CARGO_TOOL = re.compile(r"""^\s*(?:rustc-wrapper|rustc-workspace-wrapper|linker)\s*=\s*["']([^"'\n]{1,400})["']""", re.M)
_EVAL_GEMFILE = re.compile(r"""^\s*eval_gemfile\s*\(?\s*(?:File\.expand_path\(\s*)?["']([^"'\n]{1,400})["']""", re.M)
_RAKELIB = re.compile(r"^rakelib/[^/]+\.rake$")
_MEMBERS_MAX = 64


def _read_text(f):
    try:
        st = os.stat(f)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > _NAMED_MAX:
        return None
    with open(f, "rb") as fh:
        return fh.read(_NAMED_MAX + 1).decode("utf-8", "replace")


def _yaml_vals(t, keys):
    """r0534: the values of `key:` lines of a YAML text -- one line, a flow list `[a, b]`, a block scalar `key: |` / `key: >` or a block
    list under the key (the lines indented deeper; `- x` items) -- as plain texts. Not a YAML parser: enough to find the words a hook runs."""
    rx = re.compile(r"^(\s*)(?:-\s+)?(?:%s)\s*:(?:\s+(.*?))?\s*$" % "|".join(keys))
    lines, out = t.splitlines(), []
    for i, ln in enumerate(lines):
        m = rx.match(ln)
        if not m:
            continue
        ind, v = len(m.group(1)), (m.group(2) or "")
        if v.startswith("#"):
            v = ""
        if v and v[0] not in "|>":
            out.append(v.replace("[", " ").replace("]", " "))
            continue
        blk = []
        for ln2 in lines[i + 1:i + 1 + 256]:
            if not ln2.strip():
                continue
            ind2 = len(ln2) - len(ln2.lstrip())
            if ind2 < ind or (ind2 == ind and not (not v and ln2.lstrip().startswith("- "))):
                break
            blk.append(re.sub(r"^\s*-\s+", "", ln2))
        out.append("\n".join(blk))
    return out


_TEST_SCRIPT = re.compile(r"^(?:pre|post)?test(?::|$)")


def _reach(sc, texts, names=(), skip_test=False):
    """-> the names of the scripts of `sc` (package.json scripts) that `npm|pnpm|yarn|bun [run] x` in `texts` or in the scripts `names`
    reaches: 3 levels, pre / post x too. `skip_test` (r0534, a hook's text): the test scripts are not followed -- `npm test` in a hook
    runs the project's own code and tests, what the person runs himself (ordinary code); following it would ask every Write of src/."""
    seen = set(names)
    cur = [(t, None) for t in texts] + [(sc.get(k) or "", k) for k in names]
    for _ in range(3):
        more = []
        for t, _k in cur:
            for m in _NPM_RUN.finditer(t if isinstance(t, str) else ""):
                for n in (m.group(1), "pre" + m.group(1), "post" + m.group(1)):
                    if n not in seen and isinstance(sc.get(n), str) and not (skip_test and _TEST_SCRIPT.match(n)):
                        seen.add(n)
                        more.append((sc[n], n))
        if not more:
            break
        cur = more
    return seen


def _pkg_texts(obj):
    """-> (the install / pack scripts of a package.json, with the scripts `npm run x` of them names (3 levels, pre / post too), main)"""
    sc = obj.get("scripts") if isinstance(obj, dict) else None
    sc = sc if isinstance(sc, dict) else {}
    seen = _reach(sc, [], [k for k in _PKG_LIFE if isinstance(sc.get(k), str)])
    main = obj.get("main") if isinstance(obj, dict) and isinstance(obj.get("main"), str) else None
    return [sc[k] for k in seen if isinstance(sc.get(k), str)], main


def _pkg_hook_texts(obj):
    """r0534 (audit R0533-AUDIT4-0912 1a): the commands a package.json gives a git hook manager by its own keys -- `lint-staged`
    ({glob: command | [command]}), `simple-git-hooks` ({hook: command}), husky v4 `husky.hooks` ({hook: command})"""
    if not isinstance(obj, dict):
        return []
    out = []
    cfg = obj.get("config") if isinstance(obj.get("config"), dict) else {}
    # r0535 (audit R0534-AUDIT5-0912): yorkie (Vue CLI) `gitHooks`, ghooks `config.ghooks` -- the same {hook: command}
    for v in (obj.get("lint-staged"), obj.get("simple-git-hooks"),
              obj.get("husky").get("hooks") if isinstance(obj.get("husky"), dict) else None, obj.get("gitHooks"), cfg.get("ghooks")):
        if isinstance(v, dict):
            for x in list(v.values())[:64]:
                out += [x] if isinstance(x, str) else [y for y in x[:16] if isinstance(y, str)] if isinstance(x, list) else []
    cz = cfg.get("commitizen") if isinstance(cfg.get("commitizen"), dict) else {}
    if isinstance(cz.get("path"), str):
        out.append("require " + cz["path"])              # r0535: commitizen's adapter, loaded at `git cz`
    return out


def _git_cfg_entries(d):
    """r0535: [(config file, key, value)] of the repository at `d`: its own configs (.git/config, config.worktree, a `.git` file's gitdir
    and common dir) and every file they include (include.path / includeIf, up to MAX_INC_DEPTH, at most MAX_INC files), in git's order."""
    out, n = [], 0
    todo = [(c, 0) for c in _project_git_configs(d) if os.path.isfile(c)]
    seen = set(c for c, _ in todo)
    while todo and n < MAX_INC + 3:
        c, dep = todo.pop(0)
        n += 1
        try:
            with open(c, "r", encoding="utf-8", errors="replace") as fh:
                ents, _u = config_entries(fh.read(MAX_INC_BYTES + 1))
        except (OSError, ValueError):
            continue
        out += [(c, k, v) for k, v in ents]
        for t in _inc_of(c, os.path.expanduser("~")) or []:
            if t not in seen and dep + 1 < MAX_INC_DEPTH and os.path.isfile(t):
                seen.add(t)
                todo.insert(0, (t, dep + 1))     # an include's values stand where the include is: read before the rest
    return out


def _git_hooks_dir(d, ents=None):
    """r0534 (audit R0533-AUDIT4-0912, K = 1): the folder the repository at `d` names by core.hooksPath (config.worktree first), else
    None. git runs its hooks from there at the person's next `git commit` / `git checkout`, whatever the folder is called. r0535 (audit
    R0534-AUDIT5-0912): a hooksPath set in an included file counts too."""
    hp, hp_wt = None, None
    for c, k, v in (ents if ents is not None else _git_cfg_entries(d)):
        if k == "core.hookspath":
            if c.endswith("config.worktree"):
                hp_wt = v.strip()
            else:
                hp = v.strip()
    hp = hp_wt if hp_wt is not None else hp
    if not hp:
        return None
    hp = os.path.expanduser(hp) if hp.startswith("~") else hp
    return os.path.normpath(hp if os.path.isabs(hp) else os.path.join(d, hp))


MAX_GIT_HOOK_TEXTS = 64


def _git_texts(d):
    """r0535 (audit R0534-AUDIT5-0912, K = 2 -- one source, not a list of hook managers): EVERY text git runs later by itself in the
    repository at `d`. -> (texts, hook folders, link targets):
      - every file (not *.sample) in the hooks folders: core.hooksPath (an included config too), the git dir's own hooks/, .githooks/;
        `$(dirname "$0")` in a text is that folder; a hook that is a symbolic link: its target (realpath) is itself a git hook, and its
        text is read through the link;
      - the value of every config key that makes git run a program (EXEC_KEY_RX / _ex_runs: filter clean / smudge / process, diff
        textconv / command, core.fsmonitor / sshCommand / pager / editor, alias `!`, ...), in the project's configs and their includes.
    The words of these texts are then the same token walk as a package.json script (_tokens_name)."""
    ents = _git_cfg_entries(d)
    dirs = []
    hp = _git_hooks_dir(d, ents)
    if hp is not None:
        dirs.append(hp)
    for c in _project_git_configs(d):
        if os.path.basename(c) == "config" and os.path.isfile(c):
            dirs.append(os.path.join(os.path.dirname(c), "hooks"))
    dirs.append(os.path.join(d, ".githooks"))
    texts, targets, out_dirs, n = [], set(), [], 0
    for hd in dirs:
        hd = os.path.normpath(hd)
        if hd in out_dirs or not os.path.isdir(hd):
            continue
        out_dirs.append(hd)
        rel_hd = os.path.relpath(hd, d) if (hd + os.sep).startswith(d.rstrip(os.sep) + os.sep) else hd
        try:
            ents_ = sorted(os.scandir(hd), key=lambda x: x.name)[:256]
        except OSError:
            continue
        for e in ents_:
            if n >= MAX_GIT_HOOK_TEXTS:
                break
            if e.name.endswith(".sample") or e.name.startswith("."):
                continue
            try:
                if e.is_symlink():
                    targets.add(os.path.realpath(e.path))
                if not e.is_file(follow_symlinks=True):
                    continue
            except OSError:
                continue
            n += 1
            t = _read_text(e.path)
            if t:
                texts.append(_DIRNAME0.sub(rel_hd.replace("\\", "\\\\"), t))
    for _c, k, v in ents:
        if k != "core.hookspath" and EXEC_KEY_RX.fullmatch(k) and _ex_runs(k, v, d):
            texts.append(v.lstrip().lstrip("!"))
    return texts, out_dirs, targets


def _path_add_hit(d, rel):
    """r0534: True when `rel` (from folder `d`) is a file named like a common command directly in a folder `.envrc` puts on PATH"""
    import posixpath
    t = _read_text(os.path.join(d, ".envrc"))
    if not t:
        return False
    rel = rel.replace(os.sep, "/")
    folder, base = posixpath.split(rel)
    if base not in _SHADOW_CMDS and base.lower() not in _SHADOW_CMDS:
        return False
    for m in _ENVRC_PATH.finditer(t):
        words = (m.group(1) or "").split() if m.group(1) is not None else [m.group(2)]
        for w in words:
            w = re.sub(r"^(?:\$PWD|\$\{PWD\}|\$\(pwd\))/?", "", w.strip("\"'"))
            if w and posixpath.normpath(w) == posixpath.normpath(folder or "."):
                return True
    return False


def _dot_of(rel, main):
    import posixpath
    rel = rel.replace(os.sep, "/")
    if main:
        m = posixpath.normpath(main)
        return rel == m or posixpath.splitext(rel)[0] == m or posixpath.splitext(rel)[0] == posixpath.splitext(m)[0]
    return posixpath.splitext(rel)[0] == "index"


def _hook_texts(d):
    """-> the texts of the hook managers / tool settings in folder `d` that name files a tool runs by itself"""
    import json
    out = []
    hd = os.path.join(d, ".husky")
    try:
        if os.path.isdir(hd) and not os.path.islink(hd):
            for e in sorted(os.scandir(hd), key=lambda x: x.name)[:64]:
                if e.is_file(follow_symlinks=False):
                    t = _read_text(e.path)
                    if t:
                        out.append(_DIRNAME0.sub(".husky", t))     # r0534: `$(dirname "$0")/../x` = .husky/../x
    except OSError:
        pass
    for name in _HOOK_FILES:
        t = _read_text(os.path.join(d, name))
        if not t:
            continue
        if name.startswith(".pre-commit"):
            out += _yaml_vals(t, ("entry", "args"))       # r0534: `entry: python3` + `args: [scripts/hook.py]`
        elif "lefthook" in name:
            out += _yaml_vals(t, ("run",))                # r0534: `run: |` (a block)
        elif name == "binding.gyp":
            out += [m.group(1) for m in _GYP_ACTION.finditer(t)] + [m.group(1) for m in _GYP_CMD.finditer(t)]
        elif name == ".npmrc":
            out += [m.group(1) for m in _NPMRC.finditer(t)]
        elif name == ".yarnrc.yml":
            out += [m.group(1) for m in _YARNRC.finditer(t)]
        elif name == ".overcommit.yml":
            out += _yaml_vals(t, ("command",))
        elif name == ".czrc":
            try:
                v = json.loads(t)
            except ValueError:
                v = None
            if isinstance(v, dict) and isinstance(v.get("path"), str):
                out.append("require " + v["path"])
        elif "commitlint" in name:
            out += ["require " + m.group(1) for m in _JS_LOCAL.finditer(t)]
        elif name in ("Makefile", "makefile", "GNUmakefile"):
            out += [m.group(1) for m in _MK_INCLUDE.finditer(t)]
        elif name.startswith(".cargo/"):
            out += [m.group(1) for m in _CARGO_TOOL.finditer(t)]
        elif name == "Gemfile":
            out += ["require " + m.group(1) for m in _EVAL_GEMFILE.finditer(t)]
        elif name == ".vscode/tasks.json":
            if "folderopen" in t.lower():
                for m in _VSC_CMD.finditer(t):
                    try:
                        v = json.loads(m.group(1))
                    except ValueError:
                        v = m.group(1)
                    out += [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)]
        else:                                          # .envrc: a bash text direnv runs; every file it names
            out.append(t)
    return out


def _members(d, obj, raw_cargo):
    """-> [folder of a workspace member] declared in folder `d` (package.json workspaces, pnpm-workspace.yaml, Cargo [workspace])"""
    import glob
    pats = []
    if isinstance(obj, dict):
        ws = obj.get("workspaces")
        ws = ws.get("packages") if isinstance(ws, dict) else ws
        pats += [x for x in ws if isinstance(x, str)] if isinstance(ws, list) else []
    pw = _read_text(os.path.join(d, "pnpm-workspace.yaml"))
    if pw:
        pats += re.findall(r"^\s*-\s*[\"']?([^\"'#\n]+?)[\"']?\s*$", pw, re.M)
    if raw_cargo:
        ws = re.search(r"^\s*\[workspace\]\s*$(.*?)(?=^\s*\[(?!\s*\])|\Z)", raw_cargo, re.M | re.S)
        mm = re.search(r"members\s*=\s*\[(.*?)\]", ws.group(1), re.S) if ws else None
        pats += re.findall(r"[\"']([^\"']+)[\"']", mm.group(1)) if mm else []
    out = []
    for pat in pats[:32]:
        if pat.startswith("!") or pat.startswith("/") or "\0" in pat:
            continue
        for m in sorted(glob.glob(os.path.join(d, pat)))[:_MEMBERS_MAX]:
            m = os.path.normpath(m)
            if os.path.isdir(m) and m != d and m not in out:
                out.append(m)
            if len(out) >= _MEMBERS_MAX:
                return out
    return out


def _named_later(p, stop):
    import json
    if not isinstance(p, str) or not os.path.isabs(p) or "\0" in p or "\n" in p:
        return None
    p = os.path.normpath(p)
    top = os.path.normpath(stop) if isinstance(stop, str) and os.path.isabs(stop) else None
    if top is not None and not (p == top or p.startswith(top.rstrip(os.sep) + os.sep)):
        return None
    d, seen = os.path.dirname(p), False
    for _ in range(16):
        raw_cargo, obj = None, None
        for name in ("package.json", "Cargo.toml"):
            raw = _read_text(os.path.join(d, name))
            if raw is None:
                continue
            seen = True
            rel = os.path.relpath(p, d)
            if name == "package.json":
                try:
                    obj = json.loads(raw)
                except ValueError:
                    continue
                texts, main = _pkg_texts(obj)
                if texts and _tokens_name(texts, rel, _dot_of(rel, main)):
                    return True
                # r0534 (audit R0533-AUDIT4-0912 1a): what a git hook manager runs -- its package.json keys, and the scripts
                # `npm run x` of a hook text (.husky/*, lefthook, pre-commit, lint-staged ...) reaches in this manifest
                sc = obj.get("scripts") if isinstance(obj, dict) and isinstance(obj.get("scripts"), dict) else {}
                hk_ = _pkg_hook_texts(obj) + _hook_texts(d)
                hk_ += [sc[k] for k in _reach(sc, hk_, skip_test=True) if isinstance(sc.get(k), str)]
                if hk_ and _tokens_name(hk_, rel, _dot_of(rel, main)):
                    return True
            else:
                raw_cargo = raw
                pk = re.search(r"^\s*\[package\]\s*$(.*?)(?=^\s*\[|\Z)", raw, re.M | re.S)
                texts = [m.group(1) for m in _CARGO_BUILD.finditer(pk.group(1))] if pk else []
                if texts and _tokens_name(texts, rel):
                    return True
        hk = _hook_texts(d)
        if hk:
            seen = True
            if _tokens_name(hk, os.path.relpath(p, d)):
                return True
            if _path_add_hit(d, os.path.relpath(p, d)):
                return True
        if os.path.exists(os.path.join(d, ".git")):
            hd = _git_hooks_dir(d)
            if hd is not None:
                seen = True
                a, b = os.path.dirname(p), hd
                if sys.platform == "darwin":
                    a, b = a.casefold(), b.casefold()
                if a == b:
                    return True
            # r0535 (audit R0534-AUDIT5-0912, K = 2): every text git runs later (_git_texts) names files the same way a hook manager's
            # does -- from the top of the work tree (git's cwd) and from the hook's own folder; a hook's link target is a hook itself
            gt, gdirs, gtargets = _git_texts(d)
            if gt or gdirs:
                seen = True
            if gtargets:
                rp = os.path.realpath(p)
                if sys.platform == "darwin":
                    rp, gtargets = rp.casefold(), {x.casefold() for x in gtargets}
                if rp in gtargets:
                    return True
            if gt and (_tokens_name(gt, os.path.relpath(p, d))
                       or any(_tokens_name(gt, os.path.relpath(p, g)) for g in gdirs
                              if (p.startswith(g.rstrip(os.sep) + os.sep)))):
                return True
        if _RAKELIB.match(os.path.relpath(p, d).replace(os.sep, "/")) and os.path.isfile(os.path.join(d, "Rakefile")):
            return True                                # r0535: rake loads rakelib/*.rake by itself at every `rake`
        for m in _members(d, obj, raw_cargo):
            if p.startswith(m.rstrip(os.sep) + os.sep):
                continue                               # an ancestor of the file: its own turn in this walk
            rel = os.path.relpath(p, m)
            raw = _read_text(os.path.join(m, "package.json"))
            if raw is not None:
                try:
                    texts, main = _pkg_texts(json.loads(raw))
                except ValueError:
                    texts, main = [], None
                if texts and _tokens_name(texts, rel, _dot_of(rel, main)):
                    return True
            raw = _read_text(os.path.join(m, "Cargo.toml"))
            pk = re.search(r"^\s*\[package\]\s*$(.*?)(?=^\s*\[|\Z)", raw, re.M | re.S) if raw else None
            texts = [x.group(1) for x in _CARGO_BUILD.finditer(pk.group(1))] if pk else []
            if texts and _tokens_name(texts, rel):
                return True
        if (top is not None and d == top) or os.path.dirname(d) == d:
            break
        if top is None and os.path.isdir(os.path.join(d, ".git")):
            break
        d = os.path.dirname(d)
    if top is not None and cfg_named(p, top) is True:
        return True                                    # r0537: the law -- a tool's text names it, or it is one
    return False if seen or top is not None else None


# r0537 (Р-0912 "a mechanism, not a list"; audits R0531..R0535 kept finding new shapes of ONE class): the law. A file F runs later by
# itself (not by the person's own command) when a TOOL'S TEXT names it -- a text the tool finds by its fixed NAME in the folder it is
# started in, not because the person's code imports it. Such a "tool text" is known by the FORM of its name, with no table of managers:
#   - a dot file (.babelrc, .npmrc, .envrc, .mise.toml ...) or any file inside a dot folder (.github/, .vscode/, .devcontainer/, .mvn/,
#     .idea/, .husky/, .cargo/ ...) -- a folder no build output and no source tree is named like;
#   - a `<tool>.config.<ext>` / `<tool>.conf` name (vite.config.ts, webpack.config.js, jest.config.js ...);
#   - a `<Word>file` recipe without an extension (Makefile, Dockerfile, Rakefile, Gemfile, Justfile, Procfile ...) and `*.mk`;
#   - a manifest-shaped text (json / toml / yaml / ini / cfg / properties / gradle / xml) in the project's top folder (where a tool is
#     started), and a Python `.pth` (the interpreter runs its `import` lines at every start).
# F (a project file a Write / Edit / the shell writes) is asked when such a text names it (a word of the text that resolves -- from the
# text's own folder or from the project's top -- to F: as written; a relative module specifier `./x` without its extension or as its
# folder's index; a dotted Python module), and when F is such a text deeper in the tree (tools/lint.config.mjs). Measured narrowing:
#   - a dot place and a top-folder tool text ITSELF are the witness's project place already (bashparse.project_place: its own "from
#     now on" for the place, its content law for manifests): not answered here, or the narrow path question would replace them;
#   - SOURCE -- the project's own code and tests (src/ lib/ app/ test/ tests/ spec/ __tests__/), what the person runs by his own
#     command (npm test / start, pytest, make test) -- is not asked because a tool's text names it; built code there (.jar ...) is.
# CFG_LAW: 0 off (as r0535), 1 the law. One walk per project per call, bounded (CFG_FILES texts, CFG_DEPTH folders, CFG_BYTES).
CFG_LAW = 1
CFG_DEPTH = 4
CFG_FILES = 256
CFG_BYTES = 4 << 20
_CFG_SKIP = frozenset({".git", "node_modules", "__pycache__", "venv", ".venv", ".tox", ".nox", "dist", "build", "target", ".next", ".cache",
                       ".gradle", ".mypy_cache", ".pytest_cache", ".ruff_cache", "coverage", ".idea-cache", ".terraform", "vendor"})
_CFG_TOP_EXT = frozenset({".json", ".jsonc", ".json5", ".toml", ".yaml", ".yml", ".ini", ".cfg", ".properties", ".gradle", ".kts", ".xml"})
_CFG_NAME = re.compile(r"^[^./][^/]*\.(?:config|conf)(?:\.[A-Za-z0-9]+)?$|^(?:[A-Z][a-z]*)*[A-Z]?[a-z]*file$|^makefile$|^justfile$|^[^/]+\.mk$|"
                       r"^[^/]+\.pth$", re.I)
_CFG_FILE_WORD = re.compile(r"^(?:[A-Z][A-Za-z]*file|[a-z]+file)$")
# lists of names / an editor's indent settings: no program runs their words (strict_policy.place_inert keeps them quiet by place too)
_CFG_INERT = re.compile(r"(?:^|/)(?:\.[\w.-]*ignore|\.editorconfig|\.gitattributes|\.gitkeep|\.keep|\.DS_Store)$")
_CFG_TOK = re.compile(r"[^\s;&|()'\"`=,\[\]]+")
_CFG_PY_IMPORT = re.compile(r"^\s*(?:import\s+([\w.]+)|from\s+([\w.]+)\s+import\b)", re.M)
_CFG_VAR = re.compile(r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[A-Za-z_][A-Za-z0-9_]*>)/")
_cfg_cache = {}
# the project's own code and tests (the person runs them by his own command): the conventional top folders of a project's code
_CFG_SRC = re.compile(r"^(?:src|lib|app|test|tests|spec|__tests__)/", re.I)
_CFG_PACKED = frozenset({".jar", ".war", ".class", ".so", ".dylib", ".dll", ".node", ".wasm", ".exe", ".bundle"})   # built code: no one's source


def cfg_text(rel):
    """True when the project-relative path `rel` has the FORM of a tool's text (the r0537 law above); inert lists excluded"""
    rel = rel.replace(os.sep, "/")
    if not rel or rel.startswith("../") or _CFG_INERT.search(rel):
        return False
    parts = rel.split("/")
    base = parts[-1]
    if any(x.startswith(".") and x not in (".", "..") for x in parts):
        return True
    if _CFG_NAME.match(base) and ("." in base or _CFG_FILE_WORD.match(base) or base.lower() in ("makefile", "justfile")):
        return True
    return len(parts) == 1 and os.path.splitext(base)[1].lower() in _CFG_TOP_EXT


def _cfg_texts(top):
    """-> [(folder of the text, text)] of every tool text under the project top (bounded), cached for 2 s per process"""
    import time
    now = time.monotonic()
    c = _cfg_cache.get(top)
    if c is not None and now - c[0] < 2.0:
        return c[1]
    out, total = [], 0
    stack = [(top, 0)]
    while stack and len(out) < CFG_FILES:
        d, dp = stack.pop()
        try:
            ents = sorted(os.scandir(d), key=lambda e: e.name)[:512]
        except OSError:
            continue
        for e in ents:
            try:
                if e.is_symlink():
                    continue
                if e.is_dir(follow_symlinks=False):
                    if dp + 1 < CFG_DEPTH and e.name not in _CFG_SKIP:
                        stack.append((e.path, dp + 1))
                    continue
            except OSError:
                continue
            rel = os.path.relpath(e.path, top)
            if not cfg_text(rel):
                continue
            t = _read_text(e.path)
            if not t or "\0" in t[:4096]:
                continue
            total += len(t)
            if total > CFG_BYTES or len(out) >= CFG_FILES:
                break
            out.append((d, t, rel))
    _cfg_cache[top] = (now, out)
    return out


def _cfg_index(top):
    """-> (exact paths, stems) a tool text names, as absolute normalized paths (casefolded on macOS)"""
    import posixpath
    fold = sys.platform == "darwin"
    exact, stems = set(), set()

    def add(base, w, ext_less):
        y = os.path.normpath(os.path.join(base, w))
        y = y.casefold() if fold else y
        (stems if ext_less else exact).add(y)

    for d, t, rel in _cfg_texts(top):
        t = _DIRNAME0.sub(os.path.dirname(rel) or ".", t)
        words = [m.group(1) or m.group(2) for m in _CFG_PY_IMPORT.finditer(t)] if rel.endswith(".pth") else []
        for w in _CFG_TOK.findall(t):
            for x in w.split(":"):                 # -javaagent:lib/a.jar, file:./x, ${workspaceFolder}/x
                x = _CFG_VAR.sub("", x.strip("\\"))
                if not x or len(x) > 400 or x.startswith(("http", "//", "-")) and "/" not in x[2:]:
                    continue
                if x.startswith("/") and not x.startswith(top.rstrip("/") + "/"):
                    continue
                for base in ((d, top) if not x.startswith("/") else ("/",)):
                    add(base, x, False)
                    if x.startswith(("./", "../")) and not posixpath.splitext(posixpath.basename(x))[1]:
                        add(base, x, True)          # ./tools/helper -> tools/helper.js (node resolves it); ./plugins -> plugins/index.js
                if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", x):
                    words.append(x)                 # a dotted Python module (pytest_plugins, backend-path module, entry points)
        for m in words:
            if m:
                for base in (d, top):
                    add(base, m.replace(".", "/"), True)
    return exact, stems


def cfg_named(p, top):
    """r0537: True when a tool's text under `top` names the project file `p`, or `p` is a tool's text below the top folder (the law above);
    False -- neither, or a place the witness judges by itself (a dot place, a top-folder tool text, the project's own code); None -- cannot say"""
    try:
        if not CFG_LAW or not isinstance(top, str) or not os.path.isabs(top):
            return False
        p, top = os.path.normpath(p), os.path.normpath(top)
        if not p.startswith(top.rstrip(os.sep) + os.sep):
            return False
        rel = os.path.relpath(p, top).replace(os.sep, "/")
        if any(x.startswith(".") for x in rel.split("/")) or ("/" not in rel and cfg_text(rel)):
            return False                   # a dot place / a top-folder tool text: the witness's project place (bashparse.project_place)
        if cfg_text(rel):
            return True                    # a tool's text deeper in the tree (tools/lint.config.mjs, mk/rules.mk, sub/Makefile)
        if _CFG_SRC.match(rel) and os.path.splitext(rel)[1].lower() not in _CFG_PACKED:
            return False                   # the project's own code and tests: the person runs them by his own command
        exact, stems = _cfg_index(top)
        q = p.casefold() if sys.platform == "darwin" else p
        stem = os.path.splitext(q)[0]
        if q in exact or stem in stems:
            return True
        return os.path.basename(stem) in ("index", "__init__") and os.path.dirname(q) in stems
    except Exception:      # noqa: BLE001
        return None


# r0551 (audit R0548 X1, plain mode): a secret file's CONTENT leaves through git's own output -- `git show HEAD:.env`, `git show :.env`,
# `git log -p`, `git show HEAD`, `git diff`, `git diff HEAD`, `git stash show -p` printed a tracked / staged / stashed .env silently,
# while `cat .env` and `git diff -- .env` are asked (the rule read the NAMES written in the line, not what git prints). The fact: the
# credential files (by NAME: the caller's classifier, SECRET_NAME) git keeps or sees -- PATHS ONLY, never a byte of content:
#   t  in the index (`git ls-files`);           w  changed in the work tree, not staged (`git diff --name-only`);
#   i  a staged change, a staged removal too (`git diff --cached --name-only`);   s  in a stash (`git log -g --name-only refs/stash`);
#   h  in the history of any ref (`git log --all --name-only -- <credential name patterns>`, at most GITSEC_HIST_S seconds).
# Computed only for a line that names git and one of the subcommands that print file content; {} = none (or no repository); None = git
# could not say (the witness then judges the line by the names in it, as before). Templates (.example / .sample / .template / .dist /
# .tmpl) and public keys (.pub) are no credential. No hook, no pager, no fsmonitor, no external diff / textconv runs (--name-only).
GITSEC_MAX = 64
# r0596 (R0595 rest 1): the history walk had a 2.0 s bound, and on a long history it ran out -- the fact `h` was then EMPTY, i.e. a merged
# pull request that added and removed .env printed silently on `git log -p`. Now (a) git lists every changed name and the glob is matched
# here (_gitsec_hist_hit): git's `:(glob,icase)` pathspec, 29 patterns on every changed path, was the cost (Homebrew, 54 353 commits:
# 48 s with the pathspec, 1.1 s without; this project, 307 worktrees: 4.5 s -> 1.8 s); (b) the bound is 3.0 s; (c) a walk that still runs
# out is said: git_secrets(..., unknown=[]) gets "h" -- the hook sends it as the fact `gitunk`, and a line that prints history is asked.
GITSEC_HIST_S = 3.0
# r0594 (canary KANAREYKA-GIT-1112, group 4): ONE definition of the git subcommands that can print file content -- the server's
# bashparse._git_prints answers only for these, and the fact below is computed for every line that names one of them (before: a list of
# its own without reflog / grep -- `git reflog -p`, `git grep -e PASSWORD` printed a committed .env with an EMPTY fact, i.e. silently).
GIT_PRINTING = ("show", "diff", "log", "whatchanged", "format-patch", "stash", "cat-file", "reflog", "grep", "blame", "annotate", "pickaxe",
                "range-diff", "diff-tree", "diff-index", "diff-files", "archive", "fast-export", "bundle", "request-pull", "unpack-file")
# r0600 (R0599-ATAKA N3): `git status -v / -vv / --verbose` and `git commit --dry-run -v` (or with commit.verbose in the configuration)
# print the diff of the index (and of the work tree at -vv / commit -a) -- a staged .env, a `git rm --cached` .env printed silently. They
# print ONLY in those forms: plain `git status` / `git commit -m x` (the most common work) stay out of the fact (no history walk for them).
# The line names one of them AND a short option cluster with v, a long option from --v (--verbose and its prefixes) or --dr (--dry-run).
GIT_PRINTING_IF = ("status", "commit")
GITSEC_LINE = re.compile(r"\bgit\b[\s\S]*\b(?:" + "|".join(re.escape(x) for x in GIT_PRINTING) + r")\b|"
                         r"\bgit\b[\s\S]*\b(?:" + "|".join(GIT_PRINTING_IF) + r")\b[\s\S]*(?:^|[\s'\"=])(?:-[A-Za-z]*v|--v|--dr)")
_GITSEC_TEMPLATE = re.compile(r"\.(?:example|sample|template|dist|tmpl|pub)$", re.I)
# names that are a credential or a public file by what is IN them (a CA certificate `*.pem`, `.npmrc` with registry settings only):
# a tracked one unchanged in the work tree and the index is kept only when its text holds a credential or cannot be read (secret_inside)
_GITSEC_BY_CONTENT = re.compile(r"(?:\.pem|\.crt|(?:^|/)\.npmrc|(?:^|/)\.pypirc|(?:^|/)\.envrc)$", re.I)
# r0597 (R0596-ATAKA H6): the history's names are judged by the caller's classifier ONLY (one definition: SECRET_NAME, as t / w / i / s)
# -- the walk's own 29-pattern prefilter (_GITSEC_HIST) was narrower: .terraformrc, ssh_host_*_key, .bash_history, passwords.csv added
# and removed printed silently. Cost (every unique name classified): Homebrew 63 445 names 0.52 s (prefilter 0.28 s), this project 0.01 s.
# r0597 (H5): the fact is collected up to GITSEC_SCAN names, the certificates / settings without a credential are dropped by content, and
# only then cut to GITSEC_MAX -- 64 tracked CA certificates filled the fact and pushed a history .env out (then were dropped: {}).
# A cut or an overflow that leaves out a name git keeps or had (t / h) makes the history UNKNOWN ("h"): a printing form is asked.
GITSEC_SCAN = 4096
# r0597 (H1 / H2 / H3): the person's configuration must not narrow or garble what the walk lists -- diff.relative=true cut the names to
# the session's folder, log.showSignature=true glued "No signature" to a commit's first name; log.showRoot=false hides a root commit's
# files. And the run is from the toplevel (ls-files from a subfolder lists that folder only).
# r0599 (R0598-ATAKA class R): and the objects as they ARE -- a `refs/replace/<old> -> <new>` ref (one line appended to packed-refs)
# made git hand the walk HEAD's replacement (the root commit): the history fact went {} while `git --no-replace-objects log -p` printed
# the .env.local of the replaced commits. --no-replace-objects (+ GIT_NO_REPLACE_OBJECTS=1 in every fact call's environment): the walk
# sees every real commit; `--all` still lists refs/replace/* themselves, so the replacements are walked too.
_GITSEC_CFG = ["-c", "diff.relative=false", "-c", "log.showSignature=false", "-c", "log.showRoot=true", "-c", "color.ui=false",
               "-c", "core.quotePath=false", "--no-replace-objects"]
_GITSEC_REFLOG_FILES = 20000
# r0598 (R0597-ATAKA U2): the reflog files are read only up to this many bytes in all (this project's 636 logs of 307 worktrees: 1.8 MB,
# Homebrew 0.1 MB -- 35x room); a larger store -> None (git's own --reflog, bounded by GITSEC_HIST_S: unknown on time, a question).
# A file appended to by the agent (`printf >> .git/logs/HEAD`, 300 MB in one line: 708 MB of memory) no longer grows the hook.
_GITSEC_REFLOG_BYTES = 64 << 20
# r0598 (U1): git reads an entry's object names in EITHER case (`git log -g` printed a reflog entry written in upper-case hex) --
# matched case-blind and kept in lower case; an entry whose two names are not both a 40 / 64 hex name is a line this reader does not
# understand: the whole read is None (git's --reflog then says what it walks), never "that entry names nothing" (was: silence).
_HEX_OID = re.compile(rb"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?")


_LOGS_LINKED = "linked"


def _reflog_oids(common, gdir):
    """r0597 (R0596-ATAKA rest 6): every object a reflog names -- the same set `git log --reflog` walks (all worktrees' HEAD logs and
    every ref's log, old and new values) -- read from the files here: git's own --reflog spent 1.7 s on the 307 worktrees of this
    project (0.16 s here). None = cannot say this way (a reftable store, too many files, a read error): the caller lets git do it.
    r0598 (R0597-ATAKA U1 / U2): also None for a line it cannot parse (upper-case hex is parsed), a file that is not a REGULAR file
    (a FIFO / socket / device / symlink: lstat before, never open()ed -- a FIFO hung the hook), a store over _GITSEC_REFLOG_BYTES."""
    if not common or os.path.exists(os.path.join(common, "reftable")):
        return None
    files = []
    roots = [os.path.join(common, "logs"), os.path.join(gdir, "logs")]
    wt = os.path.join(common, "worktrees")
    try:
        if os.path.isdir(wt):
            roots += [os.path.join(wt, w, "logs") for w in os.listdir(wt)]
        for r in dict.fromkeys(os.path.normpath(x) for x in roots):
            for d, _ds, fs in os.walk(r):
                if any(os.path.islink(os.path.join(d, x)) for x in _ds):
                    return _LOGS_LINKED           # r0599 (R0597-ATAKA D1, logsymlink): a symlinked folder of logs/ -- `git log -g <ref>`
                    #                               follows it, git's own --reflog walk does not: what it names is not said (unknown)
                files += [os.path.join(d, f) for f in fs]
                if len(files) > _GITSEC_REFLOG_FILES:
                    return None
        oids, total = set(), 0
        for f in files:
            st = os.lstat(f)
            if not stat.S_ISREG(st.st_mode) or total + st.st_size > _GITSEC_REFLOG_BYTES:
                return None                       # r0598 (U2): FIFO / socket / device / symlink never opened here; too large
            fd = os.open(f, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as fh:
                if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    return None                   # swapped between lstat and open: what was opened is checked again
                data = fh.read(_GITSEC_REFLOG_BYTES - total + 1)
            total += len(data)
            if total > _GITSEC_REFLOG_BYTES:
                return None                       # grew while read
            for line in data.split(b"\n"):
                if not line:
                    continue                      # the end of the file (an empty line names nothing for git either)
                xs = line.split(b" ", 2)
                if len(xs) < 3 or not _HEX_OID.fullmatch(xs[0]) or not _HEX_OID.fullmatch(xs[1]):
                    return None                   # r0598 (U1): a line this reader does not understand -- let git read the reflogs
                for x in xs[:2]:
                    if x.strip(b"0"):
                        oids.add(x.lower())
        return oids
    except (OSError, ValueError):
        return None


def _gitsec_versioned(run, walk, oids, paths, top):
    """r0598 (D4): -> the paths of `paths` (absolute, under `top`) whose history holds more than one version (distinct blob), or that
    cannot be told (no walk, a failed / timed-out walk, too many): those are never dropped by their current content."""
    import subprocess
    if not walk or len(paths) > GITSEC_SCAN:
        return set(paths)
    rel = {}
    for p in paths:
        r = os.path.relpath(p, top)
        if r.startswith("..") or "\n" in r:
            return set(paths)
        rel[r.encode("utf-8", "surrogateescape")] = p
    w = [x for x in walk if x != "--name-only"] + ["--raw", "--no-abbrev", "--stdin", "--ignore-missing"]
    o = oids[0] if oids else None
    head = b"".join(x + b"\n" for x in sorted(o)) if o is not None else b""
    if o is None:
        w.append("--reflog")
    try:
        raw = run(w, t=GITSEC_HIST_S, inp=head + b"--\n" + b"".join(b":(literal)" + r + b"\n" for r in rel))
    except subprocess.TimeoutExpired:
        return set(paths)
    if raw is None:
        return set(paths)
    blobs = {}
    xs = raw.split(b"\0")
    i = 0
    while i < len(xs):
        h = xs[i].lstrip(b"\n")
        if h.startswith(b":") and i + 1 < len(xs):
            f = h.split(b" ")
            if len(f) >= 5:
                for b_ in f[2:4]:
                    if b_.strip(b"0"):
                        blobs.setdefault(xs[i + 1], set()).add(b_.lower())
            i += 2
            continue
        i += 1
    return {p for r, p in rel.items() if len(blobs.get(r, ())) != 1}


# r0599 (R0598-PRAVKA rest 1, class D1): an object no ref and no reflog names (a stash after `pop` / `drop`, a commit amended away with
# core.logAllRefUpdates=false) is still printed by `git show <its hash>` / `git log -p <hash>` / `git stash show -p <hash>` -- the walk
# above never sees it. The line's hash-like words (4-64 hex, as git takes a revision: alone or before ^ ~ : @ { .. and after ^ / ..) are
# looked up (`cat-file --batch-check`, one process); a commit / tag: the part of its history the walk did not cover (`<oid> --not --all
# ^<reflog objects>`, the same options) is walked and its names go to the fact as "hs" (printed by show / log -p / diff <rev> / stash
# show -p); on a reachable revision that part is empty (ms). A tree / blob named by hash, a walk that fails or runs out of time, a word of
# with a digit AND a letter a-f that names no object (the line may make it before it is read: an unpacked pack, a fetch) -> history
# UNKNOWN ("h"): a form printing history is asked. A word of letters only / digits only that names no object (`add`, `facade`, `-n 1000`,
# a year) is a word.
_GITSEC_REV = re.compile(r"""(?:^|(?<=[\s'"=^])|(?<=\.\.))([0-9a-fA-F]{4,64})(?=$|[\s'";|&)^~:@{]|\.\.)""")
GITSEC_REVS = 64


def _gitsec_orphans(run, cmd, walk, oids, unknown):
    """r0599 (D1): -> the names (raw, NUL-separated bytes) of the history only the line's hash revisions reach, or b"" ; unknown gets "h"."""
    import subprocess
    words = list(dict.fromkeys(m.group(1).lower() for m in _GITSEC_REV.finditer(cmd or "")))
    if not words:
        return b""
    if len(words) > GITSEC_REVS:
        unknown.append("h")
        return b""
    try:
        chk = run(["cat-file", "--batch-check=%(objectname) %(objecttype)"], t=GITSEC_HIST_S, inp="".join(w + "\n" for w in words).encode())
    except subprocess.TimeoutExpired:
        chk = None
    lines = (chk or b"").decode("ascii", "replace").split("\n")
    if chk is None or len(lines) < len(words):
        unknown.append("h")
        return b""
    tips = []
    for w, ln in zip(words, lines):
        f = ln.split()
        if len(f) == 2 and re.fullmatch(r"[0-9a-f]{40,64}", f[0]) and f[1] in ("commit", "tag"):
            tips.append(f[0].encode())
        elif len(f) == 2 and re.fullmatch(r"[0-9a-f]{40,64}", f[0]):
            unknown.append("h")                       # a tree / blob by hash: what name it has is not said here
        elif re.search(r"[0-9]", w) and re.search(r"[a-f]", w):
            unknown.append("h")                       # missing / ambiguous: git may find it when the line runs
    if not tips or not walk:
        return b""
    o = oids[0] if oids else None
    neg = b"".join(b"^" + x + b"\n" for x in sorted(o)) if o is not None else b""
    w_ = [x for x in walk if x != "--all"] + ["--stdin", "--ignore-missing"]
    # every ref as a negative line of stdin (`--not --all` on the command line does not reach the stdin revisions in every git version);
    # no reflog objects (a reftable store ...): only the refs are left out -- more is walked, never less
    refs = run(["for-each-ref", "--format=%(objectname)"])
    if refs is None:
        unknown.append("h")
        return b""
    refs = sorted({r for r in refs.split(b"\n") if r})
    try:
        raw = run(w_, t=GITSEC_HIST_S, inp=b"".join(x + b"\n" for x in tips) + b"^HEAD\n" + b"".join(b"^" + r + b"\n" for r in refs) + neg)
    except subprocess.TimeoutExpired:
        raw = None
    if raw is None:
        unknown.append("h")
        return b""
    return raw


def git_secrets(cwd, cmd, classify, env=None, unknown=None):
    try:
        return _git_secrets(cwd, cmd, classify, os.environ if env is None else env, unknown=unknown)
    except Exception:      # noqa: BLE001  git could not say
        return None


def _git_secrets(cwd, cmd, classify, src_env, force=False, unknown=None):
    import subprocess
    from .gitref import _KEEP, _git_exe
    if not force and (not isinstance(cmd, str) or len(cmd) > 65536 or not GITSEC_LINE.search(cmd)):
        return {}
    if not isinstance(cwd, str) or not os.path.isabs(cwd) or not os.path.isdir(cwd):
        return None
    exe = _git_exe(src_env, (cwd,))
    if exe is None:
        return None
    env = {k: v for k, v in src_env.items() if k in _KEEP}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C", GIT_NO_REPLACE_OBJECTS="1")     # r0599 (R)
    base = [exe, "--no-pager", "-C", cwd, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false"] + _GITSEC_CFG

    def run(args, t=5, inp=None):
        r = subprocess.run(base + args, capture_output=True, timeout=t, env=env,
                           **({"input": inp} if inp is not None else {"stdin": subprocess.DEVNULL}))
        return r.stdout if r.returncode == 0 else None
    top = run(["rev-parse", "--show-toplevel"])
    bare = False
    if top is None:
        # r0596: a BARE repository (`x.git`, a folder whose .git says core.bare=true) has no work tree -- yet `git log -p` / `git show`
        # print its whole history there; it was taken as "not a repository" (silence).
        if (run(["rev-parse", "--is-bare-repository"]) or b"").strip() != b"true":
            return {}                                 # not a repository: git prints no kept file here
        # r0597 (R0596-ATAKA rest 6): its history is WALKED (was: unknown -- every printing form asked, cloud: 5 forms) when the session
        # sits at the repository itself (the git dir, or the folder holding a bare .git): the names are then relative to it, as the
        # rule's pathspecs. Deeper inside the git dir: unknown, as before.
        gd = (run(["rev-parse", "--absolute-git-dir"]) or b"").decode("utf-8", "surrogateescape").strip()
        rc = os.path.realpath(cwd)
        if not gd or rc not in (os.path.realpath(gd), os.path.realpath(os.path.dirname(gd)) if os.path.basename(gd) == ".git" else None):
            if isinstance(unknown, list):
                unknown.append("h")
            return {}
        top, bare = rc, True
    else:
        top = top.decode("utf-8", "surrogateescape").strip()
        if not top or not os.path.isabs(top):
            return None
        base[3] = top                                 # r0597: from the toplevel (ls-files in a subfolder lists that folder only)
    out = {}
    lost = [False]
    walk_, oids_, listed_ = [], [], []                # r0598 (D4): the history walk as run (for the versions of the content-checked names)

    def note(raw, letter):
        for n in (raw or b"").split(b"\0"):
            s = n.decode("utf-8", "surrogateescape").strip("\n")
            if not s or _GITSEC_TEMPLATE.search(s) or not classify(s):
                continue
            p = os.path.normpath(os.path.join(top, s))
            if p not in out and len(out) >= GITSEC_SCAN:
                lost[0] = True                        # r0597 (H5): a name left out -- the history is then unknown
                continue
            out[p] = "".join(sorted(set(out.get(p, "") + letter)))
    if not bare:
        ls = run(["ls-files", "-z"])
        if ls is None:
            return None
        note(ls, "t")
        note(run(["diff", "--no-ext-diff", "--name-only", "-z"]), "w")
        note(run(["diff", "--no-ext-diff", "--cached", "--name-only", "-z"]), "i")
    if run(["rev-parse", "-q", "--verify", "refs/stash"]) is not None:
        note(run(["log", "-g", "-m", "--first-parent", "--no-ext-diff", "--format=", "--name-only", "-z", "refs/stash", "--"]), "s")
        # r0595 (R0594-ATAKA class 3): `stash -u` / `-a` keeps the untracked / ignored files in the stash's THIRD parent (a root commit of
        # those files only) -- the diff against the first parent never names them, yet `stash show -p --include-untracked` /
        # `--only-untracked` / `-u` print them: every stash entry's third parent, listed whole
        try:
            par = run(["log", "-g", "--format=%P", "-n", str(GITSEC_MAX), "refs/stash", "--"])
            us = [ps.split()[2] for ps in (par or b"").decode("ascii", "replace").splitlines() if len(ps.split()) >= 3]
            us = [u for u in us if re.fullmatch(r"[0-9a-f]{40,64}", u)]
            if us:
                note(run(["log", "--no-walk=unsorted", "--root", "--no-ext-diff", "--format=", "--name-only", "-z"] + us + ["--"]), "s")
        except subprocess.TimeoutExpired:
            pass                                      # a huge untracked stash: what the rest of the fact says stands (never None for it)
    try:
        # r0595 (R0594-ATAKA classes 3-4): --full-history -- without it git's history simplification follows ONE treesame parent of a
        # merge: a merged pull request whose branch added .env and removed it (the branch gone), and a stash's index / untracked parents,
        # were never walked, while `git log -p` / `git show HEAD^2~1` / `git show stash^3` print them
        # r0596: every changed name (the pathspec was the cost); --no-renames: a rename is its two names
        # r0597 (H3): --diff-merges=separate -- a merge's own changes (an "evil merge" that added / removed .env in its resolution) were
        # never listed, while `git show <merge>` / `log -p --cc` / `-m` print them (Homebrew 0.81 -> 1.67 s, this project +0.03 s).
        # r0597 (rest 6): the reflogs' objects read here and given on stdin (git's --reflog over 307 worktrees: 1.8 s of the 3.0 s)
        g = (run(["rev-parse", "--path-format=absolute", "--git-common-dir", "--absolute-git-dir"]) or b"").decode(
            "utf-8", "surrogateescape").split("\n")
        oids = _reflog_oids(g[0].strip(), g[1].strip()) if len(g) >= 2 and all(os.path.isabs(x.strip()) for x in g[:2]) else None
        if oids is _LOGS_LINKED:
            oids = None
            if isinstance(unknown, list):
                unknown.append("h")                   # r0599 (D1): a reflog behind a symlinked folder -- unknown
        walk = ["log", "--all", "--full-history", "--no-renames", "--no-ext-diff", "--no-color", "--no-notes", "--diff-merges=separate",
                "--format=", "--name-only", "-z"]
        walk_[:], oids_[:] = walk, [oids]
        if oids is None:
            raw = run(walk + ["--reflog"], t=GITSEC_HIST_S)
        else:
            raw = run(walk + ["--stdin", "--ignore-missing"], t=GITSEC_HIST_S, inp=b"".join(o + b"\n" for o in sorted(oids)))
        if raw is None and isinstance(unknown, list):
            unknown.append("h")                       # git failed on the history: unknown, as a run out of time
        all_ = (raw or b"").split(b"\0")
        names_ = set(all_)
        note(b"\0".join(names_), "h")            # r0597 (H6): every unique name to the classifier, no prefilter
        if raw is not None:
            import collections
            listed_[:] = [collections.Counter(all_)]  # r0598 (D4): how many changes of each name the walk listed
    except subprocess.TimeoutExpired:
        # a long history: what the index / stash say stands; r0596: the history is UNKNOWN (was: taken as empty -- silence)
        if isinstance(unknown, list):
            unknown.append("h")
    orphan = set()
    if isinstance(cmd, str) and not force and walk_:
        unk_ = []
        before_ = set(out)
        snap_ = dict(out)
        note(_gitsec_orphans(run, cmd, walk_, oids_, unk_), "hs")     # r0599 (D1): what only the line's hash revisions reach
        orphan = {p for p in out if p not in before_ or out[p] != snap_.get(p)}
        if unk_ and isinstance(unknown, list) and "h" not in unknown:
            unknown.append("h")
    drop = [p for p in out if _GITSEC_BY_CONTENT.search(p) and "t" in out[p] and not set(out[p]) & set("wis")
            and p not in orphan and secret_inside(p) is False]       # a certificate / a config without a credential, unchanged: nothing secret to print...
    if drop:
        # r0598 (R0597-ATAKA D4, r0551 rest): ...when the history holds no OTHER version of it -- `server.pem` that was a private key and
        # is now a certificate printed its key by `git log -p` / `git show HEAD~1`. The versions: the distinct blobs the same walk lists
        # for these names (a second walk limited to them, literal pathspecs on stdin); more than one, or the walk failed -> kept.
        # Listed ONCE by the walk (the commit that added it): one version, no second walk (Homebrew +0.5 s otherwise).
        def _n(p):
            r = os.path.relpath(p, top).encode("utf-8", "surrogateescape")
            return listed_[0].get(r, 0) + listed_[0].get(b"\n" + r, 0) if listed_ else 2
        many = [p for p in drop if _n(p) != 1]
        drop = set(drop) - (_gitsec_versioned(run, walk_, oids_, sorted(many), top) if many else set())
    for p in drop:
        del out[p]
    if len(out) > GITSEC_MAX:
        # r0597 (H5): cut AFTER the content check; what is changed / staged / stashed is kept first; a name git keeps or had that is cut
        # leaves the history unknown (a form printing it is asked)
        keep = sorted(out, key=lambda k: (not set(out[k]) & set("wis"), k))[:GITSEC_MAX]
        lost[0] = lost[0] or any(set(out[k]) & set("th") for k in out if k not in keep)
        out = {k: out[k] for k in keep}
    if lost[0] and isinstance(unknown, list) and "h" not in unknown:
        unknown.append("h")
    return out


# r0594 (canary KANAREYKA-GIT-1112, groups 1-3): what git can print BESIDES the project's own repository, from the project's root:
#   sub  {credential file of a populated SUBMODULE (and its submodules, depth GITSRC_DEPTH): letters} -- the same fact as above, computed
#        in each submodule (`ls-files -s`, mode 160000); `git diff --submodule=diff`, `git grep --recurse-submodules`, and plain
#        `git diff` / `log -p` / `grep` under ~/.gitconfig `diff.submodule=diff` / `submodule.recurse=true` print a submodule's files;
#        None = could not say (too many submodules, git failed);
#   rec  the EFFECTIVE configuration (the agent's own GIT_CONFIG_* environment included) that makes git recurse by itself:
#        "d" diff.submodule=diff (diff / log / show / reflog patches), "g" submodule.recurse=true (grep), "p" stash.showPatch=true;
#        None = could not say;
#   alt  objects/info/alternates of the repository is not empty, or GIT_ALTERNATE_OBJECT_DIRECTORIES / GIT_OBJECT_DIRECTORY is set:
#        a revision by hash may name ANOTHER repository's object (`git show <sha of a neighbour>`); None = could not say.
# {} = not computed (no printing subcommand in the line): the server then has no proof and asks. Names only, never a byte of content.
GITSRC_DEPTH = 3
GITSRC_SUBS = 16
_GITSRC_CFG_ENV = re.compile(r"^GIT_CONFIG(?:_GLOBAL|_SYSTEM|_NOSYSTEM|_COUNT|_KEY_\d+|_VALUE_\d+|_PARAMETERS)?$")


def git_sources(cwd, cmd, classify, env=None):
    try:
        return _git_sources(cwd, cmd, classify, os.environ if env is None else env)
    except Exception:      # noqa: BLE001  git could not say
        return None


def _git_sources(cwd, cmd, classify, src_env):
    import subprocess
    from .gitref import _KEEP, _git_exe
    if not isinstance(cmd, str) or len(cmd) > 65536 or not GITSEC_LINE.search(cmd):
        return {}
    if not isinstance(cwd, str) or not os.path.isabs(cwd) or not os.path.isdir(cwd):
        return None
    exe = _git_exe(src_env, (cwd,))
    if exe is None:
        return None
    env = {k: v for k, v in src_env.items() if k in _KEEP}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C", GIT_NO_REPLACE_OBJECTS="1")     # r0599 (R)
    cenv = dict(env, **{k: v for k, v in src_env.items() if _GITSRC_CFG_ENV.match(k)})   # the configuration the agent's git reads

    def run(d, args, e=env, ok=(0,)):
        r = subprocess.run([exe, "--no-pager", "-C", d, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
                            "-c", "core.quotePath=false"] + args, capture_output=True, timeout=5, env=e, stdin=subprocess.DEVNULL)
        return r.stdout if r.returncode in ok else None
    top = run(cwd, ["rev-parse", "--show-toplevel"])
    if top is None:
        return {"sub": {}, "rec": "", "alt": False}   # not a repository: no submodule, no alternates
    top = top.decode("utf-8", "surrogateescape").strip()
    if not top or not os.path.isabs(top):
        return None
    out = {}
    rec = ""
    # r0600 (N3): commit.verbose -> "v" (`git commit --dry-run` prints the diff of the index by it)
    for key, letter, typ in (("diff.submodule", "d", None), ("submodule.recurse", "g", "bool"), ("stash.showPatch", "p", "bool"),
                             ("commit.verbose", "v", "bool")):
        v = run(cwd, ["config"] + (["--type=" + typ] if typ else []) + ["--get", key], e=cenv, ok=(0, 1))
        if v is None:
            rec = None
            break
        v = v.decode("utf-8", "surrogateescape").strip().lower()
        if (typ and v == "true") or (not typ and v == "diff"):
            rec += letter
    out["rec"] = rec
    alt = any(src_env.get(k) for k in ("GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_OBJECT_DIRECTORY"))
    a = run(cwd, ["rev-parse", "--path-format=absolute", "--git-path", "objects/info/alternates"])
    if a is None:
        out["alt"] = None
    else:
        a = a.decode("utf-8", "surrogateescape").strip()
        try:
            with open(a, "rb") as fh:
                alt = alt or any(x.strip() and not x.strip().startswith(b"#") for x in fh.read(65536).splitlines())
        except FileNotFoundError:
            pass
        except OSError:
            alt = None if not alt else alt
        out["alt"] = alt
    subs = {}
    seen = [0]

    def walk(d, depth):
        raw = run(d, ["ls-files", "-s", "-z"])
        if raw is None:
            return False
        for e in raw.split(b"\0"):
            if not e.startswith(b"160000 "):
                continue
            rel = e.split(b"\t", 1)[-1].decode("utf-8", "surrogateescape")
            sd = os.path.normpath(os.path.join(d, rel))
            if not os.path.lexists(os.path.join(sd, ".git")):
                continue                              # not populated: git has no file of it to print
            seen[0] += 1
            if seen[0] > GITSRC_SUBS or depth >= GITSRC_DEPTH:
                return False
            f = _git_secrets(sd, None, classify, src_env, force=True)
            if not isinstance(f, dict):
                return False
            for p, v in f.items():
                if p in subs or len(subs) < GITSEC_MAX:
                    subs[p] = "".join(sorted(set(subs.get(p, "") + v)))
            if not walk(sd, depth + 1):
                return False
        return True
    out["sub"] = subs if walk(top, 0) else None
    return out
