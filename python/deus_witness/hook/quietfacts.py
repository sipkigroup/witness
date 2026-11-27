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
_URL_PASS = re.compile(rb"[A-Za-z][A-Za-z0-9+.-]{0,15}://[^/\s:@\"']*:([^@\s/\"']+)@")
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
