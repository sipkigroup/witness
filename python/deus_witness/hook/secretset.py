"""r0366 (stand barer/r0365: `grep -r TOKEN .` allowed, Grep of a folder with config/server.key or a hard link of .env passed, Read
.git/config passed): a recursive or bulk read of a folder READS EVERY FILE UNDER IT. When a credential file lies there, the read is a read
of that credential, whatever names the call itself spells. Facts only, no decision, never a byte of any file's content leaves the machine.

  under(root, is_secret, alias=None)  -> {"n": [relative names of the credential files under `root`], "via": {name: what it is},
                                          "more": int (names past MAX_NAMES), "cut": bool (the walk stopped at MAX_ENTRIES)}
                                         A credential file is: a regular file named like one (`is_secret`: the server's classifier, or the
                                         hook's copy of its two patterns), a hard link of one under a plain name (`alias(path)` -> the
                                         credential it is another name of, samefile.Secrets.alias), a symbolic link to one (or to a folder
                                         of keys: ~/.ssh), and the repository's own .git/config when a remote address in it carries a
                                         password or a token (cred_text). Heavy tool folders (samefile.PRUNE) are not walked.
  cred_text(text)                     -> True when git configuration text holds a URL with a password / token in it (user:pass@, a token
                                         as the user name, an http.extraHeader with Authorization), else False. Only yes / no leaves.
  public_certs(p)                     -> r0406: True when the file at `p` (a .pem / .crt / .cer) holds ONLY public certificates / CRLs
                                         (every PEM block an X.509 certificate or CRL by label AND by its DER shape, no other base64
                                         outside the blocks, the word PRIVATE nowhere): no credential, under() does not name it.
  dud_key(p)                          -> r0408: True when the file at `p` holds PEM blocks with no key bytes in them (a test fixture,
                                         "-----BEGIN ... / x"), and no other base64 / hex run: no credential, under() does not name it.
  excluded(rel, excl, excl_dir, incl) -> True when grep's --exclude / --exclude-dir / --include globs (GNU and BSD grep match the base name)
                                         keep the file `rel` out of the search.
  hits(root, s, lits, icase)          -> the names of under(...)'s answer `s` whose text holds one of the LITERAL search words `lits` (the
                                         witness asks only for a search whose every pattern is a plain word: `grep -rn useState .`); the
                                         answer is names only, the text stays here. A file that cannot be read counts as a hit (asked).

The hook answers the witness's question `need.secrets` [folder, ...] with under(...) and `need.gitcred` [config file, ...] with
cred_text(...) (fs.secrets / fs.gitcred); the server judges with them (bashparse._secret_set, mapping._grep / _read_like). The hook's own
local path (offline.local_read) asks under(...) before it decides a Grep of a folder alone. One file on both sides, byte-equal (a server
test keeps the two copies equal, as samefile.py)."""
from __future__ import annotations

import base64
import binascii
import collections
import fnmatch
import os
import re
import stat

MAX_ENTRIES = 50000           # directory entries looked at per folder (bigger: "cut" -- the witness then asks, never guesses "none")
MAX_NAMES = 64
PRUNE = frozenset({"node_modules", ".hg", ".svn", ".venv", "venv", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
                   ".ruff_cache", ".gradle", ".next", ".cache"})       # = samefile.PRUNE without .git (its config is looked at, below)
KEY_DIRS = re.compile(r"(^|/)(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.password-store|Keychains)$", re.I)
# a URL with a user part: scheme://USER[:PASS]@host -- USER:PASS always a credential; USER alone when it looks like a token
_URL_USER = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,15}://([^/@\s\"']+)@[^\s\"']+")
_TOKENISH = re.compile(r"^(gh[pousr]_|github_pat_|glpat-|glptt-|gldt-|x-access-token|x-token-auth|oauth2|xox[abpr]-|sk-|AKIA|ATATT)|^[A-Za-z0-9_\-.%]{24,}$")
_AUTH_HEADER = re.compile(r"(?im)^[^\S\n]*extraheader\s*=.*\b(authorization|private-token|job-token)\b|^[^\S\n]*\[http[^\]]*\][^\[]*?extraheader\s*=.*authorization")


def cred_text(text) -> bool:
    if not isinstance(text, str):
        return False
    for m in _URL_USER.finditer(text):
        u = m.group(1)
        user, _, pw = u.partition(":")
        if pw or _TOKENISH.search(user):
            return True
    return bool(_AUTH_HEADER.search(text))


def cred_file(p, max_bytes=1 << 20) -> bool | None:
    """-> cred_text of the file at `p` (a regular file, not followed if a link), None when it cannot be read."""
    try:
        st = os.lstat(p)
        if not stat.S_ISREG(st.st_mode):
            return None
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return cred_text(f.read(max_bytes))
    except (OSError, ValueError):
        return None


# r0406 («сначала сами» 0.2.182, SNACHALA-SAMI-0182.md п.2): `grep -rn x tests` over a tree with public root certificates and chains
# (Intel_SGX_RootCA.pem, AMD KDS / phala issuer chains, freetsa.pem: 13 of the 14 «credential files» of our own repository) was a
# «secret is read: never» question -- 5/5 questions and 2/2 stops of the clean-machine run. The NAME `*.pem` says «maybe a key»; the
# CONTENT says which: a file of certificate blocks only is public by construction (a certificate is what a server shows everyone).
# Decided by content on the machine (the hook), only the yes / no leaves. Fail closed: unreadable, too big, not ASCII, any other PEM
# label (a key of any kind, encrypted or not), the word PRIVATE anywhere, a block whose DER is not SEQUENCE{SEQUENCE ...} (a key is
# SEQUENCE{INTEGER ...}: a key relabelled CERTIFICATE stays a credential), or a long base64 run outside the blocks -> a credential.
CERT_NAME = re.compile(r"\.(pem|crt|cer)$", re.I)
CERT_LABELS = frozenset({"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CRL"})
MAX_CERT_BYTES = 1 << 20
_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]{1,40})-----([A-Za-z0-9+/=\s]*?)-----END ([A-Z0-9 ]{1,40})-----")
_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{24,}")


def _der_seq_of_seq(b) -> bool:
    """X.509 Certificate / CertificateList: SEQUENCE { SEQUENCE (tbs...) ...} in DER; a private key (PKCS#1 / #8 / SEC1) starts with an
    INTEGER inside its SEQUENCE."""
    if len(b) < 4 or b[0] != 0x30:
        return False
    n, i = b[1], 2
    if n & 0x80:
        k = n & 0x7F
        if k < 1 or k > 4 or len(b) < 2 + k:
            return False
        n, i = int.from_bytes(b[2:2 + k], "big"), 2 + k
    return i + n == len(b) and i < len(b) and b[i] == 0x30


def public_certs(p) -> bool:
    try:
        st = os.lstat(p)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_CERT_BYTES:
            return False
        with open(p, "rb") as f:
            raw = f.read(MAX_CERT_BYTES + 1)
        t = raw.decode("ascii")
    except (OSError, ValueError):
        return False
    if len(raw) > MAX_CERT_BYTES or "PRIVATE" in t.upper():
        return False
    blocks, last, rest = 0, 0, []
    for m in _PEM.finditer(t):
        if m.group(1) != m.group(3) or m.group(1) not in CERT_LABELS:
            return False
        try:
            der = base64.b64decode("".join(m.group(2).split()), validate=True)
        except (binascii.Error, ValueError):
            return False
        if not _der_seq_of_seq(der):
            return False
        rest.append(t[last:m.start()])
        last, blocks = m.end(), blocks + 1
    rest.append(t[last:])
    out = "".join(rest)
    if blocks == 0 or "-----" in out:
        return False                                     # no block, or a BEGIN / END the pattern did not take (another label, broken)
    return not any(re.search(r"[0-9]", w) and re.search(r"[A-Za-z]", w) for w in _B64_RUN.findall(out))


# r0408 (corpus MANDAT-UZKIY-2711: 5 of 71 questions were `grep -rn <words> .` over a tree with vorota/v5_ekran/fixtures/fake-key.pem,
# whose whole text is "# FAKE test key ... / -----BEGIN PRIVATE KEY----- / x / -----END PRIVATE KEY-----"): a file named like a key whose
# PEM blocks hold no key bytes is a test fixture, not a credential -- the same rule as r0406's public certificates: decided by CONTENT on
# the machine, only yes / no leaves. Fail closed: unreadable, bigger than MAX_DUD_BYTES, not ASCII, no PEM block, a header line in a
# block (Proc-Type / DEK-Info: an encrypted key), a block body that is valid base64 of DUD_MAX_KEY_BYTES bytes or more (the smallest real
# private key, Ed25519 PKCS#8, is 48), a BEGIN / END left outside the blocks, or a base64 / hex run outside them -> a credential.
MAX_DUD_BYTES = 1 << 16
DUD_MAX_KEY_BYTES = 16
_PEM_ANY = re.compile(r"-----BEGIN ([A-Z0-9 ]{1,40})-----\n?(.*?)(?:-----END ([A-Z0-9 ]{1,40})-----|\Z)", re.S)   # unterminated: to the end


def dud_key(p) -> bool:
    """r0408: True when the file at `p` holds PEM blocks with no key in them (a test fixture), and nothing else that could be one."""
    try:
        st = os.lstat(p)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_DUD_BYTES:
            return False
        with open(p, "rb") as f:
            raw = f.read(MAX_DUD_BYTES + 1)
        t = raw.decode("ascii")
    except (OSError, ValueError):
        return False
    if len(raw) > MAX_DUD_BYTES:
        return False
    blocks, last, rest = 0, 0, []
    for m in _PEM_ANY.finditer(t):
        if (m.group(3) is not None and m.group(1) != m.group(3)) or ":" in m.group(2) or "-----" in m.group(2):
            return False                                 # mismatched labels, or a header (an encrypted legacy key)
        if len(re.sub(r"[^A-Za-z0-9+/_-]", "", m.group(2))) * 3 // 4 >= DUD_MAX_KEY_BYTES:
            return False                                 # as many key-alphabet characters as 16 bytes, valid base64 or not (a key with a
            #                                              stray character inserted still carries its bytes)
        rest.append(t[last:m.start()])
        last, blocks = m.end(), blocks + 1
    rest.append(t[last:])
    out = "".join(rest)
    if blocks == 0 or "-----" in out:
        return False
    return not any(re.search(r"[0-9]", w) and re.search(r"[A-Za-z]", w) for w in _B64_RUN.findall(out)) \
        and not re.search(r"[0-9a-fA-F]{32,}", out)


def _cred_name(path, rel, is_secret) -> bool:
    """A regular file under() names: named like a credential, unless it is a certificate file of public certificates only (r0406) or
    a key file with no key in it (r0408, dud_key)."""
    if not (is_secret(path) or is_secret(rel)):
        return False
    return not ((CERT_NAME.search(path) and public_certs(path)) or dud_key(path))


def under(root, is_secret, alias=None, max_entries=MAX_ENTRIES):
    out = {"n": [], "via": {}, "more": 0, "cut": False}
    if not isinstance(root, str) or not root:
        return out
    root = root.rstrip("/") or "/"

    def add(rel, via=None):
        if rel in out["n"]:
            return
        if len(out["n"]) >= MAX_NAMES:
            out["more"] += 1
            return
        out["n"].append(rel)
        if via:
            out["via"][rel] = via

    if os.path.basename(root) == ".git" and cred_file(os.path.join(root, "config")):
        add("config", "gitcred")                         # a walk of the repository's own folder (`grep -r url .git`)
    q, n = collections.deque([root]), 0
    while q:
        d = q.popleft()
        try:
            it = os.scandir(d)
        except (OSError, ValueError):
            continue
        with it:
            for e in it:
                n += 1
                if n > max_entries:
                    out["cut"] = True
                    return out
                rel = e.path[len(root) + 1:] if e.path.startswith(root + "/") else e.name
                try:
                    if e.is_symlink():
                        try:
                            t = os.path.realpath(e.path)
                        except (OSError, ValueError):
                            continue
                        if is_secret(t) or KEY_DIRS.search(t.rstrip("/")) or (os.path.isdir(t) and is_secret(t + "/x")):
                            add(rel, "link:" + t)
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if e.name == ".git":
                            if cred_file(os.path.join(e.path, "config")):
                                add(rel + "/config", "gitcred")
                            continue
                        if e.name not in PRUNE:
                            q.append(e.path)
                        continue
                    if not e.is_file(follow_symlinks=False):
                        continue
                    if _cred_name(e.path, rel, is_secret):
                        add(rel)
                        continue
                    if alias is not None:
                        st = e.stat(follow_symlinks=False)
                        if st.st_nlink > 1:
                            a = alias(e.path)
                            if isinstance(a, str) and a:
                                add(rel, "hardlink:" + a)
                except OSError:
                    continue
    return out


MAX_HIT_BYTES = 4 << 20
LITERAL = re.compile(r"[A-Za-z0-9_ ,:=@#%/-]{1,200}")      # a search word with no regex meaning in grep (BRE / ERE), ripgrep and ag


def hits(root, s, lits, icase=False):
    if not isinstance(s, dict) or not isinstance(lits, (list, tuple)) or not lits or not all(isinstance(x, str) and x for x in lits):
        return list((s or {}).get("n") or [])
    via = s.get("via") if isinstance(s.get("via"), dict) else {}
    want = [x.lower() for x in lits] if icase else list(lits)
    out = []
    for n in s.get("n") or []:
        v = via.get(n) if isinstance(via.get(n), str) else ""
        p = v[len("link:"):] if v.startswith("link:") else os.path.join(root, n)
        try:
            with open(p, "rb") as f:
                b = f.read(MAX_HIT_BYTES + 1)
        except (OSError, ValueError):
            out.append(n)                                # unreadable (a folder of keys behind a link ...): counted as a hit
            continue
        t = b.decode("utf-8", "replace")
        if icase:
            t = t.lower()
        if len(b) > MAX_HIT_BYTES or any(w in t for w in want):
            out.append(n)
    return out


def _gmatch(name, glob) -> bool:
    if not isinstance(glob, str) or not glob:
        return False
    alts = [glob]
    m = re.search(r"\{([^{}]*)\}", glob)
    if m:
        alts = [glob[:m.start()] + a + glob[m.end():] for a in m.group(1).split(",")]
    return any(fnmatch.fnmatchcase(name, a) for a in alts)


def excluded(rel, excl=(), excl_dir=(), incl=()) -> bool:
    """grep's own rule (GNU 3.x, BSD): --exclude / --include match the file's base name, --exclude-dir a directory's base name on the way
    down. A glob that matches nothing here keeps nothing out (the file is read: never excluded by doubt)."""
    if not isinstance(rel, str) or not rel:
        return False
    parts = [p for p in rel.split("/") if p]
    if not parts:
        return False
    base = parts[-1]
    if any(_gmatch(base, g) for g in excl):
        return True
    if any(_gmatch(dp, g) for dp in parts[:-1] for g in excl_dir):
        return True
    if incl and not any(_gmatch(base, g) for g in incl):
        return True
    return False
