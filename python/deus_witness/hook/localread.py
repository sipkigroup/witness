"""0.2.84 (r0365, layer1/SERVER-KAK-KLUCH-FABLE52-2111.md step 1, variant A): reads decided on this computer.

Before 0.2.84 every call went to the witness, a read too; the hook decided a read alone only while the witness could not be reached
(offline.py). Now a read that offline.local_read() lets through (a non-secret file of the project, no harness, no hard link, only reading
programs -- the same rules, unchanged) is decided HERE ALWAYS, when all of this holds:
  * the hook holds a "local pass" of the witness (server 0.2.149+, app/localpass.py): a COSE_Sign1 by the witness key this machine pinned,
    for THIS agent key (`kt`), fresh (exp, at most TTL_MAX_S old by the local clock), `ok`; the agent is not marked "secret seen";
  * none of the read's paths is, holds or lies inside a file the witness knows as a COPY of a credential (the pass lists them for the
    account: `cp ~/.ssh/id_rsa src/k.bin` approved earlier), canonical form, as written and as realpath;
  * the pass was received after the last time this computer sent a call to the witness or polled a waiting one (a write may make a copy:
    any call sent drops the pass; a waiting call keeps it dropped until it is decided), and fewer than MAX_UNANCHORED reads are not yet
    anchored;
  * the read is written to the local journal first (LOG, next to the key file, append-only, one JSON line per read): a hash chain
    h = SHA-256(prev || canonical entry); its head goes to the witness with the next ordinary request (body["local_head"]) and the witness
    keeps it as the anchor (signed back in the next pass). A journal rewritten, cut or replayed (the head goes back, another head at the same
    length, the anchored entry changed, a line that does not verify) is caught at that request: the witness then answers ok=False for this
    agent, and every read goes to it again.
The decision of a local read is "no decision": Claude Code's own permission rules apply (as for a witness `pass`); the hook never gives an
allow on its own. Anything missing, broken or unreadable -> the read goes to the witness, as before 0.2.84.
DEUS_WITNESS_LOCAL_READS=0 (or DEUS_WITNESS_HOOK_OFFLINE=strict) switches it off.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import time

ENV = "DEUS_WITNESS_LOCAL_READS"
LOG = "local-reads.log"
PASS = "local-pass.json"
DROP = "local-drop"
TYP = "application/dw-local-reads+cbor"
V = "dw-local-1"
TTL_MAX_S = 300            # a pass older than this by the local clock is not used, whatever its exp says (a clock set back)
SKEW_S = 120               # its iat may be at most this far in the future of the local clock
MAX_UNANCHORED = 1000      # local reads since the anchored head: more -> the read goes to the witness (it anchors the head)
LOG_MAX = 256 * 1024       # the journal is rotated to LOG.1 past this (the chain goes on: the new file's first prev is the old head)
ZERO = "0" * 64


def enabled(env) -> bool:
    e = env or {}
    return e.get(ENV, "1") not in ("0", "off", "no") and e.get("DEUS_WITNESS_HOOK_OFFLINE", "read") == "read"


def _home(env):
    from ..trial import home_dir
    return home_dir(env)


def key_tag(key) -> str:
    """The tag of this agent key in a pass (never the key): SHA-256("dw-local-key\\0" + key), 32 hex."""
    return hashlib.sha256(b"dw-local-key\0" + str(key or "").encode()).hexdigest()[:32]


# ---- the journal: a hash chain ----------------------------------------------------------------------------------------------------
def entry_hash(prev, e) -> str:
    body = {k: v for k, v in e.items() if k != "h"}
    return hashlib.sha256((prev + "\n" + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)).encode()).hexdigest()


def _last_line(p):
    try:
        with open(p, "rb") as f:
            f.seek(0, 2)
            n = f.tell()
            f.seek(max(0, n - 8192))
            lines = [x for x in f.read().split(b"\n") if x.strip()]
        return json.loads(lines[-1]) if lines else None
    except (OSError, ValueError, IndexError):
        return None


_LOCK_AT = 0x7FFFFF00      # lock byte offset (beyond any real file here; below 2 GB for the CRT)


def _lock(fd) -> None:
    """Exclusive lock on an open file (blocks): fcntl.flock on Unix, msvcrt.locking (one byte far past the data: Windows locks are mandatory, readers must not hit it) on Windows. Raises OSError/ImportError."""
    try:
        import fcntl
    except ImportError:
        fcntl = None
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return
    import msvcrt      # Windows; ImportError here = no lock available on this platform
    for _ in range(300):      # LK_LOCK itself retries ~10 s once; cap the total
        try:
            os.lseek(fd, _LOCK_AT, 0)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            return
        except OSError:
            continue
    raise OSError("lock timeout")


def _unlock(fd) -> None:
    try:
        import msvcrt
    except ImportError:
        return      # Unix: close() releases the flock
    try:
        os.lseek(fd, _LOCK_AT, 0)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except OSError:
        pass


def _tail(d):
    """-> (seq, head) of the chain (current file, else the rotated one), (0, ZERO) for none."""
    for p in (os.path.join(d, LOG), os.path.join(d, LOG + ".1")):
        e = _last_line(p)
        if isinstance(e, dict) and isinstance(e.get("seq"), int) and isinstance(e.get("h"), str):
            return e["seq"], e["h"]
    return 0, ZERO


def append(env, ev) -> tuple | None:
    """Write one read to the journal (under a lock: parallel hooks). -> (seq, h), or None when it could not be written."""
    try:
        d = _home(env)
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = os.path.join(d, LOG)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            _lock(fd)
            seq, prev = _tail(d)
            if os.fstat(fd).st_size > LOG_MAX:
                if os.name == "nt":      # r0392w: Windows cannot rename a file that is open (our own fd): close first; busy -> keep appending
                    _unlock(fd)
                    os.close(fd)
                    try:
                        os.replace(p, p + ".1")
                    except OSError:
                        pass
                    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                    _lock(fd)
                    seq, prev = _tail(d)
                else:
                    os.replace(p, p + ".1")
                    _unlock(fd)
                    os.close(fd)
                    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                    _lock(fd)
            inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
            e = {"seq": seq + 1, "t": int(time.time()), "tool": str(ev.get("tool_name"))[:64], "prev": prev,
                 "args_sha256": hashlib.sha256(json.dumps([ev.get("tool_name"), inp], sort_keys=True, ensure_ascii=False)
                                               .encode("utf-8", "replace")).hexdigest()}
            e["h"] = entry_hash(prev, e)
            os.write(fd, (json.dumps(e, sort_keys=True) + "\n").encode())
            return e["seq"], e["h"]
        finally:
            _unlock(fd)
            os.close(fd)
    except Exception:      # noqa: BLE001
        return None


def verify(env, want=None) -> dict:
    """Walk the journal (the rotated file, then the current one). -> {"ok", "seq", "head", "at_head"}: at_head = h of entry `want`
    (None when it is not in the files). ok False: a line that does not parse, a broken link, a seq out of order, a wrong hash."""
    d = _home(env)
    out = {"ok": True, "seq": 0, "head": ZERO, "at_head": ZERO if want == 0 else None}
    first = True
    for p in (os.path.join(d, LOG + ".1"), os.path.join(d, LOG)):
        try:
            f = open(p, encoding="utf-8")
        except OSError:
            continue
        with f:
            for ln in f:
                if not ln.strip():
                    continue
                try:
                    e = json.loads(ln)
                    seq, prev, h = e["seq"], e["prev"], e["h"]
                except (ValueError, KeyError, TypeError):
                    return dict(out, ok=False)
                if not first and (prev != out["head"] or seq != out["seq"] + 1):
                    return dict(out, ok=False)
                if first and want is not None and want < seq - 1:
                    pass                      # the anchored entry was rotated away: at_head stays None
                if entry_hash(prev, e) != h:
                    return dict(out, ok=False)
                first = False
                out["seq"], out["head"] = seq, h
                if want is not None and seq == want:
                    out["at_head"] = h
    return out


# ---- the pass ---------------------------------------------------------------------------------------------------------------------
def _pub(url):
    """The pinned witness key of `url` (the pin files the client trusts), or None."""
    try:
        from ..client import Witness, _default_pin_path
        w = object.__new__(Witness)
        w.pin_path = _default_pin_path()
        pin = w._read_pins().get(url)
        return bytes.fromhex(pin["pub_hex"]) if isinstance(pin, dict) and isinstance(pin.get("pub_hex"), str) else None
    except Exception:      # noqa: BLE001
        return None


def open_pass(b64, pub) -> dict | None:
    """A pass (base64url COSE_Sign1) -> its payload when it verifies against `pub` and is a pass, else None."""
    try:
        import cbor2
        from ..client import _plain, b64u_dec, open_signed
        p = _plain(cbor2.loads(open_signed(b64u_dec(str(b64)), pub, TYP)))
    except Exception:      # noqa: BLE001
        return None
    if not isinstance(p, dict) or p.get("v") != V or not isinstance(p.get("exp"), int) or not isinstance(p.get("iat"), int) \
            or not isinstance(p.get("copies"), list) or not all(isinstance(c, str) for c in p["copies"]):
        return None
    return p


def _rw_json(path, fn):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        _lock(fd)
        with os.fdopen(os.dup(fd), "r+", encoding="utf-8") as f:
            try:
                d = json.load(f)
            except ValueError:
                d = {}
            d = d if isinstance(d, dict) else {}
            nd = fn(d)
            if nd is not None:
                f.seek(0)
                f.truncate()
                json.dump(nd, f)
            return d
    finally:
        os.close(fd)


def _drop_dirs(env):
    """The key folder AND one folder of this OS user (its real home, whatever DEUS_WITNESS_HOME says): an agent with a key folder of its
    own still drops the pass of every other agent of this user (its write may make a copy another agent then reads)."""
    out = [_home(env)]
    try:
        from .. import _compat
        u = os.path.join(_compat.home(env), ".config", "deus-witness")
        if os.path.realpath(u) != os.path.realpath(out[0]):
            out.append(u)
    except Exception:      # noqa: BLE001
        pass
    return out


def drop(env) -> None:
    """A call goes to the witness (or a waiting one is polled): the pass in hand no longer counts (local time of the drop + a nonce).
    r0395w: the nonce makes every drop a NEW marker: a pass is tied to the markers it was stored under (store: "drops"), so a drop in the
    same clock tick as the pass (Windows / Python 3.12: time.time() moves in ~15.6 ms steps) is still seen; the time alone could not."""
    t = "%r %s" % (time.time(), os.urandom(8).hex())
    for d in _drop_dirs(env):
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            p = os.path.join(d, DROP)
            tmp = p + ".tmp%d" % os.getpid()
            with open(tmp, "w") as f:
                f.write(t)
            os.replace(tmp, p)
        except Exception:      # noqa: BLE001
            pass


def _drop_marks(env) -> list | None:
    """r0395w: the drop marker of each folder (its text; None where there is none), or None when one exists but cannot be read or is not
    a marker (then no pass counts: fail closed). A marker is "<time> [<nonce>]" (0.2.84 wrote the time only)."""
    out = []
    for d in _drop_dirs(env):
        try:
            with open(os.path.join(d, DROP), encoding="utf-8") as f:
                m = f.read().strip()
            float(m.split()[0])
        except FileNotFoundError:
            out.append(None)
            continue
        except (OSError, ValueError, IndexError, UnicodeDecodeError):
            return None
        out.append(m)
    return out


def store(env, url, key, b64) -> bool:
    """Keep the pass of an answer of the witness (verified first, else nothing is kept). -> True when kept."""
    pub = _pub(url)
    p = open_pass(b64, pub) if pub is not None else None
    if p is None or p.get("kt") not in (None, key_tag(key)):
        return False
    try:
        d = _home(env)
        os.makedirs(d, mode=0o700, exist_ok=True)
        got = time.time()
        marks = _drop_marks(env)              # r0395w: the drops this pass comes after (a later drop changes them: the pass is void)
        e = {"b64": b64, "got": got}
        if marks is not None:
            e["drops"] = marks
        _rw_json(os.path.join(d, PASS), lambda x: dict(x, **{url + " " + key_tag(key): e}))
        return True
    except Exception:      # noqa: BLE001
        return False


def current(env, url, key) -> tuple:
    """-> (payload, None) of the usable pass of this witness and key, or (None, why not)."""
    try:
        with open(os.path.join(_home(env), PASS), encoding="utf-8") as f:
            c = json.load(f).get(url + " " + key_tag(key))
    except (OSError, ValueError, AttributeError):
        return None, "no pass"
    if not isinstance(c, dict) or not isinstance(c.get("got"), (int, float)):
        return None, "no pass"
    pub = _pub(url)
    if pub is None:
        return None, "the witness key is not pinned here"
    p = open_pass(c.get("b64"), pub)
    if p is None:
        return None, "the pass does not verify"
    now = time.time()
    if p.get("kt") != key_tag(key):
        return None, "the pass is for another agent key"
    marks = _drop_marks(env)
    if marks is None:
        return None, "a call went to the witness after this pass"
    if isinstance(c.get("drops"), list):      # r0395w: tied to the markers it was stored under (no tie of clock ticks)
        if c["drops"] != marks:
            return None, "a call went to the witness after this pass"
    elif c["got"] <= max([float(m.split()[0]) for m in marks if m] or [0.0]):      # a pass kept by 0.2.84-0.2.96: by the time
        return None, "a call went to the witness after this pass"
    if not (p["iat"] - SKEW_S <= now < p["exp"]) or now - c["got"] > TTL_MAX_S or c["got"] > now + 5:
        return None, "the pass is out of date"
    if p.get("ok") is not True:
        return None, "the witness sends reads of this agent to itself"
    if p.get("seen"):
        return None, "the agent saw a secret: reads go to the witness"
    return p, None


# ---- the copies of credentials ----------------------------------------------------------------------------------------------------
def _canon(p):
    if os.name == "nt":      # r0392w: C:\\a\\b and c:/a/b are one path; without this a credential copy was never matched (fail-open) on Windows
        p = p.replace("\\", "/").lower()
    p = posixpath.normpath(p)
    for pre in ("/private/var/", "/private/tmp/"):
        if p.startswith(pre):
            p = p[len("/private"):]
    return p


def _within(a, b):
    return a == b or a.startswith(b.rstrip("/") + "/")


def paths_of(ev, env) -> list:
    """Every path the read names (absolute, as written and as realpath), the directory of a Grep / Glob / LS too."""
    from . import offline
    tool = ev.get("tool_name")
    inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
    root = offline.project_root(ev, env) or "/"
    cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and os.path.isabs(ev.get("cwd")) else root
    raw = []
    if tool in offline.READ_TOOLS:
        raw.append(inp.get(offline.READ_TOOLS[tool]))
    elif tool in offline.DIR_TOOLS:
        raw.append(inp.get("path") if isinstance(inp.get("path"), str) and inp.get("path") else cwd)
        for k in ("glob", "pattern") if tool != "Grep" else ("glob",):
            g = inp.get(k)
            if isinstance(g, str) and g:
                raw.append(posixpath.join(raw[0] if isinstance(raw[0], str) else cwd, g))
    elif tool == "Bash" and isinstance(inp.get("command"), str):
        for argv in offline._segments(inp["command"]):
            for a in argv[1:]:
                v = a.partition("=")[2] if a.startswith("-") else a
                if v and v != "-":
                    raw.append(v)
    out = []
    for r in raw:
        if not isinstance(r, str) or not r:
            continue
        a = r if os.path.isabs(r) else os.path.join(cwd, r)
        out.append(_canon(a))
        try:
            out.append(_canon(os.path.realpath(a)))
        except (OSError, ValueError):
            pass
    return out


def copy_hit(paths, copies) -> str | None:
    """-> the copy a read of `paths` would read (the copy, a file inside a copied directory, a directory or a glob holding it), else None."""
    import fnmatch
    for p in paths:
        glob = bool(re.search(r"[*?\[]", p))
        for c in copies:
            c = _canon(c)
            if _within(p, c) or _within(c, p) or (glob and fnmatch.fnmatchcase(c, p)):
                return c
    return None


# ---- the decision -----------------------------------------------------------------------------------------------------------------
def decide(ev, s) -> tuple:
    """-> (True, seq) when this read is decided here (written to the journal), else (False, why not). offline.local_read() must have
    let it through already (main._local_read_ok)."""
    if not enabled(s.env):
        return False, "local reads are off"
    p, why = current(s.env, s.url, s.key)
    if p is None:
        return False, why
    anc = p.get("anchor") if isinstance(p.get("anchor"), dict) else {}
    seq, _h = _tail(_home(s.env))
    if seq - int(anc.get("seq") or 0) >= MAX_UNANCHORED:
        return False, "too many reads since the anchored head"
    hit = copy_hit(paths_of(ev, s.env), p["copies"])
    if hit is not None:
        return False, "a copy of a credential (%s)" % hit
    got = append(s.env, ev)
    if got is None:
        return False, "the local journal cannot be written"
    return True, got[0]


def head(env, url, key) -> dict:
    """body["local_head"] of a judge request: the chain's length and head, the hash of the anchored entry, the key tag, whether the
    journal verifies."""
    p, _why = current(env, url, key)
    if p is None:                                      # an old / dropped pass still says what the witness anchored
        try:
            with open(os.path.join(_home(env), PASS), encoding="utf-8") as f:
                c = json.load(f).get(url + " " + key_tag(key))
            pub = _pub(url)
            p = open_pass(c.get("b64"), pub) if isinstance(c, dict) and pub is not None else None
        except (OSError, ValueError, AttributeError):
            p = None
    anc = p.get("anchor") if isinstance(p, dict) and isinstance(p.get("anchor"), dict) else None
    at = anc.get("seq") if anc and isinstance(anc.get("seq"), int) else None
    v = verify(env, at)
    out = {"seq": v["seq"], "head": v["head"], "kt": key_tag(key)}
    if at is not None and at <= v["seq"]:
        out["at"], out["at_head"] = at, v["at_head"] or ZERO
    if not v["ok"]:
        out["broken"] = True
    return out
