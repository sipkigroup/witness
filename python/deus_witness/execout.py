"""deus-witness-exec (r0423, Р-2911-r0422-reshenie): the Witness executor -- a stdio MCP server that Claude Code starts OUTSIDE its
sandbox (opyt-r0422: a stdio MCP server and the hook are not under Seatbelt with sandbox profile B; Bash is).

Off by default: without DEUS_WITNESS_EXEC_OUTSIDE=1 in its environment it lists no tool at all. On, it has ONE tool, witness_execute, that
takes ONLY a receipt: the request id of a question the person approved once with a passkey. Never the command text of the agent.

    1. claim: POST /v1/exec/claim {rid} with the agent key -> the one-time receipt, a COSE_Sign1 of the witness key (pinned) over the exact
       bytes, cwd, host(s), the project files it needs unchanged, the script's sha256, a receipt id (nonce), the expiry (<= 5 minutes);
    2. checks, each a refusal with nothing run: the signature against the pinned key, the request id, the expiry, the receipt id never
       used on this machine (journal exec-used.txt, written BEFORE the run), sha256(bytes), the bytes / cwd the agent expects (if it names
       them), realpath(cwd) == the signed cwd (no folder swapped for a link), the line read whole again (execshape), and for a script and
       every file it needs: the bytes on disk == the bytes in git HEAD == the signed sha256, its folder exactly HEAD (nothing changed or
       added) -- git is asked only with plumbing that runs no filter, hook or fsmonitor;
    3. run without a shell, in a clean environment (PATH fixed: DEUS_WITNESS_EXEC_PATH or /usr/bin:/bin:/usr/sbin:/sbin; HOME, USER,
       LOGNAME, LANG, SSH_AUTH_SOCK -- "with your keys" -- and nothing else of the agent's environment: no GIT_SSH_COMMAND, SSH_*, LD_*,
       DYLD_*), DW_EXEC_RECEIPT / DW_EXEC_SHA for the far end's own log;
    4. the output (at most MAX_OUT bytes) is masked (private keys, tokens, password= ...) before it goes back to the agent;
    5. journal: DEUS_WITNESS_HOME/exec-outside.log, one line `EXEC-OUTSIDE receipt=<id> rid=<rid> sha=<sha256 of the bytes> cwd=<cwd>
       rc=<code> out_sha256=<sha256 of the raw output> t=<unix>`.
A refusal for a changed file says so and gives the person's way: "run it yourself in your terminal: <the exact command>".
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import time

from . import execshape

TYP_EXEC = "application/dw-exec-outside+cbor"
shape = execshape.shape
V = "dw-exec-1"
TTL_MAX = 300
MAX_OUT = 64 * 1024
RUN_TIMEOUT = 600
DEFAULT_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
KEEP_ENV = ("HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "SSH_AUTH_SOCK")
_RID = re.compile(r"^r_[A-Za-z2-7]{16,64}$")
_DIR_MAX = 400
# r0423b: an ssh config line that runs a program on this machine, pulls in another file or changes where / what it connects: never run
# outside the sandbox by the executor, committed or not, anchored or not (the person's view names the host and the command, not these)
_SSH_CFG_BAD = re.compile(r"(?im)^[ \t]*(ProxyCommand|LocalCommand|PermitLocalCommand|KnownHostsCommand|ProxyJump|ProxyUseFdpass|Include|"
                          r"PKCS11Provider|SecurityKeyProvider|RemoteCommand|Match[ \t].*\bexec\b)\b")

TOOL = {"name": "witness_execute",
        "description": ("Run, OUTSIDE the sandbox and once, a command the person approved in Deus Witness (ssh / scp / rsync, or a "
                        "committed project deploy script). Give ONLY the receipt: the request id (r_...) of the approved question. The "
                        "executor runs exactly the signed bytes in the signed folder, never text from you; it refuses a changed project file, "
                        "a used or expired receipt."),
        "inputSchema": {"type": "object", "properties": {
            "receipt": {"type": "string", "description": "the request id (r_...) of the question the person approved once"},
            "command": {"type": "string", "description": "optional: the exact command you expect; a difference refuses the run"},
            "cwd": {"type": "string", "description": "optional: the folder you expect; a difference refuses the run"}},
            "required": ["receipt"], "additionalProperties": False}}


class Refused(Exception):
    def __init__(self, code, text=""):
        super().__init__(code)
        self.code, self.text = code, text


def on(env) -> bool:
    return isinstance(env, dict) and env.get("DEUS_WITNESS_EXEC_OUTSIDE") == "1"


def tools(env):
    return [dict(TOOL)] if on(env) else []


# ---- masking ---------------------------------------------------------------------------------------------------------------------------
_MASKS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S), "[masked private key]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|"
                r"AIza[0-9A-Za-z_-]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,})\b"), "[masked token]"),
    (re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b"), "[masked token]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}"), r"\1 [masked]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]{0,15}://)[^/@\s:]+:[^/@\s]+@"), r"\1[masked]@"),
    (re.compile(r"(?i)\b([A-Za-z0-9_]*(?:pass(?:word|wd)?|pwd|token|secret|api[_-]?key|private[_-]?key|auth)[A-Za-z0-9_]*)(\s*[=:]\s*)"
                r"(?!\[masked)[\"']?[^\s\"';&|]+"), r"\1\2[masked]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[masked token]"),
)


def mask(text: str) -> str:
    for rx, rep in _MASKS:
        text = rx.sub(rep, text)
    return text


# ---- the receipt -----------------------------------------------------------------------------------------------------------------------
def verify(b64: str, pub: bytes) -> dict:
    import cbor2
    from .client import AARError, b64u_dec, open_signed
    try:
        raw = open_signed(b64u_dec(str(b64 or "")), pub, TYP_EXEC)
        p = cbor2.loads(raw)
    except (AARError, ValueError, TypeError, Exception) as e:      # noqa: BLE001
        raise Refused("BAD_SIGNATURE", "the receipt does not verify against the pinned Witness key (%s): nothing was run" % e)
    if not isinstance(p, dict) or p.get("v") != V:
        raise Refused("BAD_SIGNATURE", "not a Witness executor receipt: nothing was run")
    for k, t in (("receipt_id", str), ("rid", str), ("cmd", str), ("cmd_sha256", str), ("cwd", str), ("t", int), ("expires", int),
                 ("hosts", list), ("deps", list)):
        if not isinstance(p.get(k), t):
            raise Refused("BAD_SIGNATURE", "a receipt without %s: nothing was run" % k)
    return p


def _self_text(cmd):
    return ("If it must run, run it yourself in your own terminal, this exact command: %s" % cmd) if cmd else ""


def _git(cwd, *a):
    env = {"PATH": DEFAULT_PATH, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "HOME": "/nonexistent", "GIT_TERMINAL_PROMPT": "0",
           "GIT_OPTIONAL_LOCKS": "0"}
    r = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-C", cwd] + list(a), env=env,
                       capture_output=True, timeout=30)
    return r.returncode, r.stdout


def _read_nofollow(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        chunks = []
        while True:
            b = os.read(fd, 1 << 16)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _head_bytes(cwd, rel):
    rc, out = _git(cwd, "rev-parse", "--verify", "-q", "HEAD:" + rel)
    if rc != 0:
        return None
    rc, b = _git(cwd, "cat-file", "blob", out.decode().strip())
    return b if rc == 0 else None


def _same_as_head(cwd, rel):
    p = os.path.join(cwd, rel)
    if os.path.islink(p) or not os.path.isfile(p):
        return False, None
    try:
        b = _read_nofollow(p)
    except OSError:
        return False, None
    h = _head_bytes(cwd, rel)
    return (h is not None and h == b), hashlib.sha256(b).hexdigest()


def _dir_is_head(cwd, reldir):
    """every file in the folder (recursively, at most _DIR_MAX) is tracked and equal to HEAD; nothing untracked, nothing a link"""
    rc, out = _git(cwd, "ls-tree", "-r", "-z", "--full-tree", "--name-only", "HEAD", "--", (reldir + "/") if reldir not in ("", ".") else ".")
    if rc != 0:
        return False
    tracked = set(x.decode() for x in out.split(b"\0") if x)
    base = os.path.join(cwd, reldir) if reldir not in ("", ".") else cwd
    seen = 0
    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if not (reldir in ("", ".") and root == base and d == ".git")]
        for f in files:
            seen += 1
            if seen > _DIR_MAX:
                return False
            rel = os.path.relpath(os.path.join(root, f), cwd)
            if rel not in tracked or not _same_as_head(cwd, rel)[0]:
                return False
    for t in tracked:
        if not os.path.lexists(os.path.join(cwd, t)):
            return False                                  # a tracked file removed: the folder is not HEAD
    return True


def check(p, args):
    """every check of section 2 that does not need the network; -> the shape (execshape). Refused otherwise."""
    cmd = p["cmd"]
    if hashlib.sha256(cmd.encode()).hexdigest() != p["cmd_sha256"]:
        raise Refused("BYTES_DIFFER", "the receipt's command does not match its own hash: nothing was run")
    if isinstance(args.get("command"), str) and args["command"] != cmd:
        raise Refused("BYTES_DIFFER", "the command you expect differs from the one the person approved: nothing was run. Approved: %s" % cmd)
    if isinstance(args.get("cwd"), str) and os.path.realpath(args["cwd"]) != p["cwd"]:
        raise Refused("CWD_DIFFER", "the folder you expect differs from the approved one (%s): nothing was run" % p["cwd"])
    cwd = p["cwd"]
    if not cwd.startswith("/") or os.path.realpath(cwd) != cwd or not os.path.isdir(cwd):
        raise Refused("CWD_CHANGED", "the approved folder %s is not the same folder now (moved, replaced or a link): nothing was run. %s"
                      % (cwd, _self_text(cmd)))
    s = execshape.shape(cmd)
    if s is None:
        raise Refused("NOT_WHOLE", "the executor runs only a line it reads whole (ssh / scp / rsync, or a committed script): nothing was run. %s"
                      % _self_text(cmd))
    if s["kind"] == "line" and list(s["hosts"]) != list(p["hosts"]):
        raise Refused("BYTES_DIFFER", "the receipt's hosts differ from the hosts of its own command: nothing was run")
    if s["kind"] == "line" and s["argv"][0] in ("scp", "rsync"):
        skip = False
        for a in s["argv"][1:]:
            if skip:
                skip = False
                continue
            if a in ("-P", "-l", "-F", "-o", "-e", "--rsh"):
                skip = True
                continue
            if a.startswith("-") or execshape._remote(a) is not None:
                continue
            rp = os.path.realpath(os.path.join(cwd, a))
            if rp != cwd and not rp.startswith(cwd.rstrip("/") + "/"):
                raise Refused("NOT_WHOLE", ("the local path %s leads outside the approved folder (a link?): nothing was run. %s")
                              % (a, _self_text(cmd)))
    sc = p.get("script")
    if s["kind"] == "script":
        if not isinstance(sc, dict) or sc.get("path") != s["script"] or not isinstance(sc.get("sha256"), str):
            raise Refused("SCRIPT_CHANGED", "the receipt names no script hash: nothing was run. %s" % _self_text(cmd))
        same, sha = _same_as_head(cwd, sc["path"])
        if not same or sha != sc["sha256"]:
            raise Refused("SCRIPT_CHANGED", ("the script %s is not the version the person approved (its text differs from the last commit "
                                             "or from the signed SHA-256): nothing was run. %s") % (sc["path"], _self_text(cmd)))
        if not _dir_is_head(cwd, os.path.dirname(sc["path"])):
            raise Refused("SCRIPT_CHANGED", ("a file in the folder of %s was changed or added since the last commit: nothing was run. %s")
                          % (sc["path"], _self_text(cmd)))
        try:
            _hosts, deps2 = execshape.script_facts(_read_nofollow(os.path.join(cwd, sc["path"])).decode("utf-8", "replace"))
        except OSError:
            deps2 = []
    elif sc is not None:
        raise Refused("BAD_SIGNATURE", "a line receipt naming a script: nothing was run")
    else:
        deps2 = []
    shas = {}
    for d in list(dict.fromkeys(list(p["deps"]) + list(s["deps"]) + list(deps2))):
        same, dsha = (False, None) if execshape._rel(d) is None else _same_as_head(cwd, d)
        if not same:
            raise Refused("SCRIPT_CHANGED", ("the project file %s that this command reads differs from the last commit (or is not committed): "
                                             "nothing was run. %s") % (d, _self_text(cmd)))
        shas[d] = dsha
    if s["kind"] == "script":
        # r0423b: every committed file in the script's folder is anchored too (`. "$(dirname "$0")/x.sh"` is not seen by script_facts)
        rd = os.path.dirname(sc["path"])
        rc_, out_ = _git(cwd, "ls-tree", "-r", "-z", "--full-tree", "--name-only", "HEAD", "--", (rd + "/") if rd else ".")
        for f_ in ([x.decode() for x in out_.split(b"\0") if x][:_DIR_MAX] if rc_ == 0 else []):
            if f_ != sc["path"] and f_ not in shas and execshape._rel(f_) is not None:
                same, dsha = _same_as_head(cwd, f_)
                if same:
                    shas[f_] = dsha
    # r0423b: git HEAD is the agent's (it commits). The anchor is the server's record of what the person approved with a passkey.
    an = p.get("anchor") if isinstance(p.get("anchor"), dict) else {}
    if s["kind"] == "script":
        a = an.get(sc["path"]) if isinstance(an.get(sc["path"]), dict) else None
        if a is None or a.get("sha256") != sc["sha256"]:
            ch = p.get("change") if isinstance(p.get("change"), dict) else None
            if ch is None or ch.get("from") != (a.get("sha256") if a else None) or not isinstance(ch.get("diff_sha256"), str):
                raise Refused("CHANGE_UNSHOWN", ("the script %s differs from the version you approved before, and the change was not in the "
                                                 "question you approved: nothing was run. %s") % (sc["path"], _self_text(cmd)))
    for d, dsha in shas.items():
        a = an.get(d) if isinstance(an.get(d), dict) else None
        if a is not None and a.get("sha256") != dsha:
            raise Refused("DEP_CHANGED", ("the project file %s changed since you last approved a run here (it may now connect elsewhere or "
                                          "run other code): nothing was run. %s") % (d, _self_text(cmd)))
        try:
            body = _read_nofollow(os.path.join(cwd, d)).decode("utf-8", "replace")
        except OSError:
            body = ""
        m = _SSH_CFG_BAD.search(body)
        if m:
            raise Refused("SSH_CONFIG", ("the project file %s has `%s`, which makes ssh run a program or connect somewhere the question did "
                                         "not name: nothing was run. %s") % (d, m.group(1), _self_text(cmd)))
    s = dict(s, _deps=shas)
    return s


def _used_path(env):
    return os.path.join(env.get("DEUS_WITNESS_HOME") or os.path.expanduser("~/.deus-witness"), "exec-used.txt")


def _mark_used(env, rcid):
    p = _used_path(env)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    try:
        used = open(p).read().split()
    except OSError:
        used = []
    if rcid in used:
        raise Refused("LOCAL_REPLAY", "this receipt was already used on this machine: nothing was run")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (rcid + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def _journal(env, line):
    p = os.path.join(env.get("DEUS_WITNESS_HOME") or os.path.expanduser("~/.deus-witness"), "exec-outside.log")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (line + "\n").encode())
    finally:
        os.close(fd)


def _clean_env(env, p):
    e = {k: env[k] for k in KEEP_ENV if isinstance(env.get(k), str)}
    e["PATH"] = env.get("DEUS_WITNESS_EXEC_PATH") or DEFAULT_PATH
    e["DW_EXEC_RECEIPT"] = p["receipt_id"]
    e["DW_EXEC_SHA"] = p["cmd_sha256"]
    return e


def execute(args, *, env, claim, pub, now=None, done=None) -> dict:
    """the tool call -> {"ok": bool, "code": str, "text": str}. claim(rid) -> receipt_b64 (Refused on the server's refusal).
    r0423b: done(receipt_id, {path: sha256}) reports the files the run read (the server anchors the ones it has no anchor for)."""
    if not on(env):
        return {"ok": False, "code": "NO_TOOL", "text": "unknown tool: the Witness executor is off on this machine"}
    args = args if isinstance(args, dict) else {}
    rid = args.get("receipt")
    if not isinstance(rid, str) or not _RID.match(rid.strip()):
        return {"ok": False, "code": "NO_RECEIPT", "text": ("witness_execute takes only a receipt: the request id (r_...) of a question the "
                                                            "person approved once in Witness. No receipt: nothing was run.")}
    rid = rid.strip()
    t = time.time() if now is None else now
    try:
        p = verify(claim(rid), pub)
        if p["rid"] != rid:
            raise Refused("BAD_SIGNATURE", "the receipt is for another request: nothing was run")
        if not (p["t"] - 5 <= t <= p["expires"]) or p["expires"] - p["t"] > TTL_MAX:
            raise Refused("EXPIRED", "the receipt has expired (5 minutes after the approval): ask the person again. Nothing was run.")
        es = env.get("CLAUDE_CODE_SESSION_ID")
        if isinstance(es, str) and es and isinstance(p.get("session"), str) and p["session"] and es != p["session"]:
            raise Refused("SESSION_DIFFER", "the receipt belongs to another session (approved there): nothing was run")
        s = check(p, args)
        _mark_used(env, p["receipt_id"])
    except Refused as e:
        return {"ok": False, "code": e.code, "text": e.text or e.code}
    argv = list(s["argv"])
    if s["kind"] == "script" and argv[0] not in ("bash", "sh"):
        argv[0] = os.path.join(p["cwd"], s["script"])
    try:
        r = subprocess.run(argv, cwd=p["cwd"], env=_clean_env(env, p), stdin=subprocess.DEVNULL, capture_output=True, timeout=RUN_TIMEOUT)
        rc, raw = r.returncode, (r.stdout or b"") + (r.stderr or b"")
    except subprocess.TimeoutExpired as e:
        rc, raw = 124, (e.stdout or b"") + (e.stderr or b"")
    except OSError as e:
        rc, raw = 127, str(e).encode()
    _journal(env, "EXEC-OUTSIDE receipt=%s rid=%s sha=%s cwd=%s rc=%d out_sha256=%s t=%d" % (
        p["receipt_id"], rid, p["cmd_sha256"], p["cwd"], rc, hashlib.sha256(raw).hexdigest(), int(time.time())))
    if done is not None and s.get("_deps"):
        try:
            done(p["receipt_id"], dict(s["_deps"]))
        except Exception:      # noqa: BLE001  no anchor for the new files: the next run reports them again
            pass
    out = mask(raw[:MAX_OUT].decode("utf-8", "replace"))
    cut = "\n[output cut at %d bytes]" % MAX_OUT if len(raw) > MAX_OUT else ""
    return {"ok": rc == 0, "code": "RAN", "rc": rc,
            "text": "Ran once outside the sandbox (receipt %s), exit code %d:\n%s%s" % (p["receipt_id"], rc, out, cut)}


# ---- stdio MCP server ------------------------------------------------------------------------------------------------------------------
def _witness(env):
    from .client import Witness
    from .hook.main import Settings
    s = Settings(env)
    w = Witness(s.url, s.key, verify=True, timeout=30.0, pin_new=False)
    w.witness_info()                                      # the pinned key (WitnessKeyChanged / WitnessNotPinned: nothing runs)
    return w


def serve(stdin=None, stdout=None, env=None):
    env = dict(os.environ) if env is None else env
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    w = None
    for line in stdin:
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if not isinstance(m, dict) or "id" not in m:
            continue
        mid, meth = m.get("id"), m.get("method")
        if meth == "initialize":
            r = {"protocolVersion": (m.get("params") or {}).get("protocolVersion") or "2025-06-18", "capabilities": {"tools": {}},
                 "serverInfo": {"name": "deus-witness-exec", "version": "r0423"}}
        elif meth == "tools/list":
            r = {"tools": tools(env)}
        elif meth == "tools/call":
            pr = m.get("params") or {}
            if pr.get("name") != TOOL["name"] or not on(env):
                r = {"content": [{"type": "text", "text": "unknown tool"}], "isError": True}
            else:
                try:
                    w = w or _witness(env)

                    def claim(rid):
                        from .client import WitnessError
                        try:
                            return w.exec_claim(rid, env.get("CLAUDE_CODE_SESSION_ID") or None)
                        except WitnessError as e:
                            raise Refused(e.code or "REFUSED", "Witness refused the receipt (%s %s): nothing was run" % (e.code, e.detail))
                    res = execute(pr.get("arguments") or {}, env=env, claim=claim, pub=w._pub, done=w.exec_done)
                except Exception as e:      # noqa: BLE001  fail closed: nothing ran
                    res = {"ok": False, "code": "ERROR", "text": "the executor could not check the receipt (%s): nothing was run" % type(e).__name__}
                r = {"content": [{"type": "text", "text": res["text"]}], "isError": not res["ok"]}
        else:
            r = {}
        stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": r}) + "\n")
        stdout.flush()


HELP = """usage: deus-witness-exec            (a stdio MCP server; Claude Code starts it, you do not run it by hand)

The Witness executor: runs, OUTSIDE Claude Code's sandbox, ONE thing - a command you approved once with a passkey. It takes only a
receipt (the request id of that approval), never the command text of the agent, and refuses when anything differs from what you signed.

Off by default: without DEUS_WITNESS_EXEC_OUTSIDE=1 in its environment it lists no tool. On, it has one tool, witness_execute.
It also needs the agent key (DEUS_WITNESS_KEY, or the key file `deus-witness try` saved) and DEUS_WITNESS_URL for a self-hosted witness.

Example (an MCP client config, e.g. .mcp.json):
  {"mcpServers": {"witness-exec": {"command": "deus-witness-exec", "env": {"DEUS_WITNESS_EXEC_OUTSIDE": "1"}}}}
or with uv: "command": "uvx", "args": ["--from", "deus-witness", "deus-witness-exec"].

options:
  -h, --help   show this help and exit
"""


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if any(a in ("-h", "--help") for a in argv):
        sys.stdout.write(HELP)
        return
    serve()


if __name__ == "__main__":
    main()
