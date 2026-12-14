"""r0423 (Р-2911-r0422-reshenie): which command line the Witness executor may run outside the sandbox, read WHOLE.

The same file lives in the client (mcp/deus_witness/execshape.py, a test keeps them byte-equal): the server decides whether to offer the
executor in the signed view, the executor checks again before it runs (defence in depth). Pure, stdlib only, never raises.

Two shapes only (SOVET-r0422 "Закон"):
  * line: ONE `ssh host cmd...`, `scp ...` or `rsync ...` (rsync only over plain ssh), no shell at all: outside quotes none of
    ; | & $ ` < > ( ) { } \\ newline * ? [ ] ~ ! #, inside "..." none of $ ` \\ !, inside '...' anything (the remote command), so the
    executor runs the argv without a shell and it means what it means in the person's terminal;
    ssh / scp options from a closed list (no ProxyCommand / LocalCommand / -i / -A / -J / -L / -R / -D / -S ...); `-F file` only a file of
    the project (relative, no ..), named as a dependency the executor requires unchanged from git HEAD;
  * script: `bash path [words]`, `sh path [words]` or `./path [words]` -- a project script (relative, no ..); the executor runs it only when
    its bytes equal the receipt's sha256 AND git HEAD, and its folder is exactly HEAD.
"""
import posixpath
import re
import shlex

MAX_LINE = 2000
BAD = set(";|&$`<>(){}\\\n\r*?[]~!#")
PROGS = ("ssh", "scp", "rsync")
_HOST = re.compile(r"^(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$")
_SSH_NOARG = set("46CNnqTtvx")
_SSH_ARG = ("-p", "-l", "-F", "-o")
_SCP_NOARG = set("346BCpqrv")
_SCP_ARG = ("-P", "-l", "-F", "-o")
_O_KEYS = {"batchmode": None, "connecttimeout": re.compile(r"^\d{1,4}$"), "port": re.compile(r"^\d{1,5}$"), "user": re.compile(r"^[A-Za-z0-9_.-]{1,64}$"),
           "serveraliveinterval": re.compile(r"^\d{1,4}$"), "serveralivecountmax": re.compile(r"^\d{1,3}$"), "connectionattempts": re.compile(r"^\d{1,2}$"),
           "loglevel": re.compile(r"^(?i:quiet|fatal|error|info|verbose)$"), "stricthostkeychecking": re.compile(r"^(?i:yes|accept-new)$")}
_RSYNC_SHORT = set("avzrlptgoDhPnqcuSH")
_RSYNC_LONG = {"--delete", "--dry-run", "--archive", "--verbose", "--compress", "--progress", "--checksum", "--recursive", "--times", "--partial",
               "--human-readable", "--itemize-changes", "--stats", "--rsh=ssh"}
# the hosts a script names (for the signed view): every ssh option that takes a value
_SSH_ALLARG = set("BbcDEeFIiJLlmOoPpQRSWw")


_DQ_BAD = set("$`\\!\n\r")


def _quotes_ok(cmd):
    """the line means the same without a shell: outside quotes none of BAD; inside "..." none of $ ` \\ ! newline; inside '...' anything
    but a newline (the shell reads nothing there); every quote closed"""
    st = None
    for ch in cmd:
        if st is None:
            if ch == "'":
                st = "s"
            elif ch == '"':
                st = "d"
            elif ch in BAD:
                return False
        elif st == "s":
            if ch == "'":
                st = None
            elif ch in "\n\r":
                return False
        else:
            if ch == '"':
                st = None
            elif ch in _DQ_BAD:
                return False
    return st is None


def _rel(p):
    """a project-relative path (no absolute, no .., no ~), normalized; None otherwise"""
    if not isinstance(p, str) or not p or p.startswith(("/", "-", "~")):
        return None
    n = posixpath.normpath(p)
    if n == "." or n.startswith("../") or n == ".." or "/../" in "/" + n + "/":
        return None
    return n


def _opt_o(v):
    k, sep, val = v.partition("=")
    if not sep:
        return False
    k = k.strip().lower()
    if k not in _O_KEYS:
        return False
    rx = _O_KEYS[k]
    return (val.lower() in ("yes", "no")) if rx is None else bool(rx.match(val))


def _remote(op):
    """'host:path' -> host; None for a local operand"""
    if ":" not in op or op.startswith(("/", ".")):
        return None
    h = op.split(":", 1)[0]
    return h if "/" not in h and _HOST.match(h) else False


def _opts(argv, noarg, witharg):
    """-> (deps, rest) after the options, or None for an option outside the closed list"""
    deps, i = [], 1
    while i < len(argv):
        a = argv[i]
        if a == "--":
            return deps, argv[i + 1:]
        if not a.startswith("-") or a == "-":
            break
        if a in witharg:
            if i + 1 >= len(argv):
                return None
            v = argv[i + 1]
            if a == "-F":
                r = _rel(v)
                if r is None:
                    return None
                deps.append(r)
            elif a == "-o":
                if not _opt_o(v):
                    return None
            elif a in ("-p", "-P"):
                if not re.match(r"^\d{1,5}$", v):
                    return None
            elif a == "-l":
                if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", v):
                    return None
            i += 2
            continue
        if len(a) > 1 and all(ch in noarg for ch in a[1:]):
            i += 1
            continue
        return None
    return deps, argv[i:]


def shape(cmd):
    """-> {"kind": "line"|"script", "argv": [...], "hosts": [...], "deps": [...], "script": path|None} or None (not read whole)."""
    try:
        if not isinstance(cmd, str) or not cmd.strip() or len(cmd) > MAX_LINE or not _quotes_ok(cmd):
            return None
        argv = shlex.split(cmd, posix=True)
        if not argv:
            return None
        prog = argv[0]
        if prog in ("bash", "sh") or prog.startswith("./"):
            sp = argv[1] if prog in ("bash", "sh") else prog
            r = _rel(sp) if isinstance(sp, str) else None
            if r is None or (prog in ("bash", "sh") and len(argv) < 2):
                return None
            return {"kind": "script", "argv": argv, "hosts": [], "deps": [], "script": r}
        if prog not in PROGS:
            return None
        if prog == "ssh":
            o = _opts(argv, _SSH_NOARG, _SSH_ARG)
            if o is None:
                return None
            deps, rest = o
            if len(rest) < 2 or not _HOST.match(rest[0]):
                return None
            return {"kind": "line", "argv": argv, "hosts": [rest[0].rsplit("@", 1)[-1]], "deps": deps, "script": None}
        if prog == "scp":
            o = _opts(argv, _SCP_NOARG, _SCP_ARG)
            if o is None:
                return None
            deps, ops = o
        else:
            deps, ops, i = [], [], 1
            while i < len(argv):
                a = argv[i]
                if a in ("-e", "--rsh"):
                    if i + 1 >= len(argv) or argv[i + 1] != "ssh":
                        return None
                    i += 2
                    continue
                if a.startswith("--"):
                    if a not in _RSYNC_LONG:
                        return None
                elif a.startswith("-"):
                    if len(a) < 2 or not all(ch in _RSYNC_SHORT for ch in a[1:]):
                        return None
                else:
                    ops.append(a)
                i += 1
        if len(ops) < 2 or any(o_.startswith("-") for o_ in ops):
            return None
        hosts = []
        for o_ in ops:
            h = _remote(o_)
            if h is False:
                return None
            if h is None:
                if _rel(o_.rstrip("/") or ".") is None and o_ not in (".", "./"):
                    return None                       # a local path outside the project (absolute, .., ~) is read / written outside the sandbox
                continue
            hn = h.rsplit("@", 1)[-1]
            if hn not in hosts:
                hosts.append(hn)
        if not hosts:
            return None
        return {"kind": "line", "argv": argv, "hosts": hosts, "deps": deps, "script": None}
    except Exception:      # noqa: BLE001  not read whole: not run
        return None


def bash_comment_cut(line):
    """r0474 (R0473-ATAKA2 E7): a line without its comment AS BASH READS IT -- `#` starts a comment only at the start of a word, outside
    quotes (`a#b` is one word; shlex with comments cuts it at `#`)."""
    q, prev, esc = None, " ", False
    for i, ch in enumerate(line):
        if esc:                                       # r0475: an escaped char (`\#`, `\"` in or out of double quotes) is a plain char
            esc = False
            prev = "x"
            continue
        if q == "$'":                                 # r0631 (R0630-ATAKA п.5): ANSI-C quoting, `\\'` is a quote INSIDE it
            if ch == "'":
                q = None
            elif ch == "\\":
                esc = True
        elif q:
            if ch == q:
                q = None
            elif ch == "\\" and q == '"':
                esc = True
        elif ch == "\\":
            esc = True
        elif ch == "$" and line[i + 1:i + 2] == "'":
            q, esc = "$'", True                       # the `'` after `$` opens it (skipped as an escaped char)
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (prev.isspace() or prev in ";&|()<>"):
            return line[:i]
        prev = ch
    return line


def script_facts(text):
    """-> (hosts, deps) a script's text names: the hosts of its ssh / scp / rsync lines, the project files it reads by `-F file`,
    `source file` / `. file`, `bash file` / `sh file`. Best effort (for the signed view and the executor's checks); never raises."""
    hosts, deps = [], []
    if not isinstance(text, str):
        return hosts, deps
    for line in text.replace("\\\n", " ").splitlines()[:400]:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        s = bash_comment_cut(s)
        for seg in re.split(r"&&|\|\||[;|&]", s):
            try:
                w = shlex.split(seg, posix=True)       # r0474: comments are cut by bash_comment_cut (shlex cuts at `#` INSIDE a word)
            except ValueError:
                w = seg.split()
            while w and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w[0]):
                w = w[1:]
            while w and w[0] in ("sudo", "exec", "env", "command", "nohup", "time"):
                w = w[1:]
            if not w:
                continue
            p = w[0].rsplit("/", 1)[-1]
            if p in ("source", ".", "bash", "sh") and len(w) > 1:
                r = _rel(w[1])
                if r and r not in deps:
                    deps.append(r)
            if p not in PROGS:
                continue
            i = 1
            ops = []
            while i < len(w):
                a = w[i]
                if p == "ssh" and len(a) == 2 and a[0] == "-" and a[1] in _SSH_ALLARG:
                    if a == "-F" and i + 1 < len(w):
                        r = _rel(w[i + 1])
                        if r and r not in deps:
                            deps.append(r)
                    i += 2
                    continue
                if p in ("scp", "rsync") and a in ("-P", "-F", "-o", "-i", "-e", "-l", "-S", "-J"):
                    if a == "-F" and i + 1 < len(w):
                        r = _rel(w[i + 1])
                        if r and r not in deps:
                            deps.append(r)
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                ops.append(a)
                if p == "ssh":
                    break
                i += 1
            if p == "ssh" and ops:
                h = ops[0].rsplit("@", 1)[-1]
                if _HOST.match(h) and h not in hosts:
                    hosts.append(h)
            elif ops:
                for o_ in ops:
                    h = _remote(o_)
                    if h:
                        h = h.rsplit("@", 1)[-1]
                        if h not in hosts:
                            hosts.append(h)
    return hosts[:8], deps[:16]

_SSHWORD = re.compile(r"(?<![\w.-])(?:ssh|scp|sftp|rsync)(?![\w.-])")


def split_ssh(cmd):
    """r0426c (live L3 r0426b, b1-t6 / b2-t6): a line of statements joined by `;` / `&&` / newline outside quotes -> the ONE statement that
    is an executor shape (shape(), whole) when every other statement has no ssh / scp / sftp / rsync word; else None. The executor runs only
    that statement (the exact bytes the person saw); the rest the agent runs itself in the sandbox. Not read whole -> None: a backslash, a
    backtick or `<<` outside single quotes, an unclosed quote, a line over MAX_LINE, no or more than one shape statement. Pure, never raises."""
    try:
        if not isinstance(cmd, str) or not cmd.strip() or len(cmd) > MAX_LINE or not _quotes_ok_stmts(cmd):
            return None
        st, buf, parts, i = None, [], [], 0
        while i < len(cmd):
            ch = cmd[i]
            if st is None:
                if ch == "'":
                    st = "s"
                elif ch == '"':
                    st = "d"
                elif ch in "\\`":
                    return None
                elif cmd.startswith("<<", i):
                    return None
                elif ch in ";\n" or cmd.startswith("&&", i):
                    parts.append("".join(buf))
                    buf = []
                    i += 2 if ch == "&" else 1
                    continue
            elif st == "s":
                if ch == "'":
                    st = None
            else:
                if ch == '"':
                    st = None
                elif ch in "\\`":
                    return None
            buf.append(ch)
            i += 1
        if st is not None:
            return None
        parts.append("".join(buf))
        parts = [x.strip() for x in parts if x.strip()]
        hit = [x for x in parts if shape(x) is not None]
        if len(parts) < 2 or len(hit) != 1 or shape(hit[0])["kind"] != "line":
            return None
        if any(_SSHWORD.search(x) for x in parts if x is not hit[0]):
            return None
        return hit[0]
    except Exception:      # noqa: BLE001  not read: no executor
        return None


def _quotes_ok_stmts(cmd):
    """every quote closed (the statements are checked one by one by shape())"""
    st = None
    for ch in cmd:
        if st is None:
            if ch in "'\"":
                st = ch
        elif ch == st:
            st = None
    return st is None
