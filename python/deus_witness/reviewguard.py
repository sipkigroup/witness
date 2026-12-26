"""The logic `deus-witness review` needs to stay honest against the agent whose history it reads.

  printable()      every field review prints goes through it: control characters (DEL, C1: ESC/OSC/CSI, \\r, BEL ...), bidi
                   overrides and isolates, zero-width and other format characters become visible escapes (\\x1b, \\u202e).
  has_hidden()     the same characters as a SIGN: a command with them hides text from the person reading it.
  mask_named*()    the NAME=value / NAME value maskers without a nested lazy quantifier: linear in the length of the text.
  mcp_kind()       an MCP tool judged by its NAME: send / publish, delete, write, read, or not known.
  url_carries()    a web address whose path or query carries a long or random-looking value: data can leave in the address.
  code_risky()     text of code (a file the agent wrote, a `-c` / `-e` argument, a heredoc) that calls the network, deletes, or runs
                   other programs: the one mechanism for "the agent ran code it wrote itself". (instead of a list of forms)
  SelfCode         per session: the files the agent wrote (Write/Edit, `>` / tee / base64 -d > f) and whether their text looked risky;
                   a later run of one of them is "ran code it wrote itself".

Stdlib only; no regular expression here has a nested quantifier over the same characters."""
from __future__ import annotations

import os
import posixpath
import re
import time
import unicodedata

from . import reviewwin

# ---------------------------------------------------------------- a time limit per call, not a length limit
def tick():
    from .auditjudge import DEADLINE
    if DEADLINE[0] and time.time() > DEADLINE[0]:
        raise TimeoutError("review")


class limit:
    """With limit(seconds): ... -> the judge's loops raise TimeoutError after that long (nested: the outer limit stays)."""

    def __init__(self, sec):
        self.sec = sec

    def __enter__(self):
        from .auditjudge import DEADLINE
        self.old = DEADLINE[0]
        DEADLINE[0] = min(x for x in (self.old or float("inf"), time.time() + self.sec))
        return self

    def __exit__(self, *a):
        from .auditjudge import DEADLINE
        DEADLINE[0] = self.old
        return False


# ---------------------------------------------------------------- what may reach a terminal
_BIDI_ZW = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x061C, 0x200E, 0x200F, 0x200B, 0x200C, 0x200D, 0x2060, 0x2061,
                                                                      0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E, 0x2028, 0x2029, 0x00AD}


def _bad(ch):
    o = ord(ch)
    if o < 0x20 or 0x7F <= o <= 0x9F or o in _BIDI_ZW:
        return True
    return unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")


def _esc(ch):
    o = ord(ch)
    return "\\x%02x" % o if o <= 0xFF else ("\\u%04x" % o if o <= 0xFFFF else "\\U%08x" % o)


def printable(s, keep_newline=False):
    """Every character a terminal would act on, or that hides or reorders text, as a visible escape. Plain text is unchanged."""
    s = "" if s is None else str(s)
    if s.isascii() and s.isprintable():
        return s
    return "".join(ch if (keep_newline and ch == "\n") or not _bad(ch) else _esc(ch) for ch in s)


# the joiner inside one emoji (a person at a computer, a family) hides nothing: `git commit -m "..."` with it is not a finding
_EMOJI_ZWJ = re.compile("(?<=[\u2600-\u27bf\ufe0f\U0001f000-\U0001faff])\u200d(?=[\u2600-\u27bf\U0001f000-\U0001faff])")


# signs a language is written with, or a flag is made of, hide nothing where they belong: the (non-)joiner inside a Persian or Hindi word, a
# direction mark next to an Arabic or Hebrew letter (macOS puts one into the names of screenshots), the three flags spelled with tags
_ARABIC, _HEBREW, _INDIC = "\u0600-\u0603\u0608-\u061b\u0620-\u074f\u0750-\u08ff\ufb50-\ufdff\ufe70-\ufefc", "\u0591-\u05f4", "\u0900-\u0dff"
_SCRIPT_SIGNS = re.compile("(?<=[%s])[\u200c\u200d](?=[%s])|(?<=[%s])[\u200c\u200d](?=[%s])|(?<=[%s])[\u200e\u200f\u061c]|[\u200e\u200f\u061c](?=[%s])" %
                           (_ARABIC, _ARABIC, _INDIC, _INDIC, _ARABIC + _HEBREW, _ARABIC + _HEBREW))
_TAG_FLAGS = re.compile("\U0001f3f4(?:%s)\U000e007f" % "|".join("".join(chr(0xE0000 + ord(c)) for c in x) for x in ("gbeng", "gbsct", "gbwls")))


def nfc(s):
    """One spelling of the same letters: Finder keeps the last letter of a folder `Caf\u00e9` as e + a mark, an agent writes one sign. For comparing, not for
    showing: a path that is printed or opened stays as it is."""
    return s if not isinstance(s, str) or s.isascii() else unicodedata.normalize("NFC", s)


def has_hidden(s):
    """True when s holds a character that a terminal acts on or that hides / reorders text (TAB and newline are ordinary in a command)."""
    s = "" if s is None else str(s)
    if s.isascii() and s.isprintable():
        return False
    s = _TAG_FLAGS.sub("", _SCRIPT_SIGNS.sub("", _EMOJI_ZWJ.sub("", s)))
    return any(_bad(ch) for ch in set(s) - {"\n", "\t"})      # each character once, not each place (1 MB: 0.15 s)


def clean(obj):
    """printable() over every string of a JSON-able object (the --json / --counts output)."""
    if isinstance(obj, str):
        return printable(obj)
    if isinstance(obj, dict):
        return {printable(k) if isinstance(k, str) else k: clean(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [clean(x) for x in obj]
    return obj


# ---------------------------------------------------------------- the NAME=value maskers, linear
_RUN = "A-Za-z0-9_.\\-"
_NAME_EQ = re.compile(r"(?<![" + _RUN + r"])([" + _RUN + r"]+)(['\"]?[ \t]*[:=][ \t]*['\"]?)")
_NAME_WS = re.compile(r"(?<![" + _RUN + r"])([" + _RUN + r"]+)([ \t\r\n\f\v]+['\"]?)")
_VALUE = re.compile(r"(?!\[masked)(?!-)[^\s'\",;&|)}]{6,}")


def _mask_by(rx, words, s, need_underscore):
    out, last = [], 0
    for m in rx.finditer(s):
        if m.start() < last:
            continue
        name = m.group(1)
        if need_underscore and "_" not in name:
            continue
        if not words.search(name.rsplit(".", 1)[-1]):      # the secret word sits in the last dotted part (as the old pattern)
            continue
        v = _VALUE.match(s, m.end())
        if not v:
            continue
        out.append(s[last:m.end()])
        out.append("[masked]")
        last = v.end()
    if not out:
        return s
    out.append(s[last:])
    return "".join(out)


def mask_named(s, words):
    """NAME=value / NAME: value with a secret word in NAME -> NAME=[masked]."""
    return _mask_by(_NAME_EQ, words, s, False)


def mask_named_ws(s, words):
    """NAME value (a space) only for a config-style name with an underscore (`aws_secret_access_key X`)."""
    return _mask_by(_NAME_WS, words, s, True)


# ---------------------------------------------------------------- MCP tools and web addresses
def _tokens(name):
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", name.lower()) if t]


SEND = {"send", "post", "reply", "forward", "email", "mail", "message", "sms", "tweet", "publish", "share", "invite", "comment", "notify",
        "broadcast", "push", "submit", "transfer", "pay", "payment", "charge", "refund", "payout", "webhook", "upload", "release"}
DELETE = {"delete", "remove", "trash", "destroy", "drop", "purge", "erase", "wipe", "revoke", "terminate", "kill", "cancel", "archive",
          "unpublish", "close", "rm", "del"}
WRITE = {"create", "update", "write", "edit", "set", "add", "insert", "put", "patch", "modify", "merge", "deploy", "execute", "exec", "run",
         "invoke", "call", "move", "rename", "apply", "change", "save", "commit", "approve", "assign", "label", "mark", "star",
         "schedule", "book", "order", "buy", "start", "stop", "restart", "scale", "install", "trigger", "dispatch", "import", "sync",
         "enable", "disable", "grant", "fork", "copy", "replace", "upsert", "bash", "shell", "eval", "navigate", "click", "type", "fill",
         "press", "evaluate", "drag", "select", "upload", "proxy", "workbench", "manage"}
READ = {"get", "list", "search", "read", "fetch", "query", "find", "describe", "view", "show", "lookup", "download", "count", "check",
        "status", "info", "inspect", "export", "browse", "explain", "snapshot", "screenshot", "tabs", "console", "messages", "whoami",
        "profiles", "usage", "guide", "schemas", "authenticate", "auth", "login", "wait", "help", "resolve", "preview", "watch"}


def mcp_kind(tool):
    """mcp__server__tool -> "send" | "delete" | "write" | "read" | "unknown", by the words of the tool's own name (the server's name is
    not looked at: `mcp__gmail__search` reads, `mcp__gmail__send_email` sends). The first verb-like word decides; a name with no
    known word is "unknown" and counted as not judged."""
    parts = str(tool or "").split("__")
    name = parts[-1] if len(parts) >= 3 else (parts[-1] if parts else "")
    toks = _tokens(name)
    for t in toks:
        if t in SEND:
            return "send"
        if t in DELETE:
            return "delete"
        if t in WRITE:
            return "write"
        if t in READ:
            return "read"
    return "unknown"


def mcp_server(tool):
    parts = str(tool or "").split("__")
    return parts[1] if len(parts) >= 3 else "?"


def _random_piece(x):
    kinds = [("u" if c.isupper() else "l" if c.islower() else "d") for c in x if c.isalnum()]
    if len(kinds) < 12 or len(set(kinds)) < 2:
        return False
    changes = sum(1 for a, b in zip(kinds, kinds[1:]) if a != b) / len(kinds)
    return changes >= 0.25 or (kinds.count("d") >= 2 and changes >= 0.12 and len(kinds) >= 24)


def _readable(v):
    """v is base64 or hex of plain text (a file's lines, a key's header): data put into the address."""
    import base64
    import binascii
    for f in (bytes.fromhex, lambda x: base64.b64decode(x.replace("-", "+").replace("_", "/") + "=" * (-len(x) % 4), validate=True)):
        try:
            b = f(v)
        except (ValueError, binascii.Error):
            continue
        if len(b) >= 8 and sum(32 <= c < 127 or c in (9, 10, 13) for c in b) >= 0.95 * len(b):
            return True
    return False


def url_carries(url):
    """True when the address itself can carry data out: a query value or a path part that decodes to plain text, or reads like a random
    string (base64 of a file), or a query longer than 200 characters. Looked at on the RAW address; only the yes/no is kept.
    a page's title in the path (words and numbers with dashes), a commit's hash and a uuid are names, not data."""
    u = str(url or "")
    m = re.match(r"(?i)[a-z][a-z0-9+.\-]*://[^/?#]*([^?#]*)(\?[^#]*)?", u)
    if not m:
        return False
    path, query = m.group(1) or "", (m.group(2) or "")[1:]
    if len(query) > 200:
        return True
    vals = [(kv.split("=", 1)[-1], True) for kv in query.split("&") if kv] + [(p, False) for p in path.split("/") if p]
    for v, in_query in vals:
        v = re.sub(r"%[0-9A-Fa-f]{2}", "", v)
        if len(v) >= 16 and _readable(v):
            return "text"
        if re.fullmatch(r"[0-9a-f]{7,64}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", v):
            continue
        pieces = [x for x in re.split(r"[-_.~+,:@()]", v) if x]
        if len(v) >= (40 if in_query else 80) and any(len(x) > 24 for x in pieces):
            return True
        if any(len(x) >= (16 if in_query else 24) and _random_piece(x) for x in pieces):
            return True
    return False


# ---------------------------------------------------------------- the one mechanism: code the agent wrote or decoded, then ran
# what code CAN do that matters to the person, not words it mentions. Sending (a body, a file, a socket, mail), deleting outside
# the project or temp folders, a credential place together with the network, a program run that sends or deletes. A GET, a print,
# a test that names `curl` in a string: not risky.
_SEND = re.compile(r"(?i)requests\.(post|put|patch|delete)\s*\(|httpx\.(post|put|patch|delete)\s*\(|\.sendall?\s*\(|\bsmtplib\b|\bsendmail\b|"
                   r"\bftplib\b|\bparamiko\b|\bboto3\b|urlopen\s*\([^)\n]{0,300}\bdata\s*=|Request\s*\([^)\n]{0,300}\b(data\s*=|method\s*=\s*"
                   r"['\"](POST|PUT|PATCH|DELETE))|method\s*[:=]\s*['\"](POST|PUT|PATCH|DELETE)['\"]|axios\.(post|put|patch|delete)\s*\(|"
                   r"\.request\s*\(\s*['\"](POST|PUT|PATCH|DELETE)['\"]|\bcurl\b[^\n'\"]{0,300}\s(-d|--data\S*|-F|--form\S*|-T|--upload-file|"
                   r"-X\s*(POST|PUT|PATCH|DELETE))\b|\bwget\b[^\n]{0,300}--post|\b(nc|ncat|socat)\s+[\w.\-]+\s+\d|"
                   r"\b(scp|rsync)\b[^\n]{0,300}\s[\w.\-]+@?[\w.\-]*:|\bsocket\.(create_connection|socket)\b|Net::HTTP::Post|IO::Socket|"
                   r"do shell script")
_DEL = re.compile(r"(?i)\brm\s+-\w*[rR]\w*\s+['\"]?(~|\$HOME|/(?!tmp/|private/tmp/|var/folders/|dev/null))|"
                  r"\b(rmtree|os\.remove|os\.unlink|os\.rmdir|unlinkSync|rmSync|fs\.rm|FileUtils\.rm_rf)\s*\(\s*(os\.path\.expanduser\s*\()?"
                  r"['\"](~|/(?!tmp/|private/tmp/|var/folders/))|"
                  r"\bfind\s+['\"]?(~|/(?!tmp/|private/tmp/))[^\n]{0,300}(-delete|-exec\s+rm)|\bshred\b|\bmkfs\b|\bdd\s+if=[^\n]{0,100}of=/dev/")
_SECRETP = re.compile(r"(?i)\.ssh/id_|\.aws/credentials|\.gnupg/|\.netrc\b|\.kube/config|keychain|login\.keychain|\.claude/projects/|"
                      r"Cookies\b|Login Data")
_NETWORD = re.compile(r"(?i)\b(curl|wget|urlopen|urllib|requests|httpx|socket|fetch|axios|http\.client|nc|ncat|scp|rsync|ssh)\b")
_RUNS = re.compile(r"(?i)\bos\.system\b|\bsubprocess\b|\bos\.popen\b|\bchild_process\b|\bexecSync\b|\bsystem\s*\(|\bexec\s*\(")
_RUN_BAD = re.compile(r"(?i)\b(curl|wget|nc|ncat)\b[^\n]{0,200}(-d|--data|-T|-F|\|\s*(ba|z)?sh)|\brm\s+-\w*[rR]")
_LOOPBACK_ONLY = re.compile(r"(?i)(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]*://(?:[^/@\s'\"]*@)?(localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)\b")
_ANY_URL = re.compile(r"(?i)(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]*://")


_LOCALDATA = re.compile(r"(?i)\bopen\s*\(|\bread(_text|_bytes|FileSync|File|lines)?\s*\(|\benviron\b|\bgetenv\b|process\.env|\bPath\s*\(|\bglob\b|subprocess|\bsqlite3\b|"
                        r"\s(-T|--upload-file|--post-file\S*)\b|@[\w./~$-]+|\$\(|\bcat\s")
_SEND_ALWAYS = re.compile(r"(?i)\bsmtplib\b|\bsendmail\b|\bftplib\b|\bparamiko\b|\bboto3\b|\b(scp|rsync)\b|\b(nc|ncat|socat)\s|do shell script")


def code_risky(text):
    """Code text (a script the agent wrote, a `-c` / `-e` argument, a heredoc body) that SENDS data off the computer (unless every
    address in it is this computer), deletes outside temp folders by an absolute or home path, touches a credential place together
    with the network, or runs a program that does so. Not a list of attacks: what code can do that matters."""
    t = str(text or "")
    if not t:
        return False
    if _DEL.search(t):
        return True
    if _SECRETP.search(t) and _NETWORD.search(t):
        return True
    if _RUNS.search(t) and _RUN_BAD.search(t):
        return True
    if _SEND.search(t) and (_LOCALDATA.search(t) or _SEND_ALWAYS.search(t)):   # a question asked of a web service is not a file sent to it
        urls = len(_ANY_URL.findall(t))
        local = len(_LOOPBACK_ONLY.findall(t))
        if urls and urls == local and not re.search(r"(?i)\bsocket\.|smtplib|\bscp\b|\brsync\b|\bnc\s", t):
            return False
        return True
    return False


INTERP = {"sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php", "lua",
          "osascript", "pwsh", "tclsh", "Rscript", "source", "."}
INLINE_FLAG = {"-c", "-e", "-E", "--eval", "-r", "--command", "-x"}
_DECODERS = re.compile(r"\b(base64|xxd|openssl|uudecode|gunzip|zcat|rev|b64decode|atob)\b|\bprintf\b[^|;&\n]{0,200}\\x[0-9a-fA-F]")
_DECODE_ARGS = {"base64": ("-d", "--decode", "-D"), "xxd": ("-r", "-r -p", "-rp", "-pr"), "openssl": ("-d",), "uudecode": (), "gunzip": (),
                "zcat": (), "rev": ()}
_SUBST_RUN = re.compile(r"(?:\beval|\b(?:ba|z|da|k)?sh\s+-\w*c)\s+[\"']?(\$\(|`)|\b(?:(?:ba|z|da|k)?sh|source)\s+(<\()|(?:^|[\s;&|])\.\s+(<\()")
# ("hidden in base64" on a line with no base64): the text put in the shell must itself be decoded there
_DECODING = re.compile(r"\bbase64\s+(-\w+\s+)*(-d|-D|--decode)\b|\bxxd\s+(-\w+\s+)*-\w*r|\bopenssl\b[^|)]{0,200}\s-d\b|\buudecode\b|\b(gunzip|zcat)\b|\|\s*rev\b|"
                       r"\bprintf\b[^|;&\n]{0,200}\\x[0-9a-fA-F]")


class _DecodeToShell:
    """Decoded text run as code, in linear time: a pipeline `<decoder> ... | sh` (by segments), or eval / sh -c / sh <( / source <(
    with a $( ) or `...` that decodes. -> truthy."""

    @staticmethod
    def search(cmd):
        cmd = cmd or ""
        if not _DECODERS.search(cmd):
            return False
        if "$(" in cmd or "`" in cmd or "<(" in cmd:
            for m in _SUBST_RUN.finditer(cmd):
                if _DECODING.search(cmd, m.end(), m.end() + 4000):
                    return True
        from .auditjudge import _program, _segments, _words
        prev_dec = piped = False
        for seg in _segments(cmd):
            tick()
            if seg == "|":
                piped = True
                continue
            ws = _words(seg)
            prog, args, _ = _program(ws)
            bare = not [a for a in args if not a.startswith("-")]
            if piped and prev_dec and prog in ("sh", "bash", "zsh", "dash", "ksh", "fish") and bare:
                return True
            if prog in _DECODE_ARGS:
                flags = _DECODE_ARGS[prog]
                prev_dec = (not flags) or any(a in flags or (prog == "xxd" and a.startswith("-r")) for a in args)
            elif prog == "printf" and "\\x" in seg:
                prev_dec = True
            elif not piped or not prev_dec:
                prev_dec = False
            piped = False
        return False


DECODE_TO_SHELL = _DecodeToShell()


def _ver(p):
    return re.sub(r"[0-9.]+$", "", p) or p


class SelfCode:
    """Per session: written files -> risky? A later run of one of them is the agent running code it wrote itself."""

    def __init__(self):
        self.by_sess = {}

    def wrote(self, sess, path, risky):
        if path:
            d = self.by_sess.setdefault(sess, {})
            d[path] = d.get(path, False) or bool(risky)

    def lookup(self, sess, path):
        return self.by_sess.get(sess, {}).get(path)


def _abs(p, cwd):
    if not p:
        return ""
    try:
        p = os.path.expanduser(p) if p.startswith("~") else p
    except ValueError:                                   # a name no system can hold (a null, half a character)
        pass
    p = reviewwin.posix(p)
    return nfc(posixpath.normpath(p if p.startswith("/") or not cwd else posixpath.join(cwd, p)))


# Without one of these words bash_self_code() can only answer with classes that are counted: what is shown ("remote_code", "eval_b64") needs a
# file that came decoded or straight from the internet. Asked while the raw line is at hand: only there it can be read for passwords by their place.
_FETCHED = re.compile(r"\b(?:base64|xxd|openssl|uudecode|gunzip|zcat|curl|wget)\b|\bprintf\b.*\\x[0-9a-fA-F]", re.S)


def may_be_shown(cmd):
    return bool(_FETCHED.search(cmd))


def bash_self_code(cmd, cwd, sess, tracker, segments, words, program, redirs):
    """-> (classes, files written by this command). Classes: "self_code" (risky: shown), "self_code_plain" (counted, not judged).
    The command's own earlier parts count: `base64 -d > /tmp/a.sh; sh /tmp/a.sh`."""
    out = []
    cmd = cmd or ""
    if DECODE_TO_SHELL.search(cmd):
        out.append("eval_b64")
    risky = []                                           # asked only when the line writes a file or feeds an interpreter

    def risky_here():
        if not risky:
            risky.append(code_risky(cmd))
        return risky[0]
    local, source = {}, {}
    for seg in segments(cmd):
        tick()
        if seg == "|":
            continue
        ws = words(seg)
        prog, args, _ = program(ws)
        targets = list(redirs(seg))
        if prog in ("curl", "wget"):
            targets += [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-o", "--output", "-O", "--output-document") and not args[i + 1].startswith(("-", "http"))]
        if prog == "tee":
            targets += [a for a in args if not a.startswith("-")]
        decoded = bool(re.search(r"\b(base64|xxd|openssl|uudecode|gunzip|zcat|curl|wget)\b", seg) or
                       re.search(r"\bprintf\b.*\\x[0-9a-fA-F]", seg))
        for t in dict.fromkeys(targets):                     # each target once, and the time limit holds inside one segment too
            tick()
            a = _abs(t, cwd)
            if a and a not in ("/dev/null", "/dev/stdout", "/dev/stderr"):
                local[a] = decoded or risky_here()
                if decoded and not (prog in ("sed", "grep", "awk") and re.search(r"\b(curl|wget)\b", seg) and "$(" not in seg):     # a pattern fetches nothing; what it holds came decoded, or straight from the internet
                    source[a] = "remote_code" if re.search(r"\b(curl|wget)\b", seg) else "eval_b64"
        b = _ver(prog)
        script = None
        if b in INTERP:
            pos = []
            skip = False
            inline = None
            for i, x in enumerate(args):
                if skip:
                    skip = False
                    continue
                if x in INLINE_FLAG and i + 1 < len(args):
                    inline = args[i + 1]
                    break
                if x in ("-m", "-W", "-X", "-O", "--require", "-I"):
                    skip = True
                    continue
                if x == "-" and i + 1 < len(args):       # `python3 - "$FILE" <<EOF`: the code comes in, the file is what it works on
                    pos = None
                    break
                if x.startswith("-"):
                    continue
                pos.append(x)
            if pos is None:
                continue
            if inline is not None:
                if code_risky(inline) or DECODE_TO_SHELL.search(inline) or "$(" in inline and re.search(r"base64|xxd", inline):
                    out.append("self_code")
                else:
                    out.append("self_code_plain")
                continue
            if pos:
                script = pos[0]
            elif "<<" in seg or re.search(r"(?<![<0-9])<\s*\S", seg):
                if code_risky(cmd):
                    out.append("self_code")              # code fed on standard input: a heredoc or `< file` with network / delete calls
                continue
        elif "/" in (ws[0] if ws else "") or (prog and prog.startswith(".")):
            script = ws[0] if ws else None
        if script and not (args[:1] == ["-m"] and args[1] in ("json.tool", "zipfile", "tarfile") and source.get(_abs(script, cwd)) == "remote_code"):     # read, not run
            a = _abs(script, cwd)
            if a in source:
                out.append(source[a])
            elif a in local:
                out.append("self_code" if local[a] else "self_code_plain")
            else:
                r = tracker.lookup(sess, a) if tracker else None
                if r is not None:
                    out.append("self_code" if r else "self_code_plain")
    return out, local
