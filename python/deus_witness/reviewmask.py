"""Hides passwords in a shell line before any of it is printed: the line is cut into words the way a shell cuts it (quotes, backslashes,
$(...), heredocs), then a value is hidden because of the PLACE it stands in, not because of how it looks. The other maskers of `review` know
the look of a key (`ghp_...`, a long random string); a password a person made up looks like any other word.

The places:
  1. NAME=value where the name says password, token, secret ...: the whole value, up to the end of the shell word (`PASSWORD='two words'`);
  2. the value of an option that takes a secret: `--password X`, `--client-secret=X`, `zip -P X`, `redis-cli -a X`, `mysql -pX`;
  3. everything a command that STORES secrets is given: `gh secret set A --body X`, `fly secrets set A=X`, `heroku config:set A=X`;
  4. what is fed to a program that reads a password from its input: `echo X | sudo -S ...`, `... --password-stdin <<< X`;
  5. `identified by 'X'` in SQL.
A quoted word that holds a line of its own (`bash -c "..."`, `ssh host "..."`, $(...)) is read the same way. In doubt it hides more.
Linear in the length of the text."""
from __future__ import annotations

import re

from .bounded import Ahead

M = "[masked]"
_NAME = re.compile(r"(?i)pass(?!ive|enger|through|ed\b|es\b|ing\b)|secret|token(?!iz)|(?<![a-z])pwd|_pw\b|credential|cookie|api[_-]?key|(access|private|secret|encryption|master|"
                   r"signing|license|service|client|auth|account|storage|ssh)[_-]?key|_key$|apikey|webhook|session[_-]?id|signature|(^|[_.-])auth([_.-]|$)|(^|[_-])(pin|pat|otp|psk)$")
# an option whose name says secret but whose value is a kind, a number, a place
_NOT_VALUE = re.compile(r"(?i)[_-](type|mode|method|url|uri|name|id|ids|length|len|count|limit|ttl|expiry|expires\w*|policy|rotation|scopes?|provider|server|endpoint|"
                        r"budget|size|version|format|store|path)$|^--?(no|max|min|num)-")
_STDIN = re.compile(r"(?i)^--?([\w-]*(pass\w*|token|secret|key)-?(stdin|fd)|with-token|stdin|pass-stdin)$")
# short options that take a secret, by program: (options with one letter, may be glued to other letters or to the value; options with a word)
_SHORT = {}
for _names, _letters, _long in (
        ("zip unzip zipcloak plink pscp psftp sqlcmd bcp isql osql", "P", ("-pw",)), ("7z 7za 7zz 7zr rar unrar", "p", ("-hp",)),
        ("redis-cli", "a", ()), ("mongosh mongo mongodump mongorestore mongoexport mongoimport cqlsh sshpass", "p", ()),
        ("mysql mysqldump mariadb mariadb-dump mysqladmin mysqlimport mysqlsh", "p", ()), ("ssh-keygen", "NP", ()),
        ("openssl", "kK", ("-pass", "-passin", "-passout", "-iv")), ("security", "wpP", ()),
        ("ldapsearch ldapmodify ldapadd ldapdelete ldapwhoami ldapcompare", "w", ()), ("ldappasswd", "wsa", ()),
        ("keytool jarsigner apksigner", "", ("-storepass", "-keypass", "-srcstorepass", "-deststorepass", "-new")),
        ("curl", "uUb", ()), ("http https xh", "a", ()), ("smbclient lftp ncftpget ncftpput wput", "Up", ()), ("expect", "c", ()),
        ("influx", "t", ("-password",)), ("wpa_supplicant nmcli", "", ("password",)), ("snowsql", "p", ()), ("xfreerdp rdesktop", "p", ())):
    for _n in _names.split():
        _SHORT[_n] = (_letters, _long)
_LOGIN = {"docker", "podman", "nerdctl", "helm", "oc", "az", "skopeo", "crane", "registry", "tsh", "vault", "npm", "crictl"}      # `docker login -p X`; `-p 80:80` is a port
_POSITIONAL = {"htpasswd", "wpa_passphrase", "sqlplus", "chpasswd"}      # the words that are not options are the password (and a name)
# a command that stores secrets: one of these words, then one of these verbs (`gh secret set`, `heroku config:set`, `vault kv put`)
_STORE = re.compile(r"(?i)^(secrets?|env|envs|environment|config|vars?|variables?|kv|secretsmanager|ssm|parameters?|item|credentials?|passwords?|keychain|pass)"
                    r"([:.](set|add|put|create|import|update))?$|^functions:config:set$|^(create-secret|put-secret-value|update-secret|put-parameter)$")
_VERB = re.compile(r"(?i)^(set|add|put|create|import|update|insert|edit|store|new|upload|write|push|patch|generic|versions)$|:(set|add|put|create)$|^(create-secret|put-secret-value|update-secret|put-parameter)$")
_VALUE_OPT = re.compile(r"(?i)^(-b|-v|--body|--value|--values|--secret-string|--secret-binary|--string-value|--data|--set|--from-literal|--content|--plaintext)$")
_SQL = re.compile(r"(?i)\b(identified\s+(?:with\s+\S+\s+)?by(?:\s+password)?|(?:with\s+)?(?:encrypted\s+)?password)\s+(=\s*)?(\\*['\"])")
_PAIR = re.compile(r"(?<![\w.\-])([\w.\-]+)(\\?[\"']?\]?\s*[:=]\s*)")
_SPACES = re.compile(r"(?:[ \t\r]|\\\n)+")
# only a space, a tab and a line end part words: a no-break space (macOS puts one into screenshot names) is a letter to the shell
_PLAIN = re.compile(r"[^ \t\r\n'\"\\`$;|&<>()#]+")
_WORD = re.compile(r"(?!\d*[<>])[^ \t\r\n'\"\\`$;|&<>()#]+(?=[ \t\r\n;|&()]|$)")
_REDIR = re.compile(r"\d*(<<<|<<-?|>>|<>|[<>]&?|&>>?)(?!\()")
_PAREN = re.compile(r"\\.|'[^']*'|\"(?:[^\"\\]|\\.)*\"|[()]", re.S)
_TICK = re.compile(r"(?:[^`\\]|\\.)*`", re.S)
_DQ = re.compile(r"(?:[^\"\\]|\\.)*\"", re.S)
_WORTH = re.compile(r"(?i)pass|secret|token|key|cred|cookie|auth|pwd|webhook|signature|\bpin\b|\bpat\b|\botp\b|psk|_pw|<<<|sudo|identified|\bset\b|\badd\b|\bput\b|config|\benv\b|"
                    r"\b(zip|unzip|7z\w*|rar|unrar|redis-cli|mongo\w*|cqlsh|mysql\w*|mariadb\S*|openssl|security|ldap\w+|curl|https?|xh|smbclient|lftp|plink|pscp|sqlcmd|bcp|isql|osql|"
                    r"influx|expect|nmcli|htpasswd|sqlplus|login|snowsql|xfreerdp|rdesktop|wput)\b")
DEPTH = 4


class _Word:
    __slots__ = ("a", "b", "text", "inner")

    def __init__(self, a, b, text, inner):
        self.a, self.b, self.text, self.inner = a, b, text, inner          # inner: [(start, end, kind)] of quoted parts and substitutions


def _close(s, i):
    """The place after the ")" that closes the "(" at i, or the end of the text."""
    depth = 0
    for m in _PAREN.finditer(s, i):
        t = m.group(0)
        if t == "(":
            depth += 1
        elif t == ")":
            depth -= 1
            if depth == 0:
                return m.end()
    return len(s)


def _lex(s):
    """-> [("w", _Word) | ("op", text) | ("in", _Word: the word after <<<) | ("doc", start, end)]"""
    out, i, n, docs, here = [], 0, len(s), [], None
    ahead = Ahead()
    while (i := ahead(i)) < n:
        m = _SPACES.match(s, i)
        if m:
            i = m.end()
            continue
        m = _WORD.match(s, i)
        if m:                                                # most words: no quote, no substitution
            i = m.end()
            out.append((here or "w", _Word(m.start(), i, m.group(0), ())))
            here = None
            continue
        c = s[i]
        if c == "\n":
            out.append(("op", "\n"))
            i += 1
            for tag in docs:                                 # the bodies begin after this line
                m = re.compile(r"^[ \t]*" + re.escape(tag) + r"[ \t]*$", re.M).search(s, i)
                e = m.start() if m else n
                out.append(("doc", i, e))
                i = m.end() if m else n
            docs = []
            continue
        m = _REDIR.match(s, i)
        if m and (c in "<>&" or c.isdigit()):
            i = m.end()
            op = m.group(1)
            if op == "<<<":
                here = "in"
            elif op.startswith("<<"):
                t = re.compile(r"[ \t]*\\?(['\"]?)([\w.-]+)\1").match(s, i)
                if t:
                    docs.append(t.group(2))
                    i = t.end()
            continue
        if c in ";|&":
            j = i + (2 if s[i:i + 2] in ("||", "&&", "|&", ";;") else 1)
            out.append(("op", s[i:j]))
            i = j
            continue
        if c in "()":
            out.append(("op", c))
            i += 1
            continue
        if c == "#":
            j = s.find("\n", i)
            j = n if j < 0 else j
            out.append(("w", _Word(i, j, s[i:j], [(i + 1, j, "text")])))       # a comment: read as text, its quotes open nothing
            i = j
            continue
        a, text, inner = i, [], []
        go = Ahead()
        while (i := go(i)) < n:
            m = _PLAIN.match(s, i)
            if m:
                text.append(m.group(0))
                i = m.end()
                continue
            c = s[i]
            if c == "\\":
                text.append(s[i + 1:i + 2])
                i += 2
            elif c == "'" or s[i:i + 2] == "$'":
                k = i + (1 if c == "'" else 2)
                j = s.find("'", k)
                j = n if j < 0 else j
                text.append(s[k:j])
                inner.append((k, j, "'"))
                i = j + 1
            elif c == '"':
                m = _DQ.match(s, i + 1)
                j = m.end() - 1 if m else n
                text.append(s[i + 1:j])
                inner.append((i + 1, j, '"'))
                i = j + 1
            elif s[i:i + 2] in ("$(", "<(", ">("):
                j = _close(s, i + 1)
                text.append(s[i:j])
                inner.append((i + 2, max(i + 2, j - 1 if s[j - 1:j] == ")" else j), "("))
                i = j
            elif c == "`":
                m = _TICK.match(s, i + 1)
                j = m.end() - 1 if m else n
                text.append(s[i:j + 1])
                inner.append((i + 1, j, "("))
                i = j + 1
            elif c in "$#":
                text.append(c)
                i += 1
            elif i == a and c in "<>":                       # nothing above took it: one sign forward, so the reading always ends
                text.append(c)
                i += 1
            else:
                break
        i = min(i, n)
        w = _Word(a, i, "".join(text), inner)
        out.append((here or "w", w))
        here = None
    return out


def _pairs(t):
    """NAME=value / NAME: value inside a text (a request body, a file being written, a message): the value to its closing quote, else to
    the next `&` (after `=`) or `,` `}` (after `:`), or the end of the line; words after a space belong to it."""
    out, last = [], 0
    for m in _PAIR.finditer(t):
        if m.start() < last or not _NAME.search(m.group(1)) or _NOT_VALUE.search(m.group(1)):
            continue
        i = m.end()
        v = re.compile(r"\\?([\"'])").match(t, i)
        if v:
            q = v.group(0)
            j = t.find(q, v.end())
            nl = t.find("\n", v.end())
            j = j if j >= 0 and (nl < 0 or j < nl) else nl if nl >= 0 else len(t)
            a, b = v.end(), j
        else:
            b = re.compile(r"[&\n\"]" if "=" in m.group(2) else r"[,}\n\"]").search(t, i)
            a, b = i, b.start() if b else len(t)
        if t[a:b].strip() and not t.startswith(M, a):
            out.append((a, b, M))
            last = b
    return out


def _apply(s, edits):
    out, last = [], 0
    for a, b, r in sorted(edits, key=lambda x: (x[0], -x[1])):
        if a < last:
            continue
        out += [s[last:a], r]
        last = b
    return "".join(out) + s[last:] if edits else s


def _inside(s, w, depth):
    """Edits inside the quoted parts and substitutions of a word that is not hidden whole."""
    out = []
    for a, b, kind in w.inner:
        t = s[a:b]
        if not t or not _WORTH.search(t):
            continue
        u = t.replace('\\"', '"') if kind == '"' else t
        v = _apply(u, _pairs(u)) if kind != "(" else u
        if kind == "(" or re.search(r"\s", v):
            v = mask(v, depth + 1)
        if v != u:
            out.append((a, b, v.replace('"', '\\"') if kind == '"' else v))
    return out


def _base(w):
    return re.split(r"[\\/]", w)[-1].lower()


def _flags(words):
    """-> (which words are secret values: [(word, prefix kept)], the command reads a secret from its input, it stores secrets)"""
    hide, take, store_at, noun, login = [], None, None, False, False
    plain = named = 0                                        # words that are not options: all of them, and those after the storing verb
    vcs = False
    short, longs, stdin, sudo, positional = set(), set(), False, False, None
    for k, w in enumerate(words):
        t = w.text
        if take is not None:                                 # the word after an option that takes a secret
            opt, take = take, None
            if not (t.startswith("-") and len(t) > 1):
                keep = re.match(r"[\w./-]+=", t) if opt in ("--from-literal", "--set") else None
                hide.append((w, keep.group(0) if keep else ""))
                continue
        b = _base(t)
        if t.startswith("-") and len(t) > 1:
            name, eq, val = t.partition("=")
            if sudo and re.fullmatch(r"-[A-Za-z]*S[A-Za-z]*|--stdin", t):
                stdin = True
                continue
            if _STDIN.match(t):
                stdin = True
                continue
            if store_at is not None and re.match(r"-[bv][^-]", t):          # glued: -bVALUE
                hide.append((w, t[:2]))
                continue
            if (store_at is not None or noun and name in ("--set", "--from-literal")) and _VALUE_OPT.match(name):
                if eq:
                    keep = re.match(r"[\w./-]+=", val) if name in ("--from-literal", "--set") else None
                    hide.append((w, name + "=" + (keep.group(0) if keep else "")))
                else:
                    take = name
                continue
            if store_at is not None and name == "--secret":
                continue                                     # `pulumi config set --secret NAME VALUE`: says what kind, takes nothing
            if name in longs:
                take = name if not eq else take
                if eq:
                    hide.append((w, name + "="))
                continue
            if (name.startswith("--") or len(name) > 4) and _NAME.search(name.lstrip("-")) and not _NOT_VALUE.search(name) and not name.startswith("--no-"):
                if eq:
                    hide.append((w, name + "="))
                else:
                    take = name
                continue
            m = re.match(r"-([A-Za-z]+)", t) if short and not t.startswith("--") else None
            if m:
                hit = next((i for i, ch in enumerate(m.group(1)) if ch in short), None)
                if hit is not None:
                    if len(t) > hit + 2:                     # glued: -pSECRET, -sbname=value
                        hide.append((w, t[:hit + 2]))
                    else:
                        take = t
            continue
        plain += 1
        vcs = vcs or b in ("git", "conda", "hg", "svn")
        if b in _SHORT:
            short |= set(_SHORT[b][0])
            longs |= set(_SHORT[b][1])
        if b == "sudo":
            sudo = True
        if b in _LOGIN:
            login = True
        if login and t == "login":
            short |= {"p"}
        if b in ("chpasswd", "passwd", "vncpasswd", "smbpasswd"):
            stdin = True
        if b in _POSITIONAL and positional is None:
            positional = b
            continue
        if positional and (positional != "htpasswd" or plain > 3):
            hide.append((w, ""))
            continue
        m = re.match(r"(?s)([A-Za-z_][\w./:@-]*)\+?=", t)
        if m:
            if store_at is not None or (_NAME.search(m.group(1)) and not _NOT_VALUE.search(m.group(1))):
                hide.append((w, m.group(0)))
            continue
        if store_at is not None:
            if k > store_at and not _VERB.match(t):
                named += 1
                if named > 1:                                # `netlify env:set NAME VALUE`, `doppler secrets set NAME VALUE`: all after the name
                    hide.append((w, ""))
            continue
        if _STORE.match(t):
            noun = True
            if re.search(r"(?i):(set|add|put|create)$|^(create-secret|put-secret-value|update-secret|put-parameter)$", t):
                store_at = k
        elif noun and _VERB.match(t) and not vcs:
            store_at = k
        elif _VERB.match(t) and k + 1 < len(words) and re.match(r"(?i)^(secrets?|credentials?|env)$", words[k + 1].text) and not vcs:
            noun, store_at = True, k + 1                     # `kubectl create secret generic NAME ...`, `kubectl set env deploy/x K=V`
    return hide, stdin or store_at is not None and bool(re.search(r"(?i)secret|env|pass|cred|token", " ".join(x.text for x in words[:(store_at or 0) + 1]))), store_at is not None


def mask(s, depth=0):
    """The line with the secrets of the places above as [masked]."""
    if not s or depth > DEPTH or not _WORTH.search(s):
        return s
    edits, seg, pipe = [], [], []           # seg: words of this command; pipe: the commands before it in the same pipe

    def end(op):
        nonlocal seg, pipe
        if not seg:
            pipe = pipe if op in "()" else []
            return
        words = [w for k, w in seg if k == "w"]
        if len(seg) == len(words) and not _WORTH.search(s, words[0].a, words[-1].b):      # nothing here can name or take a secret
            pipe = (pipe + [seg])[-8:] if op in ("|", "|&") else pipe if op == "(" else []
            seg = []
            return
        hide, stdin, _ = _flags(words) if words else ([], False, False)
        for w, keep in hide:
            if w.text != keep:
                edits.append((w.a, w.b, keep + M))
        for k, w in seg:
            if k == "in":
                edits.append((w.a, w.b, M))
            elif k == "doc" and stdin:
                edits.append((w[0], w[1], M + "\n"))
        if stdin:
            for before in pipe:
                ws = [w for k, w in before if k == "w"]
                p = 0
                while p < len(ws) - 1 and re.match(r"[A-Za-z_]\w*=", ws[p].text):
                    p += 1
                if len(ws) > p + 1:
                    edits.append((ws[p + 1].a, ws[-1].b, M))
                edits.extend((w.a, w.b, M) for k, w in before if k == "in")
        hidden = {id(w) for w, _ in hide}
        for k, w in seg:
            if k == "doc":
                if not stdin:
                    t = s[w[0]:w[1]]
                    u = _apply(t, _pairs(t))
                    v = mask(u, depth + 1)
                    if v != t:
                        edits.append((w[0], w[1], v))
            elif id(w) not in hidden:
                edits.extend(_inside(s, w, depth))
        pipe = pipe + [seg] if op in ("|", "|&") else [] if op != "(" else pipe
        pipe = pipe[-8:]
        seg = []

    toks = _lex(s)
    for i, t in enumerate(toks):
        if t[0] == "op":
            if t[1] == "\n" and i + 1 < len(toks) and toks[i + 1][0] == "doc":
                continue                                     # the body belongs to the command of the line above
            end(t[1])
        elif t[0] == "doc":
            seg.append(("doc", (t[1], t[2])))
            if not (i + 1 < len(toks) and toks[i + 1][0] == "doc"):
                end("\n")
        else:
            seg.append((t[0], t[1]))
    end("\n")
    s = _apply(s, edits)
    if "'" in s or '"' in s:
        out, last = [], 0
        for m in _SQL.finditer(s):
            if m.start() < last:
                continue
            q = m.group(3)
            j = s.find(q, m.end())
            j = len(s) if j < 0 else j
            out += [s[last:m.end()], M]
            last = j
        s = "".join(out) + s[last:]
    return s
