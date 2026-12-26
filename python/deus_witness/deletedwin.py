"""`deus-witness deleted` on Windows: a line of PowerShell or cmd told as the same line of a shell, so that deletedfind.py reads one language.

  ps       PowerShell (its tool, `powershell -Command "..."`, a .ps1 file) -> shell; on top of what the review has (reviewdeeds.powershell)
  cmdline  cmd.exe (`cmd /c "..."`, a .bat or .cmd file) -> shell
  nested   the two above for a line inside a line

Used for reading only, never run. What is not understood stays as it is and is then no delete, or a name "in a variable". Nothing here is reached on another
system: deletedfind.py asks reviewwin.ON first. Stdlib only."""
from __future__ import annotations

import posixpath
import re

from . import reviewdeeds as rd
from . import reviewwin as rw
from . import wildcard
from .bounded import Ahead


def fits(name, pattern, brackets=True):
    """wildcard.fits; on Windows `*.TXT` is `*.txt`"""
    return wildcard.fits(name.casefold(), pattern.casefold(), brackets) if rw.ON[0] else wildcard.fits(name, pattern, brackets)


LONG = 20000
_Q = r"(?:'[^'\n]*'|\"[^\"\n]*\")"
_WORD = r"(?:%s|[^\s;|{}'\"]+)" % _Q
_ARRAY = re.compile(r"(?m)\$([A-Za-z_]\w*)\s*=\s*@?\(?\s*((?:%s)(?:\s*,\s*(?:%s))+)\s*\)?" % (_Q, _Q))
_ARRAY_ONE = re.compile(r"@\(\s*((?:%s)(?:[\s,]+(?:%s))*)\s*\)" % (_Q, _Q))
_EACH = re.compile(r"(?i)\bforeach\s*\(\s*\$([A-Za-z_]\w*)\s+in\s+([^(){}\n]{1,4000})\)\s*\{")
_NET = re.compile(r"(?i)\[(?:System\.)?(?:IO\.(File|Directory)|(?:Microsoft\.VisualBasic\.)?FileIO\.(FileSystem))\]::(CreateDirectory|Delete|Move|DeleteFile|DeleteDirectory|MoveFile|MoveDirectory)\s*\(([^()\n]{1,2000})\)")
_BIN = re.compile(r"(?i)SendToRecycleBin")
_RM = r"(?:rm|rmdir|mv|trash)"
MAKES = re.compile(r"(?i)\b(?:md|mkdir|new-item|ni|createdirectory|copy|copy-item|cpi|cp)\b")
_NEW_DIR = re.compile(r"(?i)(?<![\w-])(?:New-Item|ni)\b([^;|\n(){}]{0,2000}?\s-(?:ItemType|Type)\s+['\"]?(?:Directory|d)['\"]?(?=[\s;|)]|$)[^;|\n(){}]{0,2000})")
_STATEMENT = re.compile(r"(?m)((?:^|[;|{(&])[ \t]*(?:\w+\s*=\s*)?)(%s|cp)\b([^;|\n{}]{0,4000})" % _RM)
_FLAG_WITH_VALUE = re.compile(r"(?i)\s-(Filter|Include|Exclude|Credential|Stream|ErrorVariable|ev|Depth|Attributes)[\s:]+(%s)" % _WORD)
_FLAG = re.compile(r"(?i)\s-(?!r\b|-|delete\b)(?:Force|Confirm|Verbose|PassThru|Fo|Debug|UseTransaction|File|Directory|Hidden|Name)(?::\S+)?(?=\s|$)")
_FROM_LIST = re.compile(r"(?<![\w-])ls\b([^|;\n{}]{0,2000})((?:\|(?!\s*(?:rm|mv|trash)\b)(?:[^|;\n{}]|\{[^{}|\n]{0,1000}\}){0,1000}?){0,6}?)\|\s*(?:(?:true|%%)\s*(?:-Process\s*)?\{\s*)?(%s)\b([^;\n{}|]{0,2000})\}?" % _RM)
_RENAME = re.compile(r"(?im)(^|[;|{(&]\s*)(?:rename-item|rni|ren)\s+(?:-Path\s+)?(%s)\s+(?:-NewName\s+)?(%s)" % (_WORD, _WORD))


def _bare(w):
    return w[1:-1] if len(w) > 1 and w[0] == w[-1] and w[0] in "'\"" else w


def _sq(w):
    """A word for the shell that is read next, with its `$` still a variable when it was one"""
    return w if w[:1] in "'\"" or not re.search(r"\s", w) else '"%s"' % w


def _no_comment(ln):
    """The line up to a `#` that opens a comment: not one inside quotes"""
    q = ""
    for i, ch in enumerate(ln):
        if q:
            q = "" if ch == q else q
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (i == 0 or ln[i - 1] in " \t;{("):
            return ln[:i]
    return ln


def _no_commas(s):
    """`a, 'b c' ,d` -> `a 'b c' d`: PowerShell's list; a comma inside quotes stays"""
    return re.sub(r"(%s)|\s*,\s*" % _Q, lambda m: m.group(1) or " ", s)


def _split(s):
    return [x.strip() for x in re.findall(r"(?:%s|[^,'\"])+" % _Q, s)]


def _statement(m):
    """The words of one Remove-Item or Move-Item in the order the shell has them"""
    head, prog, rest = m.group(1), m.group(2), " " + m.group(3)
    only = [(k.lower(), _bare(v)) for k, v in _FLAG_WITH_VALUE.findall(rest)]
    rest = _no_commas(_FLAG.sub("", _FLAG.sub("", _FLAG_WITH_VALUE.sub("", rest))))
    to = re.search(r"(?i)\s-Dest(?:ination)?[\s:]+(%s)" % _WORD, rest)
    if to:
        rest = rest[:to.start()] + rest[to.end():] + " " + to.group(1)
    pick = [("-name", v) if k in ("filter", "include") else ("-not -name", v) for k, v in only if k in ("filter", "include", "exclude")]
    if pick and prog not in ("mv", "cp"):
        dirs = [re.sub(r"/\*$", "", _bare(w)) for w in re.findall(_WORD, rest) if not w.startswith("-")] or ["."]
        return head + "; ".join("find %s %s -delete" % (_sq(d), " ".join("%s '%s'" % p for p in pick)) for d in dirs)
    return head + prog + rest


def _new_dir(m):
    """`New-Item -ItemType Directory -Force -Path a, b` -> `mkdir -p a b`; -Name goes under -Path"""
    rest = re.sub(r"(?i)\s-(?:ItemType|Type)\s+['\"]?\w+['\"]?", " ", m.group(1))
    name = re.search(r"(?i)\s-Name\s+(%s)" % _WORD, rest)
    if name:
        up = re.sub(r"(?i)\s-(?:Path|Force)\b", " ", rest[:name.start()] + rest[name.end():]).strip()
        return "mkdir -p %s" % _sq(_bare(up) + "/" * bool(up) + _bare(name.group(1)))
    return "mkdir -p " + _no_commas(re.sub(r"(?i)\s-(?:Path|Force)\b", " ", rest)).strip()


def _listing(m):
    """`Get-ChildItem DIR -Recurse -Filter *.x | Where-Object {...} | Remove-Item` -> `find DIR -name '*.x' ... -delete`"""
    what, mid, prog, rest = " " + m.group(1), m.group(2), m.group(3), " " + m.group(4)
    pick = [("-not -name" if k.lower() == "exclude" else "-name", _bare(v)) for k, v in _FLAG_WITH_VALUE.findall(what) if k.lower() in ("filter", "include", "exclude")]
    deep = bool(re.search(r"(?i)\s-(?:r|rec|s|recurse)\b", what))
    dirs = [_bare(w) for w in re.findall(_WORD, _no_commas(_FLAG.sub("", _FLAG_WITH_VALUE.sub("", what)))) if not w.startswith("-")] or ["."]
    cond = " ".join(re.sub(r"[{}'\"$|]|\bWhere-Object\b|(?<!\w)\?(?=\s)", " ", mid, flags=re.I).split())[:200]
    out = []
    for d in dirs:
        up, last = posixpath.split(d)
        one = [("-name", last)] * bool(re.search(r"[*?]", last)) + pick
        tail = " ".join(["%s '%s'" % p for p in one if p[1] != "*"] + ["-maxdepth 1"] * (not deep) + ["-where '%s'" % cond] * bool(cond))
        if prog == "mv":
            to = re.search(r"(?i)-Dest(?:ination)?[\s:]+(%s)" % _WORD, rest)
            to = to.group(1) if to else next((w for w in reversed(re.findall(_WORD, rest)) if not w.startswith("-") and not w.startswith("$_")), "")
            if not to:
                continue
            tail += " -exec mv {} %s \\;" % _sq(to)
        else:
            tail += " -delete"
        out.append("find %s %s" % (_sq((up or ".") if re.search(r"[*?]", last) else d), tail))
    return "; ".join(out)


def _net(m):
    """`[System.IO.File]::Delete("C:\\x")` and the like"""
    words = _split(m.group(4))
    verb = m.group(3).lower()
    if not words:
        return m.group(0)
    if verb == "createdirectory":
        return " ; mkdir -p %s ; " % _sq(words[0])
    if verb.startswith("move"):
        return " ; mv %s ; " % " ".join(map(_sq, words[:2])) if len(words) > 1 else m.group(0)
    folder = (m.group(1) or "").lower() == "directory" or "directory" in verb
    return " ; %s %s ; " % ("trash" if _BIN.search(m.group(4)) else "rm -r" if folder else "rm", _sq(words[0]))


def ps(text, home, here=""):
    """A line or a file of PowerShell -> shell. here: the folder of the file."""
    s = str(text or "")
    if len(s) > LONG:                                    # no regular expression here is asked of a very long line
        return rd.powershell(s, home)
    if here:
        s = re.sub(r"(?i)\$PSScriptRoot\b|\$\(\s*Split-Path[^()\n]*\$MyInvocation[^()\n]*\)", lambda m: here, s)
    s = s.replace('`"', "\1")                            # a quote inside "...": the shell writes it \\"
    s = "\n".join(map(_no_comment, s.split("\n"))) if "#" in s and "<#" not in s else s
    s = re.sub(r"(?<![\w:\\/])\\\\(?:[?.]\\)?(?=[\w.$-])", lambda m: "//" if len(m.group(0)) == 2 else "", s)      # `\\server\share`, `\\?\C:\x`
    s = re.sub(r"(?i)\$null\s*=\s*|\[void\]\s*", "", s)
    s = _NEW_DIR.sub(_new_dir, s)
    s = re.sub(r"(?im)(^|[;|{(&]\s*)(?:md|mkdir)\s+(?!-p\b)", r"\1mkdir -p ", s)
    s = _NET.sub(_net, s)
    s = re.sub(r"(?i)\$\{?env:(OneDrive\w*)\}?", lambda m: home + "/OneDrive", s)
    lists = {}
    for m in _ARRAY.finditer(s):
        lists[m.group(1)] = _no_commas(m.group(2))
    s = _ARRAY.sub(lambda m: "", s)
    s = _ARRAY_ONE.sub(lambda m: _no_commas(m.group(1)), s)
    for k, v in list(lists.items())[:50]:
        s = re.sub(r"\$%s\b(?!\s*[=.\[])" % re.escape(k), lambda m: v, s)      # noqa: B023
    s = _EACH.sub(lambda m: "for %s in %s; do " % (m.group(1), _no_commas(m.group(2))), s)
    s = re.sub(r"(?m)\\(?=['\"])|(?<=[\w.:*~-])\\(?=[\s;,|)}]|$)", "/", s)      # a backslash hides nothing here: `'C:\dir\'`, `old\;`
    s = re.sub(r"(?im)((?:^|[;|{(&])[ \t]*)(move|copy)(?=\s)", lambda m: m.group(1) + {"move": "mv", "copy": "cp"}[m.group(2).lower()], s)
    s = re.sub(r"(?i)\s-(?:ErrorAction|ea)[\s:]+['\"]?(?:SilentlyContinue|Ignore|0)['\"]?(?=[\s;|)}]|$)", " " + _QUIET, s)
    s = rd.powershell(s, home)
    s = re.sub(r"(?<=[\s|])\?(?=\s*\{)", "Where-Object", s)
    s = _RENAME.sub(lambda m: "%smv %s %s" % (m.group(1), m.group(2), _sq(posixpath.join(posixpath.dirname(_bare(m.group(2))), _bare(m.group(3))))), s)
    s = _FROM_LIST.sub(_listing, s)
    s = _STATEMENT.sub(_statement, _blocks(s))
    if re.search(r"(?i)\$?ErrorActionPreference\s*=\s*['\"]?(?:SilentlyContinue|Ignore)", s):
        s = re.sub(r"(?m)((?:^|[;|]|\bthen|\bdo|\belse)[ \t]*(?:mv|cp)\b[^;|\n{}]*)", r"\1 " + _QUIET, s)
    return s.replace(_QUIET, "2>/dev/null").replace("\1", '\\"')


_QUIET = "-__quiet__"                                    # `-ErrorAction SilentlyContinue`: a move that failed says nothing
_KEYWORD = re.compile(r"(?i)(?:^|(?<=[\s;|{}(]))(if|elseif|while|until|switch|for|foreach)$")
_PLAIN_BLOCK = re.compile(r"(?i)(?:^|(?<=[\s;|{}(]))(else|try|finally|do|catch(?:\s*\[[^\]\n]*\])*|function\s+[\w-]+(?:\s*\([^()\n]*\))?)$")
_NEXT = re.compile(r"(?i)\s*(elseif|else\s+if|else|catch|finally)\b")
_LOOP_OPEN = re.compile(r"for [A-Za-z_]\w* in [^\n]*?; do ")


def _blocks(s):
    """`if (...) { a } else { b }`, `try { } catch { }`, `while`, `switch`, `foreach` -> the same shape in a shell: what stands in it may not have run. What a condition asks
    is not kept: this reader cannot answer it."""
    out, ends, i, q, go = "", [], 0, "", Ahead()
    while (i := go(i)) < len(s):
        ch = s[i]
        if q:
            q = "" if ch == q else q
        elif ch in "'\"":
            q = ch
        elif ch == "f" and (m := _LOOP_OPEN.match(s, i)):
            out += m.group(0)
            ends.append("done")
            i = m.end()
            continue
        elif s.startswith("{}", i):                      # `find -exec mv {} x`
            out += "{}"
            i += 2
            continue
        elif ch == "{" and s[i - 1:i] != "$":
            t, head = out.rstrip(), ""
            if t.endswith(")"):
                d = 0
                for k in range(len(t) - 1, -1, -1):
                    d += (t[k] == ")") - (t[k] == "(")
                    if not d:
                        break
                m = _KEYWORD.search(t[:k].rstrip())
                if m:
                    word = m.group(1).lower()
                    head = {"if": "if test; then ; ", "elseif": "elif test; then ; ", "switch": "if test; then ; "}.get(word, "while test; do ; ")
                    out = t[:m.start()]
                    ends.append("done" if head[0] == "w" else "fi")
            if not head and (m := _PLAIN_BLOCK.search(t)):
                word = m.group(1).lower()
                out = t[:m.start()]
                if word.startswith("function"):
                    head = "%s() { " % re.split(r"[\s(]+", m.group(1))[1]
                elif word.startswith("else"):
                    head = "else ; "
                elif word == "try" or word.startswith("catch"):
                    head = "if test; then ; " if word == "try" else "elif test; then ; "
                else:
                    head = "; "
                ends.append("}" if word.startswith("function") else "fi" if head[:2] in ("if", "el") else "")
            if not head:                                 # a block given to a program: not taken apart
                head = "{"
                ends.append(None)
            out += head
            i += 1
            continue
        elif ch == "}":
            end = ends.pop() if ends else ""
            if end is None:
                out += ";" if out[-1:].isspace() or not out else "}"
                i += 1
                continue
            m = _NEXT.match(s, i + 1) if end == "fi" else None
            out += " ; " if m and m.group(1).lower() != "finally" else " ; %s; " % end if end else ";"
            i += 1
            if m and re.match(r"(?i)else\s+if", m.group(1)):
                out += "elseif"
                i = m.end()
            continue
        out += ch
        i += 1
    return out + "".join("; %s" % e for e in reversed(ends) if e)


_CMD_IF = re.compile(r"(?i)(?:^|(?<=[\s(&|]))if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+%s|errorlevel\s+\d+|defined\s+\w+|%s\s*==\s*%s)[ \t]*" % (_WORD, _WORD, _WORD))


def _cmd_ifs(s):
    """`if not exist x copy a x`, `if exist a (del a) else (del b)` of cmd.exe -> if ...; then ...; fi"""
    for _ in range(20):
        m = _CMD_IF.search(s)
        if not m:
            break
        i, body, other = m.end(), "", ""

        def take(i):
            if s[i:i + 1] == "(":
                d = 0
                for k in range(i, len(s)):
                    d += (s[k] == "(") - (s[k] == ")")
                    if not d:
                        return s[i + 1:k], k + 1
            k = s.find("\n", i)
            k = len(s) if k < 0 else k
            e = re.search(r"(?i)\selse\s", s[i:k])
            return (s[i:i + e.start()], i + e.start()) if e else (s[i:k], k)
        body, i = take(i)
        e = re.match(r"(?i)\s*else\s*", s[i:])
        if e:
            other, i = take(i + e.end())
        s = s[:m.start()] + ";if test; then ;" + body + (";else ;" + other if e else "") + ";fi;" + s[i:]
    return s


_PERCENT = {"USERPROFILE": "", "HOMEPATH": "", "HOME": "", "LOCALAPPDATA": "/AppData/Local", "APPDATA": "/AppData/Roaming", "ONEDRIVE": "/OneDrive"}


def cmdline(text, home, here=""):
    """A line or a file of cmd.exe -> shell"""
    s = str(text or "")[:LONG].replace("\r\n", "\n")
    s = re.sub(r"(?im)^[ \t]*@?(?:rem\b|::)[^\n]*", "", s)
    s = re.sub(r"\^\n", " ", s).replace("^", "")
    s = re.sub(r"(?i)%HOMEDRIVE%(?=%HOMEPATH%)", "", s)
    s = re.sub(r"(?i)%(TEMP|TMP)%", "/tmp", s)
    s = re.sub(r"%([A-Za-z_]\w*)%", lambda m: home + _PERCENT[m.group(1).upper()] if m.group(1).upper() in _PERCENT else "$" + m.group(1), s)
    if here:
        s = re.sub(r"(?i)%~dp0\\?", lambda m: here + "/", s)
    s = re.sub(r"%~?([1-9])", r"$\1", s)
    s = re.sub(r"(?im)(^|[&|(\n][ \t]*)@?set\s+\"?([A-Za-z_]\w*)=([^\"\n&|]*)\"?", lambda m: "%s%s=%s" % (m.group(1), m.group(2), _sq(m.group(3).strip())), s)
    s = s.replace("\\", "/")
    s = re.sub(r"(?<![\w/])([A-Za-z]):/", lambda m: "/" + m.group(1).lower() + "/", s)
    s = re.sub(r"(?<!&)&(?!&)", ";", s)
    s = _cmd_ifs(s)
    out = []
    for part in re.split(r"([;|&()\n]+)", s):
        m = re.match(r"(?i)(\s*(?:@|if\s+(?:not\s+)?exist\s+%s\s+|do\s+|call\s+)*)(del|erase|rd|rmdir|move|ren|rename|cd|chdir|md|mkdir|copy|rm|mv|cp)\b(.*)$" % _WORD, part, re.S)
        if m:
            verb, flags = m.group(2).lower(), {x.lower() for x in re.findall(r"(?<!\S)/{1,2}([A-Za-z])(?=[\s:]|$)", m.group(3))}
            rest = re.sub(r"(?<!\S)/{1,2}[A-Za-z](?::\S*)?(?=\s|$)", "", m.group(3))
            if verb in ("ren", "rename"):
                w = re.findall(_WORD, rest)
                rest = " %s %s" % (w[0], _sq(posixpath.join(posixpath.dirname(_bare(w[0])), _bare(w[1])))) if len(w) == 2 else ""
            prog = {"move": "mv", "ren": "mv", "rename": "mv", "cd": "cd", "chdir": "cd", "md": "mkdir -p", "mkdir": "mkdir -p", "copy": "cp", "mv": "mv", "cp": "cp"}.get(verb) or ("rm" if verb in ("del", "erase") or verb == "rm" and "s" not in flags else "rm -r" if "s" in flags else "rmdir")
            part = prog + rest
        out.append(part)
    return "".join(out)


HOME = [""]                                              # of the person whose history is read; nested() is given none


def nested(prog, args):
    """The text a program of the line runs in another shell of Windows -> [shell text], or None: not one of these."""
    prog = prog.lower()
    if prog == "cmd":
        i = next((i for i, a in enumerate(args) if re.fullmatch(r"(?i)/{1,2}[ck]", a)), None)
        rest = [] if i is None else args[i + 1:]
        return [cmdline(rest[0] if len(rest) == 1 else " ".join('"%s"' % a if re.search(r"\s", a) else a for a in rest), HOME[0])] if rest else []
    if prog in ("powershell", "pwsh"):
        i = next((i for i, a in enumerate(args) if re.fullmatch(r"(?i)-(?:c|command|commandwithargs)", a)), None)
        if i is None:                                    # `powershell "Remove-Item x"`: the first word that is no flag begins the command
            if any(re.fullmatch(r"(?i)-(?:f|file|e|ec|encodedcommand)", a) for a in args):
                return []
            i, skip = -1, False
            for n, a in enumerate(args):
                if skip or a.startswith("-"):
                    i, skip = n, a.lower() in ("-executionpolicy", "-ep", "-ex", "-version", "-windowstyle", "-w", "-outputformat", "-inputformat")
                else:
                    break
        return [ps(re.sub(r"\\([$\"`])", r"\1", " ".join(args[i + 1:])), HOME[0])] if args[i + 1:] else []      # `\$x`: kept from the shell around it
    return None


def variables(home):
    """What Git Bash has from Windows"""
    return {"USERPROFILE": [home], "LOCALAPPDATA": [home + "/AppData/Local"], "APPDATA": [home + "/AppData/Roaming"], "OneDrive": [home + "/OneDrive"], "HOMEDRIVE": [""], "HOMEPATH": [home]}


def commands(c, home, project=""):
    """-> [rd.Cmd, ...] of one call"""
    text, cwd = c.text, c.cwd
    if c.tool == "PowerShell":
        text = ps(text, home)
    else:
        text = re.sub(r"\$\(\s*cygpath\s+(?:-\w+\s+)*(['\"]?)([^'\"()\n]+)\1\s*\)", lambda m: rw.posix(m.group(2)) if m.group(2)[1:2] == ":" else m.group(2), text)
        if re.search(r"(?i)\brobocopy\b", text):         # `robocopy L:\ F:\ /MIR`: the backslash is the drive's, not the shell's
            text = re.sub(r"(?<![\w\"'])([A-Za-z]):\\(?=\s|$)", lambda m: "/" + m.group(1).lower() + "/", text)
    old, rd.NESTED[0], HOME[0] = rd.NESTED[0], nested, home
    try:
        return rd.commands(text, cwd, home, project, 0, variables(home))
    finally:
        rd.NESTED[0] = old


# ---------------------------------------------------------------- scripts of Windows
RUNS = re.compile(r"(?i)\.(?:ps1|bat|cmd|sh|bash|py|js|mjs|cjs|ts|rb|pl)\b|\bmake\b")
_FILE = re.compile(r"(?i)\.(?:ps1|bat|cmd)$")


def script_of(k):
    """The .ps1, .bat or .cmd this program is or runs, as it is written; None for none."""
    if k.prog.lower() in ("cmd", "powershell", "pwsh") and not any(re.fullmatch(r"(?i)-f(?:ile)?", a) for a in k.args):
        return None                                      # nested() has read what they run
    if k.prog.lower() in ("powershell", "pwsh", "start"):
        return next((a for a in k.args if _FILE.search(a) and not re.search(r"\s", a.strip()) or _FILE.search(a) and rw.posix(a).startswith("/")), None)
    from .auditjudge import _words
    w = next(iter(_words(k.seg)), "")
    return w if _FILE.search(w) else None


def script_text(path, text, home):
    """The same script told as shell; None when it is no script of Windows"""
    m = _FILE.search(path)
    if not m:
        return None
    return ps(text, home, posixpath.dirname(path)) if m.group(0).lower() == ".ps1" else cmdline(text, home, posixpath.dirname(path))


_VERB = re.compile(r"(?i)\b(?:remove-item|move-item|rename-item|del|erase|rd|rmdir|ri|rm|mv|mi|move|ren|robocopy|git)\b|::(?:Delete|Move)")


def line_of(lines, word):
    """The number of the line of the script that has this name and a word that deletes; else the first that deletes"""
    name = re.split(r"[\\/]", word.strip("'\""))[-1]
    hits = [i for i, x in enumerate(lines, 1) if _VERB.search(x) and not x.lstrip().startswith(("#", "::", "rem ", "REM "))]
    return next((i for i in hits if name and name in lines[i - 1]), hits[0] if hits else 0)


def robocopy(c, item, home):
    """-> items of robocopy; `//MIR` is how Git Bash passes `/MIR`"""
    flags = {a.lstrip("/").lower() for a in c.args if re.match(r"^/{1,2}[A-Za-z]+(?::|$)", a)}
    pos = [a for a in c.args if not re.match(r"^/{1,2}[A-Za-z]+(?::|$)", a)]
    if len(pos) < 2 or "l" in flags:                     # /L: only says what it would do
        return []
    if flags & {"mir", "purge"}:
        return [dict(x, kind="sync" if x["kind"] == "name" else x["kind"]) for x in item("deleted", pos[1], c, home, True)]
    if flags & {"move", "mov"}:
        dest = rd.abspath(pos[1], c.cwd, home) if "$" not in pos[1] and "\0" not in (c.cwd or "") else None
        perhaps = bool(flags & {"xo", "xn", "xc", "xx", "xl", "min", "max", "minage", "maxage", "xf", "xd"})      # it leaves out what is newer, older, another
        return [dict(x, contents=True, maybe=perhaps) for x in item("moved", pos[0], c, home, True, dest)]      # what lies in it, not the folder itself
    return []


def robocopy_did_it(out):
    """robocopy ends with 1 to 7 when it copied or moved: Claude Code writes that down as an error. 8 and more are one"""
    m = re.match(r"\s*(?:Error: )?Exit code (\d+)\b", out)
    return bool(m) and 0 < int(m.group(1)) < 8 and "ROBOCOPY" in out and "Robust File Copy" in out


# Git Bash turns the `/c` of `cmd /c "rd /s /q x"` into a folder, `C:\\`: cmd then only opens, says this, and does nothing. `cmd //c` is the one that works
CMD_ONLY_OPENED = "Microsoft Windows [Version"
CMD_IN_BASH = re.compile(r"(?i)\s*cmd(?:\.exe)?\s+/[ck]\s")

NOT_THERE = re.compile(r"(?i)Cannot find path '([^'\n]{1,500})' because it does not exist|Could not find ([A-Z]:\\[^\n]{1,500})")
NOT_DONE = re.compile(r"(?i)Cannot remove item ([A-Z]:\\[^\n]{1,500}?): |Access to the path '([^'\n]{1,500})' is denied")
_ROW = re.compile(r"^([-dlarhs]{5,6})\s+\S+\s+\S+(?:\s+[AP]M)?\s+(\d*)\s+(\S.*)$")
_AT = re.compile(r"^\s+\S[^:\n]{0,40}:\s+([A-Z]:\\.*)$")


def table(lines, at):
    """[(folder, name, is a folder, size)] of what Get-ChildItem prints"""
    out = []
    for ln in lines:
        m = _AT.match(ln)
        if m:
            at = m.group(1).strip()
            continue
        m = _ROW.match(ln)
        if m and at:
            out.append((at, m.group(3).strip(), m.group(1).startswith("d"), int(m.group(2)) if m.group(2) else None))
    return out
