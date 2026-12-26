"""The text of a file as Claude Code's history still holds it, and putting it back into a NEW folder (`deus-witness deleted --restore`).

Where a text comes from:
  Read              the whole file, or only some of its lines (then it is a part, and is called a part);
  Write             the whole file;
  Edit              the text before it, when known, with the edit put in. The result is compared with Claude Code's own record of the change; when they
                    differ, or the old text is not found, the edit is NOT used: the last sure version is given, and it is said that changes came later;
  cat > f <<'EOF'   the same as a Write;
  file-history      Claude Code's own copy of a file, made before it edited it: the exact bytes.

Three words for it. "whole": proven, by Claude Code's own copy (the bytes) or by a size the history shows, and no command after it could have changed the file.
"text": all of it, as Claude saw or wrote it at a time; bytes may differ (Claude reads any file as UTF-8 with Unix line ends), and Changes names the command that may have
changed it since. "part": only some of its lines. A folder is written only when asked, only new, never over anything: every file is opened with O_EXCL under a folder made a
moment ago, names lose `..` and control signs, nobody else can read it (0700, 0600). Nothing is printed of a text. Stdlib only."""
from __future__ import annotations

import base64
import binascii
import bisect
import collections
import copy
import datetime
import errno
import functools
import hashlib
import os
import re
import stat
import unicodedata

from . import review as rv, reviewdeeds as rd
from .auditjudge import _segments_ops, _redirs, git_sub
from . import restorewin, reviewwin as rw
from .deletedfind import _ACTS, SHELL, Words, _open_plain, _quoted, listed
from .deletedwin import fits
from .wildcard import in_quotes, only_brackets

MAX_COPY = 8 * 1024 * 1024                               # a bigger copy is not read into memory: it is known by its place and written piece by piece
PIECE = 1024 * 1024
_BACKUP = re.compile(r"^([0-9a-f]{16})@v(\d{1,6})$")
_TARGET = re.compile(r"(?:>|\btee(?:\s+-\w+)*)\s*(?:'([^'\n]{1,1000})'|\"([^\"\n]{1,1000})\"|([^\s'\"<>;&|()]{1,1000}))")


def _lines_of(text):
    return text.replace("\r\n", "\n").split("\n")


def apply_edit(text, old, new, every):
    """The text after an edit; None when it cannot be known."""
    if not isinstance(old, str) or not isinstance(new, str):
        return None
    if old == "":
        return new if text == "" else None
    crlf = "\r\n" in text
    t = text.replace("\r\n", "\n") if crlf else text
    n = t.count(old)
    if n == 0 or n > 1 and not every:
        return None
    if new == "" and not old.endswith("\n") and old + "\n" in t:      # Claude Code may take the line's end away with the line: both, the record decides
        return None if crlf else (t.replace(old + "\n", ""), t.replace(old, ""))
    t = t.replace(old, new)
    return t.replace("\n", "\r\n") if crlf else t


def agrees(text, patch):
    """Does the text hold what Claude Code recorded of the file after the change? None: nothing was recorded."""
    if not isinstance(patch, list) or not patch:
        return None
    have = _lines_of(text)
    seen = 0
    for h in patch:
        if not isinstance(h, dict) or not isinstance(h.get("lines"), list) or not isinstance(h.get("newStart"), int):
            return None
        want = [x[1:] for x in h["lines"] if isinstance(x, str) and x[:1] in (" ", "+")]
        at = max(h["newStart"] - 1, 0)
        got = have[at:at + len(want)]
        if [x.strip() for x in got] != [x.strip() for x in want]:
            return False
        seen += len(want)
    return True if seen or not text else None


# ---------------------------------------------------------------- could a command have changed a file
# programs that change no file by themselves (what `>` writes is read apart)
_LOOKS = set("""cd pushd popd ls gls cat bat head tail less more wc stat file grep egrep fgrep rg ag ack diff cmp comm echo printf test [ [[ true false : pwd which type whereis realpath readlink basename
dirname date sleep env printenv export set unset alias read wait exit return break continue shift local declare ps pgrep kill top uptime uname whoami id hostname df du tree fd jq yq cut tr uniq nl tac rev xxd od
hexdump md5 md5sum shasum sha1sum sha256sum cksum base64 open pbcopy pbpaste say man history jobs fg bg ulimit umask trap seq expr bc column fold ssh ssh-add ssh-keygen gh ping dig nslookup host nc lsof
netstat caffeinate osascript shellcheck codesign xattr mdls mdfind chmod chown chgrp mkdir rmdir rm unlink shred trash trash-put rimraf claude gpg op vault aws gcloud az docker podman kubectl""".split())
_GIT_LOOKS = {"add", "commit", "diff", "log", "show", "status", "push", "blame", "ls-files", "ls-tree", "ls-remote", "branch", "fetch", "remote", "rev-parse", "rev-list", "config", "tag", "check-ignore",
              "describe", "cat-file", "shortlog", "reflog", "grep", "clone", "init", "help", "version", "worktree", "clean", "rm", "notes", "bundle", "archive", "count-objects", "gc", "fsck", "symbolic-ref", ""}
_IN_PLACE = {"sed": r"-[a-zA-Z]*[iI].*|--in-place.*", "gsed": r"-[a-zA-Z]*[iI].*|--in-place.*", "perl": r"-[a-zA-Z0-9]*i.*", "ruby": r"-[a-zA-Z]*i.*", "awk": r"inplace", "gawk": r"inplace", "sort": r"-o.*|--output.*"}
_FORMATS = {"prettier", "black", "isort", "gofmt", "goimports", "rustfmt", "clang-format", "autopep8", "yapf", "biome", "patch", "tar", "unzip"}
_ONTO = {"cp", "mv", "ln", "install", "rsync", "scp", "ditto"}
_NAMED_ONLY = {"tee", "touch", "truncate", "curl", "wget", "dd"} | set(_IN_PLACE)


_HANDS = ("to", "into", "given")                         # it has this very file, or its folder, in its hands
_READS = set("""pytest unittest py_compile compileall mypy pyright pyflakes flake8 pylint pycodestyle bandit semgrep tsc jest vitest mocha ava tap playwright cypress shellcheck hadolint yamllint markdownlint
htmlhint stylelint eslint coverage tox nox nosetests lint typecheck test check verify serve http.server json.tool preview less view look open xdg-open start code subl mate firefox chrome qlmanage""".split())
_CHANGES_ALL = {"--fix", "--write", "-w", "-i", "--in-place", "--fix-only", "--unsafe-fixes", "--update-snapshot", "-u"}


def _only_reads(prog, args):
    """A program known only to look at the files it is given: a test, a linter that was not told to mend, a viewer; also behind `python3 -m`, npx, `uv run`, `npm run`"""
    p = prog.lower()
    if _CHANGES_ALL & set(args):
        return False
    if p in ("node", "deno") and "--check" in args or p in rd.SHELLS and any(re.fullmatch(r"-\w*n\w*", x) for x in args[:2]):
        return True
    first = [x for x in args if not x.startswith("-")][:2]
    if p in ("ruff", "biome", "go", "cargo", "deno", "dotnet", "swift", "gradle"):
        return first[:1] in (["check"], ["lint"], ["vet"], ["test"], ["build"], ["run"], ["clippy"])
    if p in ("prettier", "black", "isort", "gofmt", "clang-format"):
        return bool({"--check", "--diff", "-l", "--list-different", "-d"} & set(args))
    if p in _READS or p in _LOOKS:
        return True
    return p in ("python", "python3", "npx", "uv", "uvx", "npm", "pnpm", "yarn", "bun", "bunx", "poetry", "pipx", "hatch", "rye") and any(x in _READS for x in first)


_BY_PATTERN = re.compile(r"(?:\b(?:g?sed|perl|cp|mv|rsync|prettier|black|ruff|tar|patch)\b|>)[^\n]*[*$]|\{\}|\bgit\b[^\n]*\b(?:checkout|restore|reset|stash|pull|merge|rebase|switch|apply)\b|"
                         r"\b(?:prettier|black|ruff|gofmt|patch)\b")


_WORD = re.compile(r"[\w.\-]+")


_WRITES_IN = re.compile(r"""open\([^\n]*['"][rb]*[wax+]|\.write|write_text|write_bytes|writeFile|appendFile|\.replace\(|rename|copy|move""")
_QUOTED = re.compile(r"'([\w./~@+ -]{1,300}\.\w{1,10})'|\"([\w./~@+ -]{1,300}\.\w{1,10})\"")


def _into(k):
    """The files a program of the line writes into, with the variables of the line put in"""
    return k.into if k.into is not None else _redirs(k.seg) if ">" in k.seg else []


_FOLDERS = re.compile(r"(?i)\b(?:rsync|ditto|robocopy)\b|^(?:(?!\bgit\b)[^\n])*\bgit\b[^\n]*\b(?:checkout|restore|reset|stash)\b", re.M)      # writes into a folder without naming the files
_FOLDER_WORDS = re.compile(r"(?i)\b(?:rsync|ditto|robocopy|checkout|restore|reset|stash)\b")      # one of them stands in every line that _FOLDERS finds
_ANY = re.compile(r"\$\{[^{}]*\}|\$\([^()]*\)?|\$\w+|\$.?|`[^`]*`?|\{\}|[*?]+|\[[^\[\]/]*\]")
_PUTS = re.compile(r"(?i)>|\b(?:tee|cp|mv|install|ln|dd|rsync|ditto|truncate|curl|wget|g?sed|perl|ruby|[gm]?awk|sort|set-content|add-content|out-file|copy|copy-item|move-item|tee-object|sc|ac)\b")


def _aimed(text):
    """What a text with a heredoc may write into, by its look: the index of the names, checked word by word afterwards"""
    out = [next(g for g in m.groups() if g) for m in _TARGET.finditer(text)]
    return out + [w for ln in text.split("\n") if "<<" in ln and ">" in ln and len(ln) < 4000 and re.search(r"[\\'\"]", ln) for w in _redirs(ln)]


_GLUED = re.compile(r"\w['\"](?:['\"]\w|\.\w)|['\"][^'\"\n]{0,200}['\"]['\"\\]|\\[^\w\s'\"\\]|\\ |\\['\"]|\w['\"]\s['\"]\w")
_SIGNS = dict.fromkeys(map(ord, "\\'\""))


def _longest(rx, s):
    return max(rx.findall(s) or [""], key=len)


def _flat(s):
    """Without the signs a shell spells a name with"""
    return s.translate(_SIGNS)


def _raw_bodies(text):
    """[(the text of a heredoc, does the shell leave it as it is, what is written into the file)] in the order of the line, as reviewdeeds._heredocs counts them"""
    lines, out, i = text.split("\n"), [], 0
    have = {ln.strip() for ln in lines}
    while i < len(lines):
        tags = [m for m in rd._HD.finditer(lines[i]) if m.group(2) in have] if "<<" in lines[i] else []
        i += 1
        for m in tags:
            end = next((x for x in range(i, len(lines)) if lines[x] == m.group(2) or m.group(0)[2:3] == "-" and lines[x].lstrip("\t") == m.group(2)), None)      # the shell takes no other line for the end
            j = end if end is not None else next((x for x in range(i, len(lines)) if lines[x].strip() == m.group(2)), len(lines))
            quoted = bool(m.group(1)) or m.group(0)[2:].lstrip("- ")[:1] == "\\"
            out.append(("\n".join(lines[i:j]), quoted, "".join((x.lstrip("\t") if m.group(0)[2:3] == "-" else x) + "\n" for x in lines[i:j])))      # `<<-`: without the tabs a line begins with
            i = j + 1
    return out


class Changes:
    """Which command, after a text was known and before the file went, could have changed it? A program that is known only to look is not blamed; one that writes to what its
    line names is judged by those names; any other program (a build, a formatter, a script, a test) may have written anywhere in its project."""

    def __init__(self, ix):
        self.ix, self.memo, self.new = ix, {}, {}
        self.calls = [c for c in ix.calls if c.tool in SHELL and c.text or c.inp is not None]
        self.vague, self.shapes, self.hands, self.whole_folders = None, {}, {}, set()
        self.few = {}                                    # name -> self.whole_folders with it
        self.root, self.spelled, self.glued = None, {}, None      # glued: the lines without their quotes, where a word is put together of quoted parts
        self.times, self.wild = [c.ts for c in self.calls], [None] * len(self.calls)

    def _path(self, w, k):
        if "\0" in (k.cwd or "") and not w.startswith(("/", "~")):
            return None
        return self.ix.norm(w, k.cwd)

    def _effects(self, c):
        """[(number of the program in the line, "any" | "to" | "into" | "unknown", folder or path, names given)]"""
        if c.id not in self.memo:
            try:
                got = self._read(c)
            except Exception:      # noqa: BLE001
                self.ix.skip(c)
                got = []
            cmds = c._cmds or []
            for i, e in enumerate(got):
                if e[1] == "to" and "[" in (e[2] or "") and e[0] < len(cmds):      # `'app/[id]/page.tsx'`, or a file of that very name: a name, not a pattern
                    name, seg = os.path.basename(e[2].rstrip("/")), cmds[e[0]].seg
                    plain = in_quotes(e[2], seg) or _quoted(name, seg)
                    if only_brackets(e[2]) and (plain or e[2] in self.ix.paths()):
                        got[i] = (*e[:3], "name", *e[4:])
                    elif plain:
                        got[i] = (*e[:3], "plain", *e[4:])
            self.memo[c.id] = [e for e in got if e[0] >= len(cmds) or self.ix.how(c, cmds[e[0]]) != "never"]
        return self.memo[c.id]

    def _read(self, c):
        out = []
        if c.inp is not None:                            # an external tool that writes: by the paths it was given
            out += [(0, "into", self.ix.norm(w, c.cwd), None) for v in c.inp.values() for w in (v if isinstance(v, list) else [v]) if isinstance(w, str) and w.startswith(("/", "~/")) and len(w) < 2000]
            return out
        root = rv.git_root(c.cwd)
        cmds = self.ix.cmds(c)
        if not cmds and c.text.strip():
            out.append((0, "any", root, ()))
            if _PUTS.search(c.text):
                out.append((0, "unknown", root, None))
        for n, k in enumerate(cmds):
            here = k.cwd if k.cwd and "\0" not in k.cwd else None
            for w in _into(k):
                if not w or w.startswith("&") or w == "/dev/null":
                    continue
                out.append((n, "unknown", root, (w, k.cwd)) if "$" in w or "`" in w else (n, "to", self._path(w, k) or root, None))
            p, a = k.prog, [x for x in k.args if x]
            code = rd.inline_code(k) or "" if p in rd.INTERP else ""
            if code and _WRITES_IN.search(code):         # code given on the line itself that writes: the files it names are named
                out += [(n, "to", self._path(w, k) or root, None) for w in dict.fromkeys(x for m in _QUOTED.finditer(code) for x in m.groups() if x)]
            wide = (n, "any", root if here is None or rd._under(here, root) else rv.git_root(here), tuple(self._path(x, k) for x in a[:80] if "/" in x and "$" not in x and len(x) < 1000))
            if p.lower() in ("add-content", "ac", "set-content", "sc", "out-file", "clear-content", "tee-object"):      # PowerShell: the first word that belongs to no flag
                to = [x for i, x in enumerate(a) if not x.startswith("-") and (not i or a[i - 1].lower() not in ("-value", "-encoding", "-inputobject", "-width", "-variable"))]
                out += [(n, "unknown", root, (x, k.cwd)) if "$" in x else (n, "to", self._path(x, k) or root, None) for x in to[:1]]
            elif p in _IN_PLACE and (p not in ("ruby", "perl", "awk", "gawk") or not any(re.search(r"\.(rb|pl|awk)$", x) for x in a)):
                if any(re.fullmatch(_IN_PLACE[p], x) for x in a):
                    names = [x for x in a if not x.startswith("-")]
                    if names and p != "sort" and not any(re.match(r"-\w*[ef]$|--expression|--file", x) for x in a):
                        out += [(n, "to", self._path(names[0], k) or root, None)] * ("$" not in names[0])      # `s/a/$B/` is no file; a name in its place would be
                        names = names[1:]
                    out += [(n, "unknown", root, (x, k.cwd)) if re.search(r"[$`]|\{\}", x) else (n, "to", self._path(x, k) or root, None) for x in names]
                    if not names:                        # `xargs sed -i s/a/b/`: the files come from elsewhere
                        out.append((n, "unknown", root, None))
                elif p in ("perl", "ruby"):
                    out += [wide] * bool(rd.inline_code(k)) + self._given(n, k, a, root)
            elif p in _NAMED_ONLY:
                if p not in ("touch", "dd") or p == "dd":
                    aim = [x[3:] for x in a if x.startswith("of=")] if p == "dd" else [y for x, y in zip(a, a[1:]) if x in ("-o", "-O", "--output", "--output-document")] if p in ("curl", "wget") else a
                    out += [(n, "to", self._path(x.split("=", 1)[-1] if p == "dd" else x, k) or root, None) for x in a if not x.startswith("-") and "://" not in x and "$" not in x]
                    out += [(n, "unknown", root, (x, k.cwd)) for x in aim if "$" in x and not x.startswith("-")]
                    if p in ("curl", "wget") and any(re.fullmatch(r"-[a-zA-Z]*O|--remote-name", x) for x in a) or p == "wget" and "-O" not in a:
                        out += [(n, "to", self._path(x.rsplit("/", 1)[-1].split("?")[0] or "index.html", k) or root, None) for x in a if "://" in x]
            elif p in _ONTO:
                pos = [x for x in a if not x.startswith("-")]
                if len(pos) > 1 and not re.match(r"[\w.@-]+:", pos[-1]):
                    names = None if any(re.search(r"[*?$`]|/\.?$|^\.$", x) for x in pos[:-1]) or p in ("rsync", "ditto") else tuple(os.path.basename(x) for x in pos[:-1])
                    vague = [x for x in pos[:-1] if re.search(r"[*?$`]", x)]
                    if "$" not in pos[-1] and vague:
                        out += [(n, "unknown", self._path(pos[-1], k) or root, (pos[-1].rstrip("/") + "/" + os.path.basename(x.rstrip("/")), k.cwd)) for x in vague]
                    out.append((n, "unknown", root, (pos[-1], k.cwd)) if "$" in pos[-1] or "{}" in pos[-1] else
                               (n, "into", self._path(pos[-1], k) or root, tuple(os.path.basename(x) for x in pos[:-1] if x not in vague)) if vague else (n, "into", self._path(pos[-1], k) or root, names))      # which files a pattern took is not said: beside none of them
            elif p == "git":
                sub, a_, at = git_sub(k.args)
                if sub not in _GIT_LOOKS:
                    w = self._path(at, k) if at and "$" not in at else here
                    files = [x for x in a_ if not x.startswith("-")] if sub in ("checkout", "restore") else []
                    if files and not {".", ":/", "*"} & set(files) and all(re.search(r"[./*]", x) for x in files[-1:]):      # `git checkout -- a.py`: these files, no others
                        out += [(n, "to", self._path(x, k) or root, None) for x in files if "$" not in x] + [(n, "unknown", root, None)] * any("$" in x for x in files)
                    else:                                # over every file that is not committed; a pull or a merge may leave this one as it was
                        out.append((n, "any", rv.git_root(w) if w else root, ()) + (("git",) if sub in ("checkout", "restore", "reset", "stash") and files[:1] in ([], ["."], [":/"], ["*"]) and
                                                                                  not (sub == "reset" and "--hard" not in a_) and not {"-b", "-B", "list", "show", "apply", "pop"} & set(a_) and (sub != "checkout" or files) else ()))
            elif p == "find" and any(x in ("-exec", "-execdir", "-ok") for x in a):
                i = next(i for i, x in enumerate(a) if x in ("-exec", "-execdir", "-ok"))
                q = os.path.basename(a[i + 1]) if i + 1 < len(a) else ""
                if q not in _LOOKS and not (q in _IN_PLACE and not any(re.fullmatch(_IN_PLACE[q], x) for x in a[i + 2:])):
                    rules = tuple(a[j + 1] for j, x in enumerate(a[:i]) if x in ("-name", "-iname") and a[j - 1] not in ("!", "-not"))
                    out += [(n, "rule" if rules else "any", self._path(r, k) or root, rules) for r in rd._find_roots(a)]
            elif p == "xargs":
                r = rd._after_xargs(a)
                q = os.path.basename(r[0]) if r else ""
                if q and q not in _LOOKS and not (q in _IN_PLACE and not any(re.fullmatch(_IN_PLACE[q], x) for x in r[1:])):
                    out.append(wide)
                    out += [(n, "rule", self._path(r_, u) or root, tuple(u.args[j + 1] for j, x in enumerate(u.args[:-1]) if x in ("-name", "-iname") and u.args[j - 1] not in ("!", "-not")))
                            for u in k.up if u.prog == "find" and not _only_reads(q, r[1:]) for r_ in rd._find_roots(u.args)]
                    before = len(out)
                    if q in _IN_PLACE or q in _ONTO or q in _NAMED_ONLY:      # `ls src/*.py | xargs sed -i ...`: the files are named by what stands before it
                        for u in k.up:
                            if u.prog == "find":
                                rules = tuple(u.args[j + 1] for j, x in enumerate(u.args[:-1]) if x in ("-name", "-iname") and u.args[j - 1] not in ("!", "-not"))
                                out += [(n, "rule", self._path(r, u) or root, rules) for r in rd._find_roots(u.args)] if rules else []
                            elif u.prog in ("ls", "echo", "printf"):
                                out += [(n, "to", self._path(x, u) or root, None) for x in u.args if not x.startswith("-") and "$" not in x and re.search(r"[./*]", x)]
                        if len(out) == before:           # the names came from a list this reader does not see
                            to = r[-1] if q in _ONTO and len(r) > 1 and "{}" not in r[-1] else None
                            out.append((n, "unknown", root, (to.rstrip("/") + "/$x", k.cwd) if to else None))
            elif p in ("sh", "bash", "zsh", "dash", "eval") and any(re.fullmatch(r"-[a-z]*c", x) for x in a[:3]):
                pass                                     # what it was given to run is in the list by itself
            elif p in _FORMATS or p in ("eslint", "ruff", "stylelint") and "--fix" in a:
                out.append(wide)
                out += [(n, "to", self._path(x, k) or root, None) for x in a if not x.startswith("-") and re.search(r"\.\w+$", x) and "$" not in x]
                out += self._given(n, k, a, root)
            elif rw.ON[0] and re.match(r"(?i)(?:get|test|select|measure|sort|where|format|compare|resolve|split|join|convertto|convertfrom|write|true)\b", p):
                pass                                     # PowerShell: only looks
            elif p not in _LOOKS and p != "find" and not re.fullmatch(r"[\w.-]+\(\)|[{}()]|function|done|fi|esac|in|case|for|while|if|then|do|else", p):
                if a[:1] not in (["--version"], ["-V"], ["--help"], ["-h"]):
                    out += [wide] + self._given(n, k, a, root)
        return out

    def perhaps_after(self, path, since, sess):
        """The last command after that moment (time, number of the program) that wrote into a file it does not name, and that can have been this one -> as one()"""
        for i in reversed(self._unseen()):
            c = self.calls[i]
            if c.ts < since[0]:
                break
            if c.sess != sess:
                continue
            near = os.path.dirname(path) == self.ix.norm(rd.norm_path(c.cwd or "")) or _flat(os.path.basename(path)) in _flat(c.text)      # `"$f"` alone says nothing: a file beside it, or one the line names
            n = next((e[0] for e in self._effects(c) if near and (c.ts, e[0]) > since and self._can_be(e, path)), None)
            if n is not None and self.ix.answer(c)["status"] in ("ran", "failed"):
                return c, n, False, True
        return None

    def _given(self, n, k, a, root):
        """[(n, "given", root, paths)]: a script or a program that was given files by name, `python3 fix.py docs/a.md`: what it does with them the line does not say, only what
        is known to read alone is left out. The script itself is no such file"""
        if _only_reads(k.prog, a):
            return []
        own = None
        words, script = [], k.prog in rd.INTERP or k.prog in rd.SHELLS or k.prog in ("deno", "bun", "tsx", "ts-node", "source", ".")
        for i, x in enumerate(a[:400]):
            if script and (x == "-" or x in ("-c", "-e", "-m", "--eval", "-p", "-pe", "-ne")):
                script = False                           # the code came in, or stands in the next word
                if x != "-":
                    words.append(None)
                continue
            if words and words[-1] is None:
                words[-1] = ""
                continue
            if re.match(r"--?[\w-]+=|[A-Za-z_]\w*=", x):
                x = x.split("=", 1)[1]
            elif x.startswith("-"):
                continue
            elif script:
                script, own = False, (os.path.dirname(x), os.path.splitext(x)[1])
                continue
            if own and "$" in k.top and (os.path.dirname(x), os.path.splitext(x)[1]) == own:      # `for f in a b; do node test/$f.mjs; done`: each of them is a script of its own
                continue
            words.append(x)
        home = self.ix.home
        got = {self._path(x, k) for x in words if x and len(x) < 1000 and not re.search(r"[$`\n]|://", x)} - {None, "/", home, root}
        got = tuple(p for p in got if not rd._under(root or "/", p) and not rd._under(home, p))
        return [(n, "given", root, got)] if got else []

    def _can_be(self, e, path):
        """A file whose name is in a variable: can it have been this one? By what is seen of the name: its folder, its ending"""
        if e[1] != "unknown":
            return False
        if e[3] is None:
            return rd._under(path, e[2] or "")
        rx, far = self._shape(*e[3])
        return bool(rx.match(path)) and (far or rd._under(path, e[2] or ""))

    def _shape(self, w, cwd):
        """-> (what the name can be, is its folder written from the top)"""
        k = w, cwd
        if k not in self.shapes:
            home, at = self.ix.home, "" if "\0" in (cwd or "") else rd.norm_path(cwd or "")
            w = rd.plain(rw.posix(w) if rw.ON[0] else w)
            w = home + w[1:] if w.startswith("~/") else w
            far = w.startswith("/")
            bits = _ANY.split(re.sub(r"(?:^|(?<=/))\./", "", w))
            rx = ".*".join(map(re.escape, bits))
            if not far and bits[0]:                      # begins with letters: it stands in the folder of the line
                rx = (re.escape(at.rstrip("/")) if at else ".*") + "/" + rx
            self.shapes[k] = re.compile((r"(?:/private)?" if far else "") + rx + r"(?:/[^/]*)?\Z" * w.endswith("/") + r"\Z", re.S), far
        return self.shapes[k]

    def _unseen(self):
        """The numbers of the calls that wrote into a file whose name they do not show"""
        if self.vague is None:
            self.ix.progress.stage("changes", len(self.calls))
            self.vague = []
            for i, c in enumerate(self.calls):
                self.ix.progress.done = i
                if c.text and re.search(r"[$`*]|\bxargs\b|\{\}", c.text) and _PUTS.search(c.text) and any(e[1] == "unknown" for e in self._effects(c)):
                    self.vague.append(i)
        return self.vague

    @staticmethod
    def _likely(e, c, path):
        """It writes to a file whose name is in a variable, and the line gives this name to a variable, a function or a shell: `sh -c 'sort "$1" > "$2"' _ a.md b.md`"""
        name = os.path.basename(path)
        if e[1] == "rule":
            return True
        if e[1] != "unknown" or not c.text or name not in c.text and _flat(name) not in _flat(c.text[:20000]):
            return False
        rx = re.compile(r"(?<![\w.-])%s(?![\w-]|\.\w)" % re.escape(_flat(name)))
        for seg, _ in _segments_ops(c.text[:20000]):
            seg = _flat(seg)
            if not rx.search(seg):
                continue
            words = rd._strip_head(seg).split(None, 1)
            prog = os.path.basename(words[0]) if words else ""
            if re.match(r"\s*(?:for|select)\s", seg) or "=" in prog and rx.search(rd._strip_head(seg)) or prog in ("sh", "bash", "zsh", "dash", "set", "xargs") or re.search(r"(?:^|[\s;(])%s\s*\(\s*\)|function\s+%s\b" % ((re.escape(prog),) * 2), c.text[:20000]):
                return True
        return False

    @staticmethod
    def _hits(e, path, home):
        kind, at, names = e[1:4]
        if kind == "to":
            return bool(at) and (at == path or names != "name" and bool(re.search(r"[*?\[]", at)) and fits(path, at, names != "plain"))
        if kind == "into":
            if at == path:
                return True
            if not at or not path.startswith(at.rstrip("/") + "/"):
                return False
            rel = path[len(at.rstrip("/")) + 1:]
            return names is None or rel.split("/")[0] in names
        if kind == "given":
            return any(n == path or rd._under(path, n) for n in names)
        if kind == "rule":
            return bool(at) and rd._under(path, at) and any(fits(os.path.basename(path), n) for n in names)
        if at and at not in ("/", home) and rd._under(path, at):
            return True
        return kind == "any" and any(n and (n == path or n not in ("/", home) and rd._under(path, n)) for n in names or ())

    def _index(self):
        """One pass: which calls ran in which project, and which name a file or its folder that the history knows. A long history has a hundred thousand calls and
        thousands of files: they are not all compared with each other."""
        names = {os.path.basename(x) for p in self.ix.paths() for x in (p, os.path.dirname(p))} - {""}
        names |= {x for c in self.calls if c.text and "<<" in c.text for w in _aimed(c.text) for x in w.rstrip("/").split("/")[-2:] if x}
        self.keys = keys = names | {_longest(_WORD, x) for x in names} - {""}      # of `my plan.md` the word plan.md: only the lines with it are asked for the whole name
        self.known_bits, self.glued = {_longest(Words.RUN, _flat(x)) for x in names} - {""}, Words()
        self.numbers = {c.id: i for i, c in enumerate(self.calls)}
        self.names, self.root, self.named, self.whole = names, collections.defaultdict(list), collections.defaultdict(list), []
        words = self.ix.words()
        folders = {self.ix.calls[i].id for w, n in words.of.items() if _FOLDER_WORDS.fullmatch(w) for i in n}
        for i, c in enumerate(self.calls):
            self.ix.progress.done = len(self.calls) + i
            self.root[rv.git_root(c.cwd) if c.cwd else ""].append(i)
            if c.inp is not None or not c.text:
                self.whole.append(i)                     # looked at for every file
                continue
            if c.id in folders and _FOLDERS.search(c.text):
                self.whole_folders.add(i)
            if _GLUED.search(c.text):
                self.glued.add(i, _flat(c.text))
            for w in keys.intersection(_WORD.findall(c.text)):
                self.named[w].append(i)

    def ready(self):
        if self.root is None:
            self.ix.progress.stage("names", 2 * len(self.calls))      # the links first, then the names
            self._index()
        self._unseen()

    def _with(self, name):
        """The numbers of the calls whose text holds this name, in any spelling of the shell: my\\ plan.md, "my plan".md, 'my pl'"an.md\""""
        if name not in self.spelled:
            bare = _flat(name)
            if name in self.names and _WORD.fullmatch(name):
                got = self.named.get(name, [])
            else:                                        # a name with a space, or of a file only a command wrote
                word = _longest(_WORD, name)
                got = [i for i in self.named.get(word, ()) if name in self.calls[i].text] if word in self.keys else [self.numbers[self.ix.calls[i].id] for i in self.ix.words().having(name)]
            bit = _longest(Words.RUN, bare)
            more = [i for i in self.glued.of.get(bit, ()) if bare in self.glued.texts[i]] if bit in self.known_bits else self.glued.having(bare)
            self.spelled[name] = sorted({*more, *got}) if more else got
        return self.spelled[name]

    def _folders_with(self, name):
        if name not in self.few:
            self.few[name] = self.whole_folders.intersection(self._with(name))
        return self.few[name]

    def named_by(self, name):
        if self.root is None:
            self._index()
        return self._with(name)

    def _new(self, c):
        """[(number of the program, "to", path)]: what only makes a file, and changes nothing in one that is there"""
        if c.id not in self.new:
            self.new[c.id] = [(n, "to", self._path(w, k), None) for n, k in enumerate(self.ix.cmds(c) if c.tool in SHELL else ()) if k.prog.lower() in ("touch", "new-item", "ni", "ln") and self.ix.how(c, k) != "never"
                              for w in [x for x in k.args if x and not x.startswith("-")][-1 if k.prog == "ln" else 0:] if "$" not in w]
        return self.new[c.id]

    def anew(self, path, since, until):
        """The last command that made this file or wrote into it between two moments, each (time, number of the program) -> (call, number), or None. One list of the ways for
        everybody: what may have changed a text (one) and what lies there again after a delete are read from the same words."""
        got = self._hands_on(path)
        i = bisect.bisect_left(got, (*until, -1)) - 1
        return (self.calls[got[i][2]], got[i][1]) if i >= 0 and got[i][:2] > since else None

    def _hands_on(self, path):
        """[(time, number of the program, number of the call)] of every command that made this file or wrote into it by name: read once for a path"""
        if path not in self.hands:
            if self.root is None:
                self._index()
            out, near = [], self._with(os.path.basename(path))
            folder = os.path.basename(os.path.dirname(path))
            for i in {*near, *(self._folders_with(folder) if folder else ())}:
                c = self.calls[i]
                for e in self._effects(c) + self._new(c):
                    if (e[1] in _HANDS or len(e) > 4) and self._hits(e, path, self.ix.home) and self.ix.answer(c)["status"] in ("ran", "failed"):
                        out.append((c.ts, e[0], i))
            self.hands[path] = sorted(out)
        return self.hands[path]

    def one(self, path, since, until, last=None, first=None):
        """-> (the call, number of its program, does the line name the file or write over the whole project by its nature), or None. since, until: times;
        first: (call that wrote the text, number of its program): later programs of the same line count too; last: (call that deleted, number of its program): the earlier ones count."""
        if self.root is None:
            self._index()
        lo = bisect.bisect_left(self.times, since[:16])      # a call begun before the text was known may have ended after it
        hi = bisect.bisect_right(self.times, until) if until != "~" else len(self.calls)

        def seek(numbers, strong):
            n = bisect.bisect_left(numbers, hi)
            while n > 0 and numbers[n - 1] >= lo:
                n -= 1
                c = self.calls[numbers[n]]
                if strong == "wild" and not c.text:
                    continue                             # an external tool: looked at apart
                if strong == "wild":
                    if self.wild[numbers[n]] is None:    # asked once for a call, not once for a file
                        self.wild[numbers[n]] = bool(_BY_PATTERN.search(c.text[:20000]))
                    if not self.wild[numbers[n]]:
                        continue
                mine, end = first is not None and c is first[0], last is not None and c is last[0]
                got = [e for e in self._effects(c) if (not mine or e[0] > first[1]) and (not end or e[0] < last[1]) and (self._can_be(e, path) if strong == "unseen" else (not strong or e[1] in _HANDS or len(e) > 4 or self._likely(e, c, path)) and self._hits(e, path, self.ix.home))]
                if not got:
                    continue
                a = self.ix.answer(c)
                if a["status"] == "refused" or not mine and not end and c.ts <= since and (a["ts"] or c.ts) <= since:
                    continue
                return numbers[n], c, got[0][0], any(e[1] in _HANDS or len(e) > 4 or self._likely(e, c, path) for e in got)
            return None
        ups, up = [], path
        while len(up) > 1 and up != "//":
            up = os.path.dirname(up)
            if up in self.root and up not in ("/", self.ix.home):
                ups.append(self.root[up])
        near, up = [os.path.basename(path)], os.path.dirname(path)
        while len(up) > 1 and up != "//" and len(near) < 7 and (len(near) < 2 or up not in self.root):      # and the folders above it: `./fmt.sh docs`
            near.append(os.path.basename(up))
            up = os.path.dirname(up)
        far, up = set(), os.path.dirname(path)
        while len(up) > 1 and up != "//" and up != self.ix.home:        # `cd ~/app; git checkout -- .` from another project
            if up in self.root:
                far.update(self._folders_with(os.path.basename(up)))
            up = os.path.dirname(up)
        far = sorted(far)
        best = max((x for x in [seek(self._with(n), "named") for n in near if n] + [seek(far, "named")] + [seek(r, "wild") for r in ups] + [seek(self.whole, "named")] if x), key=lambda x: x[0], default=None)
        if first is not None and self.numbers[first[0].id] < lo:      # the line that wrote the text, when its answer came in a later minute: did it write there once more itself
            n = next((e[0] for e in self._effects(first[0]) if e[0] > first[1] and (last is None or first[0] is not last[0] or e[0] < last[1]) and e[1] in ("to", "into") and self._hits(e, path, self.ix.home)), None)
            if n is not None and (best is None or best[0] < self.numbers[first[0].id]):
                best = self.numbers[first[0].id], first[0], n, True
        if best is None:
            best = seek(self._unseen(), "unseen")
            if best:
                return (*best[1:3], best[3], not best[3])
        if best is None:
            best = max((x for x in [seek(r, "") for r in ups] if x), key=lambda x: x[0], default=None)
        if best is None:                                 # run elsewhere, on this project by its name
            best = seek(self._with(os.path.basename(rv.git_root(os.path.dirname(path)))), "") if len(path.split("/")) > 3 else None
        return best and (*best[1:], False)


class Stored:
    """A copy of Claude Code too big to be held in memory: opened when it is written, never through a link"""
    __slots__ = ("path", "size")

    def __init__(self, path, size):
        self.path, self.size = path, size

    def __len__(self):
        return self.size

    def pieces(self):
        fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("not a file")
            while piece := fh.read(PIECE):
                yield piece

    def head(self, n):
        return next(self.pieces(), b"")[:n]


class Version:
    __slots__ = ("state", "data", "ts", "src", "later", "have", "total", "maybe", "proof", "size_was", "was", "base", "might", "over", "note")

    def __init__(self, state="none", data=None, ts="", src="", later=0, have=0, total=0):
        self.state, self.data, self.ts, self.src, self.later, self.have, self.total = state, data, ts, src, later, have, total
        self.maybe = None                                # (call, number of the program in its line, does it name the file, does it write into a file it does not name): may have changed it after this text
        self.might = None                                # (another file, call, number of the program): a line that does not always run may have put it in its place
        self.note = ""                                   # "undone": git took the changes back after it; "anew": the file was deleted after it, and made anew
        self.over = None                                 # (another file, when, perhaps, call): this is the text from before that one was put over it
        self.was, self.base = "", None                   # the name the file had when this text was seen; when it was last surely known (_at)
        self.proof, self.size_was = "", None             # "copy" | "size" | "picture": why it is called whole; the size a listing shows, when it is another one

    @property
    def all(self):
        return self.state in ("whole", "text")


class Texts:
    def __init__(self, ix, copies=None):
        self.ix, self.dir, self.memo = ix, copies, {}
        self.places = None
        self.copies = collections.defaultdict(list)      # the first 16 signs of sha256(path) -> [(session, file name)]
        self.was = {}                                    # path -> [(where it lay before, when it was moved)]
        self._heredocs, self._body, self.copied, self.might = None, {}, set(), {}
        self.changes, self.sizes, self.told = Changes(ix), {}, {}
        ix.anew = self.changes.anew
        try:
            for s in os.scandir(copies) if copies else ():
                if s.is_dir(follow_symlinks=False):
                    for n in os.listdir(s.path):
                        m = _BACKUP.match(n)
                        if m:
                            self.copies[m.group(1)].append((s.name, n))
        except OSError:
            pass

    def moved(self, places):
        """What was moved or copied where (deletedfind.Places): the text of a file is known under the name it had, and a file put over another one takes its place."""
        self.was, self.copied, self.might, self.places = places.was, places.copies, places.might, places
        self.memo.clear()                                # what was asked before that did not know it

    # ---------------------------------------------------------------- what the history holds of one path
    def _copy_time(self, sess, name):
        for place in reversed(self.ix.snaps.get(sess, ())):
            if place not in self.told:                   # the same few lines are asked for every file: the times of the copies in each, read once
                got = {}
                for v in ((self.ix.line(place).get("snapshot") or {}).get("trackedFileBackups") or {}).values():
                    if isinstance(v, dict) and isinstance(v.get("backupTime"), str) and isinstance(v.get("backupFileName"), str):
                        got.setdefault(v["backupFileName"], v["backupTime"][:24])
                self.told[place] = got
            if name in self.told[place]:
                return self.told[place][name]
        return ""

    def _written_by_shell(self, path):
        """[(call, text, number of the program)] of `cat > f <<'EOF'` that wrote this file"""
        if self._heredocs is None:                       # the last part of every name behind `>` or `tee` -> the calls: one pass, not one for each path
            self._heredocs = collections.defaultdict(dict)
            for c in self.ix.calls:
                if c.tool in SHELL and "<<" in c.text and (">" in c.text or "tee" in c.text):
                    for w in _aimed(c.text):
                        self._heredocs[w.rstrip("/").rsplit("/", 1)[-1]][c.id] = c
        return [(c, body, n) for c in self._heredocs.get(os.path.basename(path), {}).values() for p, body, n in self._bodies(c) if p == path]

    def _bodies(self, c):
        if c.id not in self._body:
            out = self._body[c.id] = []
            raw = _raw_bodies(c.text) if "<<" in c.text else []
            for n, k in enumerate(self.ix.cmds(c)):
                if k.prog in ("cat", "tee") and k.body is not None and "\0" not in (k.cwd or ""):
                    at = re.findall(r"<@HD(\d+)@", " ".join([u.seg for u in k.up] + [k.seg]))[-1:]      # its own one (of two in one command the last is read), or that of the pipe before it; never one that only looks the same
                    body, quoted, wrote = raw[int(at[0])] if at and int(at[0]) < len(raw) else (None, False, None)
                    if body is not None and rd._plainer(body).replace(">|", ">") != k.body.replace(">|", ">"):
                        continue                         # read in another way than the shell reads it
                    if body is None or not quoted and re.search(r"[$`\\]", body):      # the shell put its values in: what was written is not known
                        continue
                    to = _into(k) if k.prog == "cat" else [a for a in k.args if not a.startswith("-")]
                    if self.ix.how(c, k) != "sure":
                        continue                         # behind an `if`, a `||`, in a loop or a function: it may not have been written, or not once
                    if ">>" in k.seg or "-a" in k.args or k.prog == "cat" and [a for a in k.args if a != "-"]:
                        continue
                    out += [(self.ix.norm(w, k.cwd), wrote, n) for w in to if w and "$" not in w and not w.startswith("&")]
        return self._body[c.id]

    def _copies_of(self, path):
        """The history may spell /tmp and /var as the Mac does, /private/tmp and /private/var"""
        if rw.ON[0]:                                     # `C:\\...`, and some start Claude Code from a folder spelled `c:\\...`
            n = rw.native(path)
            return [x for p in (n, n[:1].lower() + n[1:]) for x in self.copies.get(_mark(p), ())]
        both = [path] + ["/private" + path] * path.startswith(("/tmp/", "/var/"))
        return [x for p in both for x in self.copies.get(_mark(p), ())]

    def known(self, path):
        """Does the history hold anything of this very path?"""
        return path in self.ix.paths() or bool(self._copies_of(path))

    def _steps(self, path):
        """[(when, kind, what)], in the order of the results: a copy is made after the call is written down and before the edit itself"""
        out = []
        for c in self.ix.paths().get(path, ()):
            a = self.ix.answer(c)
            if a["status"] != "ran":
                continue
            out.append((a["ts"] or c.ts, c.tool, (c, a)))
        for c, body, n in self._written_by_shell(path):
            if self.ix.answer(c)["status"] == "ran":
                out.append((self.ix.answer(c)["ts"] or c.ts, "shell", (c, body, n)))
        for sess, name in self._copies_of(path):
            t = self._copy_time(sess, name)
            if t:
                out.append((t, "copy", os.path.join(self.dir, sess, name)))
        out.sort(key=lambda x: x[0])
        return out

    def at(self, path, before="~", last=None, _d=0, blame=True):
        """The last version the history holds from before that moment. last: (the call that deleted it, the number of its program in the line)."""
        k = (path, before, last and (last[0].id, last[1]), blame)
        if k in self.memo:
            return self.memo[k]
        try:
            v = self._at(path, before, last, blame)
            if _d < 40 and (self.was or self.might):
                v = self._put_over(path, before, last, blame, v, _d)
            if blame and self.places is not None and v.state != "none" and not v.over and not (v.maybe and v.maybe[2]):
                gone, end = self.places.gone_since(path, v.ts), (before, last[1] if last else 1 << 30)
                it = self.changes.anew(path, gone, end) if gone and gone < end else None
                if it and not any(c is it[0] and n == it[1] for _, c, n in self.was.get(path, ())):                                   # deleted after this text, and made anew: what was in it then is not known
                    v = copy.copy(v)
                    v.maybe, v.proof = (*it, True, False), ""
                    v.state = "text" if v.state == "whole" else v.state
        except Exception:      # noqa: BLE001
            self.ix.skip(path)
            v = Version()
        self.memo[k] = v
        return v

    def _put_over(self, path, before, last, blame, own, _d):
        """Another file was moved or copied to this place after the last text known here: then the text is that one's."""
        end = (before, last[1] if last else 1 << 30)
        v, since = self._came(path, before, last, blame, own, _d, end)
        got = [x for x in self.might.get(path, ()) if since < (x[1].ts, x[2]) < end and x[0] != path] if blame else []
        if got:                                          # a line that may not have run could have put another file there: said, and the proven text stays
            v = copy.copy(v)
            v.might = max(got, key=lambda x: (x[1].ts, x[2]))
            if v.state == "whole":
                v.state, v.proof = "text", ""
        return v

    def _came(self, path, before, last, blame, own, _d, end):
        """-> (the text of what surely was moved or copied there last, or what is known of the place itself; since when)"""
        got, over = self.was.get(path, ()), None
        for old, c, n in sorted(got, key=lambda x: (x[1].ts, x[2]), reverse=True):
            if (c.ts, n) >= end or old == path:
                continue
            if own.base and (own.base[1] is not None and own.base[1][0] is c and own.base[1][1] > n or not (own.base[1] is not None and own.base[1][0] is c) and own.base[0] > c.ts):
                break                                    # what is known here is newer
            o = self.at(old, c.ts, (c, n), _d + 1, blame)
            if o.state == "none" or o.state == "part" and own.state == "part" and own.have > o.have:
                over = over or (old, c.ts, False, c)     # surely put here, and what was in it is not known: anything older is the text from before it
                continue
            v = copy.copy(o)
            v.over = over or o.over
            name = os.path.basename(old)
            v.was = o.was or (("=" if (path, c.id, n) in self.copied else "") + name if name != os.path.basename(path) else "")      # `=`: a copy, not another name
            later = self.changes.one(path, c.ts, before, last, (c, n)) if blame else None
            if later is not None:
                if later[2] or not v.maybe or later[3] >= v.maybe[3] and not v.maybe[2]:      # a build that ran after the copy does not hide the command that is known to have written into the file
                    v.maybe = later
                v.state, v.proof = ("text", "") if v.state == "whole" else (v.state, v.proof)
            return v, (c.ts, n)
        b = own.base
        if over and own.state != "none":
            own = copy.copy(own)
            own.over = over
            own.state, own.proof = ("text", "") if own.state == "whole" else (own.state, own.proof)
        return own, ("", -1) if not b else (b[1][0].ts, b[1][1]) if b[1] else (b[0], -1)

    def _at(self, path, before, last, blame=True):
        cur, best, later, parts, total = None, None, 0, [], 0      # cur: the text now, when sure; best: (bytes, when, from); parts: [(first line, lines, when)]
        base = None                                      # (when the whole file was last surely known, the call and program that wrote it): edits do not make an unsure text sure
        for ts, kind, what in self._steps(path):
            if ts > before:
                break
            if kind == "copy":
                data = _open_plain(what, MAX_COPY)
                if data is None:
                    try:
                        st = os.lstat(what)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode) or st.st_size <= MAX_COPY:
                        continue
                    best, later, parts, cur, base = (Stored(what, st.st_size), ts, "copy"), 0, [], None, (ts, None)
                    continue
                best, later, parts, base = (data, ts, "copy"), 0, [], (ts, None)
                try:
                    cur = data.decode("utf-8")
                except UnicodeDecodeError:
                    cur = None
                continue
            if kind == "shell":
                cur = what[1]
                best, later, parts, base = (cur.encode("utf-8", "surrogatepass"), ts, "write"), 0, [], (ts, (what[0], what[2]))
                continue
            c, a = what
            more = a["more"] or {}
            if kind == "Read":
                got = self._read(more)
                if got is None:
                    continue
                how, body, first, all_lines = got
                if how == "bytes":
                    best, later, parts, cur, base = (body, ts, "picture"), 0, [], None, (ts, None)
                elif how == "whole":
                    if cur is None or _lines_of(cur) != _lines_of(body):      # the same text: the exact bytes known before stay
                        cur, best = body, (body.encode("utf-8", "surrogatepass"), ts, "read")
                    else:
                        best = (best[0], ts, best[2])
                    later, parts, base = 0, [], (ts, None)
                elif how == "small":
                    if best is None:
                        parts = [("picture", body, ts)]
                elif how == "damaged":                   # all the lines, but Claude could not read some letters
                    if best is None:
                        parts, total = [("damaged", body.encode("utf-8", "surrogatepass"), ts)], all_lines
                else:
                    lines = body.split("\n")
                    if cur is not None and _lines_of(cur)[first - 1:first - 1 + len(lines)] != lines:
                        cur, later = None, later + 1     # someone else changed the file since
                    if cur is None:
                        if total != all_lines:
                            parts = []
                        total = all_lines
                        parts.append((first, lines, ts))
            elif kind == "Write":
                body = more.get("content") if more.get("userModified") is True else self.ix.given(c).get("content")
                if not isinstance(body, str):
                    cur, later = None, later + 1
                    continue
                cur, parts, later = body, [], 0
                best, base = (body.encode("utf-8", "surrogatepass"), ts, "write"), (ts, None)
            else:
                cur = self._edited(c, more, cur)
                if cur is None:
                    later += 1
                    parts = []
                else:
                    best, later, parts = (cur.encode("utf-8", "surrogatepass"), ts, "edit"), 0, []
                    if base is None or isinstance(more.get("originalFile"), str):
                        base = (ts, None)
        if best is not None:
            v = Version("text", best[0], best[1], best[2], later)
            v.base = base
            if not blame:
                return v
            v.maybe = self.changes.one(path, base[0], before, last, base[1])
            if not later and v.maybe is None:
                if best[2] in ("copy", "picture"):
                    v.state, v.proof = "whole", best[2]
                else:
                    size = self._size(path, base[0], before)
                    ends = best[0].count(b"\n") if rw.ON[0] and isinstance(best[0], bytes) and b"\r" not in best[0] else 0
                    if ends > 3 and size == len(best[0]) + ends:      # one byte more for every line: the file had the line ends of Windows (3 could be the mark of UTF-8)
                        v.data = best[0].replace(b"\n", b"\r\n")
                        v.state, v.proof = "whole", "size"
                    elif size == len(best[0]):
                        v.state, v.proof = "whole", "size"
                    elif size is not None:
                        v.size_was = size
            return v
        if parts and parts[0][0] in ("picture", "damaged"):
            total -= isinstance(parts[0][1], bytes) and parts[0][0] == "damaged" and parts[0][1].endswith(b"\n")      # the end of the last line is not a line
            v = Version("part", parts[0][1], parts[0][2], parts[0][0], later, total, total)
        elif parts:
            v = self._joined(parts, total, later)
        if parts:
            v.maybe = self.changes.one(path, min(p[2] for p in parts), before, last) if blame else None
            return v
        return Version(later=later)

    def _size(self, path, since, before):
        """The size of the file in the last listing (`ls -l`) after the text was known, or None"""
        up, got = os.path.dirname(path), None
        for s in {c.sess for c in self.ix.paths().get(path, ())} | {c.sess for c, _, _ in self._written_by_shell(path)}:
            for c in self.ix.by_sess[s]:
                if since <= c.ts < before and c.tool in SHELL and re.search(r"\bls\b" if not rw.ON[0] else r"(?i)\b(?:ls|dir|gci|get-childitem)\b", c.text):
                    if c.id not in self.sizes:
                        self.sizes[c.id] = listed(self.ix, c)
                    n = self.sizes[c.id].get(path)
                    got = n if n is not None else got
        return got if up else None

    @staticmethod
    def _read(more):
        """-> (whole | part | bytes | small, the text, its first line, lines in the file) from Claude Code's own record of a Read"""
        f = more.get("file")
        if not isinstance(f, dict):
            return None
        if isinstance(f.get("base64"), str) and more.get("type") in ("image", "pdf"):
            try:
                data = base64.b64decode(f["base64"], validate=True)
            except (binascii.Error, ValueError):
                return None
            dim = f.get("dimensions") if isinstance(f.get("dimensions"), dict) else {}
            same = f.get("originalSize") == len(data) and dim.get("originalWidth") == dim.get("displayWidth")
            return "bytes" if same else "small", data, 1, 0
        body, first, n, total = f.get("content"), f.get("startLine"), f.get("numLines"), f.get("totalLines")
        if more.get("type") != "text" or not isinstance(body, str) or not all(isinstance(x, int) for x in (first, n, total)):
            return None
        if body == "" and n == 0:
            return None
        if body and "\ufffd" in body and first <= 1 and n == total:
            return "damaged", body, 1, total
        whole = first <= 1 and n == total and body.count("\n") + 1 == n and not f.get("truncatedByTokenCap") and "�" not in body
        return "whole" if whole else "part", body, max(first, 1), total

    def _edited(self, c, more, cur):
        """The text after this Edit, or None: only a text that agrees with the record of the change."""
        inp = self.ix.given(c)
        if more.get("userModified") is True or c.tool == "NotebookEdit":
            return None
        if isinstance(more.get("originalFile"), str):
            cur = more["originalFile"]
        if cur is None:
            return None
        texts = [cur]
        for e in inp.get("edits") if isinstance(inp.get("edits"), list) else [inp]:
            if not isinstance(e, dict):
                return None
            nxt = []
            for t in texts:
                g = apply_edit(t, e.get("old_string"), e.get("new_string"), e.get("replace_all") is True)
                nxt += list(g) if isinstance(g, tuple) else [] if g is None else [g]
            texts = list(dict.fromkeys(nxt))[:4]
        ok = [t for t in texts if agrees(t, more.get("structuredPatch"))]
        if ok:
            return ok[0]
        return texts[0] if len(texts) == 1 and agrees(texts[0], more.get("structuredPatch")) is None else None

    @staticmethod
    def _joined(parts, total, later):
        have = {}
        for first, lines, _ in parts:
            for i, ln in enumerate(lines):
                have[first + i] = ln
        out, last = [], 0
        for n in sorted(have):
            if n > last + 1:
                out.append("[... lines %d-%d are not in the history ...]" % (last + 1, n - 1))
            out.append(have[n])
            last = n
        if total > last:
            out.append("[... lines %d-%d are not in the history ...]" % (last + 1, total))
        return Version("part", "\n".join(out).encode("utf-8", "surrogatepass"), parts[-1][2], "read", later, len(have), total)

    def script(self, path, call):
        """-> (text, where it is from) of a script when it ran: "history", or "disk" (the file as it is now, not changed since), "disk-later"; (None, "")."""
        v = self.at(self.ix.norm(path), call.ts, blame=False)
        if v.all and isinstance(v.data, bytes) and _deletes(v.data):      # who may have changed it: asked only of a script that deletes
            v = self.at(self.ix.norm(path), call.ts)
        if v.all and not isinstance(v.data, bytes):
            return None, ""
        if v.all and not v.later and not v.maybe:
            return v.data.decode("utf-8", "replace"), "history"
        try:
            path, st = rw.native(path), os.lstat(rw.native(path)) if rw.placed(path) else None
        except (OSError, ValueError):
            st = None
        if st is not None and stat.S_ISREG(st.st_mode):
            data = _open_plain(path, 200000)
            if data is not None and b"\0" not in data:
                ran = datetime.datetime.fromisoformat(call.ts[:19] + "+00:00").timestamp()
                return data.decode("utf-8", "replace"), "disk" if st.st_mtime <= ran + 1 else "disk-later"
        return (v.data.decode("utf-8", "replace"), "history") if v.all else (None, "")


@functools.lru_cache(maxsize=256)
def _deletes(data):
    """Does the text of a script hold a word that deletes: the same script runs many times"""
    return bool(_ACTS.search(data.decode("utf-8", "replace")))


def _mark(path):
    return hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()[:16]


# ---------------------------------------------------------------- putting it back, into a new folder only
class CannotWrite(Exception):
    pass


class NoRoom(OSError):
    """The disk is full or cannot be written at all: the next file would fail in the same way"""


_FULL = {errno.ENOSPC, errno.EDQUOT, errno.EROFS, errno.EIO, errno.ENODEV, errno.ENXIO}


def writable_name(p):
    """The name itself; where names of files cannot hold its letters (a Linux with LC_ALL=C and no UTF-8, or latin-1), each such letter as #U and its number, as unzip does"""
    try:
        os.fsencode(p)
        return p
    except UnicodeEncodeError:
        out = []
        for ch in p:
            try:
                os.fsencode(ch)
                out.append(ch)
            except UnicodeEncodeError:
                out.append(ch if unicodedata.category(ch) == "Cs" else "#U%04x" % ord(ch))      # half a letter: safe_parts takes it out, everywhere
        return "".join(out)


def _short(p, most=180):
    """A name no longer than disks take (255 bytes, with room for a number): its ending stays."""
    if len(os.fsencode(p)) <= most:
        return p
    stem, dot, end = p.rpartition(".")
    if not stem or len(os.fsencode(end)) > 20:
        stem, dot, end = p, "", ""
    while len(os.fsencode(stem + dot + end)) > most:
        stem = stem[:-1]
    return stem + dot + end


def safe_parts(path, home):
    """The folders and the name a file gets inside the new folder: never empty, never `..`, no control or direction signs, no name too long for a disk."""
    home = home.rstrip("/")
    rel = path[len(home):] if home and path.startswith(home + "/") else "/outside-home" + (path if path.startswith("/") else "/" + path)
    out = []
    for p in rel.split("/"):
        p = writable_name(p)
        p = "".join("_" if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp") or ch in '\\:' else ch for ch in p)
        if p in ("", "."):
            continue
        p = "_" * len(p) if set(p) == {"."} else _short(p)
        out.append(restorewin.name(p) if rw.ON[0] else p)
    return (out or ["file"])[-40:]


def mark_unfinished(root, name, text):
    """A file in the new folder that says it is not whole; taken away when it is. It is there also when the program was killed."""
    return os.path.join(root, *write_new(root, [name], text.encode("utf-8")))


def new_folder(path):
    """Makes the folder, which must not exist. Its parent must. Never a link, never one that is there already."""
    path = os.path.abspath(path)
    try:
        restorewin.new_folder(path) if rw.ON[0] else os.mkdir(path, 0o700)
    except FileExistsError:
        raise CannotWrite("exists") from None
    except (FileNotFoundError, NotADirectoryError):
        raise CannotWrite("no-parent") from None
    except PermissionError:
        raise CannotWrite("rights") from None
    except (OSError, ValueError) as x:
        raise CannotWrite("full" if getattr(x, "errno", None) in _FULL else "long" if getattr(x, "errno", None) == errno.ENAMETOOLONG else "name" if rw.ON[0] and getattr(x, "errno", None) == errno.EINVAL else type(x).__name__) from None
    return path


def write_new(root, parts, data):
    """One file under `root`, which this run made. Every folder is opened from the one above it without following links; the file is made new or not at all,
    and a file that could not be written to its end is taken away again. data: bytes, or Stored. -> the parts it was written under (a name taken already gets a number)."""
    if rw.ON[0]:
        try:
            got = restorewin.write_new(root, parts, data.pieces if isinstance(data, Stored) else lambda: (data,))
        except OSError as x:
            if x.errno in _FULL:
                raise NoRoom(x.errno, "no room") from None
            raise
        if got is None:
            raise CannotWrite("name")
        return got
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    at, done = None, []
    try:
        at = os.open(root, flags)
        for p in parts[:-1]:
            name = p
            for n in range(2, 100):
                try:
                    os.mkdir(name, 0o700, dir_fd=at)
                except FileExistsError:
                    pass
                try:
                    down = os.open(name, flags, dir_fd=at)
                    break
                except NotADirectoryError:               # a file of that name was put back before
                    name = "%s (%d)" % (p, n)
            else:
                raise CannotWrite("name")
            os.close(at)
            at = down
            done.append(name)
        stem, dot, end = parts[-1].partition(".") if not parts[-1].startswith(".") else (parts[-1], "", "")
        for n in range(1, 1000):
            name = parts[-1] if n == 1 else "%s (%d)%s%s" % (stem, n, dot, end)
            try:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=at)
            except FileExistsError:
                continue
            whole = False
            try:
                with os.fdopen(fd, "wb") as fh:
                    for piece in data.pieces() if isinstance(data, Stored) else (data,):
                        fh.write(piece)
                whole = True
            finally:                                     # also after Ctrl-C: half a file must not pass for a file
                if not whole:
                    os.unlink(name, dir_fd=at)
            return done + [name]
        raise CannotWrite("name")
    except OSError as x:
        if x.errno in _FULL:
            raise NoRoom(x.errno, "no room") from None
        raise
    finally:
        if at is not None:
            os.close(at)
