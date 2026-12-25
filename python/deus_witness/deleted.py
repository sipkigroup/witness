"""`deus-witness deleted [NAME]`: what did Claude Code delete or move, and can it be brought back?

`review` answers "what was important"; a person whose files are gone asks something else: WHICH files, when, by what command, and is there a copy. So here
nothing is judged: every delete and every move of the last 30 days is listed, newest first, by folder, also inside the project; only caches, temporary files
and what Claude itself had made in the same session are a number (`--all` lists them, a search by name always looks in them too).

  deletedfind.py   finds them in Claude Code's own history
  deletedtext.py   the text of a file as that history holds it, and writing it into a new folder

Reads only. It writes in one case: `--restore`, into a folder that did not exist. Nothing is sent, no program is started. What is shown is masked with the
maskers of the review; the text of a file is never shown. What the history does not say is said to be so."""
from __future__ import annotations

import collections
import datetime
import functools
import json
import os
import posixpath
import re
import shutil
import signal
import sys
import threading
import time

from . import _compat, reviewguard as rg, reviewlang as rl, reviewdeeds as rd
from . import review as rv
from .deletedfind import SHELL, Index, Places, Seen, find, junk
from .deletedtext import CannotWrite, NoRoom, Texts, mark_unfinished, new_folder, safe_parts, write_new
from .wildcard import fits

BUDGET = 150.0
FOLDERS, ROWS, INSIDE, SCRIPTS, EACH, SHOWN = 10, 8, 5, 8, 8, 200                      # shown without --all


def L(en, ru, *a):
    s = ru if rl.is_ru() else en
    return s % a if a else s


def many(n, en, ru):
    """The number with its word: two forms in English, three in Russian"""
    one, more = en.split("|")
    return "%s %s" % (rv._count(n), rl._form(n, ru.split("|")) if rl.is_ru() else one if n == 1 else more)


FILES = ("file|files", "файл|файла|файлов")


# ---------------------------------------------------------------- one list of rows
class Row:
    """One name (or one pattern) that was deleted, moved or thrown away."""
    __slots__ = ("act", "kind", "path", "word", "dest", "ev", "item", "junk", "inside", "names_from", "text", "now", "times", "fit", "later", "told")

    def __init__(self, act, kind, path, word, dest, ev, item, junk_, names_from=""):
        self.act, self.kind, self.path, self.word, self.dest, self.ev, self.item, self.junk, self.names_from = act, kind, path, word, dest, ev, item, junk_, names_from
        self.inside, self.text, self.now, self.times = {}, None, None, 1
        self.told = False                                # what was known in it had been deleted before
        self.fit, self.later = "", False                 # fit: the name asked for, when only the rule of the command fits it; later: what was moved was deleted afterwards

    def version(self, texts, path, before=""):
        """What the history holds of this file from before the delete; what the line itself did before that counts too"""
        if before and before < self.ts:
            return texts.at(path, before)
        return texts.at(path, self.ts, (self.ev["call"], self.item.get("nth", 0)))

    @property
    def ts(self):
        return self.ev["call"].ts

    def folder(self):
        if self.path is None:
            return self.item.get("cwd") and self.kind in ("list",) and self.item["cwd"] or None
        return self.path if self.kind in ("var", "find", "clean", "sync", "list", "undone", "stash") else posixpath.dirname(self.path)


def _went(x, src, to, home):
    """Where a moved file should be now: [paths to look at]"""
    base = posixpath.basename(src)
    out = []
    if x["dest"]:
        out = [x["dest"] + "/" + base] if x.get("into") else [x["dest"] + "/" + base, x["dest"]]
    if to:
        for up in (x.get("dest_up"), x["dest"], x["dest"] and posixpath.dirname(x["dest"]), x.get("cwd")):
            if up:
                p = rd.abspath(to, up, home)
                out = [p + "/" + base, p] + out
    return out


def _look(path):
    try:
        return os.path.lexists(path)
    except (OSError, ValueError):
        return False


def rows_of(ix, events, places, deep=False):
    """events: newest first. The same thing deleted again and again (a script run each hour) is one row: the last time, and how many.
    deep: look into caches and temporary folders too (a search by name, --all)."""
    out, had = [], {}
    for e in events:
        sc = e["script"]
        for x in e["items"]:
            try:
                key = (x["act"], x["kind"], x["path"] or (x["word"], x.get("cwd"), e["project"]), x["dest"], x.get("rule"), sc and (sc["file"], sc["line"]))
                if not x["names"]:
                    if key in had:
                        r = had[key]
                        if not places.inside.get(id(x)):
                            r.times += 1
                            continue
                        if not r.inside and r.ev["script"] is None:      # the later times there was nothing left in it: the time that counts is this one
                            r.ev, r.item, r.junk, r.inside, r.told, r.times = e, x, x["junk"], places.inside[id(x)], False, r.times + 1
                            continue
                made = []
                for p, to in x["names"]:                     # what the command itself printed
                    p = ix.norm(p)
                    made.append(Row(x["act"], "name", p, posixpath.basename(p), to, e, x, x["junk"], "printed"))
                if made:
                    out += made
                    continue
                r = Row(x["act"], x["kind"], x["path"], x["word"], None, e, x, x["junk"])
                out.append(r)
                had[key] = r
                if x["junk"] and not deep or x["path"] is None or x["act"] == "undone" and x["kind"] != "name" or x["kind"] in ("stash", "clean", "sync"):
                    continue
                if x["act"] == "moved":
                    if x["kind"] in ("glob", "find", "list", "var"):
                        r.inside, _ = places.seen.under(x["path"] if x["kind"] != "glob" else posixpath.dirname(x["path"]), e["call"], x.get("only"), x["kind"] == "find")
                        if x["kind"] == "glob":
                            r.inside = {p: t for p, t in r.inside.items() if fits(p, x["path"], not x.get("plain"))}
                    continue
                r.inside, r.told = places.inside.get(id(x), {}), id(x) in places.told
            except Exception:      # noqa: BLE001
                ix.skip(e["call"])
    return _once(out, ix)


def _once(rows, ix):
    """Each file in one place: where it went for the last time."""
    gone = collections.defaultdict(list)                 # path -> [(when, was it a folder with all in it)]
    for r in rows:
        if r.path and r.kind == "name" and r.act in ("deleted", "trashed") and not r.ev["script"]:
            gone[r.path].append((r.ts, r.item["tree"]))
    if not gone:
        return rows

    def after(p, ts, strict=True):
        """p was deleted, itself or with its folder, after that moment"""
        q = p
        while len(q) > 1:
            if any((t > ts or not strict and t == ts) and (q == p or tree) for t, tree in gone.get(q, ())):
                return True
            q = posixpath.dirname(q)
        return False
    out = []
    for r in rows:
        if r.act == "undone" and r.kind == "name" and any(t >= r.ts for t, _ in gone.get(r.path, ())):
            continue
        if r.act == "moved" and r.path and r.kind == "name":
            r.later = any(after(ix.norm(q), r.ts, False) for q in _went(r.item, r.path, r.dest, ix.home))
        out.append(r)
    return out


def _finish(r, ix, texts):
    """Is it there now, and what of its text is known: asked only for what is shown (and for --json, --restore)."""
    if r.now is not None:
        return
    r.now = "-"
    if r.act == "moved":
        for p in _went(r.item, r.path, r.dest, ix.home) if r.path and r.kind == "name" else ():
            if _look(p):
                r.now = p
                break
    elif r.path and r.kind == "name":
        r.now = "there" if _look(r.path) else "gone"
        if r.act in ("deleted", "trashed", "undone") and not r.inside:
            r.text = r.version(texts, r.path)


# ---------------------------------------------------------------- searching
class Wanted:
    """The name a person typed: a part of a name, a pattern with `*`, or a path."""

    def __init__(self, words, home, cwd):
        self.said, self.home = " ".join(words).strip(), rg.nfc(home).casefold()
        w = self.said.rstrip("/") or self.said
        self.path = rd.abspath(w, cwd, home).casefold() if w.startswith(("/", "~", "./", "../")) else None
        self.word = rg.nfc(w).casefold()
        self.glob = bool(re.search(r"[*?]", w))

    def fits(self, p):
        if not p:
            return False
        p = rg.nfc(p).casefold()
        if self.path is not None:
            return fits(p, self.path) or fits(p, self.path, False) if self.glob else p == self.path or p.startswith(self.path + "/")
        if self.home and p.startswith(self.home + "/"):   # the name of the home folder is in every path
            p = p[len(self.home):]
        if self.glob:
            return any(fits(x, self.word) or fits(x, self.word, False) for x in p.split("/") if x)
        return self.word in p

    def row(self, r):
        """-> does the row, or something inside it, fit"""
        if self.fits(r.path) or self.path is None and (self.fits(r.word) or self.fits(r.dest) or self.fits(r.item["dest"])):
            return True
        if self.path is not None and r.path and self.path.startswith(r.path.casefold().rstrip("/") + "/") and r.item["tree"] and not (r.kind == "find" and r.item.get("only")):
            r.inside = {p: t for p, t in r.inside.items() if self.fits(p)}
            return True                                  # it lay in a folder that was deleted
        got = {p: t for p, t in r.inside.items() if self.fits(p)}
        if got:
            r.inside = got
        elif r.kind in ("find", "glob") and not self.glob and r.act != "moved" and r.path:      # the command names a rule, not files: does the name fit it
            name, root = posixpath.basename(self.path or self.word), (r.path if r.kind == "find" else posixpath.dirname(r.path)).casefold()
            rules = r.item.get("only") if r.kind == "find" else [posixpath.basename(r.path)]
            if name and any(re.search(r"[*?\[]", x) and fits(name, x.casefold(), r.kind == "find" or not r.item.get("plain")) for x in rules or ()) and (self.path is None or self.path.startswith(root.rstrip("/") + "/")):
                r.fit, r.inside = posixpath.basename(self.said.rstrip("/")), {}
                return True
        return bool(got)


def _asked(ix, wanted, r):
    try:
        return wanted.row(r)
    except Exception:      # noqa: BLE001
        ix.skip(r.ev["call"])
        return False


# ---------------------------------------------------------------- files that are gone, and the history does not show how
def gone_files(ix, rows, since, wanted=None, places=None):
    """Files Claude read or wrote that are not at their place now, and no command seen here names them -> {the highest folder that is gone, or the file: [paths]}"""
    known, out, there = set(), collections.defaultdict(list), {}
    for r in rows:
        known.update(r.inside)
        if r.path and (r.kind == "name" or r.kind == "find" and not r.item.get("rule")):
            known.add(r.path)
    for p, calls in ix.paths().items():
        try:
            _gone_one(ix, p, calls, since, wanted, places, known, there, out)
        except Exception:      # noqa: BLE001
            ix.skip(p)
    return out


def _gone_one(ix, p, calls, since, wanted, places, known, there, out):
    c = calls[-1]
    if c.ts < since or wanted is not None and not wanted.fits(p) or places is not None and not places._lies(p, (c.ts, -1)):
        return
    up, hit = p, False
    while len(up) > 1:
        if up in known:
            hit = True
            break
        up = posixpath.dirname(up)
    if hit or junk(p, rv.git_root(c.cwd), ix.home) or "/.claude/" in p or _look(p):
        return
    if not any(ix.answer(k)["status"] == "ran" for k in calls[-3:]):
        return                                     # it was asked for and was not there then either
    top, up = p, posixpath.dirname(p)
    while len(up) > 1:
        if up not in there:
            there[up] = _look(up)
        if there[up]:
            break
        top, up = up, posixpath.dirname(up)
    out[top].append(p)


# ---------------------------------------------------------------- the words
def _plain_part(c):
    """One folder or file name that no masker touches and that does not read like a piece of a key"""
    turns = sum(1 for a, b in zip(c, c[1:]) if a.isalnum() and b.isalnum() and (a.isupper() != b.isupper() or a.isdigit() != b.isdigit()))
    return (len(c) < 8 or turns <= 2 or len(c) < 12 and not re.search(r"\d", c)) and rv.mask_text(c) == c


@functools.lru_cache(maxsize=65536)
def mask_path(p):
    """rv.mask_text, but a random-looking folder hides itself, not the whole path: here the name is the answer."""
    m = rv.mask_text(p)
    if "[masked" not in m or "/" not in p or "=" in p or "://" in p:
        return m
    return "/".join(c if _plain_part(c) else "[masked]" for c in p.split("/"))


def _full(path, home):
    """The same without `~`, for --json"""
    return home + mask_path(path[len(home):]) if home and (path == home or path.startswith(home + "/")) else mask_path(path)


def _p(path, home):
    """A path as it is shown: masked, `~` for the home folder"""
    return rl.marks(rv._tilde(_full(path, home), home))


def _cmd(e, items=()):
    """The parts of the command that delete or move, masked. A part is shown only when it reads the same inside the whole masked command; otherwise the start of the whole."""
    c = e["call"]
    if c.tool not in SHELL:
        return c.tool.replace("__", " ") if c.tool.startswith("mcp__") else c.tool
    if e["script"]:
        return rl.marks(rv.mask_text(e["script"]["text"][:2000]))
    whole = rv.mask_text(c.text[:20000])
    one = lambda t: rl.marks(re.sub(r"\s+", " ", t).strip())      # noqa: E731
    if len(one(whole)) <= SHOWN or len(c.text) > 20000:
        return one(whole)
    at = [(i, i + len(t)) for t in dict.fromkeys(x["top"].strip() for x in items if x.get("top")) for i in [c.text.find(t)] if t and i >= 0]
    part = c.text[min(a for a, _ in at):max(b for _, b in at)] if at else ""      # from the first part that deletes or moves to the last, as it stands in the history
    part = rv.mask_text(rd._strip_head(part).strip())
    return one(part if part and part in whole else whole)


def _cut(s, n):
    return s if len(s) <= n else s[:n - 3].rstrip() + "..."


def _head(e, home):
    c = e["call"]
    bits = [rv._when(c.ts)]
    if c.sub:
        bits.append(L("by a subagent", "сделал подагент"))
    bits += {"no": [L("without asking you", "без вопроса вам")], "yes": [L("you allowed it", "вы разрешили")], "hook": [L("a hook allowed it", "разрешил хук")]}.get(e["asked"], [])
    if e["project"]:
        bits.append(L("project %s", "проект %s", _p(e["project"], home)))
    return ", ".join(b for b in bits if b)


AFTER = ("Your own edits, formatters and programs after that time are not in the text.", "Ваши правки, форматтеры и программы после этого времени в тексте не учтены.")


def _by(v):
    """The command that may have changed the file after this text, masked, and when"""
    c, n = v.maybe[:2]
    if c.tool not in SHELL:
        return c.tool.replace("__", " ")
    whole = rv.mask_text(c.text[:20000])
    cmds = c._cmds or []
    seg = rv.mask_text(rd._strip_head(cmds[n].top.strip()).strip()) if n < len(cmds) else ""
    return rl.marks(_cut(re.sub(r"\s+", " ", seg if seg and seg in whole else whole).strip(), 60))


def _state(v, done=False):
    """What can be said of the text, in words. done: it is written already. "whole" only when it is proven."""
    if v is None:
        return ""
    when = rv._when(v.ts)
    if v.state == "none":
        return L("not in Claude's history", "в истории Claude текста нет")
    if v.state == "part":
        if v.src == "picture":
            return L("a smaller copy of the picture", "уменьшенная копия картинки") if done else L("only a smaller copy of the picture can be returned", "вернуть можно только уменьшенную копию картинки")
        if v.src == "damaged":
            return L("all %s lines, but some letters are lost: Claude could not read them (another encoding)", "все строки (%s), но часть букв потеряна: Claude не смог их прочитать (другая кодировка)", rv._count(v.total))
        return L("a part, %s of %s lines, the gaps are marked", "часть, строк %s из %s, пропуски отмечены", rv._count(v.have), rv._count(v.total)) if done else \
            L("a part can be returned: %s of %s lines", "можно вернуть часть: строк %s из %s", rv._count(v.have), rv._count(v.total))
    if v.state == "whole":
        return L("whole, exactly as it was on %s", "целиком, точно как был %s", when)
    s = {"copy": L("all of it, Claude Code's own copy of %s", "весь файл, копия самого Claude Code, %s", when),
         "read": L("all of the text, as Claude saw it on %s", "весь текст, как его видел Claude %s", when),
         "picture": L("the picture, as Claude saw it on %s", "картинка, как её видел Claude %s", when),
         "write": L("all of the text, as Claude wrote it on %s", "весь текст, как его записал Claude %s", when),
         "edit": L("all of the text, with Claude's edit of %s", "весь текст, с правкой Claude %s", when)}[v.src]
    if v.was:
        s += L("; a copy of %s", "; копия файла %s", rl.marks(mask_path(v.was[1:]))) if v.was[:1] == "=" else L("; it was called %s then", "; тогда он назывался %s", rl.marks(mask_path(v.was)))
    if v.later:
        s += L("; Claude changed it later, and that is not in it", "; позже Claude менял файл, этого в нём нет")
    elif v.maybe and v.maybe[2]:                          # only a command that names the file; what is true of every file is said once (AFTER)
        s += L("; after that it may have been changed by: %s", "; после этого его могла изменить команда: %s", _by(v))
    elif v.size_was is not None:
        s += L("; the file was %s bytes, this text is %s: other line ends or letters", "; файл занимал %s байт, этот текст %s: другие концы строк или кодировка", str(v.size_was), str(len(v.data)))
    return s


def _title(r, home):
    """What was deleted, in words"""
    x = r.item
    name = lambda p: rl.marks(mask_path(posixpath.basename(p) or p))                                          # noqa: E731
    word = _cut(rl.marks(rv.mask_text(r.word)), 80)
    if r.kind == "name":
        return name(r.path) + ("/" if r.inside or x.get("slash") else "")
    if r.kind == "glob":
        return L("files that match %s", "файлы по маске %s", name(r.path))
    if r.kind == "find":
        rule = _cut(rl.marks(rv.mask_text(x.get("rule") or "")), 60)
        return L("files found here by a rule: %s", "файлы отсюда, отобранные по правилу: %s", rule) if rule else L("everything inside", "всё, что было внутри")
    if r.kind == "clean":
        return L("files here that git did not know (git clean)", "файлы отсюда, о которых git не знал (git clean)")
    if r.kind == "sync":
        return L("files here that the source did not have (%s)", "файлы отсюда, которых не было в источнике (%s)", rl.marks(rv.mask_text(x.get("top", "").split(" ")[0] or "rsync")))
    if r.kind == "undone":
        return L("changes not committed here (%s): which files, the history does not say", "незакоммиченные правки в этой папке (%s): в каких файлах, из истории не видно", word)
    if r.kind == "stash":
        return L("changes put aside in git (%s): which ones, the history does not say", "правки, отложенные в git (%s): какие именно, из истории не видно", word)
    if r.kind == "list":
        return L("files whose names another program gave: which ones, the history does not say", "файлы, имена которых дала другая программа: какие именно, из истории не видно")
    bare = re.sub(r"\$\{?\w+\}?", "", r.word)
    top = x.get("top", "").lstrip()
    if x.get("cwd") and re.fullmatch(r"\$\{?\w+\}?", r.word) and top.startswith("find "):      # `find $T -delete`, `rm -rf "$X/"`: what an empty name makes of the line
        empty = _p(x["cwd"], home)
    else:
        empty = bare if re.fullmatch(r"/\*?", bare) and r.word.startswith("$") and r.act == "deleted" else ""
    if empty:
        return L("the name was in a variable (%s): what exactly, the history does not say. If the variable was empty, the line meant %s",
                 "имя было в переменной (%s): что именно, из истории не видно. Если переменная была пустой, команда означала %s", word, empty)
    where = L(", run in %s", ", команда шла в папке %s", _p(x["cwd"], home)) if not r.path and x.get("cwd") else ""
    return L("the name was in a variable (%s%s): what exactly, the history does not say", "имя было в переменной (%s%s): что именно, из истории не видно", word, where)


ACT = {"deleted": ("deleted", "удалено"), "moved": ("moved", "перенесено"), "trashed": ("to the Trash", "в корзину"), "undone": ("undone", "отменено")}


def _can_bits(can):
    return [L("%s whole", "%s целиком", rv._count(can["whole"]))] * bool(can["whole"]) + [L("%s as Claude saw or wrote them", "%s такими, какими их видел или записал Claude", rv._count(can["text"]))] * bool(can["text"]) + \
        [L("%s in part", "%s частично", rv._count(can["part"]))] * bool(can["part"])


def _inside_words(r):
    n = len(r.inside)
    if r.kind == "name":
        return L("Claude had seen %s in it: ", "Claude видел в ней %s: ", many(n, *FILES))
    return L("Claude had seen %s here that fit: ", "Claude видел здесь подходящих файлов: %s: ", many(n, *FILES)) if not rl.is_ru() else "Claude видел здесь подходящее (%s): " % many(n, *FILES)


def _row_lines(p, r, home, texts, every, whole=False):
    first = "    %s: " % L(*ACT[r.act])
    if r.kind == "name" and r.act == "undone":
        first = "    " + L("changes undone: ", "правки отменены: ")
    s = _title(r, home)
    if whole and r.folder():
        s = _p(r.folder(), home) + ": " + s
    if r.item.get("stayed"):
        s += L("; `cd %s` had failed, so this ran in the folder before", "; команда `cd %s` не сработала, поэтому это выполнено в прежней папке", rl.marks(rv.mask_text(r.item["stayed"])))
    if r.act == "moved":
        to = r.now if r.now not in ("-", None) else None
        if to:
            s += " -> %s (%s)" % (_p(to, home), L("a file with this name is there now", "файл с таким именем там сейчас есть"))
        elif r.dest or r.item["dest"] or r.item.get("dest_up"):
            s += " -> %s" % (rl.marks(rv.mask_text(r.dest)) if r.dest and not r.item["dest"] else _p(r.item["dest"] or r.item["dest_up"], home))
            if r.kind == "name" and r.path:
                s += L(" (deleted later)", " (позже удалено)") if r.later else L(" (not there now)", " (сейчас его там нет)")
    elif r.kind == "name" and not r.inside:
        if r.item.get("link"):
            s += " - " + L("only the link: what it led to was not touched", "только ссылка: то, на что она вела, не тронуто")
        elif r.told:
            s += " - " + L("what Claude had seen in it was deleted earlier", "то, что Claude в ней видел, удалено раньше")
        elif not r.item.get("empty"):
            s += " - " + _state(r.text)
        if r.now == "there" and r.act != "undone":
            s += L("; something with this name is there again", "; сейчас там снова есть что-то с этим именем")
    if r.times > 1:
        s += L("; %s in all, this was the last", "; всего %s, это последний", many(r.times, "time|times", "раз|раза|раз"))
    p.text(s, first=first, rest="      ")
    if r.fit:
        p.text(L("%s fits the rule it deleted by. Whether it was there, the history does not say.", "%s подходит под правило, которым удаляли. Был ли он там, из истории не видно.", rl.marks(mask_path(r.fit))), first="      ", rest="      ")
    if r.inside and r.act != "moved" or r.inside and r.kind != "name":
        shown = sorted(r.inside, key=lambda q: (not r.version(texts, q).all, q)) if len(r.inside) <= 400 else sorted(r.inside)
        root = (r.path if r.kind != "glob" else posixpath.dirname(r.path)).rstrip("/") + "/"
        if r.act != "moved" and (every or len(shown) <= EACH):      # few enough for a line of its own
            p.text(_inside_words(r).rstrip(" "), first="      ", rest="      ")
            for q in shown:
                p.text("%s - %s" % (rl.marks(mask_path(q[len(root):])), _state(r.version(texts, q))), first="        ", rest="          ")
            return
        n = len(shown) if every else INSIDE
        names = ", ".join(rl.marks(mask_path(q[len(root):])) for q in shown[:n])
        more = len(shown) - n
        p.text(_inside_words(r) + names + (L(" and %s more", " и ещё %s", rv._count(more)) if more > 0 else ""), first="      ", rest="      ")
        if r.act != "moved":
            bits = _can_bits(collections.Counter(r.version(texts, q).state for q in shown[:2000]))
            p.text(L("Can be returned: %s.", "Можно вернуть: %s.", ", ".join(bits)) if bits else L("Their text is not in Claude's history.", "Их текста в истории Claude нет."), first="      ", rest="      ")


def _command(p, e, items):
    s = _cut(_cmd(e, items), SHOWN)
    p.text(s, first="  $ " if e["call"].tool in SHELL else "  ", rest="    ")
    if e["status"] == "failed" and not e["explained"]:
        p.text(L("It ended with an error: maybe not everything below happened.", "Команда закончилась с ошибкой: возможно, сделано не всё, что ниже."), first="  ", rest="  ")
    elif e["status"] == "unknown":
        p.text(L("Its result was not recorded: it may not have run.", "Результат не записан: команда могла и не выполниться."), first="  ", rest="  ")


def _scripts(p, rows, home, texts, ix, every):
    p.gap()
    p.raw(L("Scripts with a line that deletes", "Скрипты со строкой, которая удаляет"), rv.BOLD)
    p.text(L("Claude Code ran them. Whether the line itself ran, the history does not say.", "Claude Code их запускал. Выполнилась ли сама строка, из истории не видно."))
    by = collections.OrderedDict()
    for r in rows:
        by.setdefault((r.ev["script"]["file"], r.ev["script"]["text"]), []).append(r)
    for n, rs in enumerate(by.values()):
        if n >= SCRIPTS and not every:
            p.raw("  " + L("and %s more (--all)", "и ещё %s (--all)", many(len(by) - n, "line|lines", "строка|строки|строк")))
            break
        mark = len(p.L)
        try:
            _one_script(p, rs, home, texts, ix, every)
        except Exception:      # noqa: BLE001
            del p.L[mark:]
            ix.skip(rs[0].ev["call"])


def _one_script(p, rs, home, texts, ix, every):
    e = rs[0].ev
    sc = e["script"]
    p.text(L("%s, line %s: %s", "%s, строка %s: %s", _p(sc["file"], home), str(sc["line"] or "?"), _cut(_cmd(e), 160)), first="  ", rest="    ")
    p.text(_head(e, home), first="    ", rest="    ")
    if sc["from"] == "disk-later":
        p.text(L("The script on the disk was changed after that run: the line may be a new one.", "Скрипт на диске менялся после того запуска: строка могла появиться позже."), first="    ", rest="    ")
    if sc["did"]:
        p.text(L("Its output shows that this line ran.", "По выводу видно, что эта строка выполнилась."), first="    ", rest="    ")
    said = set()
    for r in rs:
        key = r.path or r.word
        if key in said or len(said) >= ROWS and not every:
            continue                                 # the same script run in several folders
        said.add(key)
        _finish(r, ix, texts)
        _row_lines(p, r, home, texts, every, True)


def elsewhere(p, rep):
    """The same advice, in the same order, as the support bot gives (bot/zhaloby.py)."""
    p.gap()
    p.raw(L("Where else to look", "Где ещё искать"), rv.BOLD)
    for en, ru in (
            ("Stop Claude Code and write as little as possible to that disk: new files can take the place of the deleted ones.",
             "Остановите Claude Code и как можно меньше пишите на этот диск: новые файлы могут занять место удалённых."),
            ("The Trash: files deleted with `rm` do not go there, files deleted by an app may.", "Корзина: удалённое командой `rm` туда не попадает, удалённое программой может попасть."),
            ("Mac: open the folder they were in, then open Time Machine. If it is on, it may have hourly copies of the last 24 hours even without the backup disk. "
             "iCloud Drive, Dropbox, Google Drive: the deleted files on their website.",
             "Mac: откройте папку, где они лежали, и затем Time Machine. Если он включён, у него могут быть ежечасные копии за последние 24 часа даже без диска с копиями. "
             "iCloud Drive, Dropbox, Google Drive: удалённые файлы на сайте сервиса."),
            ("Git: `git status` lists the deleted files it knows, `git restore path/to/file` brings one back as it was last staged or committed. Lost commits: `git reflog`. "
             "Do not run `git clean`, `git gc` or `git reset --hard`.",
             "Git: `git status` покажет удалённые файлы, о которых он знает, `git restore путь/к/файлу` вернёт файл таким, каким он был в последнем `git add` или коммите. "
             "Пропали коммиты: `git reflog`. Не запускайте `git clean`, `git gc` и `git reset --hard`.")):
        p.text(L(en, ru), first="- ", rest="  ")


def _again(o):
    s = ""
    if o.days != rv.DAYS:
        s += " --days %d" % o.days
    if o.history:
        s += " --history %s" % rv._q(o.history)
    return s + rl.flag()


JUNK = {"build": ("build folders, caches and logs", "сборка, кэш и журналы"), "temp": ("temporary", "временное"), "made": ("made by Claude itself in the same session", "сделанное самим Claude в той же сессии")}


def render(rep, o, width, color, home, texts, ix):
    p = rv._Page(width, color)
    rows, wanted, every = rep["rows"], rep["wanted"], o.all
    p.raw(L("What Claude Code deleted and moved, %s", "Что Claude Code удалил и перенёс, %s", L("last %s", "за последние %s", many(o.days, "day|days", "день|дня|дней"))), rv.BOLD)
    p.text(L("Read on this computer from Claude Code's own history. Nothing was changed or sent.", "Прочитано на этом компьютере из истории самого Claude Code. Ничего не изменено и не отправлено."))
    say = rv.RUN + " deleted"
    if not wanted:                                       # whoever lost something looks for one thing: that way first
        p.raw(L("Looking for one file or folder? %s NAME", "Ищете один файл или папку? %s ИМЯ", say) + _again(o))
    show = [r for r in rows if every or wanted or not r.junk]
    lines = [r for r in show if r.ev["script"]]          # a line in a script: whether it ran is not known, so it is told apart from what surely ran
    show = [r for r in show if not r.ev["script"]]
    named = collections.Counter(r.act for r in show if r.kind == "name")
    blind = [r for r in show if r.kind != "name"]
    p.gap()
    if wanted:
        p.text(L("Looking for: %s", "Ищу: %s", rl.marks(rv.mask_text(wanted.said))))
    if show:
        bits = [L("%s deleted", "удалено: %s", rv._count(named["deleted"]))] * bool(named["deleted"]) + [L("%s moved", "перенесено: %s", rv._count(named["moved"]))] * bool(named["moved"]) + \
            [L("%s put in the Trash", "в корзину: %s", rv._count(named["trashed"]))] * bool(named["trashed"]) + \
            [L("%s with changes undone", "отменены правки: %s", rv._count(named["undone"]))] * bool(named["undone"])
        if bits:
            p.text(L("Files and folders named in the history: ", "Файлы и папки, названные в истории: ") + ", ".join(bits) + ".", style=rv.BOLD)
        if blind:
            p.text(L(*(("And %s without exact names.", "И ещё %s без точных имён.") if bits else ("%s without exact names.", "%s без точных имён.")), many(len(blind), "step|steps", "шаг|шага|шагов")))
    elif lines:
        p.text(L("No command deletes or moves anything by itself, but a script may have.", "Сами команды ничего не удаляли и не переносили, но это мог сделать скрипт."), style=rv.BOLD)
    elif wanted and rep["can"]:
        p.text(L("No command that deletes or moves it was found, but the history holds its text: see below.", "Команда, которая это удаляет или переносит, не найдена, но текст в истории есть: смотрите ниже."), style=rv.BOLD)
    elif wanted:
        p.text(L("No delete or move of it was found in %s.", "Ни удаления, ни переноса не найдено: просмотрено %s.", many(rep["calls"], "step|steps", "шаг|шага|шагов")), style=rv.BOLD)
    else:
        p.text(L("No delete or move was found in %s.", "Ни удалений, ни переносов не найдено: просмотрено %s.", many(rep["calls"], "step|steps", "шаг|шага|шагов")), style=rv.BOLD)
    if lines:
        p.text(L("Scripts it ran, with a line that deletes: %s, below.", "Запущенные скрипты со строкой, которая удаляет: %s, ниже.", rv._count(len({r.ev["script"]["file"] for r in lines}))))
    folders = collections.OrderedDict()
    for r in show:
        folders.setdefault(r.folder(), collections.OrderedDict()).setdefault((id(r.ev)), []).append(r)
    left = 0
    for n, (f, evs) in enumerate(folders.items()):
        if n >= FOLDERS and not every:
            left += sum(map(len, evs.values()))
            continue
        p.gap()
        p.raw(_p(f, home) if f else L("Folder not known", "Папка неизвестна"), rv.BOLD)
        said = 0
        for rs in evs.values():
            if said >= ROWS and not every:
                left += len(rs)
                continue
            mark = len(p.L)
            try:
                p.text(_head(rs[0].ev, home), first="  ", rest="  ")
                _command(p, rs[0].ev, [r.item for r in rs])
                cut = rs if every else rs[:ROWS]
                for r in cut:
                    _finish(r, ix, texts)
                none = [r for r in cut if r.kind == "name" and r.act == "deleted" and not r.inside and r.text is not None and r.text.state == "none" and r.now == "gone"]
                if len(none) > 2:                            # the same words for each name would hide the names
                    p.text(", ".join(_title(r, home) for r in none), first="    %s: " % L(*ACT["deleted"]), rest="      ")
                    p.text(L("Not in Claude's history: these cannot be returned from here.", "Текста в истории Claude нет: отсюда их не вернуть."), first="      ", rest="      ")
                    cut = [r for r in cut if r not in none]
                for r in cut:
                    _row_lines(p, r, home, texts, every)
                if len(rs) > ROWS and not every:
                    p.raw("    " + L("and %s more", "и ещё %s", rv._count(len(rs) - ROWS)))
            except Exception:      # noqa: BLE001
                del p.L[mark:]
                ix.skip(rs[0].ev["call"])
            said += len(rs)
    if left:
        p.gap()
        p.text(L("%s more, older. See all:", "Ещё %s, более старых. Показать всё:", many(left, "name|names", "имя|имени|имён")))
        p.raw("  %s --all%s" % (say, _again(o)))
    if lines:
        _scripts(p, lines, home, texts, ix, every)
    gone = rep["gone"]
    if gone:
        p.gap()
        p.raw(L("Gone, and the history does not show how", "Пропало, а как, из истории не видно"), rv.BOLD)
        p.text(L("Claude had read or written these; they are not at their place now. A script, another program or you may have removed them, or the folder was renamed or moved.",
                 "Claude их читал или писал, сейчас их на месте нет. Убрать их мог скрипт, другая программа или вы сами, или папку переименовали или перенесли."))
        top = sorted(gone.items(), key=lambda g: max(ix.paths()[q][-1].ts for q in g[1]), reverse=True)
        for g, ps in top if every else top[:6]:
            s = _p(g, home) + ("/ (%s)" % many(len(ps), *FILES) if ps != [g] else " - " + _state(texts.at(g)))
            p.text(s, first="  ", rest="    ")
        if len(top) > 6 and not every:
            p.raw("  " + L("and %s more (--all)", "и ещё %s (--all)", many(len(top) - 6, "place|places", "место|места|мест")))
        whole = next((g for g, ps in top if ps != [g]), None)
        if whole and not wanted:                         # not promised below: most often such a folder has only another name now
            p.text(L("If it is lost, the text of such a folder:", "Если папка потеряна, текст из неё:"))
            p.raw("  %s %s --restore%s" % (say, _arg(_p(whole, home)), _again(o)))
    if rep["folded"] and not every and not wanted:
        p.gap()
        p.text(L("Not listed: %s.", "Не показано: %s.", ", ".join("%s (%s)" % (L(*JUNK[k]), rv._count(n)) for k, n in rep["folded"].most_common()) + (L("; the text of %s in them is known", "; известен текст: %s в них", many(rep["hidden"], *FILES)) if rep["hidden"] else "")) + " --all")
    if rep["can"]:
        p.gap()
        p.raw(L("Bring back what the history holds", "Вернуть то, что есть в истории"), rv.BOLD)
        p.text(L("%s. The files go into a new folder; nothing is written over.", "%s. Файлы попадут в новую папку, поверх ничего не пишется.", _cap(_can_words(rep["can"]))))
        if rep["can"]["text"] or rep["can"]["whole"]:
            p.text(L(*AFTER))
        p.raw("  %s%s --restore%s" % (say, " " + _arg(wanted.said) if wanted else "", " --all" * rep["all"] + _again(o)))
    if show or lines or gone or wanted:
        elsewhere(p, rep)
    p.gap()
    lim = L("This is what the commands say, not proof of what is on the disk. Not seen: what tests, builds and other programs deleted inside, files written over by a command, and steps erased from the history.",
            "Это то, что сказано в командах, а не доказательство того, что было на диске. Не видно: что удалили внутри себя тесты, сборки и другие программы, файлы, которые команда переписала поверх, и шаги, стёртые из истории.")
    if rep["scripts_unseen"]:
        lim += L(" %s could not be read.", " Не удалось прочитать: %s.", many(rep["scripts_unseen"], "run of a script|runs of scripts", "запуск скрипта|запуска скриптов|запусков скриптов"))
    if ix.odd:
        lim += L(" %s could not be understood: what they did is not in this list.", " Не разобрано: %s; что они сделали, в списке не сказано.", many(len(ix.odd), "step|steps", "шаг|шага|шагов"))
    if rep["not_read"]:
        lim += L(" %s of the history could not be read or took too long.", " Не прочитано или не хватило времени: %s истории.", many(rep["not_read"], "piece|pieces", "кусок|куска|кусков"))
    p.text(lim)
    return "\n".join(p.L)


def _cap(s):
    return s[:1].upper() + s[1:]


def _arg(s):
    return s if re.fullmatch(r"[\w./~+@-]+", s) and not s.startswith("-") else rv._q(s)


def _can_words(can):
    bits = [many(can["whole"], "whole file|whole files", "файл целиком|файла целиком|файлов целиком")] * bool(can["whole"]) + \
        [many(can["text"], "file as Claude saw or wrote it|files as Claude saw or wrote them", "файл, каким его видел или записал Claude|файла, какими их видел или записал Claude|файлов, какими их видел или записал Claude")] * bool(can["text"]) + \
        [many(can["part"], "file in part|files in part", "файл частично|файла частично|файлов частично")] * bool(can["part"])
    return ", ".join(bits)


# ---------------------------------------------------------------- what can be put back
def to_restore(ix, rows, gone, texts, wanted, before="", every=False, places=None):
    """-> OrderedDict path -> Version, only what the history holds"""
    out = collections.OrderedDict()

    def add(p, get, sure=False):
        if p not in out and (sure or wanted is None or wanted.fits(p)):      # get: Texts.at, which never raises
            v = get()
            if v.state != "none":
                out[p] = v
    for r in rows:
        if r.act == "moved" or r.junk and not (every or wanted):
            continue
        whole = wanted is not None and (wanted.fits(r.path) or wanted.fits(r.word))      # the folder itself is asked for: everything known in it
        if r.path and r.kind == "name" and not r.inside:
            add(r.path, lambda: r.version(texts, r.path, before))      # noqa: B023
        for q in r.inside:
            add(q, lambda: r.version(texts, q, before), whole)      # noqa: B023
    for g, ps in gone.items():
        for q in ps if ps == [g] or wanted is not None else ():      # a whole folder that is not there may only have another name now
            add(q, lambda: texts.at(q, before or "~"))      # noqa: B023
    if wanted is not None:                               # a name asked for: also a file that is there now; it goes into a new folder, so nothing is lost by it
        for q in ix.paths():
            if wanted.fits(q) and (_look(q) or places is None or places._lies(q, (ix.paths()[q][-1].ts, -1))):      # moved away: it is told, and given, where it went
                add(q, lambda: texts.at(q, before or "~"))      # noqa: B023
    return out


_KEYS = re.compile(r"(?i)\b[\w.-]*(?:secret|token|passw(?:or)?d|api[_-]?key|private[_-]?key)[\w.-]*['\"]?\s*[:=]\s*['\"]?[^\s'\"]{8,}")


def _may_hold_keys(path, data):
    text = (data[:400000] if isinstance(data, bytes) else data.head(400000)).decode("utf-8", "replace")
    return bool(rd.secret_file(path) or rv.PEM_RE.search(text) or rv._KNOWN.search(text) or any(rx.search(text) for _, rx in rv.SECRET_RE) or _KEYS.search(text))


def _disk(path):
    """The disk a path is on, or would be: of the nearest folder above it that is there"""
    path = os.path.abspath(path)
    while True:
        try:
            return os.stat(path).st_dev
        except (OSError, ValueError):
            up = os.path.dirname(path)
            if up == path:
                return None
            path = up


def _why_not(code):
    return {"exists": L("it exists already, and nothing is ever written over one that exists", "такая уже есть, а поверх ничего не пишется"),
            "no-parent": L("the folder it should be in does not exist", "нет папки, в которой она должна лежать"),
            "rights": L("no permission to write there", "нет прав писать туда"),
            "full": L("the disk is full or cannot be written", "диск полон или на него нельзя писать"),
            "long": L("the name is too long", "имя слишком длинное")}.get(code, code)


def _goes_on(at, home, found, ask):
    """Before anything is written: the new files may take the place of the deleted ones. One line on stderr; a person at a terminal is asked, a script never."""
    here = _disk(at)
    if here is None or here not in {_disk(p) for p in list(found)[:50]}:
        return True
    line = L("This writes to the disk the files were on: new files can take the place of deleted ones. For another disk: --to /Volumes/NAME/back",
             "Запись пойдёт на тот же диск, где лежали файлы: новые файлы могут занять место удалённых. На другой диск: --to /Volumes/ИМЯ/back")
    if ask is None:
        print(line, file=sys.stderr)
        return True
    print(line, file=sys.stderr)
    try:
        a = ask(L("Write %s into %s? [Y/n] ", "Записать %s в %s? [Y/n] ", many(len(found), *FILES), rg.printable(_p(at, home))))
    except EOFError:
        a = "n"
    return a.strip().lower() in ("", "y", "yes", "д", "да")


def restore(o, out, found, home, now, ask=None, more=0):
    """Writes them into a new folder -> exit code. Whatever goes wrong on the way, what was on the disk stays, and it is said what is written."""
    refuse = lambda code, text, rc: (out(json.dumps({"error": code, "text": text}, indent=1, ensure_ascii=rv._ascii_out()) if o.json else text), rc)[1]      # noqa: E731
    if not found:
        return refuse("NOTHING", L("The history holds no text of these files, so there is nothing to bring back from here. Nothing was written.",
                                   "Текста этих файлов в истории нет, вернуть отсюда нечего. Ничего не записано.") if not more else
                      L("Of what is not a cache or a temporary file, the history holds no text. With --all: %s. Nothing was written.",
                        "Кроме кэша и временных файлов, вернуть отсюда нечего. С --all: %s. Ничего не записано.", many(more, *FILES)), 1)
    at = os.path.abspath(os.path.expanduser(o.to) if o.to else os.path.join(home, "deus-witness-restored-" + datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d-%H%M%S")))
    cannot = L("Cannot make the folder %s: %s. Nothing was written. Name a new one: --to FOLDER", "Не удалось создать папку %s: %s. Ничего не записано. Назовите новую: --to ПАПКА")
    name = rg.printable(_p(at, home))
    if os.path.lexists(at):
        return refuse("FOLDER", cannot % (name, _why_not("exists")), 2)
    need = sum(len(v.data) for v in found.values())
    try:
        free = shutil.disk_usage(os.path.dirname(at)).free
    except OSError:
        free = None                                      # said below, when the folder cannot be made
    if free is not None and need + (1 << 20) > free:
        return refuse("NO_ROOM", L("Not enough room: %s needed, %s free there. Nothing was written. Another disk: --to /Volumes/NAME/back",
                                   "Не хватает места: нужно %s, свободно там %s. Ничего не записано. Другой диск: --to /Volumes/ИМЯ/back", _bytes(need), _bytes(free)), 2)
    if not _goes_on(at, home, found, None if o.json else ask):
        return refuse("STOPPED", L("Nothing was written.", "Ничего не записано."), 1)
    try:
        root = new_folder(at)
    except CannotWrite as x:
        return refuse("FOLDER", cannot % (name, _why_not(str(x))), 2)
    done, keys, bad, stop = [], 0, [], ""
    marked, mark, old = L("NOT FINISHED", "НЕ ЗАКОНЧЕНО") + ".txt", "", {}

    told = []

    def halt(*_):
        told.append(1)                                   # an exception raised inside a finalizer is lost: the loop looks here too
        raise KeyboardInterrupt
    try:
        for x in ("SIGTERM", "SIGHUP"):                  # asked to end from outside: the same as Ctrl-C, said and marked
            if hasattr(signal, x) and threading.current_thread() is threading.main_thread():
                old[getattr(signal, x)] = signal.signal(getattr(signal, x), halt)
        try:
            mark = mark_unfinished(root, marked, L("deus-witness was still writing into this folder. If this file is here, it did not finish: %s were to be written. Run the command again with another folder.\n",
                                                   "deus-witness ещё писала в эту папку. Если этот файл здесь, она не закончила: всего должно быть записано: %s. Запустите команду снова, с другой папкой.\n", many(len(found), *FILES)))
        except (CannotWrite, OSError):
            pass
        for path, v in found.items():
            if told:
                raise KeyboardInterrupt
            parts = safe_parts(path, home)
            if v.state == "part":
                stem, dot, end = parts[-1].rpartition(".")
                parts[-1] = "%s (%s)%s%s" % ((stem, "part", dot, end) if stem else (end, "part", "", ""))
            try:
                got = write_new(root, parts, v.data)
            except NoRoom:
                stop = "full"
                break
            except (CannotWrite, OSError, ValueError):
                bad.append(path)
                continue
            try:
                k = _may_hold_keys(path, v.data)
            except Exception:      # noqa: BLE001
                k = True                                 # not known: said as if it may
            keys += k
            done.append((path, "/".join(got), v, k))
    except KeyboardInterrupt:
        stop = "stopped"
    finally:
        for x, f in old.items():
            signal.signal(x, f)
    if mark and not stop:
        try:
            os.unlink(mark)
        except OSError:
            pass
    rc = 0 if done and not stop and not bad else 1
    if o.json:
        out(json.dumps(rg.clean({"folder": _full(root, home), "stopped": stop or None, "written": len(done), "of": len(found), "not_written": [_full(p, home) for p in bad], "files": [
            {"path": _full(p, home), "written_as": mask_path(g), "state": v.state, "as_of": v.ts, "from": v.src, "later_changes_missing": bool(v.later), "maybe_changed_by": _by(v) if v.maybe else None, "may_hold_keys": k} for p, g, v, k in done]}),
            indent=1, ensure_ascii=rv._ascii_out()))
        return rc
    p = rv._Page(*rv._screen(os.environ))
    if stop:
        p.text(L("Stopped: %s. %s of %s written, each to its end; the one it stopped at was taken away.", "Остановлено: %s. Записано %s из %s, каждый до конца; тот, на котором остановилось, убран.",
                 _why_not("full") if stop == "full" else L("it was told to stop", "попросили остановиться"), rv._count(len(done)), rv._count(len(found))), style=rv.BOLD)
        if mark:
            p.text(L("The folder is marked: %s", "В папке есть метка: %s", marked))
    p.text(L("Written into a new folder: %s", "Записано в новую папку: %s", _p(root, home)), style=rv.BOLD)
    p.text(L("Files that were there are untouched: only this folder was added. Only you can open these files.",
             "Прежние файлы не тронуты: добавлена только эта папка. Открыть эти файлы можете только вы."))
    p.gap()
    for _, g, v, _k in done if o.all else done[:40]:
        p.text("%s - %s" % (rl.marks(mask_path(g)), _state(v, True)), first="  ", rest="    ")
    if len(done) > 40 and not o.all:
        p.raw("  " + L("and %s more", "и ещё %s", rv._count(len(done) - 40)))
    p.gap()
    if keys:
        p.text(L("Careful: %s may hold passwords or keys. Do not commit or send them.", "Осторожно: пароли или ключи могут быть здесь: %s. Не коммитьте и не отправляйте.", many(keys, *FILES)), style=rv.BOLD)
    if bad:
        p.text(L("%s could not be written: %s", "Не удалось записать: %s: %s", many(len(bad), *FILES), ", ".join(_p(x, home) for x in bad[:5]) + ("..." if len(bad) > 5 else "")))
    p.text(L("Check each file before you put it back in its place.", "Проверьте каждый файл, прежде чем вернуть его на место.") + (" " + L(*AFTER) if any(v.state != "part" for _, _, v, _ in done) else ""))
    if any(v.src in ("read", "edit", "write") and v.state != "whole" for _, _, v, _ in done):
        p.text(L("What Claude had read comes back as UTF-8 text: if the file had another encoding or Windows line ends, they are not kept, and the history does not always show it.",
                 "То, что Claude читал, возвращается текстом в UTF-8: если у файла были другая кодировка или концы строк Windows, они не сохранятся, а из истории это видно не всегда."))
    out("\n".join(p.L))
    return rc


def _bytes(n):
    s = "%.1f GB" % (n / 1e9) if n >= 1e9 else "%.1f MB" % (n / 1e6) if n >= 1e5 else "%d KB" % (n // 1000 + 1)
    return s.replace(".", ",").replace("GB", "ГБ").replace("MB", "МБ").replace("KB", "КБ") if rl.is_ru() else s



# ---------------------------------------------------------------- --json
def as_json(rep, o, home, texts, ix):
    def version(v):
        return None if v is None else {"state": v.state, "proof": v.proof or None, "as_of": v.ts or None, "from": v.src or None, "later_changes_missing": bool(v.later), "size_was": v.size_was, "then_called": v.was.lstrip("=") or None,
                                       "maybe_changed_by": {"command": _by(v), "time": v.maybe[0].ts, "names_it": v.maybe[2]} if v.maybe else None,
                                       **({"lines": v.have, "of": v.total} if v.state == "part" and v.src != "picture" else {})}
    out = []
    for r in rep["rows"]:
        if r.junk and not (o.all or rep["wanted"]):
            continue
        try:
            _finish(r, ix, texts)
            e, c = r.ev, r.ev["call"]
            d = {"act": r.act, "exact": r.kind == "name", "kind": r.kind, "path": _full(r.path, home) if r.path else None, "said": rv.mask_text(r.word), "name_from": r.names_from or "command",
                 "time": c.ts, "tool": rv.mask_text(c.tool), "command": _cut(rv.mask_text(c.text[:20000]), 400) if c.text else None, "project": _full(e["project"], home), "subagent": bool(c.sub),
                 "asked": e["asked"], "status": e["status"], "not_important": r.junk or None, "times": r.times}
            if r.act == "moved":
                d["to"] = _full(r.item["dest"] or r.item.get("dest_up") or r.dest or "", home) or None
                d["there_now"] = _full(r.now, home) if r.now != "-" else None
            else:
                d["exists_now"] = r.now == "there"
                d["text"] = version(r.text)
            if r.fit:
                d["fits_rule"] = mask_path(r.fit)
            if r.inside:
                d["seen_inside"] = [{"path": _full(q, home), "seen": t, "text": version(r.version(texts, q))} for q, t in sorted(r.inside.items())[:1000]]
            if e["script"]:
                d["script"] = {"file": _full(e["script"]["file"], home), "line": e["script"]["line"], "text": rv.mask_text(e["script"]["text"][:400]), "read_from": e["script"]["from"], "surely_ran": e["script"]["did"]}
            out.append(d)
        except Exception:      # noqa: BLE001
            ix.skip(r.ev["call"])
    return {"days": o.days, "calls": rep["calls"], "search": rv.mask_text(rep["wanted"].said) if rep["wanted"] else None, "items": out, "not_listed": dict(rep["folded"]),
            "gone_unexplained": [{"place": _full(g, home), "files": len(ps)} for g, ps in rep["gone"].items()],
            "can_be_returned": dict(rep["can"]), "scripts_not_read": rep["scripts_unseen"], "steps_not_understood": len(ix.odd), "not_read": rep["not_read"]}


# ---------------------------------------------------------------- the command
def main(argv=None, env=None, out=print, now=None) -> int:
    e = os.environ if env is None else env
    rv._set_run(e)
    argv = sys.argv[1:] if argv is None else list(argv)
    rv._set_lang(argv, e, out)
    try:
        return _main(argv, e, out, now)
    except (SystemExit, BrokenPipeError):
        raise
    except Exception as x:      # noqa: BLE001
        if e.get("DEUS_WITNESS_DEBUG") == "1":
            raise
        out(L("deus-witness deleted could not finish: %s. Nothing of yours was changed or sent.", "deus-witness deleted не смогла закончить: %s. Ваши файлы не изменены, ничего не отправлено.", rv._error(x)))
        return 1


def _parser():
    ap = rl.parser(prog="deus-witness deleted", description=L(
        "What did Claude Code delete or move, and can it be brought back? Reads Claude Code's own history on this computer. Changes nothing and sends nothing.",
        "Что Claude Code удалил или перенёс и можно ли это вернуть? Читает историю самого Claude Code на этом компьютере. Ничего не меняет и не отправляет."))
    ap.add_argument("name", nargs="*", metavar=L("NAME", "ИМЯ"), help=L("look only for this: a part of a name, a path, or a pattern in quotes ('*.jpg')", "искать только это: часть имени, путь или маска в кавычках ('*.jpg')"))
    ap.add_argument("--restore", action="store_true", help=L("write what the history holds into a new folder; never over an existing file", "записать то, что есть в истории, в новую папку; поверх файлов никогда"))
    ap.add_argument("--to", default=None, metavar=L("FOLDER", "ПАПКА"), help=L("with --restore: the new folder (it must not exist yet)", "вместе с --restore: новая папка (её ещё не должно быть)"))
    ap.add_argument("--before", default=None, metavar="'2026-12-24 18:30'", help=L("with --restore: the files as they were before this time", "вместе с --restore: файлы такими, какими были до этого времени"))
    ap.add_argument("--all", action="store_true", help=L("every name, also caches, temporary files and what Claude itself had made", "все имена, а также кэш, временное и сделанное самим Claude"))
    ap.add_argument("--days", type=int, default=rv.DAYS, metavar=L("DAYS", "ДНЕЙ"), help=L("how many days back (default 30: what Claude Code keeps by default)", "за сколько дней (по умолчанию 30: столько Claude Code хранит сам)"))
    ap.add_argument("--json", action="store_true", help=L("the same as JSON", "то же в JSON"))
    ap.add_argument("--history", default=None, metavar=L("FOLDER", "ПАПКА"), help=L("folder of Claude Code session files (default: <config dir>/projects)", "папка с сессиями Claude Code (обычно <папка настроек>/projects)"))
    ap.add_argument("--no-save", action="store_true", help=L("nothing is ever saved by this command; accepted for likeness with review", "команда и так ничего не сохраняет; принимается ради сходства с review"))
    rv._lang_option(ap)
    return ap


WINDOWS = (("No list on Windows yet: this command does not read Windows folders and PowerShell well enough, and a list with gaps would look like nothing is missing. Nothing was read or sent.",
            "На Windows списка пока нет: папки Windows и PowerShell эта команда читает недостаточно хорошо, а список с пробелами выглядел бы так, будто ничего не пропало. Ничего не прочитано и не отправлено."),
           ("If Claude Code runs inside WSL on this computer, run the same command there, in WSL (not tested yet).",
            "Если Claude Code на этом компьютере работает внутри WSL, запустите эту же команду там, в WSL (пока не проверено)."),
           ("Files gone? Write as little as possible to that disk and look in the Recycle Bin, in File History and in git (git status, git restore). The same search by hand, in PowerShell: https://witness.sipkigroup.com/compare/claude-code-deleted-files-windows.html",
            "Пропали файлы? Как можно меньше пишите на этот диск и посмотрите в корзине, в истории файлов Windows и в git (git status, git restore). Тот же поиск вручную, в PowerShell: https://witness.sipkigroup.com/compare/claude-code-deleted-files-windows.ru.html"),
           ("Need this on Windows? Tell us, that is how we count who is waiting for it: https://t.me/DeusWitnessBot?start=help-windows",
            "Нужно это на Windows? Напишите нам, так мы считаем, кто этого ждёт: https://t.me/DeusWitnessBot?start=help-windows"))


def _hidden(ix, rows):
    """The files in what is not listed (caches, temporary folders) whose text the history knows"""
    out = set()
    for r in rows:
        if r.junk and r.path and r.kind in ("name", "glob", "find"):
            out.update(q for q in ix.under(r.path if r.kind != "glob" else posixpath.dirname(r.path))
                       if (r.kind != "glob" or fits(q, r.path, not r.item.get("plain"))) and any(ix.answer(k)["status"] == "ran" for k in ix.paths()[q][-3:]))
    return out


def _at_terminal():
    try:
        return input if sys.stdin.isatty() and sys.stdout.isatty() else None
    except (AttributeError, ValueError):
        return None


def _main(argv, e, out, now) -> int:
    ap = _parser()
    o = ap.parse_args(argv)
    if o.days < 1:
        out(L("--days needs a whole number of days, 1 or more. Nothing was read.", "--days: нужно целое число дней, от 1. Ничего не прочитано."))
        return 2
    if (o.to or o.before) and not o.restore:
        ap.error(L("--to and --before go with --restore", "--to и --before используются вместе с --restore"))
    o.days = min(o.days, 3650)
    before = ""
    if o.before:
        try:
            m = re.fullmatch(r"(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d(?::\d\d)?))?(Z|[+-]\d\d:\d\d)?", o.before.strip())      # what the oldest Python here reads, no more and no less
            if not m or m.group(3) and not m.group(2):
                raise ValueError
            before = datetime.datetime.fromisoformat(m.group(1) + "T" + (m.group(2) or "00:00") + (m.group(3) or "").replace("Z", "+00:00")).astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            ap.error(L("--before needs a time like '2026-12-24 18:30'", "--before: нужно время вида '2026-12-24 18:30'"))
    fail = lambda code, text, rc: (out(json.dumps({"days": o.days, "error": code, "text": text}, indent=1, ensure_ascii=rv._ascii_out()) if o.json else text), rc)[1]      # noqa: E731
    if sys.platform in ("win32",) + rv.WINDOWS:
        said = [L(*x) for x in WINDOWS]
        if o.json:
            return fail("WINDOWS", " ".join(said[:2]), rv.WINDOWS_RC)
        p = rv._Page(rv._screen(e)[0], False)
        p.raw("Deus Witness deleted")
        for x in said:
            p.text(x)
        out("\n".join(p.L))
        return rv.WINDOWS_RC
    root, home, now = o.history or rv.history_dir(e), _compat.home(e).rstrip("/"), time.time() if now is None else now
    if not os.path.isdir(root) or not os.access(root, os.R_OK | os.X_OK):
        return fail("NO_HISTORY", L("No Claude Code history could be read in %s, so what was deleted cannot be told from here.", "Историю Claude Code в %s прочитать не удалось, поэтому отсюда не видно, что удалено.", rg.printable(_p(root, home))), 1)
    files = rv.history_files(root, o.days, now=now)
    since = datetime.datetime.fromtimestamp(max(now - o.days * 86400, 0), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    deadline = time.time() + BUDGET
    with rv._Reading(files, out is print) as reading:
        ix = Index(home)
        ix.read(files, getattr(reading, "seen", None) if getattr(reading, "text", "") else None, deadline)
        texts = Texts(ix, os.path.join(os.path.dirname(os.path.abspath(root)), "file-history"))
        events = find(ix, since, texts.script, deadline)
        places = Places(ix, Seen(ix), events)
        texts.moved(places)
        wanted = Wanted(o.name, home, os.getcwd()) if " ".join(o.name).strip() else None
        rows = rows_of(ix, events, places, bool(wanted) or o.all)
        every = rows
        if wanted:
            rows = [r for r in rows if _asked(ix, wanted, r)]
        gone = gone_files(ix, every, since, wanted, places)
        found = to_restore(ix, rows, gone, texts, wanted, before, o.all, places)
        fewer = to_restore(ix, rows, gone, texts, wanted, before) if o.all and not wanted else found      # is --all needed to get them
        rep = {"rows": rows, "wanted": wanted, "gone": gone, "calls": ix.stats["calls"], "folded": collections.Counter(r.junk for r in rows if r.junk), "scripts_unseen": ix.stats["scripts_unseen"],
               "hidden": len(_hidden(ix, rows)) if not (wanted or o.all or o.restore) else 0,
               "not_read": sum(ix.stats[k] for k in ("files_not_read", "unreadable_files", "too_long_lines", "bad_lines", "too_long", "not_looked_at")) + rv.closed_folders(root),
               "can": collections.Counter(v.state for v in found.values()), "all": len(fewer) != len(found)}
        if o.restore and not found and not o.all and not wanted:
            rep["more"] = len(to_restore(ix, rows, gone, texts, wanted, before, True))
        if o.restore:
            text = None
        elif o.json:
            text = json.dumps(rg.clean(as_json(rep, o, home, texts, ix)), indent=1, ensure_ascii=rv._ascii_out())
        else:
            width, color = rv._screen(e)
            text = render(rep, o, width, color and out is print, home, texts, ix)
    ix.close()
    if text is not None:
        out(text)
        return 0
    return restore(o, out, found, home, now, _at_terminal() if out is print else None, rep.get("more") or 0)




if __name__ == "__main__":
    sys.exit(main())
