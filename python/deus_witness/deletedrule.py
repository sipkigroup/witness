"""Which of the files the history knows did a `find ... -delete` take? (`deus-witness deleted`)

The expression of find is read as find reads it: what stands beside each other is "and", `-o` is "or" and binds less, `!` turns over, and `-delete`, `-exec rm` and `-print`
are done only where the expression comes to them. So `-name A -o -name B -delete` deletes B alone. What only the disk of that moment knew (a date, a size, whether a file
was empty) is None: neither yes nor no. Stdlib only."""
from __future__ import annotations

import posixpath
import re

from .wildcard import fits

_ONE = {"-name", "-iname", "-path", "-wholename", "-ipath", "-iwholename", "-regex", "-iregex", "-type", "-maxdepth", "-mindepth", "-mtime", "-mmin", "-atime", "-amin", "-ctime", "-cmin", "-size", "-user",
        "-group", "-perm", "-links", "-samefile", "-inum", "-fstype", "-printf", "-fprint", "-uid", "-gid", "-lname", "-ilname", "-used", "-since", "-xtype", "-flags"}
_RUN = {"-exec", "-execdir", "-ok", "-okdir"}
_TRUE = {"-true", "-depth", "-d", "-mount", "-xdev", "-x", "-noleaf", "-follow", "-ls", "-daystart", "-ignore_readdir_race"}
_TAKES = {"rm", "unlink", "shred", "rmdir", "rimraf", "mv", "trash", "trash-put", "srm", "grm"}
_OR, _CLOSE, _END = ("-o", "-or", ","), (")", "\\)"), (";", "\\;", "+")


def either(a, b):
    return True if a is True or b is True else None if a is None or b is None else False


class _Rule:
    def __init__(self, words, printed):
        self.w, self.printed = list(words), printed
        self.own = printed and not {"-print", "-print0"} & set(words)      # `find X | xargs rm`: with no action of its own it prints what is true

    def ask(self, root, rel, kind):
        """-> (is it true of this path, did the command take it): True, False or None"""
        self.i, self.kind, self.cut = 0, kind, False
        self.path, self.name = (root.rstrip("/") + "/" + rel if rel else root), posixpath.basename(rel or root.rstrip("/"))
        depth = len(rel.split("/")) if rel else 0
        for flag, least in (("-maxdepth", False), ("-mindepth", True)):
            if flag in self.w[:-1]:
                n = self.w[self.w.index(flag) + 1]
                if n.isdigit() and (depth < int(n) if least else depth > int(n)):
                    return False, False
        true, took = self._or()
        return true, true if self.own else took

    def _or(self):
        v, a = self._and()
        for _ in range(len(self.w)):
            if self.i >= len(self.w) or self.w[self.i] not in _OR:
                break
            comma = self.w[self.i] == ","
            self.i += 1
            cut = self.cut
            v2, a2 = self._and()
            if not comma and v is True:                  # the first half was true: the second is not asked
                a2, self.cut = False, cut
            elif not comma and v is None:
                a2, self.cut = None if a2 is not False else False, cut if self.cut == cut else None
            v, a = v2 if comma else either(v, v2), either(a, a2)
        return v, a

    def _and(self):
        v, a = True, False
        for _ in range(len(self.w)):
            if self.i >= len(self.w) or self.w[self.i] in _OR or self.w[self.i] in _CLOSE:
                break
            if self.w[self.i] in ("-a", "-and"):
                self.i += 1
                continue
            cut = self.cut
            v2, a2 = self._one()
            if v is False:                               # not asked any more
                a2, self.cut = False, cut
            elif v is None:
                a2, self.cut = None if a2 is not False else False, cut if self.cut == cut else None
            a = either(a, a2)
            v = False if v is False or v2 is False else None if v is None or v2 is None else True
        return v, a

    def _one(self):
        w = self.w[self.i]
        self.i += 1
        if w in ("!", "\\!", "-not"):
            v, a = self._one() if self.i < len(self.w) else (None, False)
            return None if v is None else not v, a
        if w in ("(", "\\("):
            got = self._or()
            self.i += 1
            return got
        if w in _RUN:
            prog = posixpath.basename(self.w[self.i]) if self.i < len(self.w) else ""
            self.i = next((n + 1 for n in range(self.i, len(self.w)) if self.w[n] in _END), len(self.w))
            return (True, True) if prog in _TAKES else (None, False)
        if w == "-delete":
            return True, self.kind == "f"                # a folder only when it is empty
        if w in ("-print", "-print0"):
            return True, self.printed
        if w == "-prune":
            self.cut = True
            return True, False
        if w in _TRUE:
            return True, False
        if w == "-false":
            return False, False
        arg = self.w[self.i] if self.i < len(self.w) else ""
        if w in _ONE or re.match(r"-[acmB]?newer", w):
            self.i += 1
        if w in ("-maxdepth", "-mindepth", "-printf", "-fprint"):
            return True, False
        if "$" in arg or "`" in arg:
            return None, False
        if w in ("-name", "-iname"):
            return (fits(self.name, arg) if w == "-name" else fits(self.name.lower(), arg.lower())), False
        if w in ("-path", "-wholename", "-ipath", "-iwholename"):
            return (fits(self.path, arg) if w[1] != "i" else fits(self.path.lower(), arg.lower())), False
        if w == "-type":
            return (self.kind == arg if arg in ("f", "d") else False if re.fullmatch(r"[bcpsD]", arg) else None), False
        if w == "-empty" and self.kind == "d":
            return False, False                          # a file the history knows lies in it
        return None, False


def takes(root, words, printed, whole, rel):
    """root: as it stands in the line; words: the expression; printed: its output is handed to a program that deletes; whole: that program takes folders with all that
    is in them. rel: the file, from the root. -> True, False, None"""
    rule, parts, got = _Rule(words, printed), rel.split("/"), False
    if not printed:
        i = next((n for n, w in enumerate(words) if w in _RUN), None)
        whole = i is not None and (words[i + 1:i + 2] == ("mv",) or any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", w) for w in words[i + 2:]))
    for n in range(len(parts)):                          # the folders above it: -prune leaves out what lies in them, `rm -r` takes it all
        took = rule.ask(root, "/".join(parts[:n]), "d")[1]
        if rule.cut is True:
            return got
        got = either(got, took if whole else False)
        if rule.cut is None:
            return either(got, None)
    return either(got, rule.ask(root, rel, "f")[1])
