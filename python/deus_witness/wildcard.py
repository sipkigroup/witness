"""Does a name fit a pattern of the shell (`*`, `?`, `[a-z]`)? The answers of fnmatch.fnmatchcase of a new Python, the same on every Python from 3.9: there
fnmatch raises re.error on a class that runs backwards, and `[user-id]` is one (a folder of a Next.js route). Such a range holds no sign, here too. Never raises.
brackets=False: `[` and `]` are plain letters of a name. Stdlib only."""
from __future__ import annotations

import functools
import re


def _class(s):
    """The inside of `[...]` -> a regular expression of one sign"""
    out = s[:1] == "!"
    s = s[1:] if out else s
    parts, i, k = [], 0, 1                               # cut at every `-` that has a sign on both sides
    while (k := s.find("-", k)) >= 0:
        parts.append(s[i:k])
        i, k = k + 1, k + 3
    if s[i:]:
        parts.append(s[i:])
    else:
        parts[-1] += "-"
    for n in range(len(parts) - 1, 0, -1):               # a range that runs backwards is taken out with its ends
        if parts[n - 1][-1] > parts[n][0]:
            parts[n - 1] = parts[n - 1][:-1] + parts[n][1:]
            del parts[n]
    text = "-".join("".join(re.escape(c) for c in p) for p in parts)
    if not text:
        return "." if out else "(?!)"
    return "[%s%s]" % ("^" if out else "", text)


@functools.lru_cache(maxsize=4096)
def _compiled(pattern, brackets):
    parts, i = [""], 0                                   # the pieces between the stars
    while i < len(pattern):
        c = pattern[i]
        i += 1
        if c == "*":
            parts.append("")
        elif c == "?":
            parts[-1] += "."
        elif c == "[" and brackets:
            j = i + (pattern[i:i + 1] == "!")
            j = pattern.find("]", j + (pattern[j:j + 1] == "]"))
            if j < 0:
                parts[-1] += r"\["
            else:
                parts[-1] += _class(pattern[i:j])
                i = j + 1
        else:
            parts[-1] += re.escape(c)
    if len(parts) == 1:
        return re.compile("(?s:%s)\\Z" % parts[0])
    out = parts[0]
    for n, x in enumerate(x for x in parts[1:-1] if x):  # each star takes as little as it can and is not asked again: no pattern takes long
        out += "(?=(?P<g%d>.*?%s))(?P=g%d)" % (n, x, n)
    return re.compile("(?s:%s.*%s)\\Z" % (out, parts[-1]))


def fits(name, pattern, brackets=True):
    return _compiled(pattern, brackets).match(name) is not None


def only_brackets(word):
    """`app/[id]/page.tsx`: a pattern for the shell, and just as well a name"""
    return "[" in word and "*" not in word and "?" not in word


def in_quotes(word, line):
    """Were the brackets of this word written so that the shell takes them for letters: in quotes, or behind a backslash?"""
    groups = re.findall(r"\[[^\[\]/]*\]", word)
    return bool(groups) and all(re.search(r"'[^'\n]*%s[^'\n]*'|\"[^\"\n]*%s[^\"\n]*\"" % (re.escape(g), re.escape(g)), line) or "\\" + g[:-1] in line for g in groups)
