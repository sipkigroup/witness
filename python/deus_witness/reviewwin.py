"""`deus-witness review` on native Windows: one spelling of a path for judging, the other for the disk and for the person.

Claude Code writes the same history there (<home>\\.claude\\projects\\*\\*.jsonl), but a folder in it is `C:\\Users\\me\\app` (sometimes `c:\\`), a Bash
step (Git Bash) says `/c/Users/me/app` or `C:/Users/me/app`, and a rule in its settings is matched as `//c/Users/me/app`. The rules of
this package know `/c/...`: so every folder is turned into that when it is read (posix), and back when the disk is asked or a line is
printed to be copied (native). Nothing here does anything on another system: ON is False there and both return what they got."""
from __future__ import annotations

import posixpath
import re

ON = [False]
_DRIVE = re.compile(r"([A-Za-z]):(?=[\\/]|$)")
_ROOTED = re.compile(r"/([a-z])(?=/|$)")
_PLAIN = re.compile(r"[^\"$`%!\r\n]*[^\"$`%!\r\n\\]")


def posix(p):
    r"""`C:\a\b`, `c:/a/b`, `\\?\C:\a\b` -> /c/a/b; `\\server\share\x` -> /UNC:/server/share/x; any other path is unchanged."""
    if not ON[0] or not isinstance(p, str):
        return p
    if p[:4] in ("\\\\?\\", "\\\\.\\"):
        p = "\\\\" + p[8:] if p[4:8].upper() == "UNC\\" else p[4:]
    m = _DRIVE.match(p)
    if m:
        return ("/" + m.group(1).lower() + p[2:].replace("\\", "/")).rstrip("/")
    return "/UNC:/" + p[2:].replace("\\", "/") if re.match(r"\\\\[^\\/]|//[^\\/]", p) else p


def native(p):
    r"""/c/a/b -> C:\a\b, as Windows itself opens it."""
    if not ON[0] or not isinstance(p, str):
        return p
    m = _ROOTED.match(p)
    if m:
        return m.group(1).upper() + ":" + (p[2:].replace("/", "\\") or "\\")
    return "\\\\" + p[6:].replace("/", "\\") if p.startswith("/UNC:/") else p


def placed(p):
    r"""May the disk be asked about it? Only of a path with its drive. `/usr/x` of Git Bash: where that is, is not known here. `\\server\share`: asking would call that
    computer, with the person's Windows name and password, because of a word in a history."""
    return not ON[0] or bool(_ROOTED.match(p or ""))


def inside(p):
    """/c/a/../../../b -> /c/b: the top of a drive has nothing above it"""
    m = re.match(r"(/[a-z]|/UNC:)(/.*)$", p, re.S)
    return m.group(1) + posixpath.normpath(m.group(2)).rstrip("/") if m else posixpath.normpath(p)


def root(p):
    """A whole drive: no project"""
    return ON[0] and bool(re.fullmatch(r"/[a-z]", p or ""))


def quoted(s):
    """One word for PowerShell, cmd and Git Bash alike; when no spelling suits all three, the one of PowerShell."""
    return '"%s"' % s if _PLAIN.fullmatch(s) else "'" + s.replace("'", "''") + "'"
