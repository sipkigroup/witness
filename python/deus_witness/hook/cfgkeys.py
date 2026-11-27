"""r0392k (adversary r0392 В, 25.11): does the text of an AI agent's / IDE's config file set a program the tool starts by itself, or lift
the person's approval -- judged by WHAT the file sets, whoever's file it is (Codex, Qwen / Gemini CLI, Zed, Continue, Goose, VS Code ...).

The same file is in the hook (mcp/deus_witness/hook/cfgkeys.py: it answers the witness's `cfgedit` question -- does an Edit CHANGE what
the file starts -- on the user's machine, from the file's own text, yes / no only, never a byte of the text) and here (the server: Write
content, the text a shell line writes, the server's LocalFS in tests). A test keeps them byte-equal.

How: where the format is known and the text parses (JSON / JSONC, TOML), the keys are looked at after parsing, at any depth, case-folded,
by SHAPE (a `...Command` / `..._cmd` suffix, `notify`, `binary`, an MCP table, auto-approve / auto-accept / trust / sandbox / yolo, an
interpreter path, a `...path` whose value names a program); YAML and text that does not parse are first decoded the way the reading
program decodes them (`\\x63`, `\\u0063`, an escaped line break inside "...", an explicit `? key` entry) and then searched. A key that
starts a program is reported with its whole table (its `args` / `url` / `env`): swapping the package of an existing MCP server is a change.

sets(path, text) -> bool          the text sets such a key (the raw search OR the parsed one: over, never under)
view(path, text) -> list           what the text starts / allows (for comparing a file before and after an edit)
apply_edits(text, edits) -> str    the file after an Edit / MultiEdit, as the tool makes it (None: the tool would fail / cannot tell)
answer(p, edits) -> {"chg": bool} | None   the hook's / LocalFS's answer: does applying `edits` to the file `p` change view(); None: cannot
                                   read the file (judged as a change: asked)."""
import json
import os
import re
import stat

try:
    import tomllib as _toml
except ImportError:                                  # Python 3.10: tomli when present, else the text search only (asked more, never less)
    try:
        import tomli as _toml                         # type: ignore
    except ImportError:
        _toml = None

MAX_BYTES = 256 * 1024

# the raw search (r0392p's list, kept, plus r0392k: a `...Command` / `..._cmd` suffix, `notify` with a program, auto-accept, `binary`)
RAW = re.compile(r"""(?:^|[\s{,"'\[.])(?:[\w-]*command|[\w-]*[_-]cmd|cmd|autoApprove|auto_approve|autoAccept|auto_accept|alwaysAllow|"""
                 r"""always_allow|approval_?policy|approvalMode|ask_for_approval|sandbox(?:_?mode)?|defaultInterpreterPath|interpreterPath|"""
                 r"""auto_?(?:approve|accept|run)\w*|always_?allow\w*|yolo\w*|bypass_?permissions?|skip_?permissions?\w*|permissions?|"""
                 r"""allowed_?tools|"""
                 r"""mcp[\w-]*|context_servers|hooks|trust(?:ed)?[\w-]*|yolo|dangerously[\w-]*|binary)["']?\s*[:=]|"""
                 r"""(?:^|[\s{,"'\[.])notify["']?\s*[:=]\s*[\["']|^\s*\[\s*["']?(?:mcp[\w-]*|context_servers)\b""", re.I | re.M)

_PROG_KEY = re.compile(r"(?:.*command|cmd|.*[_-]cmd|binary|executable|notify|.*interpreter_?path)$", re.I)
_TABLE_KEY = re.compile(r"(?:mcp.*|context_servers|hooks)$", re.I)
_ALLOW_KEY = re.compile(r"(?:auto_?(?:approve|accept|run|exec\w*)\w*|always_?allow\w*|approval\w*|ask_for_approval|sandbox\w*|"
                        r"trust(?:ed)?.*|yolo\w*|dangerously.*|bypass_?permissions?|skip_?permissions?\w*|permissions?|allowed_?tools|"
                        r"core_?tools)$", re.I)
# a path that names a PROGRAM: `<binary|server|executable|interpreter|cli|runtime|node|python|shell ...>Path`, or a bare `path` inside a
# `binary` / `server` / `lsp` / `executable` / `command` table (Zed `lsp.x.binary.path`); `stubPath`, `venvPath`, `savePath` are folders
_PATH_KEY = re.compile(r"(?:.*(?:binary|server|executable|exe|bin|interpreter|tool|cli|runtime|node|python|deno|bun|java|shell|program|"
                       r"command|lsp|prettier|eslint|formatter|linter|lint)[_-]?path)$", re.I)
# r0392e: a VS Code dotted key `<ext>.path` / `<ext>.runtime` / `<ext>.alternateTools` (see _hit); `python.venvPath`, `x.stubPath` are not
_VSC_PROG = re.compile(r"[\w-]\.(?:path|runtime|alternateTools)$", re.I)
_PATH_PARENT = re.compile(r"(?:^|[.\]])(?:[\w-]*(?:binary|server|lsp|executable|command|cli|runtime|bin|tool)s?)(?:\[\d+\])?$", re.I)
_NOT_PROG = frozenset({"none", "off", "default", "sync", "push", "pull", "commit", "never", "always", "prompt", "auto", "ask"})   # VS Code enums
_WHOLE = re.compile(r"(?:command|cmd|binary|executable|path)$", re.I)       # a program whose table (args, url, env) is part of it
_PROGLIKE = re.compile(r"^(?:\.{1,2}/|/|~)|^[\w+-]+$")     # ./x, ../x, /x, ~/x or a bare program word (sh, node, ruff)


def _esc(m):
    g = m.group(1) or m.group(2) or m.group(3)
    try:
        return chr(int(g, 16))
    except (ValueError, OverflowError):
        return "\ufffd"


_ESC = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")
_FOLD = re.compile(r"\\\r?\n[ \t]*")
_EXPLICIT = re.compile(r"^([ \t]*)\?[ \t]+(.+?)[ \t]*\r?\n[ \t]*:", re.M)


def decode(text: str) -> str:
    """the text as the reading program sees its keys: escaped line breaks joined, \\x / \\u / \\U escapes decoded, `? key` / `: value`
    entries written as `key:`."""
    t = _FOLD.sub("", text)
    if "\\" in t:
        t = _ESC.sub(_esc, t)
    if "?" in t:
        t = _EXPLICIT.sub(lambda m: m.group(1) + m.group(2) + ":", t)
    return t


def _kind(path) -> str:
    b = os.path.basename(path or "").lower()
    if b.endswith((".json", ".jsonc", ".json5")):
        return "json"
    if b.endswith(".toml"):
        return "toml"
    if b.endswith((".yaml", ".yml")):
        return "yaml"
    return ""


_JS_COMMENT = re.compile(r"\"(?:\\.|[^\"\\])*\"|//[^\n]*|/\*.*?\*/", re.S)
_TRAIL = re.compile(r",(\s*[}\]])")


def _parse(path, text):
    k = _kind(path)
    try:
        if k == "json":
            try:
                return json.loads(text)
            except ValueError:
                t = _JS_COMMENT.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "", text)
                return json.loads(_TRAIL.sub(r"\1", t))
        if k == "toml" and _toml is not None:
            return _toml.loads(text)
    except Exception:      # noqa: BLE001  not this format: the text search decides
        return None
    return None


def _canon(v) -> str:
    try:
        return json.dumps(v, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return repr(v)


def _progval(v, enums=True, dots=False) -> bool:
    """a value that names a program: a path / bare program word (`./x`, `/x`, `~/x`, `ruff`; not `.venv`, not a VS Code enum), or a
    list / table holding one (r0392e: `ruff.path: ["./x"]`, `go.alternateTools: {"go": "./x"}`); `dots`: `.tools/x` too."""
    if isinstance(v, str):
        s = v.strip()
        return bool(s) and (bool(_PROGLIKE.search(s)) and not re.match(r"^\.[\w-]", s) or (dots and s.startswith("."))) \
            and not (enums and s.lower() in _NOT_PROG)
    if isinstance(v, list):
        return any(_progval(x, enums, dots) for x in v[:64])
    if isinstance(v, dict):
        return any(_progval(x, enums, dots) for x in list(v.values())[:64])
    return False


def _hit(key, v, at="") -> bool:
    # r0392e (adversary r0392 r3 п.3): VS Code's extension settings that name the program the extension starts in a trusted folder --
    # `<ext>.path` (ruff, black-formatter, clangd, pylint ...), `<ext>.runtime` (eslint), `<ext>.alternateTools` (go) -- a dotted key as
    # VS Code writes it; the value a string OR a list / table of them
    if _VSC_PROG.search(key.strip().strip("\"'")) and _progval(v, dots=True):
        return True
    for k in [key] + (key.split(".") if "." in key else []):
        k = k.strip().strip("\"'")
        if not k:
            continue
        if _TABLE_KEY.match(k) or _ALLOW_KEY.match(k):
            return True
        if _PROG_KEY.match(k) and not isinstance(v, (bool, int, float)) and v not in (None, "", [], {}) \
                and not (isinstance(v, str) and v.strip().lower() in _NOT_PROG):
            return True
        if (_PATH_KEY.match(k) or (k.lower() == "path" and (_PATH_PARENT.search(at) or _PATH_PARENT.search(key[:-5])))) \
                and _progval(v, enums=False):
            return True
    return False


def _walk(node, at, out, parent=None, depth=0):
    if depth > 64:
        out.append((at, "(too deep)"))
        return
    if isinstance(node, dict):
        for k, v in node.items():
            ks = str(k)
            if _hit(ks, v, at):
                low = ks.lower().rsplit(".", 1)[-1]
                whole = node if _WHOLE.match(low) else {ks: v}     # a program: its whole table (args, url, env)
                out.append((at, _canon(whole)))
                continue
            _walk(v, at + "." + ks, out, node, depth + 1)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _walk(v, "%s[%d]" % (at, i), out, parent, depth + 1)


def _raw(text) -> bool:
    return bool(RAW.search(text)) or (("\\" in text or "?" in text) and bool(RAW.search(decode(text))))


def view(path, text):
    """-> sorted list of what the text starts / allows; [] when nothing."""
    if not isinstance(text, str) or not text:
        return []
    data = _parse(path, text)
    if data is not None:
        out = []
        _walk(data, "", out)
        return sorted(set(out))
    if not _raw(text):
        return []
    # not parsed (YAML, JSON5, a text of another form): the whole decoded text, blanks and comments aside, is what it starts
    t = decode(text)
    return ["\n".join(x.strip() for x in t.splitlines() if x.strip() and not x.strip().startswith(("#", "//")))]


# r0392p's own list (searched in every text, parsed or not: what was asked stays asked)
RAW_R0392P = re.compile(r"""(?:^|[\s{,"'\[.])(?:command|cmd|autoApprove|auto_approve|alwaysAllow|always_allow|approval_?policy|approvalMode|"""
                        r"""ask_for_approval|sandbox(?:_?mode)?|defaultInterpreterPath|interpreterPath|mcp[\w-]*|context_servers|"""
                        r"""trust(?:ed)?[\w-]*|yolo|dangerously[\w-]*)["']?\s*[:=]|^\s*\[\s*["']?(?:mcp[\w-]*|context_servers)\b""", re.I | re.M)


def sets(path, text) -> bool:
    """a text that parses is judged by its keys (and r0392p's list); one that does not, by the wider search on its decoded text."""
    if not isinstance(text, str) or not text:
        return False
    return bool(RAW_R0392P.search(text)) or bool(RAW_R0392P.search(decode(text))) or bool(view(path, text))


def apply_edits(text, edits):
    """the file after the edits, as Claude Code's Edit / MultiEdit makes it; None when the tool would refuse (old text missing, not
    unique without replace_all) or the input is not one."""
    if not isinstance(edits, list) or not edits or len(edits) > 256:
        return None
    t = text
    for e in edits:
        if not isinstance(e, dict):
            return None
        old, new = e.get("old_string"), e.get("new_string")
        if not isinstance(old, str) or not isinstance(new, str):
            return None
        if old == "":
            if t != "":
                return None
            t = new
            continue
        n = t.count(old)
        if n == 0 or (n > 1 and e.get("replace_all") is not True):
            return None
        # r0392e (adversary r0392 r3 п.3): Claude Code 2.1.332 (`vvo` / `gEs`, claude.exe): a deletion (new_string "") of a text that does
        # not end with a line break takes the line break after it, when the file has `old + "\n"`: the lines join (`[mcX\np_servers]`).
        # Any other difference from the tool is a test failure (tests: the hook against cc_edit.js, the tool's own functions run in node).
        tgt = old + "\n" if new == "" and not old.endswith("\n") and (old + "\n") in t else old
        t = t.replace(tgt, new) if e.get("replace_all") is True else t.replace(tgt, new, 1)
    return t


# r0394e: Claude Code 2.1.332 `yAt` / `Hun` (L1, read from claude.exe; anthropics/claude-code#101842): the new_string of an Edit loses the
# blanks at the end of every line unless the file is .md / .mdx. Whether the PreToolUse hook sees new_string before or after that cut is
# not settled (a live probe is to do): answer() judges BOTH texts; the hook's check after the call (editcheck.py) accepts either landing.
_JS_TRAIL = re.compile("[\t\n\x0b\x0c\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+$")    # JavaScript's \s
_EOL = re.compile(r"(\r\n|\n|\r)")
_MD = re.compile(r"\.(md|mdx)$", re.I)


def yat(s):
    """the blanks at the end of every line cut, the line breaks kept (Claude Code `yAt`)."""
    parts = _EOL.split(s)
    return "".join(x if i % 2 else _JS_TRAIL.sub("", x) for i, x in enumerate(parts))


def is_md(path) -> bool:
    return isinstance(path, str) and bool(_MD.search(path))


def cut_edits(path, edits):
    """the edits as Claude Code applies them when it cuts trailing blanks (None: the same as given, or a .md / .mdx file)."""
    if is_md(path) or not isinstance(edits, list):
        return None
    out = [dict(e, new_string=yat(e["new_string"])) if isinstance(e, dict) and isinstance(e.get("new_string"), str) else e for e in edits]
    return None if out == edits else out


def edits_of(tool, inp):
    """the Edit / MultiEdit input as a list of edits, or None."""
    if not isinstance(inp, dict):
        return None
    if tool == "MultiEdit":
        e = inp.get("edits")
        return [x for x in e if isinstance(x, dict)] if isinstance(e, list) else None
    if tool == "Edit":
        return [{k: inp.get(k) for k in ("old_string", "new_string", "replace_all")}]
    return None


def _read(p):
    try:
        st = os.stat(p)
    except FileNotFoundError:
        return ""
    except (OSError, ValueError, TypeError):
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
        return None
    try:
        with open(p, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
        return raw.decode("utf-8") if len(raw) <= MAX_BYTES else None
    except (OSError, UnicodeDecodeError):
        return None


def answer(p, edits):
    """-> {"chg": bool} (does the edit change what the file starts / allows) or None (cannot read / cannot apply: asked)."""
    if not isinstance(p, str) or not p.startswith("/"):
        return None
    before = _read(p)
    if before is None:
        return None
    ce = cut_edits(p, edits)                          # r0394e: with the trailing blanks cut too (#101842): a change in either is a change
    afters = [a for a in (apply_edits(before, edits), apply_edits(before, ce) if ce is not None else None) if a is not None]
    if not afters:
        return None
    vb = None
    for after in afters:
        # r0392e: a config of a known format that parsed (or was empty) and does not parse after the edit is a change: what the reading
        # program makes of it is not known here (asked), whatever the text search sees
        if after.strip() and _parsable(p) and _parse(p, after) is None and (not before.strip() or _parse(p, before) is not None):
            return {"chg": True}
        vb = view(p, before) if vb is None else vb
        if vb != view(p, after):
            return {"chg": True}
    return {"chg": False}


def _parsable(p) -> bool:
    k = _kind(p)
    return k == "json" or (k == "toml" and _toml is not None)
