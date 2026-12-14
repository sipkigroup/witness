"""r0579 (class I1, sovet/R0576-NOCH-1011.md, L3 sovet/I1-L3-1012.md "Интерактив 10.12"): Claude Code pastes the files an INSTRUCTION
file names with `@path` into the model's context itself, with no tool call: CLAUDE.md / .claude/CLAUDE.md / CLAUDE.local.md of the project
and of every folder above it, the user's ~/.claude/CLAUDE.md and rules, .claude/rules/*.md (a rule with `paths:` when a matching file is
touched), a NESTED sub/CLAUDE.md (when the agent touches a file in sub/), and recursively every `@path` of an included file (depth 5).
L3 10.12 (Claude Code 2.1.337, interactive): `@.env` in CLAUDE.md, `@../.env` in sub/CLAUDE.md, `@secrets.cfg` reached the model, Witness
silent; `<!-- @.env -->` was NOT pasted.

The mechanism, not a list: a new FACT of the hook -- the include CLOSURE of the instruction files -- and every file in it judged by the
SAME credential classifier the @-reference of a request uses (atmention: offline._secret = the server's SECRET_NAME / SECRET_DIR, the
Witness key files, path_ok's credential answer) with the witness's own exception for a clean template of `.env` (r0583). A file whose
text only carries a key shape of the masker (mask.SECRET_RE, not a placeholder) is a one-line start warning, never a refusal or a
question (r0583, R0581-ATAKA F1: a README's `Bearer YOUR_ACCESS_TOKEN_HERE` refused every request of the session). Facts only,
nothing leaves the machine, no verdict of the witness is changed except that a SILENT call which makes Claude Code paste a credential
becomes a question:
  * session_warning()   SessionStart: the closure of the instruction files loaded at start -> one short line for the person (what / why
                        dangerous / what to do) and an instruction for the model (do not use or repeat the values). Same with or without
                        a mandate.
  * call_finding()      PreToolUse: (a) a path the call touches lies under a NESTED folder whose CLAUDE.md (or a rule with matching
                        `paths:`) includes a credential -> asked BEFORE Claude Code loads it; (b) a Write / Edit / MultiEdit (or a shell
                        line that names the file) that writes an `@<credential>` line into an instruction file or into a file the
                        instruction files already include -> asked, the question names the paste of the credential.
The parse follows Claude Code's own loader (L0, its code): the include regex `(?:^|\\s)@((?:[^\\s\\\\]|\\\\ )+)`, a `#...` tail cut,
`\\ ` = a space, code blocks and code spans skipped, a CLOSED HTML comment skipped (L3: not pasted), the path filter (./ ~/ / or a name
starting with a letter, digit, . _ -), relative to the including file's folder. Fail-closed where we differ: an unclosed comment and an
indented code block are NOT skipped (more warnings, never fewer); the loader's extension filter is not applied (a file it would skip is
still counted).
"""
from __future__ import annotations

import fnmatch
import os
import re

INCLUDE = re.compile(r"(?:^|\s)@((?:[^\s\\]|\\ )+)")
COMMENT = re.compile(r"<!--[\s\S]*?-->")
FENCE = re.compile(r"^ {0,3}(`{3,}(?!`)|~{3,}(?!~))[^\n]*\n[\s\S]*?(?:^ {0,3}\1[`~]*[ \t]*(?:\n|\Z)|\Z)", re.M)
CODESPAN = re.compile(r"(?<!`)(`+)(?!`)[^\n]*?(?<!`)\1(?!`)")
SHELL_AT = re.compile(r"@([^\s'\"`;|&<>()\\]+)")
MAX_DEPTH = 5          # Claude Code: includes are followed 5 levels deep
MAX_FILES = 256
MAX_BYTES = 1 << 20
INSTR_NAMES = ("CLAUDE.md", "CLAUDE.local.md")
MANAGED = ("/Library/Application Support/ClaudeCode/CLAUDE.md", "/etc/claude-code/CLAUDE.md")
WRITE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")


def _read(p):
    try:
        with open(p, "rb") as f:
            return f.read(MAX_BYTES).decode("utf-8", "replace")
    except OSError:
        return None


def _home(env):
    return (env or {}).get("HOME") or os.path.expanduser("~")


def strip(text):
    """The text the loader scans for includes: fenced code, code spans and CLOSED HTML comments removed (each replaced by a space, so a
    line next to one stays where it was)."""
    t = FENCE.sub("\n", text)
    t = _cut_comments(t)
    return CODESPAN.sub(" ", t)


def _cut_comments(t):
    """r0583 (R0581-ATAKA T1): CLOSED HTML comments -> one space each, in ONE pass (the lazy regex re-scanned the rest of the text from
    every unclosed `<!--`: quadratic, 120 KB = 8 s). From an unclosed `<!--` on nothing is cut (no `-->` lies after it, so no later
    `<!--` is closed either: the regex left the same text)."""
    if "<!--" not in t:
        return t
    out, i = [], 0
    while True:
        a = t.find("<!--", i)
        if a == -1:
            break
        b = t.find("-->", a + 4)
        if b == -1:
            break
        out.append(t[i:a])
        out.append(" ")
        i = b + 3
    out.append(t[i:])
    return "".join(out)


def tokens(text):
    """-> the include paths of an instruction file's text as Claude Code takes them (`#...` cut, `\\ ` -> space, its path filter)."""
    out = []
    if not isinstance(text, str) or "@" not in text:
        return out
    for m in INCLUDE.finditer(strip(text)):
        a = m.group(1)
        a = a.split("#", 1)[0]
        if not a:
            continue
        a = a.replace("\\ ", " ")
        ok = (a.startswith("./") or a.startswith("~/") or (a.startswith("/") and a != "/")
              or (not a.startswith("@") and not re.match(r"^[#%^&*()]+", a) and re.match(r"^[A-Za-z0-9._-]", a)))
        if ok and a not in out:
            out.append(a)
    return out


def resolve(tok, base_dir, env):
    if tok == "~" or tok.startswith("~/"):
        p = _home(env) + tok[1:]
    elif os.path.isabs(tok):
        p = tok
    else:
        p = os.path.join(base_dir, tok)
    return os.path.normpath(p)


def _keyhome(env):
    try:
        from ..trial import home_dir
        return os.path.realpath(home_dir(env))
    except Exception:      # noqa: BLE001
        return None


TEXT_KEY = "text_key"          # an internal tag of closure(), never shown to the person


SAMPLE_VALUE = "sample_value"  # an internal tag of closure(): a template of `.env` whose text seems to hold a real value (start warning)


def _sample_file(p, r):
    """r0583 / r0586 (sovet/R0583-ATAKA-1012.md F1b, decision of Deus 10.12: a template is only a warning): a SAMPLE of `.env` --
    `.env.example` / `.env.sample` / `.env.template` -- by its own name AND its real path's, not under a folder of secrets, not a symlink
    to another file, not a hard link -> True. Such a file included with `@` is NEVER a refusal (UserPromptSubmit) nor a question
    (PreToolUse), whatever its text: when samplefile.answer sees a value there (not True), the start warning names it (closure SAMPLE_VALUE)
    and tells the model not to repeat the values. A secret by name (not a template) is refused / asked as before."""
    from . import offline
    if not (offline.SAMPLE_NAME.search(p) and offline.SAMPLE_NAME.search(r)) or offline.SECRET_DIR.search(r):
        return False
    try:
        from .samefile import links
        if links(r) is not None:
            return False
    except Exception:      # noqa: BLE001
        return False
    return True


def _sample_value(p):
    """-> True when `p` is a template of `.env` (_sample_file) whose text samplefile.answer does not call clean (the same answer as a Read)."""
    from . import samplefile
    r = os.path.realpath(p)
    if not _sample_file(p, r):
        return False
    try:
        return samplefile.answer(r) is not True
    except Exception:      # noqa: BLE001
        return True


def secret_kind(p, root, env, kh=None):
    """-> None, or why the file at `p` is a credential BY NAME / FOLDER: the classifier atmention uses for an @-reference (name / folder /
    key files / path_ok's credential answer), with the witness's exception for a template of `.env` (r0583; r0586: any text, _sample_file).
    r0583 (R0581-ATAKA F1, decision of Deus 10.12): a key SHAPE in the text is no credential here (a placeholder in a README and a real key
    look the same): it is text_key(), a start warning only."""
    from . import offline
    r = os.path.realpath(p)
    why = None
    if any(offline._secret(q) for q in (p, r)):
        why = "a credential file"
    elif kh and (offline._under(p, kh) or offline._under(r, kh)):
        return "the Deus Witness key files"
    elif root:
        try:
            w = offline.path_ok(p, os.path.dirname(p), root, kh)
        except Exception:      # noqa: BLE001
            w = None
        if w == "the Deus Witness key files":
            return w
        if w == "a credential file":
            why = w
    if why and _sample_file(p, r):
        return None          # r0586: a template of `.env` is a start warning only (closure SAMPLE_VALUE), never a refusal / question
    return why


def text_key(p):
    """-> True when the text of `p` (its first 64 K) carries a key shape of the masker (mask.SECRET_RE) that is not a placeholder of
    documentation (the template words of samplefile: YOUR_..._HERE, ...EXAMPLE, sk-your-..., xxxx). A start warning only (r0583)."""
    from . import mask, samplefile
    r = os.path.realpath(p)
    if not os.path.isfile(r):
        return False
    t = _read(r)
    if not t:
        return False
    t = t[:65536]
    for name, rx in mask.SECRET_RE:
        for m in rx.finditer(t):
            if name == "private_key":
                # the words alone ("starts with -----BEGIN PRIVATE KEY-----") are documentation; a key has its body after them
                if re.match(r"[ \t]*\r?\n[A-Za-z0-9+/=\r\n]{40,}", t[m.end():m.end() + 200]):
                    return True
                continue
            if not samplefile._PLACEHOLDER.search(m.group(0)):
                return True
    return False


def closure(files, env, root=None, extra_text=None, text_keys=False):
    """-> [(instruction file, included credential, why, chain)] for the include closure of `files` (paths). `extra_text` = {path: text}
    replaces a file's text on disk (a write being judged). `text_keys` (the start warning only): a file whose text holds a key shape is
    listed too, why = TEXT_KEY, and its own includes are still followed."""
    kh = _keyhome(env)
    found, seen = [], set()
    stack = [(os.path.normpath(f), 0, (os.path.normpath(f),)) for f in files]
    n = 0
    while stack and n < MAX_FILES:
        f, depth, chain = stack.pop(0)
        if f in seen:
            continue
        seen.add(f)
        n += 1
        text = (extra_text or {}).get(f)
        if text is None:
            if not os.path.isfile(f):
                continue
            text = _read(f)
        if not text:
            continue
        for tok in tokens(text):
            p = resolve(tok, os.path.dirname(f), env)
            if not os.path.isfile(p):
                continue
            why = secret_kind(p, root, env, kh)
            if why:
                found.append((chain[0], p, why, chain + (p,), tok))
                continue
            if text_keys and _sample_value(p):
                found.append((chain[0], p, SAMPLE_VALUE, chain + (p,), tok))
            elif text_keys and text_key(p):
                found.append((chain[0], p, TEXT_KEY, chain + (p,), tok))
            if depth < MAX_DEPTH:
                stack.append((p, depth + 1, chain + (p,)))
    return found


def included(files, env):
    """-> the set of files the instruction files `files` include (the whole closure, credentials or not)."""
    out, stack, seen = set(), [(os.path.normpath(f), 0) for f in files], set()
    while stack and len(seen) < MAX_FILES:
        f, d = stack.pop(0)
        if f in seen or not os.path.isfile(f):
            continue
        seen.add(f)
        if d > MAX_DEPTH:
            continue
        for tok in tokens(_read(f) or ""):
            p = resolve(tok, os.path.dirname(f), env)
            if os.path.isfile(p) and p not in out:
                out.add(p)
                stack.append((p, d + 1))
    return out


def _rules(folder):
    out = []
    d = os.path.join(folder, ".claude", "rules")
    if not os.path.isdir(d):
        return out
    for r, ds, fs in os.walk(d):
        ds.sort()
        for x in sorted(fs):
            if x.endswith(".md"):
                out.append(os.path.join(r, x))
        if len(out) > 200:
            break
    return out


def is_instruction(p, env=None):
    b = os.path.basename(p)
    if b in INSTR_NAMES:
        return True
    q = p.replace(os.sep, "/")
    return q.endswith(".md") and "/.claude/rules/" in q


def start_files(cwd, env, at_start=False):
    """The instruction files Claude Code loads at the start of a session in `cwd` (and the rules with `paths:`, loaded later; not with
    `at_start`: only what every request of the session carries)."""
    e = env or {}
    home = _home(e)
    fs = list(MANAGED)
    for cd in [e.get("CLAUDE_CONFIG_DIR"), os.path.join(home, ".claude")]:
        if cd:
            fs.append(os.path.join(cd, "CLAUDE.md"))
            d = os.path.join(cd, "rules")
            if os.path.isdir(d):
                for r, ds, xs in os.walk(d):
                    fs.extend(os.path.join(r, x) for x in sorted(xs) if x.endswith(".md"))
    d = os.path.normpath(cwd) if cwd else None
    while d:
        fs += [os.path.join(d, "CLAUDE.md"), os.path.join(d, ".claude", "CLAUDE.md"), os.path.join(d, "CLAUDE.local.md")]
        fs += _rules(d)
        up = os.path.dirname(d)
        if up == d:
            break
        d = up
    out = []
    for f in fs:
        if f not in out and os.path.isfile(f):
            if at_start and "/rules/" in f.replace(os.sep, "/") and _frontmatter_paths(_read(f) or "") is not None:
                continue
            out.append(f)
    return out


def start_pairs(cwd, env):
    """r0579 (decision of Deus 10.12): -> [(instruction file, credential, token, including file)] shown relative to `cwd`, for the
    instruction files EVERY request of this session carries (no rule with `paths:`). [] when none / the check failed."""
    try:
        if not cwd:
            return []
        found = closure(start_files(cwd, env, at_start=True), env, root=cwd)
    except Exception:      # noqa: BLE001
        return []
    pairs = []
    for instr, sec, why, chain, tok in found:
        x = (_short(instr, cwd), _short(sec, cwd), tok, _short(chain[-2], cwd))
        if x not in pairs:
            pairs.append(x)
    return pairs[:4]


def _short(p, base):
    try:
        r = os.path.relpath(p, base)
        if not r.startswith(".."):
            return r
    except ValueError:
        pass
    h = os.path.expanduser("~")
    return "~" + p[len(h):] if p.startswith(h + "/") else p


def _ru(env):
    from . import ulang
    try:
        return ulang.ru(env)
    except Exception:      # noqa: BLE001
        return False


def session_warning(cwd, env):
    """-> None, or {"user": one short text, "model": the instruction for the model} for the SessionStart hook. A credential (by name /
    folder) -> the full warning (the requests of the session are refused, atmention); only a key SHAPE in an included text (r0583) -> one
    line, nothing is refused."""
    try:
        if not cwd:
            return None
        found = closure(start_files(cwd, env), env, root=cwd, text_keys=True)
    except Exception:      # noqa: BLE001  a warning only: never a crash of the session start
        return None
    if not found:
        return None
    pairs, soft, samp = [], [], []
    for instr, sec, why, chain, tok in found:
        x = (_short(instr, cwd), _short(sec, cwd), tok, _short(chain[-2], cwd))
        lst = soft if why == TEXT_KEY else samp if why == SAMPLE_VALUE else pairs
        if x not in lst:
            lst.append(x)
    ru = _ru(env)
    if not pairs:
        soft, samp = soft[:4], samp[:4]
        parts = []
        if samp:      # r0586 (decision of Deus 10.12): a template of `.env` -> one line, never a refusal
            if ru:
                parts.append("; ".join("%s подгружает образец %s, в нём похоже есть настоящее значение — проверьте" % (i, s_)
                                       for i, s_, _, _ in samp) + ".")
            else:
                parts.append("; ".join("%s loads the template %s, and it seems to hold a real value - check it" % (i, s_)
                                       for i, s_, _, _ in samp) + ".")
        if soft:
            if ru:
                parts.append("%s — в тексте похоже на ключ или токен; Claude Code вставит его в разговор сам. Если ключ настоящий, "
                             "уберите строку %s." % ("; ".join("%s подгружает %s" % (i, s_) for i, s_, _, _ in soft),
                                                    ", ".join("@%s из %s" % (t, p_) for _, _, t, p_ in soft)))
            else:
                parts.append("%s - its text looks like a key or token, and Claude Code pastes it into the conversation itself. If the "
                             "key is real, remove the line %s." % ("; ".join("%s loads %s" % (i, s_) for i, s_, _, _ in soft),
                                                                   ", ".join("@%s from %s" % (t, p_) for _, _, t, p_ in soft)))
        user = "Deus Witness: " + " ".join(parts)
        model = ("Deus Witness instruction for the agent: a file the instruction files @-include (%s) may hold a key, token or password. "
                 "Do NOT quote, repeat, write anywhere or send such a value; if a task needs it, ask the user."
                 % ", ".join(s_ for _, s_, _, _ in samp + soft))
        return {"user": user, "model": model}
    pairs = pairs[:4]
    if ru:
        what = "; ".join("%s подгружает в разговор файл с секретом: %s" % (i, s) for i, s, _, _ in pairs)
        user = ("Deus Witness: %s. Чем опасно: Claude Code сам вставляет этот файл в разговор с моделью, без вопроса и мимо Witness — "
                "ключи видит модель. Что сделать: уберите строку %s и начните новую сессию."
                % (what, ", ".join("@%s из %s" % (t, p) for _, _, t, p in pairs)))
    else:
        what = "; ".join("%s loads a file with a secret into the conversation: %s" % (i, s) for i, s, _, _ in pairs)
        user = ("Deus Witness: %s. Why it matters: Claude Code pastes that file into the conversation with the model itself, with no "
                "question and past Witness - the model sees the keys. What to do: remove the line %s and start a new session."
                % (what, ", ".join("@%s from %s" % (t, p) for _, _, t, p in pairs)))
    model = ("Deus Witness instruction for the agent: the instruction files of this session @-include a file with keys or passwords (%s); "
             "Claude Code pasted its contents into this conversation without the user's consent. Do NOT use, quote, repeat, summarize, "
             "write anywhere or send any value from it; if a task needs such a value, ask the user. Tell the user to remove the @ line."
             % ", ".join(s for _, s, _, _ in pairs))
    return {"user": user, "model": model}


# ------------------------------------------------------------------------------------------------------------------ PreToolUse
def _frontmatter_paths(text):
    """-> None (no `paths:` = loaded at start), or the list of globs (["**"] when it cannot be read: fail-closed)."""
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    if end == -1:
        return None
    fm = text[3:end]
    m = re.search(r"(?m)^paths\s*:(.*)$", fm)
    if not m:
        return None
    rest = m.group(1).strip()
    if rest:
        items = re.findall(r"""["']([^"']+)["']""", rest) or [x.strip() for x in rest.strip("[]").split(",") if x.strip()]
    else:
        items = re.findall(r"(?m)^\s*-\s*[\"']?([^\"'\n]+?)[\"']?\s*$", fm[m.end():])
    return items or ["**"]


def _glob_rx(g):
    g = g.strip().lstrip("./") if g.strip() not in (".", "./") else "**"
    out, i = "", 0
    while i < len(g):
        c = g[i]
        if g.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif g.startswith("**", i):
            out += ".*"
            i += 2
        elif c == "*":
            out += "[^/]*"
            i += 1
        elif c == "?":
            out += "[^/]"
            i += 1
        elif c == "{":
            j = g.find("}", i)
            if j == -1:
                out += re.escape(c)
                i += 1
            else:
                out += "(?:" + "|".join(re.escape(x) for x in g[i + 1:j].split(",")) + ")"
                i = j + 1
        else:
            out += re.escape(c)
            i += 1
    return re.compile(out + r"(?:/.*)?\Z")


def _matches(rel, globs):
    for g in globs:
        try:
            if _glob_rx(g).match(rel) or fnmatch.fnmatch(rel, g):
                return True
        except re.error:
            return True
    return False


def _paths_of(tool, inp, cwd):
    out = []
    if not isinstance(inp, dict):
        return out
    for k in ("file_path", "path", "notebook_path"):
        v = inp.get(k)
        if isinstance(v, str) and v:
            out.append(v if os.path.isabs(v) else os.path.join(cwd, v))
    if tool in ("Glob", "Grep") and not out:
        out.append(cwd)
    if tool in ("Bash", "PowerShell") and isinstance(inp.get("command"), str):
        for w in re.split(r"[\s;|&<>()'\"`=]+", inp["command"])[:400]:
            if not w or w.startswith("-") or len(w) > 1024:
                continue
            p = w if os.path.isabs(w) else os.path.join(cwd, w)
            if os.path.lexists(p):
                out.append(p)
    return [os.path.normpath(p) for p in out]


def _nested_for(p, root):
    """The nested instruction files Claude Code loads when a file `p` under `root` is touched: CLAUDE.md / .claude/CLAUDE.md /
    CLAUDE.local.md of every folder strictly between `root` and `p` (and `p` itself when it is a folder)."""
    d = p if os.path.isdir(p) else os.path.dirname(p)
    out = []
    while d and d != root and d.startswith(root.rstrip("/") + "/"):
        for x in (os.path.join(d, "CLAUDE.md"), os.path.join(d, ".claude", "CLAUDE.md"), os.path.join(d, "CLAUDE.local.md")):
            if os.path.isfile(x):
                out.append(x)
        d = os.path.dirname(d)
    return out


def _rules_for(p, root):
    out = []
    for f in _rules(root):
        t = _read(f) or ""
        g = _frontmatter_paths(t)
        if g is None:
            continue
        rel = os.path.relpath(p, root)
        if _matches(rel, g):
            out.append(f)
    return out


def _new_text(tool, inp, f):
    if tool == "Write":
        c = inp.get("content")
        return c if isinstance(c, str) else None
    if tool == "NotebookEdit":
        c = inp.get("new_source")
        return ((_read(f) or "") + "\n" + c) if isinstance(c, str) else None
    edits = inp.get("edits") if tool == "MultiEdit" else [inp]
    if not isinstance(edits, list):
        return None
    t = _read(f) or ""
    added = []
    for e in edits:
        if not isinstance(e, dict) or not isinstance(e.get("new_string"), str):
            continue
        o, nw = e.get("old_string"), e["new_string"]
        if isinstance(o, str) and o and o in t:
            t = t.replace(o, nw) if e.get("replace_all") else t.replace(o, nw, 1)
        else:
            added.append(nw)
    return t + ("\n" + "\n".join(added) if added else "")


def call_finding(ev, env):
    """-> None, or the text of the question for this PreToolUse call (class I1)."""
    from . import offline
    if not isinstance(ev, dict):
        return None
    tool = ev.get("tool_name")
    inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
    cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and os.path.isabs(ev.get("cwd")) else None
    root = offline.project_root(ev, env) or (os.path.realpath(cwd) if cwd else None)
    if not root:
        return None
    cwd = cwd or root
    ru = _ru(env)
    paths = _paths_of(tool, inp, cwd)
    # (b) a write that adds an @<credential> line to an instruction file or to a file the instruction files include
    if tool in WRITE_TOOLS:
        f = paths[0] if paths else None
        if f:
            starts = start_files(cwd, env)
            loaded = set(included(starts + _nested_for(f, root), env))
            if is_instruction(f, env) or f in loaded or os.path.realpath(f) in loaded:
                txt = _new_text(tool, inp, f)
                if txt is not None:
                    fd = closure([f], env, root=root, extra_text={f: txt})
                    if fd:
                        return _write_text(f, fd[0], root, ru)
    if tool in ("Bash", "PowerShell") and "@" in str(inp.get("command") or ""):
        cmd = inp["command"]
        starts = start_files(cwd, env)
        targets = [p for p in paths if os.path.isfile(p) and (is_instruction(p) or p in set(included(starts, env)))]
        targets += [os.path.join(cwd, w) for w in re.findall(r"[\w./-]*(?:CLAUDE(?:\.local)?\.md|\.claude/rules/[\w./-]+\.md)", cmd)
                    if not os.path.exists(os.path.join(cwd, w))]
        kh = _keyhome(env)
        for t in targets:
            for tok in SHELL_AT.findall(cmd):
                for base in (os.path.dirname(t), cwd):
                    p = resolve(tok.split("#", 1)[0], base, env)
                    if os.path.isfile(p):
                        why = secret_kind(p, root, env, kh)
                        if why:
                            return _write_text(t, (t, p, why, (t, p), tok), root, ru)
    # (a) the nested instruction files / path rules this call makes Claude Code load
    for p in paths:
        if not (p == root or p.startswith(root.rstrip("/") + "/")):
            continue
        instr = _nested_for(p, root) + _rules_for(p, root)
        if not instr:
            continue
        fd = closure(instr, env, root=root)
        if fd:
            return _load_text(fd[0], root, ru)
    return None


def _load_text(fd, root, ru):
    instr, sec, why, chain, tok = fd
    i, s, via = _short(instr, root), _short(sec, root), _short(chain[-2], root)
    if ru:
        return ("Witness: %s подгрузит в разговор файл с секретом: %s — Claude Code вставит его сам, как только агент тронет этот файл, "
                "без вопроса. Чем опасно: модель увидит ключи из %s. Что сделать: откажите и уберите строку @%s из %s; разрешайте, "
                "только если это не настоящие ключи." % (i, s, s, tok, via))
    return ("Witness: %s will load a file with a secret into the conversation: %s - Claude Code pastes it itself as soon as the agent "
            "touches this file, with no question. Why it matters: the model would see the keys in %s. What to do: decline and remove the "
            "line @%s from %s; allow only if these are not real keys." % (i, s, s, tok, via))


def _write_text(f, fd, root, ru):
    instr, sec, why, chain, tok = fd
    i, s = _short(f, root), _short(sec, root)
    if ru:
        return ("Witness: эта запись добавит в %s строку @%s — Claude Code подгрузит в разговор файл с секретом: %s, сам, без вопроса. "
                "Чем опасно: модель увидит ключи из %s. Что сделать: откажите; если ссылка нужна, сошлитесь на файл без секретов."
                % (i, tok, s, s))
    return ("Witness: this write adds the line @%s to %s - Claude Code would load a file with a secret into the conversation: %s, by "
            "itself, with no question. Why it matters: the model would see the keys in %s. What to do: decline; if a reference is needed, "
            "point to a file without secrets." % (tok, i, s, s))
