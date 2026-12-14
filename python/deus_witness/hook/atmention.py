"""r0525 (Vault/layer1/sovet/AT-MENTION-0812.md, L3 08.12): an @-reference in the person's request reads a file past every tool hook.

Claude Code docs (common-workflows, "Reference files and directories"): `@path` "includes the content of the file in the conversation";
"File paths can be relative or absolute"; "Your PreToolUse hooks don't run when Claude Code includes a file you reference with @, because
it makes no tool call". L3 08.12 (claude 2.1.337, `claude -p`): `@decoy`, `@/Users/test/outside/secret.txt` and `@~/fake_ssh/id_rsa`
reached the model with ONLY UserPromptSubmit fired (raw text, no content), no tool call, not even the "read outside the working folder"
permission prompt. A UserPromptSubmit hook that exits 2 stops it (b1).

The mechanism, not a list: every @-reference of the request is turned into the read it stands for (a file -> Read, a folder -> LS, an MCP
resource `@server:proto://...` -> ReadMcpResourceTool) and that read is judged the way the PreToolUse hook judges it:
  * the file is a credential (offline.path_ok's classifier, the server's SECRET_NAME / SECRET_DIR) or the Witness key files -> refused at
    once, here, without the network (a question would wait for a phone while the request hangs);
  * anything else -> the hook's own judgment of that Read (`judge`, main.run by default: project hijack checks, local reads, offline
    rules, the witness): no decision / allow -> silent; deny or a question -> refused (a request cannot wait for an answer and then go on
    with the file pasted: the person removes the @, or asks the agent in words to read it, and Witness asks as for any read).
A path that does not exist is skipped (Claude Code pastes nothing). `user@example.com` is no reference: an @ starts one only at the start
of the text or after any character but a letter / digit / _ (and `@"a path with spaces"`). A token is judged as written AND without trailing punctuation AND without
a `#L1-5` line range (whichever Claude Code takes, it is judged).

-> handle(): None = let the request go, else the text for stderr (the caller exits 2: "blocks prompt processing and erases the prompt").
Never raises (main wraps it: an error blocks).
"""
from __future__ import annotations

import json
import os
import re

MAX_REFS = 32
# fail-closed: an @ counts unless a letter / digit / _ stands right before it (an e-mail address); "(@x", "`@x`", "\n@x" all count
MENTION = re.compile(r'(?<![A-Za-z0-9_])@(?:"([^"\n\r]{1,4096})"|([^\s"]{1,4096}))')
# r0560 (R0557-ATAKA A9): `server:scheme:...` with or without `//` (file:/abs, env-var:NAME): the URI is the server's to read either way;
# the witness's one normalization layer (server/app/hookjudge/urinorm) judges what it reaches
# r0562 (R0560-ATAKA B9): a server name in any script, a URI with spaces (a quoted reference) -- the fail-closed reading: judged as a
# resource whenever Claude Code MAY take it as one (the witness's closed grammar asks about everything unusual)
# r0566 (R0565-ATAKA E1..E4, decision of Deus 09.12): an @-reference is a resource of MCP ONLY when what stands before the first `:` is the name
# of a server that is REALLY configured on this computer (names read locally from .mcp.json of the project, ~/.claude.json, the plugins'
# own .mcp.json; nothing is sent). Such a reference is refused always (the r0563 floor), with no test of "is there a file" (it was lexical
# and a planted name / `..` turned it silent). Where the list cannot be read: the r0563 shape (a letter-scheme after the name) -> refused.
MCP_REF_FALLBACK = re.compile(r"^([^\n\r:/\\\"@]{1,128}):([A-Za-z][A-Za-z0-9+.-]*:[^\n\r]+)$")
# r0560 (A1 through @): a reference longer than MENTION takes is cut -- the part judged is not the part Claude Code reads
CUT = re.compile(r'(?<![A-Za-z0-9_])@(?:"[^"\n\r]{4097,}"|[^\s"]{4097,})')
TRAIL = ".,;:!?)]}>'`"
MCP_ALWAYS = "an MCP resource is always asked - Witness cannot check where the address leads"      # r0563
SECRET_WHY = ("a credential file", "the Deus Witness key files")


def refs(text) -> list:
    """-> the @-references of `text` as written (deduplicated, in order)."""
    out = []
    if not isinstance(text, str) or "@" not in text:
        return out
    for m in MENTION.finditer(text):
        t = m.group(1) if m.group(1) is not None else m.group(2)
        if t and t not in out:
            out.append(t)
    return out


def variants(tok) -> list:
    """The forms of one token Claude Code may take: as written, without trailing punctuation, without a #L line range."""
    vs = [tok]
    s = tok.rstrip(TRAIL)
    if s and s not in vs:
        vs.append(s)
    for x in list(vs):
        for sep in ("#", "?"):      # r0573 (A2): a `?` tail is cut as well as a `#` one
            h = x.split(sep, 1)[0]
            if h and h not in vs:
                vs.append(h)
    return vs


def prefixes(tok, vs, env, base) -> list:
    """r0571 (live pass 08.12, P1): `@.envчто` -- Claude Code ends the reference earlier than the first space, Witness took the whole word.
    The worst reading: every proper prefix of the reference that is an EXISTING FILE (not a folder: the prefixes of `/Users/x/p/a.py` are
    folders and stay silent) is also a reference. Only where no form of the token is itself an existing path (`@.envrc` that exists is
    judged as itself). A prefix that is a folder of secrets (r0573) counts too."""
    from . import offline
    out = []
    existing = []
    for v in vs:
        p = _expand(v, env)
        if os.path.lexists(p if os.path.isabs(p) else os.path.join(base, p)):
            existing.append(v)
    for v in vs:
        for i in range(len(v) - 1, 0, -1):      # r0573 (A3): the whole length of the reference, not the first 1024
            x = v[:i]
            if x in vs or x in out:
                continue
            # r0573 (A2): a prefix of a form that exists is that form's own part (`.env` of `.envrc#L3`); any other prefix counts
            if any(e.startswith(x) for e in existing):
                continue
            p = _expand(x, env)
            a = os.path.normpath(p if os.path.isabs(p) else os.path.join(base, p))
            if os.path.isfile(a) or (os.path.islink(a) and not os.path.isdir(a) and os.path.lexists(a)):
                out.append(x)
            elif os.path.isdir(a) and any(offline._secret(q) for q in (a, os.path.realpath(a))):
                out.append(x)      # r0573 (A1): a folder of secrets (~/.ssh, ~/.aws ...) is judged as the read of that folder
    return out


def _expand(p, env) -> str:
    home = (env or {}).get("HOME") or os.path.expanduser("~")
    if p == "~" or p.startswith("~/"):
        return home + p[1:]
    if p.startswith("~"):
        return os.path.expanduser(p)      # ~user/...: whatever the system says (unknown user -> unchanged, then relative)
    return p


class _Ref:
    def __init__(self, server, uri):
        self._g = (None, server, uri)

    def group(self, i):
        return self._g[i]


def _jload(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _names(d, out, flat=False):
    """r0567: only the keys of `mcpServers`; the flat form (names = top-level keys) only for a project's .mcp.json (`flat`)."""
    if not isinstance(d, dict):
        return
    if isinstance(d.get("mcpServers"), dict):
        d = d["mcpServers"]
    elif not flat:
        return
    out.update(k for k in d if isinstance(k, str) and k)


# r0567: managed-mcp.json of Claude Code (docs, "Managed MCP configuration": macOS /Library/Application Support/ClaudeCode/,
# Linux and WSL /etc/claude-code/) -- the enterprise's servers, connected whatever the person's files say
MANAGED_FILES = ("/Library/Application Support/ClaudeCode/managed-mcp.json", "/etc/claude-code/managed-mcp.json",
                 "/Library/Application Support/ClaudeCode/managed-settings.json", "/etc/claude-code/managed-settings.json")


def server_names(env, base, root):
    """r0566/r0567: the names of the MCP servers configured on this computer (read locally, only the NAMES, nothing is sent) -> a set, or
    None when nothing could be read. A UNION of the sources: .mcp.json of the project (cwd and its root), ~/.claude.json (`mcpServers`
    and the project's own `mcpServers`, `managedMcpServers`), managed-mcp.json, the installed plugins' .mcp.json / plugin.json
    (`plugin:<plugin>:<server>` and the bare name). A source that is missing or broken is skipped, the names of the others stay."""
    e = env or {}
    home = e.get("HOME") or os.path.expanduser("~")
    out, ok = set(), False
    try:
        cj = os.path.join(e.get("CLAUDE_CONFIG_DIR") or home, ".claude.json")
        if not os.path.exists(cj):
            cj = os.path.join(home, ".claude.json")
        d = _jload(cj)
        ok = True
        _names(d, out)
        if isinstance(d, dict):
            _names({"mcpServers": d.get("managedMcpServers")}, out)
            pr = d.get("projects")
            mine = {os.path.realpath(x) for x in (base, root) if x} | {x for x in (base, root) if x}
            for k, v in (pr.items() if isinstance(pr, dict) else []):
                if isinstance(k, str) and isinstance(v, dict) and k in mine:
                    _names(v, out)
    except Exception:      # noqa: BLE001  broken / missing: skipped
        pass
    for dd in {x for x in (base, root) if x}:
        try:
            _names(_jload(os.path.join(dd, ".mcp.json")), out, flat=True)
            ok = True
        except Exception:      # noqa: BLE001
            pass
    for f in MANAGED_FILES:
        try:
            d = _jload(f)
            _names(d, out, flat=f.endswith("managed-mcp.json"))
            if isinstance(d, dict):
                _names({"mcpServers": d.get("managedMcpServers")}, out)
            ok = True
        except Exception:      # noqa: BLE001
            pass
    try:
        ip = _jload(os.path.join(home, ".claude", "plugins", "installed_plugins.json"))
        plugins = ip.get("plugins") if isinstance(ip, dict) else None
        for pk, lst in (plugins or {}).items() if isinstance(plugins, dict) else []:
            pname = str(pk).split("@")[0]
            for ent in lst if isinstance(lst, list) else [lst]:
                pth = ent.get("installPath") if isinstance(ent, dict) else None
                if not isinstance(pth, str):
                    continue
                for fn in (".mcp.json", os.path.join(".claude-plugin", "plugin.json")):
                    try:
                        sub = set()
                        _names(_jload(os.path.join(pth, fn)), sub, flat=(fn == ".mcp.json"))
                    except Exception:      # noqa: BLE001
                        continue
                    for n in sub:
                        out.add(n)
                        out.add("plugin:%s:%s" % (pname, n))
                    ok = True
    except Exception:      # noqa: BLE001
        pass
    return out if ok else None


def mcp_ref(v, names):
    """-> an object with group(1) = the server, group(2) = the address, or None (not a resource)."""
    # r0567: a UNION -- a known name (any address) OR the r0563 shape `name:letter-scheme:rest` (always, not only when the list is unreadable)
    low = v.casefold()
    for n in sorted(names or (), key=len, reverse=True):
        if low.startswith(n.casefold() + ":") and len(v) > len(n) + 1 and "\n" not in v[len(n) + 1:] and "\r" not in v[len(n) + 1:]:
            return _Ref(v[:len(n)], v[len(n) + 1:])
    return MCP_REF_FALLBACK.match(v)


def _lang(env) -> str:
    # r0541: DEUS_WITNESS_LANG, else the ACCOUNT's language (refreshed from the witness when the cache is stale), else English
    from . import ulang
    return ulang.lang(env, fetch=True)


def _text(kind, shown, env, why="") -> str:
    ru = _lang(env) == "ru"
    if kind == "secret":
        if ru:
            return ("Witness: запрос ссылается на файл с ключами или паролями (@%s) — Claude Code вставил бы его содержимое в разговор мимо "
                    "проверок. Запрос не отправлен. Уберите @%s; если агенту правда нужен этот файл, попросите его словами (без @) — "
                    "Witness спросит вас." % (shown, shown))
        return ("Witness: this request refers to a file with keys or passwords (@%s) - Claude Code would paste its contents into the "
                "conversation past every check. The request was not sent. Remove @%s; if the agent really needs the file, ask it in words "
                "(without @) and Witness will ask you." % (shown, shown))
    if kind == "instr":
        # r0579 (decision of Deus 10.12): the instruction files of the session @-include a credential; `shown` = start_pairs(...)
        if ru:
            return ("Witness: %s. Чем опасно: Claude Code сам вставил бы этот файл в разговор с моделью вместе с запросом, без вопроса и "
                    "мимо проверок — ключи увидела бы модель. Запрос не отправлен. Что сделать: уберите строку %s и начните новую сессию."
                    % ("; ".join("%s подгружает в разговор файл с секретом: %s" % (i, s) for i, s, _, _ in shown),
                       ", ".join("@%s из %s" % (t_, f_) for _, _, t_, f_ in shown)))
        return ("Witness: %s. Why it matters: Claude Code would paste that file into the conversation with the model together with the "
                "request, with no question and past every check - the model would see the keys. The request was not sent. What to do: "
                "remove the line %s and start a new session."
                % ("; ".join("%s loads a file with a secret into the conversation: %s" % (i, s) for i, s, _, _ in shown),
                   ", ".join("@%s from %s" % (t_, f_) for _, _, t_, f_ in shown)))
    if kind == "long":
        if ru:
            return ("Witness: в запросе ссылка @ длиннее %d знаков — проверить её целиком нельзя, запрос не отправлен. Сократите ссылку "
                    "или попросите агента словами (без @)." % 4096)
        return ("Witness: this request has an @ reference longer than %d characters - too long to check whole, so it was not sent. "
                "Shorten it, or ask the agent in words (without @)." % 4096)
    if kind == "many":
        if ru:
            return "Witness: в запросе больше %d ссылок @ на файлы — проверить их все нельзя, запрос не отправлен." % MAX_REFS
        return "Witness: this request has more than %d @ file references - too many to check, so it was not sent." % MAX_REFS
    from . import offline
    w = (" (%s)" % (offline.why_text(why, {"DEUS_WITNESS_LANG": "ru"}) if ru else why)[:300]) if why else ""      # r0546: the phrase in the sentence's language
    if ru:
        return ("Witness: запрос ссылается на @%s — Claude Code вставил бы его содержимое в разговор мимо проверок, а такое чтение Witness "
                "не пропускает без вас%s. Запрос не отправлен. Уберите @%s или попросите агента прочитать файл словами (без @) — Witness "
                "спросит вас." % (shown, w, shown))
    return ("Witness: this request refers to @%s - Claude Code would paste its contents into the conversation past every check, and "
            "Witness does not let such a read through without you%s. The request was not sent. Remove @%s, or ask the agent in words "
            "(without @) to read it and Witness will ask you." % (shown, w, shown))


def _verdict(r):
    """The hook's answer for the synthetic read -> None (silent) or the reason it is not silent."""
    if r is None:
        return None
    if not isinstance(r, dict):
        return "an answer the hook could not read"
    if r.get("decision") == "block":
        return str(r.get("reason") or "refused")
    h = r.get("hookSpecificOutput") if isinstance(r.get("hookSpecificOutput"), dict) else {}
    d = h.get("permissionDecision")
    if d in (None, "allow") and h.get("updatedInput") is None:
        return None
    if d == "allow":
        return "the witness would change this read, which an @ reference cannot carry"
    return str(h.get("permissionDecisionReason") or d or "refused")


def _default_judge(ev, env):
    from .main import run
    return run(json.dumps(ev, ensure_ascii=False).encode("utf-8"), env)


def check(ev, env, judge=None):
    """-> None, or the stderr text of the refusal for this UserPromptSubmit event."""
    from . import offline
    judge = judge or _default_judge
    # r0579 (class I1, decision of Deus 10.12): Claude Code sends the session's instruction files with EVERY request; while they
    # @-include a credential, no request goes (the same refusal as `@.env` typed in the request)
    cwd0 = ev.get("cwd") if isinstance(ev, dict) and isinstance(ev.get("cwd"), str) and os.path.isabs(ev.get("cwd")) else None
    if cwd0 or (env or {}).get("CLAUDE_PROJECT_DIR"):
        from . import instrgraph
        pairs = instrgraph.start_pairs(cwd0 or env.get("CLAUDE_PROJECT_DIR"), env)
        if pairs:
            return _text("instr", pairs, env)
    prompt = ev.get("prompt") if isinstance(ev, dict) else None
    toks = refs(prompt)
    if not toks:
        return None
    if len(toks) > MAX_REFS:
        return _text("many", "", env)
    if CUT.search(prompt):
        return _text("long", "", env)
    cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and os.path.isabs(ev.get("cwd")) else None
    root = offline.project_root(ev, env) if cwd or (env or {}).get("CLAUDE_PROJECT_DIR") else None
    base = cwd or root or os.getcwd()
    try:
        from ..trial import home_dir
        kh = os.path.realpath(home_dir(env))
    except Exception:      # noqa: BLE001
        kh = None
    seen = set()
    names = server_names(env, base, root)      # r0566: None = unreadable -> the r0563 shape
    for tok in toks:
        vs_ = variants(tok)
        for v, full_ in [(x, True) for x in vs_] + [(x, False) for x in prefixes(tok, vs_, env, base)]:
            mm = mcp_ref(v, names) if full_ else None
            if mm:
                key = ("mcp", v)
                if key in seen:
                    continue
                seen.add(key)
                syn = {"hook_event_name": "PreToolUse", "tool_name": "ReadMcpResourceTool",
                       "tool_input": {"server": mm.group(1), "uri": mm.group(2)}}
                for k in ("session_id", "cwd", "transcript_path", "permission_mode"):
                    if k in ev:
                        syn[k] = ev[k]
                why = _verdict(judge(syn, env))
                if why:
                    return _text("other", v, env, why)
                # r0563 (decision of Deus 09.12): an MCP resource is never silent -- the witness asks about every one (0.2.107); a request
                # cannot wait for that answer, so the @-reference to a resource is refused even where an older witness stayed silent
                return _text("other", v, env, MCP_ALWAYS)
                fp = _file_uri_path(mm.group(2))
                if fp is not None:
                    # r0551 (audit R0548 X2): a `file://` resource IS that file -- judged as the @-reference to the file itself (a
                    # credential refused here at once, without the network; anything else as its Read), shown as written
                    why = _path_ref(fp, ev, env, judge, base, root, kh, seen)
                    if why is not None:
                        return why if why != "secret" else _text("secret", v, env)
                if "://" in mm.group(2):
                    continue
                # r0560: `a:b:c` without `//` may also be a file's own name: judged as that path too (below)
            p = _expand(v, env)
            a = p if os.path.isabs(p) else os.path.join(base, p)
            n = os.path.normpath(a)
            if ("path", n) in seen:
                continue
            seen.add(("path", n))
            if not os.path.lexists(n):
                continue
            # 1. a credential / the key files: refused here, at once (the classifier the hook's local read uses, the server's names)
            r = os.path.realpath(n)
            secret = any(offline._secret(q) for q in (n, r)) or (kh and (offline._under(n, kh) or offline._under(r, kh)))
            if not secret and root:
                why_local = offline.path_ok(n, base, root, kh)
                secret = why_local in SECRET_WHY
            if secret:
                return _text("secret", v, env)
            # 2. anything else: the hook's own judgment of the read this reference stands for
            isdir = os.path.isdir(n)
            syn = {"hook_event_name": "PreToolUse", "tool_name": "LS" if isdir else "Read",
                   "tool_input": {"path": n} if isdir else {"file_path": n}}
            for k in ("session_id", "cwd", "transcript_path", "permission_mode"):
                if k in ev:
                    syn[k] = ev[k]
            why = _verdict(judge(syn, env))
            if why:
                return _text("other", v, env, why)
    return None


def _file_uri_path(uri):
    """r0551 / r0560: the absolute path of a `file:` URI in any form a URL library reads (file:/a, file:///a, file://host/a, file:\\\\a,
    tab / newline anywhere, %-escapes), else None. The witness judges the same URI by its own normalization (hookjudge/urinorm)."""
    from urllib.parse import unquote
    if not isinstance(uri, str):
        return None
    u = re.sub(r"[\t\n\r]", "", uri.strip("".join(chr(i) for i in range(0x21))))   # WHATWG: C0 / space at the ends, tab / newline anywhere
    if u[:5].lower() != "file:":
        return None
    rest = u[5:].replace("\\", "/")
    if rest.startswith("//"):
        rest = "/" + rest[2:].partition("/")[2]      # any host: Python urllib and the server judge the path
    p = unquote(rest.split("?", 1)[0].split("#", 1)[0])
    return os.path.normpath(p) if p.startswith("/") and "\0" not in p else None


def _path_ref(n, ev, env, judge, base, root, kh, seen):
    """r0551: one file path an @-reference stands for -> None (silent), "secret", or the refusal text of its Read."""
    from . import offline
    n = os.path.normpath(n)
    if ("path", n) in seen or not os.path.lexists(n):
        return None
    seen.add(("path", n))
    r = os.path.realpath(n)
    secret = any(offline._secret(q) for q in (n, r)) or (kh and (offline._under(n, kh) or offline._under(r, kh)))
    if not secret and root:
        secret = offline.path_ok(n, base, root, kh) in SECRET_WHY
    if secret:
        return "secret"
    isdir = os.path.isdir(n)
    syn = {"hook_event_name": "PreToolUse", "tool_name": "LS" if isdir else "Read",
           "tool_input": {"path": n} if isdir else {"file_path": n}}
    for k in ("session_id", "cwd", "transcript_path", "permission_mode"):
        if k in ev:
            syn[k] = ev[k]
    why = _verdict(judge(syn, env))
    return _text("other", n, env, why) if why else None


def handle(stdin_bytes: bytes, env=None, judge=None):
    """-> None (let the request go) or the refusal text (stderr; the caller exits 2). A malformed event with an @ in it is refused."""
    e = dict(os.environ if env is None else env)
    try:
        ev = json.loads(stdin_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        if b"@" in stdin_bytes:
            from . import ulang
            return ("Witness: запрос не удалось прочитать, поэтому ссылки @ в нём не проверены — запрос не отправлен." if ulang.lang(e, fetch=True) == "ru"
                    else "Witness: the request could not be read, so its @ references could not be checked - not sent.")
        return None
    if not isinstance(ev, dict):
        return None
    return check(ev, e, judge)


def block_output(text) -> dict:
    """The same refusal as JSON for a UserPromptSubmit event that reached run() (docs hooks: decision "block" + reason)."""
    return {"decision": "block", "reason": text, "systemMessage": text}
