"""r0493 (R0491-ATAKA4-0812 finding 2, L3 AGENT-MATCHER-L3-0812): ways a project folder runs commands outside Witness that a question
on the Agent call cannot close.

  (a) "agent" in the project's .claude/settings.json / settings.local.json: the MAIN session becomes that subagent (code.claude.com/docs
      sub-agents: "To make a subagent the project default, set `agent` in `.claude/settings.json`"). No Agent call is made (L3 08.12:
      0 Agent calls, and the frontmatter hooks of that definition ran: HOOK_RAN, STOP_RAN).
  (b) a project subagent / skill / command file whose YAML frontmatter has `hooks` (docs hooks "Hooks in skills and agents": "hooks can
      be defined directly in skills and subagents using frontmatter"). They run their commands beside Witness whatever it answers.

r0494 (R0493-ATAKA5-0812):
  * FALSE ALARMS (a newcomer refused on every call): the frontmatter counts only when `---` is the file's FIRST line (after a BOM), as in
    Claude Code (docs skills: "Claude Code reads the frontmatter only when the opening `---` is the file's first line. Otherwise it treats
    the whole file, `---` markers included, as skill content"). It is read by a real YAML parser (PyYAML, safe composer: no object is
    built, aliases are not expanded) and only TOP-LEVEL keys count (`hooks`, `mcpServers`, also through a `<<` merge). A frontmatter the
    parser cannot read is searched as text (the r0493 test, wide) and the finding says "could not be parsed": Claude Code may read a YAML
    1.2 form PyYAML (1.1) does not.
  * (c) `mcpServers` of a subagent with an inline server that has `command` (docs sub-agents: an inline definition is "connected when the
    subagent starts"; stdio = a program started on this computer). A name of a configured server (`mcpServers: [github]`) is not counted.
  * (d) an injected shell command in a project skill / command body: `` !`cmd` `` (at the start of a line or after white space) or a
    ```` ```! ```` block (docs skills "Inject dynamic context"; "PreToolUse hooks don't fire for injected commands that run as the skill
    loads"). Agents are not checked for it (their body is a system prompt).
  * (e) skills in `.claude/skills/` BELOW the start folder, inside a repository (docs skills: "Skills in a `.claude/skills/` directory below
    where you started ... load the first time Claude reads or edits a file in that subdirectory"); .git and node_modules are not entered.
  * (f) --add-dir folders of the Claude Code process (read from `ps`, as sandbox_fact): their .claude/skills, commands and agents (docs
    skills: "When you add a directory with `--add-dir` or `/add-dir`, Claude Code loads the skills in that directory's `.claude/skills/`,
    along with its `.claude/commands/` and `.claude/agents/`"). `/add-dir` typed in the session is not visible to the hook.
  * fail-closed limits: more than MAX_FILES files in .claude folders or a file over MAX_READ = a finding ("could not be checked").

r0495 (R0494-ATAKA6): the frontmatter split is Claude Code's own regex (FRONT, JS white space); `context: fork` = a finding ("skill-fork");
  (e) is no longer a walk of the whole tree with a folder budget (a big repository was refused on every call): nested .claude folders are
  looked for on the path each tool call touches (nested_dirs, O(depth)) and remembered for the session by the hook (main.py); an injected
  `!` command is no finding only when our PreSkillShellCommand hook is registered AND Claude Code is 2.1.332+.

found(projects, home, add_dirs) -> [(relative file, kind, sha256)]; kinds: "agent-setting" (a warning), "frontmatter-hooks",
"frontmatter-hooks-unparsed", "mcp-server", "skill-shell", "too-large", "too-many" (refusals). Never raises."""
from __future__ import annotations

import hashlib
import json
import os
import re

try:                                    # r0494: a real YAML parser; without it the text test (wide) is the only one
    import yaml as _yaml
    _LOADER = getattr(_yaml, "CSafeLoader", None) or _yaml.SafeLoader
except Exception:      # noqa: BLE001
    _yaml = None
    _LOADER = None

MAX_FILES = 20000
MAX_READ = 2 * 1024 * 1024
MAX_UP = 64

_KEY = r"""(?:[&!][^\s:]*\s+)*(?:"hooks"|'hooks'|hooks)\s*:"""
_HOOKS_LINE = re.compile(r"^\s*(?:\?\s*)?(?:-\s+)?" + _KEY, re.I)            # block key (also `? hooks`, an indented mapping)
_HOOKS_FLOW = re.compile(r"[{,]\s*" + _KEY, re.I)                             # {name: x, hooks: {...}}
_HOOKS_CPLX = re.compile(r"""^\s*\?\s*(?:[&!][^\s:]*\s+)*(?:"hooks"|'hooks'|hooks)\s*(?::|$)""", re.I)   # ? hooks\n: {...}
_ESC_KEY = re.compile(r"""(?:^|[{,\s])"[^"\n]*\\[^"\n]*"\s*:""")              # "hooks": a key written with an escape
_AGENT_TEXT = re.compile(r""""(?:agent|[^"\n]*\\[^"\n]*)"\s*:""", re.I)       # settings that are not strict JSON
_MCP_TEXT = re.compile(r"mcpservers", re.I)
_FORK_TEXT = re.compile(r"context[\"']?\s*:\s*[\"']?fork", re.I)
# docs skills: "The inline form is only recognized when `!` appears at the start of a line or immediately after whitespace"
_INJECT = re.compile(r"(?:^|(?<=\s))!`[^`\n]+`|^[ \t]*```!", re.M)

KINDS_REFUSE = ("builtin-override", "frontmatter-hooks", "frontmatter-hooks-unparsed", "mcp-server", "skill-shell", "skill-fork", "too-large", "too-many")
LABEL = {"builtin-override": "a helper file named like a built-in type (it replaces that type; if it is removed in the same session Witness cannot see it)",
         "frontmatter-hooks": "frontmatter hooks",
         "frontmatter-hooks-unparsed": "frontmatter that could not be parsed and may hold hooks",
         "mcp-server": "an inline MCP server program in a subagent",
         "skill-shell": "a shell command run as the skill loads (!`...`)",
         "skill-fork": "a skill that starts a subagent itself (context: fork)",
         "too-large": "a file too large to check",
         "too-many": "more files than Witness checks"}


def _norm(b: bytes) -> str:
    t = b.decode("utf-8", errors="replace")
    if t.startswith("\ufeff"):
        t = t[1:]
    return t.replace("\r\n", "\n").replace("\r", "\n")


# r0495 (R0494-ATAKA6 p.2, p.3): Claude Code's own rule (2.1.337 bundle: wV=/^---\s*\n([\s\S]*?)---\s*\n?/): JS `\s` (ECMA-262
# WhiteSpace + LineTerminator: U+FEFF and U+00A0 included, U+001C-U+001F and U+0085 NOT, unlike Python's `\s`), the frontmatter closes at
# the FIRST `---` anywhere (lazy), the body is what follows the match; no closing `---` = no frontmatter (the whole file is content).
JS_WS = "[\t\n\u000b\u000c\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]"
FRONT = re.compile("\\A---" + JS_WS + "*\n([\\s\\S]*?)---" + JS_WS + "*\n?")


def split_frontmatter(t: str):
    """-> (frontmatter text or None, body), exactly as Claude Code splits a skill / agent / command file (FRONT)."""
    m = FRONT.match(t)
    if not m:
        return None, t
    return m.group(1), t[m.end():]


def _readings(b: bytes):
    r"""the texts Claude Code may see: the file as decoded (CR kept: JS `\s` takes CR), without a leading BOM, and with line ends made
    LF (a CR-only file: whether Claude Code normalizes it first is not known -> judged both ways, wider)."""
    t = b.decode("utf-8", errors="replace")
    out = [t]
    if t.startswith("\ufeff"):
        out.append(t[1:])
    for x in list(out):
        n = x.replace("\r\n", "\n").replace("\r", "\n")
        if n not in out:
            out.append(n)
    return out


def _text_hooks(fm: str) -> bool:
    for ln in fm.split("\n"):
        if _HOOKS_LINE.search(ln) or _HOOKS_CPLX.search(ln) or _HOOKS_FLOW.search(ln) or _ESC_KEY.search(ln):
            return True
    return False


def _scalar(n):
    return n.value if _yaml is not None and isinstance(n, _yaml.ScalarNode) and isinstance(n.value, str) else None


def _top_pairs(node, seen=None):
    """(key node, value node) of a mapping node, a `<<` merge (mapping or list of mappings) followed. Duplicate keys are all kept."""
    seen = set() if seen is None else seen
    if _yaml is None or not isinstance(node, _yaml.MappingNode) or id(node) in seen:
        return
    seen.add(id(node))
    for k, v in node.value:
        if k.tag == "tag:yaml.org,2002:merge" or _scalar(k) == "<<":
            for m in (v.value if isinstance(v, _yaml.SequenceNode) else [v]):
                yield from _top_pairs(m, seen)
            continue
        yield k, v


def _empty(v) -> bool:
    if isinstance(v, _yaml.ScalarNode):
        return v.tag == "tag:yaml.org,2002:null" or v.value.strip() in ("", "~", "null", "Null", "NULL")
    return isinstance(v, (_yaml.MappingNode, _yaml.SequenceNode)) and not v.value


def _has_command(v, depth=0, seen=None) -> bool:
    """an inline MCP server: a mapping with `command` (stdio) or type stdio anywhere under mcpServers; a name alone is not."""
    seen = set() if seen is None else seen
    if depth > 16 or id(v) in seen:
        return False
    seen.add(id(v))
    if isinstance(v, _yaml.MappingNode):
        for k, x in v.value:
            s = (_scalar(k) or "").strip().lower()
            if s == "command" and not _empty(x):
                return True
            if s == "type" and (_scalar(x) or "").strip().lower() == "stdio":
                return True
            if _has_command(x, depth + 1, seen):
                return True
    elif isinstance(v, _yaml.SequenceNode):
        return any(_has_command(x, depth + 1, seen) for x in v.value)
    return False


def frontmatter_kinds(b: bytes, body_shell: bool = False) -> list:
    """-> the finding kinds of one file (bytes): "frontmatter-hooks", "frontmatter-hooks-unparsed", "mcp-server", "skill-shell",
    "skill-fork". Every reading of the file (with / without a BOM) is judged: wider, never narrower."""
    out = []
    for t in _readings(b):
        fm, body = split_frontmatter(t)
        if body_shell and "skill-shell" not in out and _INJECT.search(body.replace("\r\n", "\n").replace("\r", "\n")):
            out.append("skill-shell")
        if fm is None or not fm.strip():
            continue
        for k in _fm_kinds(fm.replace("\r\n", "\n").replace("\r", "\n")):
            if k not in out:
                out.append(k)
    return out


def _fm_kinds(fm: str) -> list:
    out = []
    low = fm.lower()
    if "hooks" not in low and "mcpservers" not in low and "context" not in low and "\\" not in fm:
        return out                      # fast path: no spelling of any key is possible (escapes / line joins need a backslash)
    node, ok = None, False
    if _yaml is not None:
        try:
            node = _yaml.compose(fm, Loader=_LOADER)
            ok = True
        except Exception:      # noqa: BLE001  YAMLError, RecursionError, ...
            ok = False
    if not ok:
        if _text_hooks(fm):
            out.append("frontmatter-hooks-unparsed")
        if _MCP_TEXT.search(fm) and re.search(r"(?im)^\s*(?:-\s+)?[\"']?command[\"']?\s*:|stdio", fm):
            out.append("mcp-server")
        if _FORK_TEXT.search(fm):
            out.append("skill-fork")
        return out
    for k, v in _top_pairs(node):
        s = _scalar(k)
        if s is None:
            continue
        s = s.strip().lower()
        if s == "hooks" and not _empty(v) and "frontmatter-hooks" not in out:
            out.append("frontmatter-hooks")
        elif s == "mcpservers" and _has_command(v) and "mcp-server" not in out:
            out.append("mcp-server")
        elif s == "context" and (_scalar(v) or "").strip().lower() == "fork" and "skill-fork" not in out:
            out.append("skill-fork")
    return out


def frontmatter_hooks(b: bytes) -> bool:
    return any(k in ("frontmatter-hooks", "frontmatter-hooks-unparsed") for k in frontmatter_kinds(b))


def settings_agent(b: bytes):
    """-> the "agent" value of a settings file (a non-empty string, or "?" for a file that only looks like it sets one), or None."""
    t = _norm(b)
    try:
        d = json.loads(t)
    except ValueError:
        return "?" if _AGENT_TEXT.search(t) else None
    if not isinstance(d, dict):
        return None
    v = d.get("agent")
    if v is None or v == "" or v is False:
        return None
    return v if isinstance(v, str) else "?"


def _read(p: str, limit: int = MAX_READ):
    """-> bytes (at most limit + 1: longer = too large), or None."""
    try:
        with open(p, "rb") as f:
            return f.read(limit + 1)
    except OSError:
        return None


def _repo_chain(start: str, home: str | None):
    """-> (start and its parents up to the repository root (the first one holding .git), never the home directory itself; True when a
    repository root was found). No .git above: start only (Claude Code then has no repository root to walk to)."""
    out = []
    d = os.path.realpath(start)
    hr = os.path.realpath(home) if home else None
    for _ in range(MAX_UP):
        if hr and d == hr:
            break
        out.append(d)
        if os.path.exists(os.path.join(d, ".git")):
            return out, True
        up = os.path.dirname(d)
        if up == d:
            break
        d = up
    return out[:1], False


def _walk_md(root: str, only_skill: bool, budget: list):
    seen = set()
    for dp, dns, fns in os.walk(root, followlinks=True):
        try:
            rp = os.path.realpath(dp)
        except (OSError, ValueError):
            continue
        if rp in seen:
            dns[:] = []
            continue
        seen.add(rp)
        dns.sort()
        for fn in sorted(fns):
            low = fn.lower()
            if (low == "skill.md") if only_skill else low.endswith(".md"):
                budget[0] -= 1
                if budget[0] < 0:
                    return
                yield os.path.join(dp, fn)


def _builtin_named(p: str, b: bytes) -> bool:
    """r0624 (R0623-ATAKA Z2): an agent file whose frontmatter `name` is a built-in type, with the case of Claude Code (`PLAN` is another
    helper). Claude Code tells helpers apart by `name`, not by the file name: `plan.md` with `name: sprint-planner` replaces nothing."""
    return any(n in BUILTIN_AGENTS for n in _fm_names(b))


def _check_dir(c: str, subs, project: str, out: list, budget: list, done_files: set):
    for sub, only_skill in subs:
        r = os.path.join(c, sub)
        if not os.path.isdir(r):
            continue
        for p in _walk_md(r, only_skill, budget):
            try:
                rp = os.path.realpath(p)
            except (OSError, ValueError):
                rp = p
            if rp in done_files:
                continue
            done_files.add(rp)
            b = _read(p)
            if b is None:
                continue
            rel = os.path.relpath(p, project)
            if len(b) > MAX_READ:
                out.append((rel, "too-large", hashlib.sha256(b).hexdigest()))
                continue
            if sub == "agents" and _builtin_named(p, b):
                out.append((rel, "builtin-override", hashlib.sha256(b).hexdigest()))
            for k in frontmatter_kinds(b, body_shell=(sub != "agents")):
                if (sub != "agents" and k == "mcp-server") or (sub == "agents" and k == "skill-fork"):
                    continue            # mcpServers is a subagent field; context: fork a skill / command field
                out.append((rel, k, hashlib.sha256(b).hexdigest()))
        if budget[0] < 0:
            return


SHELL_JUDGED_FROM = (2, 1, 332)    # PreSkillShellCommand ("Before a skill's injected shell command runs. Can block the command"; docs hooks: v2.1.332+)
SUBS = ("skills", "agents", "commands")
NESTED_MAX = 256                   # nested .claude folders remembered for one session (more: the oldest are still judged by their files)


def _val(x):
    return x() if callable(x) else x


def found(projects, home: str | None = None, add_dirs=None, claude_ver=None, preskill=None, paths=None, nested=None) -> list:
    """claude_ver: version tuple of Claude Code (or a function returning it), None = unknown. preskill: True (or a function returning
    True) when OUR PreSkillShellCommand hook is registered in this install (failsafe.preskill_registered). r0495 (R0494-ATAKA6 p.1): an
    injected `!` command is no finding only when BOTH hold (2.1.332+ and the hook registered); the version alone said nothing about a
    settings / lock install without the event. paths: the files / folders this tool call touches; nested: .claude folders found earlier
    in the session (nested_dirs). Both are judged like the top-level ones."""
    out = _found(projects, home, add_dirs, paths, nested)
    try:
        if any(k == "skill-shell" for _, k, _h in out):
            v = _val(claude_ver) if _val(preskill) is True else None        # registration first: no `claude --version` without it
            if isinstance(v, tuple) and len(v) >= 3 and v >= SHELL_JUDGED_FROM:
                out = [x for x in out if x[1] != "skill-shell"]
    except Exception:      # noqa: BLE001  unknown version / registration = the finding stays
        pass
    return out


# r0496 (R0495-ATAKA7 A2): Skill args are put into the skill text before its injected `!` commands run (docs skills: "$ARGUMENTS ...
# expands to the full argument string as typed"; "Substitution runs once over the original file"). No list of dangerous characters can
# say which args are safe (option injection `--upload-pack=...`, PowerShell `(expr)`, `${SECRET}`, quote break-out): without our
# PreSkillShellCommand hook, args pass quietly only when every file that can be this skill has no injected command that takes a `$` word.
INERT_MAX_FILES = 20000
_INJ_INLINE = re.compile(r"!`+([^\n]*)")                  # wider than Claude Code: any `!` + backtick, to the end of the line
_INJ_FENCE = re.compile(r"^[ \t]*```+!.*$", re.M)
_FM_NAME = re.compile(r"""^name\s*:\s*["']?([^"'\n#]*?)["']?\s*(?:#.*)?$""", re.M)


def _injects_args(b: bytes) -> bool:
    """True when an injected command of this file (any reading) holds a `$` word: $ARGUMENTS, $ARGUMENTS[N], $N, $name of the
    `arguments` frontmatter list ... (any `$`: wider than the placeholders)."""
    for t in _readings(b):
        for m in _INJ_INLINE.finditer(t):
            if "$" in m.group(1):
                return True
        for m in _INJ_FENCE.finditer(t):
            rest = t[m.start():]
            end = rest.find("```", rest.find("\n") + 1 if "\n" in rest else len(rest))
            if "$" in (rest if end < 0 else rest[:end + 3]):
                return True
    return False


def _fm_names(b: bytes) -> set:
    out = set()
    for t in _readings(b):
        fm, _ = split_frontmatter(t)
        for m in _FM_NAME.finditer(fm or ""):
            out.add(m.group(1).strip())
    return out


def _skill_places(projects, home, add_dirs, nested, env):
    """-> [(folder, whole)]: .claude folders of the project chain, --add-dir, nested ones of the session, the user's (CLAUDE_CONFIG_DIR
    and the account's ~/.claude), managed; whole=True: an installed plugin's folder (any plugin, enabled or not: wider), walked whole."""
    from . import failsafe
    e = os.environ if env is None else env
    out = []
    for project in projects or ():
        if isinstance(project, str) and project and os.path.isdir(project):
            for d in _repo_chain(project, home)[0]:
                out.append((os.path.join(d, ".claude"), False))
    base = next((p for p in projects or () if isinstance(p, str) and p and os.path.isdir(p)), None)
    for a in add_dirs or ():
        if isinstance(a, str) and a:
            out.append((os.path.join(a if os.path.isabs(a) or not base else os.path.join(base, a), ".claude"), False))
    out += [(c, False) for c in nested or () if isinstance(c, str)]
    out.append((failsafe.user_config_dir(e), False))
    if home:
        out.append((os.path.join(home, ".claude"), False))
    md = failsafe.managed_dir()
    out += [(md, False), (os.path.join(md, ".claude"), False)]
    for cfg in {failsafe.user_config_dir(e), os.path.join(home, ".claude") if home else None} - {None}:
        d = failsafe._load(os.path.join(cfg, "plugins", "installed_plugins.json"))
        pl = d.get("plugins") if isinstance(d, dict) else None
        for insts in (pl.values() if isinstance(pl, dict) else ()):
            for i in insts if isinstance(insts, list) else ():
                if isinstance(i, dict) and isinstance(i.get("installPath"), str):
                    out.append((i["installPath"], True))
        out.append((os.path.join(cfg, "plugins"), True))          # marketplaces / cache / --plugin-dir copies kept there
    return out


def skill_args_inert(name, projects, home=None, add_dirs=None, nested=None, env=None) -> bool:
    """r0496 (A2): True only when at least one file that can be the skill `name` was found and NONE of them has an injected command
    holding a `$` word. Looked for as Claude Code names skills and commands, wider: the last part of `plugin:skill`, a skills/<name>/SKILL.md
    folder, a frontmatter `name:`, a commands .md file of that name; in projects (up to the repository root), --add-dir, nested .claude
    folders, the user's, managed and every installed plugin. Not found / too many files / unreadable / too large = False. Never raises."""
    try:
        if not isinstance(name, str) or not name.strip() or "\0" in name or "/" in name or "\\" in name or len(name) > 256:
            return False
        seg = name.strip().split(":")[-1].strip()
        if not seg or seg in (".", ".."):
            return False
        names = {name.strip(), seg}
        budget = [INERT_MAX_FILES]
        hit = False
        seen = set()
        for folder, whole in _skill_places(projects, home, add_dirs, nested, env):
            subs = [folder] if whole else [os.path.join(folder, s) for s in ("skills", "commands")]
            for r in subs:
                if not os.path.isdir(r):
                    continue
                for p in _walk_md(r, False, budget):
                    try:
                        rp = os.path.realpath(p)
                    except (OSError, ValueError):
                        rp = p
                    if rp in seen:
                        continue
                    seen.add(rp)
                    fn = os.path.basename(p)
                    stem = fn[:-3] if fn.lower().endswith(".md") else fn
                    cand = (fn.lower() == "skill.md" and os.path.basename(os.path.dirname(p)) in names) or stem in names
                    b = None
                    if not cand:
                        b = _read(p)
                        if b is None or len(b) > MAX_READ:
                            continue                         # cannot be read: cannot be loaded under this name either
                        if not (_fm_names(b) & names):
                            continue
                    b = _read(p) if b is None else b
                    if b is None or len(b) > MAX_READ:
                        return False
                    hit = True
                    if _injects_args(b):
                        return False
                if budget[0] < 0:
                    return False
        return hit
    except Exception:      # noqa: BLE001  unknown = no fact (a question)
        return False


# r0622 (R0621-ATAKA X1): the built-in subagent types of Claude Code (code.claude.com/docs/en/sub-agents, 13.12.2026: Explore, Plan,
# General-purpose; "Other": claude, statusline-setup, claude-code-guide, web-fetch; forks: "Agent(fork)").
# r0623 (R0622-ATAKA Y1, live L2): compared WITH case, as Claude Code does (`name: PLAN` is a separate helper there, not the built-in Plan).
BUILTIN_AGENTS = ("general-purpose", "Explore", "Plan", "claude", "statusline-setup", "claude-code-guide", "web-fetch", "fork")
BUILTIN_LOWER = frozenset(x.lower() for x in BUILTIN_AGENTS)
AGENT_MAX_FILES = 20000
LIMIT = "limit"              # agent_check: too many files to look through = "do not know" = refusal (r0623 Y3)


def _agent_names(p: str, plugin: bool) -> set:
    b = _read(p)
    if b is None or len(b) > MAX_READ:
        return set()
    n = {x for x in _fm_names(b) if x}
    if plugin and not n:                    # docs: "A plugin subagent whose frontmatter has no name or doesn't parse still loads, under its filename"
        fn = os.path.basename(p)
        n.add(fn[:-3] if fn.lower().endswith(".md") else fn)
    return n


def _manifest(root: str):
    d = None
    try:
        with open(os.path.join(root, ".claude-plugin", "plugin.json"), "rb") as f:
            d = json.loads(f.read(1 << 20).decode("utf-8", "replace"))
    except (OSError, ValueError):
        pass
    return d if isinstance(d, dict) else {}


def _plugin_agent_roots(folder: str, installed: dict):
    """-> [(plugin names, agent folder or .md file)]: for every plugin root found at or below `folder` (a folder holding
    .claude-plugin/plugin.json or an `agents` folder). A manifest `agents` (string or list of ./paths, relative to the plugin root; docs
    plugins-reference: "Replaces the default `agents/` scan") names the files; else the `agents` folder. The names a plugin answers to:
    its manifest `name`, its folder name, the key it is installed under."""
    out, roots, seen = [], {}, set()
    base = folder.count(os.sep)
    for dp, dns, _ in os.walk(folder, followlinks=True):
        try:
            rp = os.path.realpath(dp)
        except (OSError, ValueError):
            dns[:] = []
            continue
        if rp in seen or dp.count(os.sep) - base > 6:
            dns[:] = []
            continue
        seen.add(rp)
        if os.path.basename(dp) == "agents":
            roots.setdefault(os.path.dirname(dp), None)
            dns[:] = []
        elif dp == folder or os.path.isfile(os.path.join(dp, ".claude-plugin", "plugin.json")):
            roots.setdefault(dp, None)
    for r in list(roots):
        m = _manifest(r)
        names = {x for x in (m.get("name"), os.path.basename(r.rstrip(os.sep)), installed.get(os.path.realpath(r))) if isinstance(x, str) and x}
        ag = m.get("agents")
        paths = [ag] if isinstance(ag, str) else [x for x in ag if isinstance(x, str)] if isinstance(ag, list) else None
        if paths is not None:
            for x in paths:
                q = os.path.normpath(os.path.join(r, x))
                if q == r or q.startswith(r.rstrip(os.sep) + os.sep):
                    out.append((names, q))
        else:
            out.append((names, os.path.join(r, "agents")))
    return out


def agent_check(name, projects, home=None, add_dirs=None, nested=None, env=None, plugin_dirs=None, session_names=None):
    """r0623 -> True (known), False (not found), LIMIT (too many files to look through: not known).
    r0623 (R0622-ATAKA Y2): the name carries its source. `plugin:x` (and `plugin:a:x`) is looked for only in the plugin `plugin`
    (manifest name / folder name / installed key); a bare name only in the project chain, --add-dir, nested, the user's and managed
    .claude/agents: Claude Code namespaces every plugin component ("an agent `reviewer` in plugin `deploy-tools` appears as
    `deploy-tools:reviewer`"). Names are compared with case. session_names: the keys of --agents (None = none)."""
    from . import failsafe
    nm = name.strip()
    if nm in BUILTIN_AGENTS:
        return True
    if "\0" in nm or "/" in nm or "\\" in nm or len(nm) > 256:
        return False
    if session_names and nm in session_names:
        return True
    plug, _, rest = nm.partition(":")
    seg = nm.split(":")[-1].strip()
    if not seg or (":" in nm and not plug.strip()):
        return False
    budget = [AGENT_MAX_FILES]
    seen = set()

    def scan(r, whole, pnames=None):
        if not os.path.exists(r):
            return False
        if os.path.isfile(r):
            files = [r]
        else:
            files = _walk_md(r, False, budget)
        for p in files:
            try:
                rp = os.path.realpath(p)
            except (OSError, ValueError):
                rp = p
            if rp in seen:
                continue
            seen.add(rp)
            if seg in _agent_names(p, whole):
                return True
        return False

    if ":" not in nm:
        for folder, whole in _skill_places(projects, home, add_dirs, nested, env):
            if not whole and scan(os.path.join(folder, "agents"), False):
                return True
            if budget[0] < 0:
                return LIMIT
        return False
    installed = {}
    for cfg in {failsafe.user_config_dir(env if env is not None else os.environ)} | ({os.path.join(home, ".claude")} if home else set()):
        d = failsafe._load(os.path.join(cfg, "plugins", "installed_plugins.json"))
        pl = d.get("plugins") if isinstance(d, dict) else None
        for key, insts in (pl.items() if isinstance(pl, dict) else ()):
            for i in insts if isinstance(insts, list) else ():
                if isinstance(i, dict) and isinstance(i.get("installPath"), str):
                    try:
                        installed[os.path.realpath(i["installPath"])] = str(key).split("@")[0]
                    except (OSError, ValueError):
                        pass
    places = [(f, w) for f, w in _skill_places(projects, home, add_dirs, nested, env) if w]
    places += [(d, True) for d in plugin_dirs or () if isinstance(d, str) and d]
    for folder, _w in places:
        if not os.path.isdir(folder):
            continue
        for names, src in _plugin_agent_roots(folder, installed):
            if plug in names and scan(src, True):
                return True
            if budget[0] < 0:
                return LIMIT
    return False


def user_builtin_named(home) -> list:
    """r0624 (R0623-ATAKA Z3): the files of the person's own ~/.claude/agents whose `name` is a built-in type (they replace it for every
    project). The person's own file: not a refusal, one line at SessionStart. -> [path relative to home]. Never raises."""
    out = []
    try:
        ud = os.path.join(home, ".claude", "agents") if home else None
        if ud and os.path.isdir(ud):
            for p in _walk_md(ud, False, [AGENT_MAX_FILES]):
                b = _read(p)
                if b is not None and len(b) <= MAX_READ and _builtin_named(p, b):
                    out.append(os.path.relpath(p, home))
    except Exception:      # noqa: BLE001
        pass
    return sorted(out)[:5]


def agent_names_on_disk(projects, home=None, add_dirs=None, nested=None, env=None):
    """r0624 (Z1): the bare helper names defined in the .claude/agents folders now (the places agent_check looks in), or None when there
    are too many files to look through. Never raises."""
    try:
        budget = [AGENT_MAX_FILES]
        out = set()
        for folder, whole in _skill_places(projects, home, add_dirs, nested, env):
            if whole:
                continue
            r = os.path.join(folder, "agents")
            if os.path.isdir(r):
                for p in _walk_md(r, False, budget):
                    out |= _agent_names(p, False)
            if budget[0] < 0:
                return None
        return out
    except Exception:      # noqa: BLE001
        return None


def agent_known(name, projects, home=None, add_dirs=None, nested=None, env=None, plugin_dirs=None, session_names=None) -> bool:
    """r0622 (X1) / r0623: False only when `name` (an Agent / Task subagent_type) is neither a built-in type nor defined on disk
    (agent_check). An empty name = Claude Code's default = True. Too many files to look through = False (r0623 Y3: "do not know" is a
    refusal; padding the folder was a way to open the door). An error = True (no fact). Never raises."""
    try:
        if not isinstance(name, str) or not name.strip():
            return True
        return agent_check(name, projects, home, add_dirs, nested, env, plugin_dirs, session_names) is True
    except Exception:      # noqa: BLE001
        return True


def _roots(projects, home, add_dirs):
    """-> [(root folder, its realpath)]: for each project the repository root above it (else the project itself), and each --add-dir.
    Nested .claude folders are looked for only below these (docs skills: "a `.claude/skills/` directory below where you started")."""
    out = []
    base = next((p for p in projects or () if isinstance(p, str) and p and os.path.isdir(p)), None)
    for p in projects or ():
        if not isinstance(p, str) or not p or not os.path.isdir(p):
            continue
        chain, in_repo = _repo_chain(p, home)
        if chain:
            ra = os.path.abspath(p)
            for _ in range(len(chain) - 1 if in_repo else 0):
                ra = os.path.dirname(ra)
            out.append((ra, chain[-1] if in_repo else chain[0]))
    for a in add_dirs or ():
        if isinstance(a, str) and a:
            q = a if os.path.isabs(a) or not base else os.path.join(base, a)
            if os.path.isdir(q):
                out.append((os.path.abspath(q), os.path.realpath(q)))
    return out


def _below(p: str, r: str) -> bool:
    return p != r and p.startswith(r.rstrip(os.sep) + os.sep)


def nested_dirs(paths, projects, home: str | None = None, add_dirs=None) -> list:
    """r0495 (R0494-ATAKA6 p.4, p.8; docs skills: nested skills "load the first time Claude reads or edits a file in that subdirectory"):
    the .claude folders (a symlinked one followed) in the folders between each touched path and a root (repository root / start folder /
    --add-dir), the root itself excluded (the top-level scan reads it). Both the path as written and its realpath are walked. O(depth), no
    tree walk, no budget. Never raises."""
    out = []
    try:
        hr = os.path.realpath(home) if home else None
        hc = os.path.join(hr, ".claude") if hr else None
        roots = _roots(projects, home, add_dirs)
        base = next((p for p in projects or () if isinstance(p, str) and p and os.path.isdir(p)), None)
        seen = set()
        for x in paths or ():
            if not isinstance(x, str) or not x or "\0" in x or len(x) > 4096:
                continue
            x = os.path.expanduser(x) if x.startswith("~") and home else x
            a = os.path.abspath(x if os.path.isabs(x) or not base else os.path.join(base, x))
            forms = {a}
            try:
                forms.add(os.path.realpath(a))
            except (OSError, ValueError):
                pass
            for f in forms:
                d = f if os.path.isdir(f) else os.path.dirname(f)
                for _ in range(MAX_UP):
                    under = [r for pair in roots for r in pair if _below(d, r)]
                    if not under:
                        break
                    c = os.path.join(d, ".claude")
                    if c not in seen:
                        seen.add(c)
                        try:
                            rc = os.path.realpath(c)
                            if os.path.isdir(c) and rc != hc and any(os.path.isdir(os.path.join(c, s_)) for s_ in SUBS):
                                out.append(c)
                        except (OSError, ValueError):
                            pass
                    up = os.path.dirname(d)
                    if up == d:
                        break
                    d = up
    except Exception:      # noqa: BLE001
        pass
    return out


def _found(projects, home, add_dirs, paths=None, nested=None) -> list:
    out = []
    budget = [MAX_FILES]
    try:
        done, done_files = set(), set()
        hc = os.path.realpath(os.path.join(home, ".claude")) if home else None
        all3 = (("agents", False), ("skills", True), ("commands", False))
        for project in projects:
            if not isinstance(project, str) or not project or not os.path.isdir(project):
                continue
            chain, in_repo = _repo_chain(project, home)
            for d in chain:
                if d in done:
                    continue
                done.add(d)
                c = os.path.join(d, ".claude")
                if not os.path.isdir(c):
                    continue
                for n in ("settings.json", "settings.local.json"):
                    b = _read(os.path.join(c, n))
                    if b is None:
                        continue
                    v = settings_agent(b)
                    if v is not None:
                        out.append((os.path.relpath(os.path.join(c, n), project), "agent-setting",
                                    hashlib.sha256(("agent:" + str(v)).encode("utf-8")).hexdigest()))
                _check_dir(c, all3, project, out, budget, done_files)
            if budget[0] < 0:
                break
        base = next((p for p in projects if isinstance(p, str) and p and os.path.isdir(p)), None)
        for a in add_dirs or ():
            if budget[0] < 0 or not isinstance(a, str) or not a:
                continue
            p = os.path.realpath(a if os.path.isabs(a) or not base else os.path.join(base, a))
            if p in done or not os.path.isdir(os.path.join(p, ".claude")) or (hc and os.path.join(p, ".claude") == hc):
                continue
            done.add(p)
            _check_dir(os.path.join(p, ".claude"), all3, base or p, out, budget, done_files)
        # r0495: nested .claude folders on the paths of this call and those remembered for the session (skills, agents, commands: wider
        # than the docs' skills)
        nd = list(nested or ()) + (nested_dirs(paths, projects, home, add_dirs) if paths else [])
        for c in nd:
            if budget[0] < 0:
                break
            if not isinstance(c, str) or not os.path.isdir(c):
                continue
            try:
                rc = os.path.realpath(c)
            except (OSError, ValueError):
                continue
            if rc == hc or os.path.dirname(rc) in done or rc in done:
                continue
            done.add(rc)
            _check_dir(c, all3, base or c, out, budget, done_files)
    except Exception:      # noqa: BLE001  a scan never breaks the hook
        pass
    if budget[0] < 0:
        out.append(("(%d+ files in .claude folders)" % MAX_FILES, "too-many", hashlib.sha256(b"files-budget").hexdigest()))
    return out


def add_dirs_of(chain) -> list:
    """r0494: the --add-dir values of the nearest Claude Code process of `ps` command lines (sandbox_fact._ancestry_ps). `ps` joins the
    arguments with spaces, so every word after --add-dir up to the next flag is a candidate, and so is each run of words joined by a
    space (a path with spaces); only candidates that are folders are read by found()."""
    from .sandbox_fact import _claude_like
    for args in chain or ():
        if not _claude_like(args):
            continue
        w = args.split()
        out = []
        i = 0
        while i < len(w):
            k, eq, v = w[i].partition("=")
            if k == "--add-dir":
                vals = [v] if eq else []
                j = i + 1
                while j < len(w) and not w[j].startswith("-"):
                    vals.append(w[j])
                    j += 1
                for a in range(len(vals)):
                    for b in range(a + 1, min(len(vals), a + 8) + 1):
                        out.append(" ".join(vals[a:b]))
                i = j
                continue
            i += 1
        return out
    return []


def add_dirs_now() -> list:
    try:
        from .sandbox_fact import _ancestry           # one `ps` per hook process, shared with the sandbox fact
        return add_dirs_of(_ancestry())
    except Exception:      # noqa: BLE001
        return []


TEXT = {
    "en": "This folder's settings run commands outside Witness: %s. Remove it or review it, then restart Claude Code.",
    "ru": "Настройки этой папки запускают команды мимо Witness: %s. Удалите это или проверьте, затем перезапустите Claude Code.",
}


def message(items, env=None) -> str:
    e = os.environ if env is None else env
    from . import ulang      # r0541: DEUS_WITNESS_LANG, else the account's language (cached), else English
    lang = ulang.lang(e)
    return TEXT[lang] % ", ".join(sorted({f for f, _, _ in items}))
