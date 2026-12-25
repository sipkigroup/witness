""""ask me next time" when Deus Witness is connected.

Claude Code checks its own `permissions.ask` AFTER the PreToolUse hook: a hook's allow does not skip it (measured seen live, claude 2.1.358:
the phone said "Allow once", Claude Code still refused, `rule:localSettings`). So a rule written into Claude Code's ask list and Witness
on the phone do not work together: in `claude -p` / with nobody at the terminal the step never runs; at the terminal the person is asked
twice. Hence:

  * Witness connected (its hook is installed for the project and an account key is on this machine): `ask-next-time RULE` writes a
    WITNESS rule here (ask-rules.json next to the agent key, outside every project: the agent cannot drop it without a Witness question).
    The hook matches each call against the rules of its project; a match is sent to the witness with the fact `ask_rule`, and the witness
    puts that call before the person every time (on the phone), whatever the signed rules or a "from now on" would allow. Unsigned, as
    Claude Code's own settings.local.json is: it can only add a question, never take one away.
  * Not connected: Claude Code's `permissions.ask` (as before), and the entry is remembered here (where "claude-code") so that
    `start --from review` can offer to move it into Witness, with a copy of the file first.

The rule is Claude Code's own format (the one `review` prints): `Bash(npm publish:*)`, `Write(//abs/dir/**)` / `Edit(...)`,
`WebFetch(domain:host)`, `mcp__server__tool`. Matching errs towards a question (a looser match only asks more)."""
from __future__ import annotations

import json
import os
import re
import time

from . import reviewwin, wildcard

FILE = "ask-rules.json"
MAX_RULES = 200
FILE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")


def _home(env):
    from .trial import home_dir
    return home_dir(env)


def path(env) -> str:
    return os.path.join(_home(env), FILE)


def load(env) -> list:
    """-> [{"project", "rule", "where", "t", ...}] ; [] when absent or unreadable (never raises)."""
    try:
        with open(path(env), encoding="utf-8") as f:
            d = json.load(f)
        r = d.get("rules") if isinstance(d, dict) else None
        return [x for x in r if isinstance(x, dict) and isinstance(x.get("rule"), str) and isinstance(x.get("project"), str)][:MAX_RULES] \
            if isinstance(r, list) else []
    except (OSError, ValueError):
        return []


def save(env, rules) -> str:
    p = path(env)
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"v": 1, "rules": rules[:MAX_RULES]}, f, indent=1, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, p)
    return p


def add(env, project, rule, where, **extra) -> bool:
    """-> True when added, False when the same (project, rule, where) is there already."""
    rules = load(env)
    if any(x["project"] == project and x["rule"] == rule and x.get("where") == where for x in rules):
        return False
    rules.append(dict({"project": project, "rule": rule, "where": where, "t": int(time.time())}, **extra))
    save(env, rules)
    return True


def connected(project, env) -> bool:
    """Witness is connected for this project: its hook is installed (plugin or settings) AND an agent key is on this machine."""
    try:
        from . import trial
        return trial.hook_installed(project, env) is True and trial.load_key(env) is not None
    except Exception:      # noqa: BLE001
        return False


# ---------------------------------------------------------------- matching (Claude Code's rule format)
_RULE = re.compile(r"^([A-Za-z]+)(?:\((.*)\))?$", re.S)


def _strip_head(words):
    from .auditjudge import _program
    prog, args, _ = _program(words)
    return [prog] + list(args) if prog else []


def _bash_match(spec, cmd) -> bool:
    from .auditjudge import _segments, _words
    spec = spec.strip()
    prefix = spec.endswith(":*") or spec.endswith(" *") or spec == "*"
    want = spec[:-2].strip() if prefix and spec != "*" else ("" if spec == "*" else spec)
    ww = want.split()
    if not ww:
        return prefix
    for seg in _segments(cmd or ""):
        if seg == "|":
            continue
        words = _words(seg)
        for cand in (words, _strip_head(words)):
            if not cand:
                continue
            c = [os.path.basename(cand[0])] + cand[1:]
            if prefix and (cand[:len(ww)] == ww or c[:len(ww)] == ww):
                return True
            if not prefix and (" ".join(cand) == want or " ".join(c) == want):
                return True
    return False


def _path_match(spec, fp, cwd) -> bool:
    if not fp:
        return False
    from .auditjudge import PATHS
    path, fp = PATHS[0], reviewwin.posix(fp)
    if not path.isabs(fp):
        fp = path.join(cwd or "/", fp)
    fp = path.normpath(fp)
    if spec.startswith("//"):
        pat = spec[1:]
    elif spec.startswith("~/"):
        pat = os.path.expanduser(spec)
    elif spec.startswith("/"):
        pat = path.join(cwd or "/", spec[1:])
    else:
        pat = path.join(cwd or "/", spec)
    if pat.endswith("/**"):
        base = pat[:-3].rstrip("/")
        return fp == base or fp.startswith(base + "/")
    return fp == pat or wildcard.fits(fp, pat)


def matches(rule, tool, inp, cwd=None) -> bool:
    """Does the call (tool, tool_input) fall under the rule? Never raises (an unreadable rule matches nothing)."""
    try:
        inp = inp if isinstance(inp, dict) else {}
        if rule.startswith("mcp__"):
            return isinstance(tool, str) and (tool == rule or (rule.count("__") == 1 and tool.startswith(rule + "__"))
                                              or (rule.endswith("*") and tool.startswith(rule[:-1])))
        m = _RULE.match(rule)
        if not m:
            return False
        kind, spec = m.group(1), m.group(2)
        if kind == "Bash":
            return tool == "Bash" and (spec is None or _bash_match(spec, str(inp.get("command") or "")))
        if kind in ("Edit", "Write"):
            if tool not in FILE_TOOLS:
                return False
            return spec is None or _path_match(spec, str(inp.get("file_path") or inp.get("notebook_path") or ""), cwd)
        if kind == "Read":
            return tool == "Read" and (spec is None or _path_match(spec, str(inp.get("file_path") or ""), cwd))
        if kind == "WebFetch":
            if tool != "WebFetch":
                return False
            if spec is None:
                return True
            if spec.startswith("domain:"):
                h = re.match(r"(?i)[a-z]+://([^/:?#@\s]+)", str(inp.get("url") or ""))
                host, want = (h.group(1).lower() if h else ""), spec[7:].lower()
                return bool(host) and (host == want or (want.startswith("*.") and host.endswith(want[1:])))
            return False
        if kind == "WebSearch":
            return tool == "WebSearch"
        return False
    except Exception:      # noqa: BLE001
        return False


def _real(p):
    try:
        return os.path.realpath(p)
    except (OSError, ValueError):
        return p


def project_of(ev, env) -> str | None:
    d = env.get("CLAUDE_PROJECT_DIR") if isinstance(env.get("CLAUDE_PROJECT_DIR"), str) else None
    if not d or not os.path.isabs(d):
        d = ev.get("cwd") if isinstance(ev, dict) and isinstance(ev.get("cwd"), str) else None
    return _real(d) if d and os.path.isabs(d) else None


def witness_rule_for(ev, env, tool, inp) -> str | None:
    """The person's Witness ask rule this call falls under (the first one), else None. For the hook; never raises."""
    try:
        rules = [x for x in load(env) if x.get("where") == "witness"]
        if not rules:
            return None
        proj = project_of(ev, env)
        cwd = ev.get("cwd") if isinstance(ev, dict) and isinstance(ev.get("cwd"), str) else proj
        for x in rules:
            rp = _real(x["project"])
            if proj and (proj == rp or proj.startswith(rp.rstrip("/") + "/")) and matches(x["rule"], tool, inp, cwd):
                return x["rule"][:200]
        return None
    except Exception:      # noqa: BLE001
        return None


# ---------------------------------------------------------------- Claude Code's own ask rules (for honest words after an approval)
def cc_settings_files(project, env) -> list:
    from .hook import failsafe
    out = []
    try:
        u = failsafe.user_config_dir(env)
        out += [os.path.join(u, "settings.json"), os.path.join(u, "settings.local.json")]
    except Exception:      # noqa: BLE001
        pass
    if project:
        out += [os.path.join(project, ".claude", "settings.json"), os.path.join(project, ".claude", "settings.local.json")]
    return out


def cc_ask_rule_for(ev, env, tool, inp):
    """-> (rule, file) of Claude Code's own permissions.ask that this call falls under, else None. Never raises."""
    try:
        proj = project_of(ev, env)
        cwd = ev.get("cwd") if isinstance(ev, dict) and isinstance(ev.get("cwd"), str) else proj
        for f in cc_settings_files(proj, env):
            try:
                with open(f, encoding="utf-8") as fh:
                    d = json.load(fh)
            except (OSError, ValueError):
                continue
            perm = d.get("permissions") if isinstance(d, dict) else None
            ask = perm.get("ask") if isinstance(perm, dict) else None
            for r in ask if isinstance(ask, list) else []:
                if isinstance(r, str) and matches(r, tool, inp, cwd):
                    return r, f
        return None
    except Exception:      # noqa: BLE001
        return None
