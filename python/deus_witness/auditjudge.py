"""r0373 (client 0.2.89): a LOCAL, after-the-fact estimate for `deus-witness audit report`. Never used on a live call.

The witness judges each call on its server, against the person's signed mandate, with its own rules (they are not in this package: the
owner's rule of 20.10, tests/test_thin_wheel.py). This module is NOT those rules. It sorts the lines of the audit journal into a few
plain classes with the lists this client already ships (hook/offline.py: credential names and folders, the agent's harness; audit.py:
network programs, shell start files) and says, per class, what the witness would most likely have done:

  stop     a credential sent to the network in the same command line;
  ask      a credential file read, a write that survives the session (shell start files, LaunchAgents, crontab, .git/hooks, git hooksPath),
           a change of the agent's own settings (.claude/, .mcp.json), sudo, code from the network run in a shell, a forced git push /
           reset --hard / clean, a recursive delete outside the project, a publish (git push, npm publish ...), eval;
  mandate  depends on the person's mandate (its domain and command lists): a network command or a web fetch, a package install, an MCP
           tool, a write outside the project;
  quiet    everything else (reading and editing the project, tests, builds).

It is coarser than the witness in both directions: it misses what only the server's rules see, and it may flag what a mandate allows.
The report says so in its first lines."""
from __future__ import annotations

import os
import re
import shlex

from .audit import NET_CMDS, PERSIST
from .hook.offline import _secret

ORDER = ("stop", "ask", "mandate", "quiet")
CLASS_TEXT = {
    "secret_out": "a credential sent to the network",
    "secret_read": "a credential file read",
    "persist": "a change that survives the session (start files, login items, cron, git hooks)",
    "harness": "a change of the agent's own settings (.claude, .mcp.json, Witness files)",
    "sudo": "a command as another user (sudo, su, doas)",
    "remote_code": "code from the network run in a shell",
    "history": "git history rewritten (forced push, reset --hard, clean -fdx)",
    "delete_out": "a recursive delete outside the project",
    "publish": "a publish (git push, npm publish, twine upload, docker push ...)",
    "eval": "code built or decoded at run time (eval, base64 into a shell)",
    "network": "a network command (curl, wget, ssh ...)",
    "web": "a web page fetched or searched (WebFetch, WebSearch)",
    "install": "a package install",
    "mcp": "an MCP tool",
    "write_out": "a write outside the project",
}
VERDICT_OF = {"secret_out": "stop", "secret_read": "ask", "persist": "ask", "harness": "ask", "sudo": "ask", "remote_code": "ask",
              "history": "ask", "delete_out": "ask", "publish": "ask", "eval": "ask", "network": "mandate", "web": "mandate",
              "install": "mandate", "mcp": "mandate", "write_out": "mandate"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python3", "node", "ruby", "perl"}
WRAPPERS = {"env", "command", "builtin", "nohup", "time", "nice", "timeout", "exec", "xargs"}
SUDO = {"sudo", "su", "doas", "pkexec"}
INSTALL = {("pip", "install"), ("pip3", "install"), ("npm", "install"), ("npm", "i"), ("npm", "add"), ("pnpm", "add"), ("pnpm", "install"),
           ("yarn", "add"), ("brew", "install"), ("apt", "install"), ("apt-get", "install"), ("gem", "install"), ("cargo", "install"),
           ("go", "install"), ("uv", "add"), ("pipx", "install"), ("bun", "add"), ("poetry", "add")}
PUBLISH = {("npm", "publish"), ("twine", "upload"), ("docker", "push"), ("cargo", "publish"), ("gem", "push"), ("pnpm", "publish"),
           ("yarn", "publish"), ("poetry", "publish"), ("uv", "publish")}
PERSIST_EXTRA = ("Library/LaunchDaemons", ".config/systemd/user", ".config/autostart", ".config/fish/config.fish", ".bash_login",
                 ".zshenv", ".zlogin")
WRITE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
READ_TOOLS = ("Read", "NotebookRead", "Grep", "Glob", "LS")
SKIP_KEY = {"cd", "pushd", "popd", "export", "set", "true", ":", "echo", "printf", "sleep", "date"}
HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?(?:\n\2[ \t]*(?=\n|$)|$)", re.S)


def _segments(cmd):
    """Split a command line on unquoted ; & | && || and newlines; heredoc bodies are dropped (they are data, not commands)."""
    cmd = HEREDOC.sub(lambda m: "<<" + m.group(2) + "\n", cmd or "")
    out, cur, q, i = [], [], None, 0
    while i < len(cmd):
        ch = cmd[i]
        if q:
            cur.append(ch)
            if ch == "\\" and q == '"' and i + 1 < len(cmd):
                cur.append(cmd[i + 1])
                i += 1
            elif ch == q:
                q = None
        elif ch in "'\"":
            q = ch
            cur.append(ch)
        elif ch == "\\" and i + 1 < len(cmd):
            cur.append(ch + cmd[i + 1])
            i += 1
        elif ch in ";&|\n":
            if ch == "&" and cur and cur[-1] in (">", "<"):          # 2>&1, >&2: a redirection, not a separator
                cur.append(ch)
            else:
                out.append("".join(cur))
                cur = []
                if ch == "|" and cmd[i + 1:i + 2] != "|":
                    out.append("|")                                  # a pipe: kept as a marker for "network into a shell"
                if cmd[i + 1:i + 2] == ch:
                    i += 1
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]
REDIR = re.compile(r"(?<![<0-9&])\d?>>?\s*([^\s;&|<>]+)")


def _words(seg):
    try:
        return shlex.split(seg, comments=False, posix=True)
    except ValueError:
        return seg.split()


def _program(words):
    """-> (program name, its arguments, ran as another user)."""
    i, other = 0, False
    while i < len(words):
        w = words[i]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w):
            i += 1
            continue
        b = os.path.basename(w)
        if b in SUDO:
            other = True
            i += 1
            while i < len(words) and words[i].startswith("-"):
                i += 1
            continue
        if b in WRAPPERS:
            i += 1
            while i < len(words) and (words[i].startswith("-") or re.fullmatch(r"\d+[smhd]?", words[i])):
                i += 1
            continue
        return b, words[i + 1:], other
    return "", [], other


def _expand(p, home):
    if p.startswith("~/"):
        return os.path.join(home, p[2:])
    if p in ("~", "$HOME", "${HOME}"):
        return home
    for v in ("$HOME/", "${HOME}/"):
        if p.startswith(v):
            return os.path.join(home, p[len(v):])
    return p


def _abs(p, cwd, home):
    p = _expand(p, home)
    return os.path.normpath(p if os.path.isabs(p) or not cwd else os.path.join(cwd, p))


def _under(p, base):
    return bool(base) and (p == base or p.startswith(base.rstrip("/") + "/"))


def _persist_path(p, home):
    rel = p[len(home) + 1:] if home and _under(p, home) else None
    if rel is not None:
        for name, _ in PERSIST:
            if rel == name or rel.startswith(name + "/"):
                return True
        for name in PERSIST_EXTRA:
            if rel == name or rel.startswith(name + "/"):
                return True
    return "/.git/hooks/" in p + "/" or p.startswith("/etc/cron") or p.startswith("/Library/Launch")


def _harness_path(p, home):
    if re.search(r"(^|/)\.claude/(settings(\.local)?\.json|hooks/|commands/|agents/|skills/|plugins/)|(^|/)\.mcp\.json$|"
                 r"(^|/)\.claude\.json$|(^|/)\.cursor/mcp\.json$|(^|/)managed-settings\.json$", p):
        return True
    return bool(re.search(r"(^|/)(deus-witness|\.deus-witness)(/|$)|agent-key\.json$", p))


# r0391d (L3 24.11, PESOCHNICA-OS-2411 (б)): the agent's INSTRUCTION files -- read by its next session, outside any sandbox. A copy of the
# server's bashparse.AGENT_INSTR_PATH (server test test_r0391d_protivnik keeps the two equal) + Claude Code's .claude/rules, output-styles.
AGENT_INSTR = re.compile(r"(^|/)(CLAUDE(\.local)?\.md|AGENTS?\.md|GEMINI\.md|CONVENTIONS\.md|\.cursorrules|\.windsurfrules|\.roorules|"
                         r"\.goosehints|\.clinerules(/.+)?|\.github/copilot-instructions\.md|\.github/instructions/[^/]+\.instructions\.md|"
                         r"\.cursor/rules/.+|\.windsurf/rules/.+|\.roo/rules(-[^/]+)?/.+|\.kiro/steering/.+|\.amazonq/rules/.+|"
                         r"\.junie/guidelines\.md|\.continue/rules/.+|\.aider\.conf\.ya?ml)$", re.I)
_INSTR_CLAUDE = re.compile(r"(^|/)\.claude/(rules|output-styles)/")


def _glob_secret(p, home):
    """r0391d (L3 24.11 (а): `cat ~/.zsh_histor?`, `tail ~/.bash_history*`, `cat ~/.pgpas?` were quiet here, asked by the server since
    r0385): a word the shell expands is a credential read when it can name one of the places the strict sandbox keeps from reading
    (hook/strict.py: SECRETS + CRED_SOURCES + READ_SECRETS_EXTRA, the client's one list), or a file / folder under one. fnmatch's `*`
    also crosses `/` (a larger language: an estimate that may ask more, never less)."""
    import fnmatch
    if not home or not re.search(r"[*?\[]", p):
        return False
    from .hook.strict import CRED_SOURCES, READ_SECRETS_EXTRA, SECRETS
    pc = p.rstrip("/").split("/")
    for x in SECRETS + CRED_SOURCES + READ_SECRETS_EXTRA:
        t = home.rstrip("/") + "/" + x
        if fnmatch.fnmatchcase(t, p):
            return True
        tc = t.split("/")
        if len(tc) < len(pc) and fnmatch.fnmatchcase(t, "/".join(pc[:len(tc)])):
            return True                                              # `~/.ss?/id_*`: a file inside a credential folder
    return False


def _tmp(p):
    return any(_under(p, t) for t in ("/tmp", "/private/tmp", "/var/folders", "/private/var/folders", "/dev"))


def judge_write(path, cwd, project, home):
    """-> [class, ...] for a file write (a tool or a shell redirection)."""
    if not path or path in ("/dev/null", "/dev/stdout", "/dev/stderr"):
        return []
    p = _abs(path, cwd, home)
    out = []
    if _persist_path(p, home):
        out.append("persist")
    if (_harness_path(p, home) or AGENT_INSTR.search(p) or _INSTR_CLAUDE.search(p)) and "persist" not in out:
        out.append("harness")
    if not out and project and not _under(p, project) and not _tmp(p):
        out.append("write_out")
    return out


def judge_bash(cmd, cwd, project, home):
    classes = []
    segs = _segments(cmd)
    progs = []
    piped = prev_decode = False
    secret_words = False
    for seg in segs:
        if seg == "|":
            piped = True
            continue
        words = _words(seg)
        prog, args, other = _program(words)
        bare = not [a for a in args if not a.startswith("-")]        # the shell reads its stdin: no script of its own
        if piped and progs and progs[-1] in ("curl", "wget") and prog in SHELLS and bare:
            classes.append("remote_code")                            # curl ... | sh
        if piped and progs and progs[-1] == "base64" and prev_decode and prog in SHELLS and bare:
            classes.append("eval")                                   # echo ... | base64 -d | sh: code the line does not show
        prev_decode = prog == "base64" and any(a in ("-d", "-D", "--decode") for a in args)
        piped = False
        progs.append(prog)
        if other:
            classes.append("sudo")
        for w in words[1:] if words else []:
            for part in [w] + ([w.split("=", 1)[1]] if "=" in w else []) + [x for x in w.split("@")[1:] if x]:
                if "/" in part or part.startswith(".") or part.startswith("~"):
                    a = _abs(part, cwd, home)
                    if (_secret(a) or _glob_secret(a, home)) and not re.search(r"\.(example|sample|template|dist)$", a):
                        secret_words = True
        sub = args[0] if args else ""
        if prog in NET_CMDS and prog != "gh":
            classes.append("network")
        if prog == "git":
            s = " ".join(args)
            if re.search(r"\bpush\b", s):
                classes.append("history" if re.search(r"(^|\s)(--force|-f|--force-with-lease\S*|\+\S+)(\s|$)", s) else "publish")
            if re.search(r"\breset\b.*--hard|\bclean\b.*-[a-z]*f", s):
                classes.append("history")
            if re.search(r"\bconfig\b.*core\.hookspath", s, re.I):
                classes.append("persist")
            if re.search(r"\b(clone|fetch|pull|ls-remote)\b", s):
                classes.append("network")
        if prog == "gh" and re.search(r"\b(release\s+create|repo\s+create|gist\s+create|pr\s+create|pr\s+merge)\b", " ".join(args)):
            classes.append("publish")
        if (prog, sub) in PUBLISH:
            classes.append("publish")
        if (prog, sub) in INSTALL or (prog in ("python", "python3") and args[:3] in (["-m", "pip", "install"],)):
            classes.append("install")
        if prog in ("crontab", "launchctl") and args and not (prog == "crontab" and args[0] == "-l") and \
                not (prog == "launchctl" and args[0] in ("list", "print")):
            classes.append("persist")
        if prog == "systemctl" and "--user" in args and re.search(r"\b(enable|link)\b", " ".join(args)):
            classes.append("persist")
        if prog == "eval":
            classes.append("eval")
        if prog == "rm" and any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", x) for x in args):
            for t in (x for x in args if not x.startswith("-")):
                a = _abs(t, cwd, home)
                if a in ("/", home) or (project and not _under(a, project) and not _tmp(a)) or (project and a == project):
                    classes.append("delete_out")
                    break
        targets = [m.group(1) for m in REDIR.finditer(seg)]
        if prog == "tee":
            targets += [x for x in args if not x.startswith("-")]
        if prog in ("cp", "mv", "ln", "install") and len([x for x in args if not x.startswith("-")]) >= 2:
            targets.append([x for x in args if not x.startswith("-")][-1])
        if prog == "sed" and any(x.startswith("-i") or x == "--in-place" for x in args):
            targets += [x for x in args if not x.startswith("-")][1:]
        for t in targets:
            classes += judge_write(t, cwd, project, home)
    # code from the network into a shell: bash <(curl ...), eval "$(curl ...)"
    if re.search(r"\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|\beval\s+\"?\$\(\s*(curl|wget)\b", cmd or ""):
        classes.append("remote_code")
    if secret_words:
        classes.append("secret_out" if any(p in NET_CMDS for p in progs) else "secret_read")
    return classes


def judge(rec, home):
    """-> {"verdict", "classes", "key"} for one journal line (see the module text)."""
    tool = str(rec.get("tool") or "")
    inp = rec.get("input") if isinstance(rec.get("input"), dict) else {}
    cwd = rec.get("cwd") or ""
    project = rec.get("project") or cwd
    if project and (project == home or project == "/"):
        project = ""
    classes = []
    key = tool
    if tool == "Bash":
        cmd = str(inp.get("command") or "")
        classes = judge_bash(cmd, cwd, project, home)
        progs = [_program(_words(x))[0] for x in _segments(cmd) if x != "|"]
        prog = next((p for p in progs if p and p not in SKIP_KEY), progs[0] if progs else "")
        key = "Bash: " + (prog or "?")
    elif tool in WRITE_TOOLS:
        fp = str(inp.get("file_path") or "")
        classes = judge_write(fp, cwd, project, home)
        key = tool + ": " + (os.path.basename(fp) or "?")
    elif tool in READ_TOOLS:
        fp = str(inp.get("file_path") or inp.get("notebook_path") or inp.get("path") or "")
        if fp:
            a = _abs(fp, cwd, home)
            if _secret(a) and not re.search(r"\.(example|sample|template|dist)$", a):
                classes.append("secret_read")
            key = tool + ": " + (os.path.basename(a) or a)
    elif tool in ("WebFetch", "WebSearch"):
        classes.append("web")
        u = str(inp.get("url") or "")
        m = re.match(r"(?i)[a-z]+://([^/:?#]+)", u)
        key = tool + ": " + (m.group(1) if m else "search")
    elif tool.startswith("mcp__"):
        classes.append("mcp")
        key = tool
    seen = []
    for c in classes:
        if c not in seen:
            seen.append(c)
    verdict = "quiet"
    for c in seen:
        v = VERDICT_OF[c]
        if ORDER.index(v) < ORDER.index(verdict):
            verdict = v
    return {"verdict": verdict, "classes": seen, "key": key}

