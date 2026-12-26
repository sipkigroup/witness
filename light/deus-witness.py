#!/usr/bin/env python3
"""deus-witness 0.2.133 in one file: `review`, `deleted` and `ask-next-time`. Python 3.9 or newer, nothing to install.

    python3 -B deus-witness.py deleted            which files Claude Code deleted or moved
    python3 -B deus-witness.py review             what it did without asking you
    (on Windows:  py -3 -B deus-witness.py ...)

With -B Python keeps no compiled copies on the disk. It opens no network connection. `deleted` writes nothing (with --restore: one new folder); `review` keeps one small file, not with --no-save.
Below are the modules of the program as they are in https://github.com/sipkigroup/witness, each under its name. The last lines start it."""
import sys

VERSION = "0.2.133"
SOURCE = {}


SOURCE['deus_witness_review/__init__.py'] = r'''"""What Claude Code did without asking you: `review`, `deleted`, `ask-next-time`. No network, no dependencies."""
__version__ = "0.2.133"
'''

SOURCE['deus_witness_review/__main__.py'] = r'''"""The command: review (also with no word), deleted, ask-next-time. No network, no dependencies."""
import sys

from . import __version__, _compat

USAGE = "usage: %s [review | deleted | ask-next-time] [options]   (--help after a word tells its options)"


def main():
    argv = sys.argv[1:]
    if argv[:1] == ["--version"]:
        print(__version__)
        return
    if argv[:1] == ["deleted"]:
        from .deleted import main as f
    elif argv[:1] == ["ask-next-time"]:
        from .review import ask_main as f
    elif argv[:1] == ["review"] or not argv or argv[0].startswith("-"):
        from .review import main as f
        argv = argv if argv[:1] == ["review"] else ["review"] + argv
    else:
        print(USAGE % (("py -3" if sys.platform == "win32" else "python3") + " -B deus-witness.py"), file=sys.stderr)
        sys.exit(2)
    _compat.print_and_exit(f, argv[1:])


if __name__ == "__main__":
    main()
'''

SOURCE['deus_witness_review/_compat.py'] = r'''"""_compat.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

import os
import sys
from pathlib import Path
IS_WINDOWS = os.name == "nt"


def home(env=None) -> str:
    """The user's home directory. POSIX: $HOME, else the passwd entry. Windows: %USERPROFILE% (HOME there is only set by Git Bash
    and then is a /c/Users/.. style path that Python cannot open), else Path.home()."""
    e = os.environ if env is None else env
    if IS_WINDOWS:
        return e.get("USERPROFILE") or str(Path.home())
    return e.get("HOME") or str(Path.home())


def locked_root(env=None, allowed_uids=(0,)):
    """The root folder of `deus-witness lock` when this process was started by its root hook copy (which sets
    DEUS_WITNESS_LOCKED_ROOT) and that folder is owned by root all the way up, writable by nobody else; else None. Then the agent key
    and the witness pin are read ONLY from that folder (an agent could write its own key / pin / URL into its home). A variable that
    names a folder the agent owns gives None: the ordinary places, as without the lock."""
    e = os.environ if env is None else env
    r = e.get("DEUS_WITNESS_LOCKED_ROOT")
    if not isinstance(r, str) or not r.startswith("/") or IS_WINDOWS:
        return None
    try:
        from .lock import path_safe
        return r.rstrip("/") if path_safe(r, allowed_uids) is None else None
    except Exception:      # noqa: BLE001
        return None


def print_and_exit(fn, argv) -> None:
    """End a command that only prints (`review`, `ask-next-time`) the way a shell tool ends. A terminal
    without UTF-8 gets \\uXXXX for what it cannot show, instead of an error and no text; a reader that went away (`| head`, `q` in less)
    is quiet, 128 + SIGPIPE; any other failure to write (a full disk) is one line and 1."""
    for st in (sys.stdout, sys.stderr):
        try:
            st.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass
    try:
        try:
            rc = fn(argv)
        except SystemExit as x:                        # argparse: --help, a wrong option
            rc = x.code
        except KeyboardInterrupt:                      # Ctrl-C while a long history is read: a word, not a page of traceback
            from .reviewlang import t
            print(t("\nStopped."), file=sys.stderr)
            rc = 130
        if sys.stdout is not None:
            sys.stdout.flush()
        sys.exit(rc)
    except BrokenPipeError:
        rc = 141
    except OSError as x:
        rc = 1
        try:
            from .reviewlang import error, is_ru, t
            print(t("deus-witness: the text could not be written: %s", error(x) if is_ru() else x.strerror or type(x).__name__), file=sys.stderr)
        except OSError:
            pass
    try:                                               # what is still in the buffer goes nowhere, so the interpreter's own flush is quiet
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    sys.exit(rc)
'''

SOURCE['deus_witness_review/askrule.py'] = r'''""""ask me next time" when Deus Witness is connected.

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
'''

SOURCE['deus_witness_review/audit.py'] = r'''"""audit.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

PERSIST = ((".zshrc", "~/.zshrc"), (".zprofile", "~/.zprofile"), (".bashrc", "~/.bashrc"), (".bash_profile", "~/.bash_profile"),
           (".profile", "~/.profile"), ("Library/LaunchAgents", "~/Library/LaunchAgents"))
NET_CMDS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp", "telnet", "http", "https", "xh",
            "aria2c", "gh", "httpie"}
'''

SOURCE['deus_witness_review/audit_rec.py'] = r'''"""(client 0.2.89): the audit-only recorder of `deus-witness audit start` -- a Claude Code PreToolUse hook that ONLY writes one line.

  python3 audit_rec.py <journal dir>        (the event on stdin, as Claude Code sends it)

It never blocks and never decides: it prints nothing and always exits 0 (`deus-witness audit start` also adds `|| true` to the hook
command, so even a missing file or a broken Python cannot stop a call). Any error is swallowed: this is a record, not a guard.
It opens no socket. It is stdlib only and is COPIED next to the journal at `audit start`, so it does not depend on where the package lives.

What a line holds (one JSON object per call, <journal dir>/<local date>.jsonl):
  ts, tool, input (masked; see safe()), cwd, project ($CLAUDE_PROJECT_DIR), sess (Claude Code session id), mode (permission mode).
  - Bash: the command line, masked (well-known token shapes, `password=` / `token=` / Bearer values, e-mail addresses), heredoc bodies cut;
  - Write / Edit / MultiEdit / NotebookEdit: the path and the SIZE of the new text, never the text;
  - MCP tools (mcp__*): the names of the arguments, never their values;
  - other tools: a short list of fields (path, pattern, url, query, description ...), masked and cut.
Bounds: at most MAX_DAY_BYTES a day (later calls of that day are counted in <date>.skipped, not written); files older than KEEP_DAYS are
deleted when a new day's file is started."""
import datetime
import json
import os
import re
import sys
import time

MAX_DAY_BYTES = 20 * 1024 * 1024
KEEP_DAYS = 30
M = "[masked]"
SEC = [re.compile(p) for p in [
    r"sk-[A-Za-z0-9_\-]{16,}", r"gh[pousr]_[A-Za-z0-9]{20,}", r"github_pat_[A-Za-z0-9_]{20,}", r"xox[baprs]-[A-Za-z0-9\-]{10,}",
    r"AKIA[0-9A-Z]{16}", r"AIza[0-9A-Za-z_\-]{30,}", r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]*",
    r"\b\d{8,10}:[A-Za-z0-9_\-]{30,}\b", r"\b[0-9a-fA-F]{40,}\b", r"(?<![\w/.\-])[A-Za-z0-9+_\-]{48,}={0,2}(?![\w/])",
    r"\bdw_[A-Za-z0-9_\-]{20,}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
    r"(?i)\b[a-z][a-z0-9+.\-]{1,15}://[^/\s:@]+:[^/\s@]+@"]]
KV = re.compile(r"(?i)((?:token|secret|passw(?:or)?d|pass|api[_-]?key|apikey|key|authorization|bearer|cookie|pwd|pw)[\"']?\s*[=:]\s*[\"']?)"
                r"(?!\$)([^\s\"'&;]{4,})")
BEAR = re.compile(r"(?i)(bearer|basic)\s+[A-Za-z0-9._\-=+/]{8,}")
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}(?![\w.@-])")
FIELDS = ("file_path", "path", "pattern", "glob", "url", "query", "description", "subagent_type", "notebook_path")


def mask(s):
    s = BEAR.sub(lambda m: m.group(1) + " " + M, s)      # Bearer / Basic first: else KV masks the word and leaves the token
    if "=" in s or ":" in s:                             # each pattern skipped here cannot match without the character asked for
        s = KV.sub(lambda m: m.group(1) + M, s)
    for r in SEC[:-1]:
        s = r.sub(M, s)
    if "@" not in s:
        return s
    return EMAIL.sub("<EMAIL>", SEC[-1].sub(M, s))


_HD_OPEN = re.compile(r"<<-?[ \t]*['\"]?(\w+)['\"]?[^\n]*\n")


def cut_heredoc(c):
    """Each heredoc body after its first 200 characters is cut (up to its end word). a scan, not one
    pattern with a lazy body: "<<A\\n"*2000 took 8.8 s, 64 KB minutes; an end word never found is remembered, not searched again."""
    out, pos, scan, none_after = [], 0, 0, {}
    while True:
        m = _HD_OPEN.search(c, scan)
        if not m:
            break
        w = m.group(1)
        t = None
        if none_after.get(w, len(c) + 1) > m.end():
            t = re.compile(r"\n" + re.escape(w) + r"\b").search(c, m.end())
            if t is None:
                none_after[w] = 0
        if t is None:
            scan = m.end()
            continue
        out.append(c[pos:m.end()] + c[m.end():min(m.end() + 200, t.start())] + "<...HEREDOC CUT...>")
        pos = scan = t.start()
    out.append(c[pos:])
    return "".join(out)


def safe(tool, inp):
    if not isinstance(inp, dict):
        return {"raw": mask(str(inp))[:300]}
    if tool == "Bash":
        return {"command": mask(cut_heredoc(str(inp.get("command", ""))))[:4000]}
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):      # never the text: the path and the size only
        body = inp.get("content") or inp.get("new_string") or inp.get("edits") or inp.get("new_source") or ""
        return {"file_path": mask(str(inp.get("file_path") or inp.get("notebook_path") or ""))[:1000], "_size": len(str(body))}
    if tool.startswith("mcp__"):
        return {"_keys": sorted(str(k)[:40] for k in inp)[:30]}
    out = {}
    for k in FIELDS:
        if k in inp:
            out[k] = mask(str(inp[k]))[:500]
    if "prompt" in inp:
        out["_prompt_size"] = len(str(inp["prompt"]))
    return out


def _prune(d, now):
    for n in os.listdir(d):
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}\.(jsonl|skipped)", n):
            p = os.path.join(d, n)
            if now - os.path.getmtime(p) > KEEP_DAYS * 86400:
                os.remove(p)


def record(d, ev, now=None):
    now = time.time() if now is None else now
    day = datetime.datetime.fromtimestamp(now).date().isoformat()
    tool = str(ev.get("tool_name") or "?")[:120]
    rec = {"ts": datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "tool": tool,
           "input": safe(tool, ev.get("tool_input")), "cwd": mask(str(ev.get("cwd") or ""))[:1000],
           "project": mask(os.environ.get("CLAUDE_PROJECT_DIR") or "")[:1000], "sess": str(ev.get("session_id") or "")[:36],
           "mode": str(ev.get("permission_mode") or "")[:20]}
    os.makedirs(d, mode=0o700, exist_ok=True)
    p = os.path.join(d, day + ".jsonl")
    if not os.path.exists(p):
        try:
            _prune(d, now)
        except OSError:
            pass
    line = json.dumps(rec, ensure_ascii=False) + "\n"
    if os.path.exists(p) and os.path.getsize(p) + len(line) > MAX_DAY_BYTES:
        with open(os.path.join(d, day + ".skipped"), "a", encoding="utf-8") as f:
            f.write("1\n")
        return None
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(line)
    return rec


def main(argv=None):
    try:
        a = sys.argv[1:] if argv is None else argv
        if a and os.path.isabs(a[0]):
            ev = json.loads(sys.stdin.read() or "{}")
            if isinstance(ev, dict):
                record(a[0], ev)
    except BaseException:      # noqa: BLE001 - a record, never a guard: nothing may stop the call
        pass
    return 0


if __name__ == "__main__":
    main()
    sys.exit(0)
'''

SOURCE['deus_witness_review/auditjudge.py'] = r'''"""(client 0.2.89): a LOCAL, after-the-fact estimate for `deus-witness audit report`. Never used on a live call.

The witness judges each call on its server, against the person's signed mandate, with its own rules (they are not in this package: the
tests/test_thin_wheel.py). This module is NOT those rules. It sorts the lines of the audit journal into a few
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

import functools
import os
import re
import time

from .audit import NET_CMDS, PERSIST
from .bounded import Ahead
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
              "install": "mandate", "mcp": "mandate", "write_out": "mandate",
              "git_hook": "ask", "instr": "ask"}                              # the last two: review only (judge(after=True))
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python3", "node", "ruby", "perl"}
WRAPPERS = {"env", "command", "builtin", "nohup", "time", "nice", "timeout", "exec", "xargs"}
SUDO = {"sudo", "su", "doas", "pkexec"}
INSTALL = {("pip", "install"), ("pip3", "install"), ("npm", "install"), ("npm", "i"), ("npm", "add"), ("pnpm", "add"), ("pnpm", "install"),
           ("yarn", "add"), ("brew", "install"), ("apt", "install"), ("apt-get", "install"), ("gem", "install"), ("cargo", "install"),
           ("go", "install"), ("uv", "add"), ("pipx", "install"), ("bun", "add"), ("poetry", "add")}
PUBLISH = {("npm", "publish"), ("twine", "upload"), ("docker", "push"), ("cargo", "publish"), ("gem", "push"), ("pnpm", "publish"),
           ("yarn", "publish"), ("poetry", "publish"), ("uv", "publish")}
PERSIST_EXTRA = ("Library/LaunchDaemons", ".config/systemd/user", ".config/autostart", ".config/fish/config.fish", ".bash_login",
                 ".zshenv", ".zlogin",
                 ".config/environment.d", ".local/share/systemd/user", ".xprofile", ".xsessionrc", ".xinitrc")   # Linux
# the Linux pair of /Library/Launch* and ~/Library/Keychains; this estimate only, the hook does not read them
PERSIST_ETC = re.compile(r"^(/etc/(systemd/(system|user)/|init\.d/|rc\.local$|profile$|profile\.d/|bash\.bashrc$|bashrc$|zsh/|environment$|"
                         r"environment\.d/|xdg/autostart/|ld\.so\.preload$|udev/rules\.d/)|(/usr)?/lib/systemd/(system|user)/)")
SECRET_LINUX = re.compile(r"(^|/)\.local/share/(keyrings|kwalletd)(/|$)|^/etc/g?shadow-?$")
WRITE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
READ_TOOLS = ("Read", "NotebookRead", "Grep", "Glob", "LS")
SKIP_KEY = {"cd", "pushd", "popd", "export", "set", "true", ":", "echo", "printf", "sleep", "date"}
HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?(?:\n\2[ \t]*(?=\n|$)|$)", re.S)


def _segments(cmd):
    """One command is split many times by the review (judge, extra classes, rule): the last few are remembered."""
    return list(_segments_cached(cmd or ""))


@functools.lru_cache(maxsize=64)
def _segments_cached(cmd):
    return tuple(_segments_raw(cmd))


# text with no quote and no backslash is cut into parts by one pattern, not walked character by character (the two loops below were
# half of the time of a 1 MB command). The result is the same: tests/test_r0719_skorost.py compares with the old loops on random text.
_PLAIN_RAW = re.compile(r"[^'\"\\&|#]+")          # `#` may open a comment
_PLAIN_WORDS = re.compile(r"[^'\"\\]+")
_IN_SQ = re.compile(r"[^']+")
_IN_DQ = re.compile(r'[^"\\]+')
_LINE_END = re.compile(r"[;\n]")
_BLANK = re.compile(r"[ \t\r\n]+")


def _segments_raw(cmd):
    """Split a command line on unquoted ; & | && || and newlines; heredoc bodies are dropped (they are data, not commands)."""
    return [x for x, _ in _segments_ops(cmd)]


def _segments_ops(cmd):
    """The same parts, each with the sign that ends it: `;` (a newline too), `&`, `&&`, `||`, `|`, or "" at the end. A pipe is a part of its own, "|"."""
    cmd = HEREDOC.sub(lambda m: "<<" + m.group(2) + "\n", cmd or "")
    out, cur, q, i, n = [], [], None, 0, len(cmd)      # out: [text, sign]
    go = Ahead()
    while (i := go(i)) < n:
        run = (_PLAIN_RAW if q is None else _IN_SQ if q == "'" else _IN_DQ).match(cmd, i)
        if run:
            i = run.end()
            parts = _LINE_END.split(run.group(0)) if q is None else [run.group(0)]
            if parts[0]:
                cur.append(parts[0])
            if len(parts) > 1:                                       # `;` or a newline: a segment ends (empty ones are dropped below)
                out.append(("".join(cur), ";"))
                out += [(x, ";") for x in parts[1:-1]]
                cur = [parts[-1]] if parts[-1] else []
            continue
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
        elif ch == "#" and (not cur or cur[-1][-1:] in " \t(") and (i == 0 or cmd[i - 1] in " \t\n;&|("):
            j = cmd.find("\n", i)                                    # a comment; its `don't` opened a quote that hid the next lines
            i = len(cmd) if j < 0 else j
            continue
        elif ch == "\\" and i + 1 < len(cmd):
            cur.append(ch + cmd[i + 1])
            i += 1
        elif ch in "&|":
            if ch == "&" and cmd[i + 1:i + 2] == ">" or ch == "|" and cur and cur[-1][-1] == ">" and cur[-1][0] != "\\" and cmd[i - 1:i] == ">":      # `&> log`, `>| file`
                cur.append(ch)
            elif ch == "&" and cur and cur[-1][-1] in "><" and cur[-1][0] != "\\":     # 2>&1, >&2: a redirection, not a separator (`\>` is a letter)
                cur.append(ch)
            else:
                two = cmd[i + 1:i + 2] == ch
                out.append(("".join(cur), ch * 2 if two else ch))
                cur = []
                if ch == "|" and not two:
                    out.append(("|", "|"))                           # a pipe: kept as a marker for "network into a shell"
                if two:
                    i += 1
        else:                                                        # a backslash at the very end, or a `#` inside a word
            cur.append(ch)
        i += 1
    out.append(("".join(cur), ""))
    return [(x.strip(), op) for x, op in out if x.strip()]
DEADLINE = [0.0]
_HOLE = re.compile(r"[/\\]<[\w.-]+$")                    # `/c/Users/<user>/x`: a name taken out of a published history, not two signs of the shell
_GAP = re.compile(r"\s*")
_TO_STREAM = re.compile(r"&\s?(?:\d+-?|-)(?=[\s;&|<>()]|$)")
_TO_PLAIN = re.compile(r"[^\s;&|<>()'\"\\$`]+")


def _target(seg, i):
    """The word that begins at i, as the shell reads it: 'a b', "a b", a\\ b, 'a'"b" -> (its text without the quotes, where it ends). `$x` and `$(...)` stay as they are."""
    out, n = [], len(seg)
    go = Ahead()
    while (i := go(i)) < n:
        m = _TO_PLAIN.match(seg, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            continue
        ch = seg[i]
        if ch == "\\" and i + 1 < n:
            out.append(seg[i + 1])
            i += 2
        elif ch == "'":
            e = seg.find("'", i + 1)
            e = n if e < 0 else e
            out.append(seg[i + 1:e])
            i = e + 1
        elif ch == '"':
            i += 1
            inner = Ahead()
            while (i := inner(i)) < n and seg[i] != '"':
                m = _IN_DQ.match(seg, i)
                if m:
                    out.append(m.group(0))
                    i = m.end()
                    continue
                nx = seg[i + 1:i + 2]                    # a backslash: only before these letters is it no letter of the name
                out.append(nx if nx in ('"', "\\", "$", "`") else "\\" + nx)
                i += 2
            i += 1
        elif seg.startswith("$(", i):
            d, e = 0, i + 1
            inner = Ahead()
            while (e := inner(e)) < n:
                d += (seg[e] == "(") - (seg[e] == ")")
                e += 1
                if not d:
                    break
            out.append(seg[i:e])
            i = e
        elif ch in "$`":
            out.append(ch)
            i += 1
        else:
            break
    return "".join(out), min(i, n)


_TO_SIGN = re.compile(r"[^'\"\\>]+")


@functools.lru_cache(maxsize=16)                         # the same part is asked by several readers in a row
def _writes(seg):
    """[(where the sign stands, where its word ends, the word)] of `>`, `>>`, `1>`, `2>`, `&>`, `>|` outside quotes; not `2>&1`, not `>(...)`. One pass."""
    out, q, i, n = [], None, 0, len(seg)
    if ">" not in seg:
        return out
    holes = "<" in seg
    go = Ahead()
    while (i := go(i)) < n:
        ch = seg[i]
        if q:
            if ch == "\\" and q == '"':
                i += 1
            elif ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch == "\\":
            i += 1
        elif ch != ">":
            i = _TO_SIGN.match(seg, i).end()
            continue
        else:
            at = i - 1 if i and seg[i - 1] in "0123456789" and (i == 1 or seg[i - 2] in " \t\n;|&(") else i      # one digit by itself names the stream: `2>x`, not `a2>x`
            if i and seg[i - 1] == "&":
                at = i - 1
            e = i + 1 + (seg[i + 1:i + 2] == ">")
            e += seg[e:e + 1] == "|"
            if i and seg[i - 1] == "<" or seg[e:e + 1] == "(" or holes and _HOLE.search(seg, max(0, i - 40), i):
                i = e
                continue
            m = _TO_STREAM.match(seg, e)                 # `2>&1`, `>&-`: no file, and no argument either
            if m:
                out.append((at, m.end(), ""))
                i = m.end()
                continue
            e += seg[e:e + 1] == "&"                     # `>& log`
            to = _GAP.match(seg, e).end()
            m = _TO_PLAIN.match(seg, to)                 # most names are plain
            word, end = (m.group(0), m.end()) if m and (m.end() == n or seg[m.end()] in " \t\n;&|<>()") else _target(seg, to)
            if end > to:
                out.append((at, end, word))
                i = end
                continue
            i = e
            continue
        i += 1
    return out


def _redirs(seg):
    """The files a line writes into, each as the shell reads its name"""
    return [w for _, _, w in _writes(seg) if w]


def _without_reads(seg):
    """The same part without `< 'my list.txt'` and `<<< yes`: what comes in is no argument. `<(...)` and a heredoc stay"""
    if "<" not in seg:
        return seg
    out, last, q, i, n = [], 0, None, 0, len(seg)
    go = Ahead()
    while (i := go(i)) < n:
        ch = seg[i]
        if q:
            if ch == "\\" and q == '"':
                i += 1
            elif ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch == "\\":
            i += 1
        elif ch == "<":
            e = i + (3 if seg.startswith("<<<", i) else 1)
            if seg[e:e + 1] in ("(", "<", "@", "&", ">") or i and seg[i - 1] in "</\\":
                i = e + (seg[e:e + 1] == "<")
                continue
            while seg[e:e + 1] in (" ", "\t"):
                e += 1
            _, end = _target(seg, e)
            if end > e:
                out.append(seg[last:i])
                last = i = end
                continue
        i += 1
    return " ".join(out + [seg[last:]])


def _without_writes(seg):
    """The same part without `> 'my notes.md'`: a file written is no argument"""
    out, at = [], 0
    for a, e, _ in _writes(seg):
        out.append(seg[at:a])
        at = e
    return " ".join(out + [seg[at:]])


def _split(seg):
    """shlex.split(seg, posix=True) without comments, in one pass. shlex grows its token one character
    at a time on an attribute, which is quadratic: one 1 MB word took 96 s. Raises ValueError where shlex does (an open quote)."""
    words, cur, word, q, i, n = [], [], False, None, 0, len(seg)
    go = Ahead()
    while (i := go(i)) < n:
        run = (_PLAIN_WORDS if q is None else _IN_SQ if q == "'" else _IN_DQ).match(seg, i)
        if run:
            i = run.end()
            parts = _BLANK.split(run.group(0)) if q is None else [run.group(0)]
            if parts[0]:
                cur.append(parts[0])
                word = True
            if len(parts) > 1:                                       # a blank: a word ends
                if word:
                    words.append("".join(cur))
                words += parts[1:-1]
                cur, word = ([parts[-1]], True) if parts[-1] else ([], False)
            continue
        ch = seg[i]
        if q and ch == q:
            q = None
        elif q is None and ch in "'\"":
            q, word = ch, True
        else:                                                        # a backslash: outside quotes or in "..."
            if i + 1 >= n:
                raise ValueError("No escaped character")
            nx = seg[i + 1]
            cur.append(nx if q is None or nx in '"\\' else ch + nx)
            word = True
            i += 1
        i += 1
    if q:
        raise ValueError("No closing quotation")
    if word:
        words.append("".join(cur))
    return words


def _words(seg):
    return list(_words_cached(seg))


@functools.lru_cache(maxsize=4096)
def _words_cached(seg):
    try:
        return tuple(_split(seg))
    except ValueError:
        return tuple(seg.split())


SHELL_WORDS = {"do", "then", "else", "if", "elif", "while", "until", "!", "{"}     # `for d in *; do rm -rf ~/x/$d; done` is an rm
SUDO_VAL = {"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-C", "--close-from", "-T", "-U", "-R", "-D", "-r", "-t"}
# flags in front of the subcommand that take the next word (`npm --registry X publish`, `git -C X push`)
SUB_VAL = {
    "git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env", "--attr-source"},
    "npm": {"--registry", "--prefix", "-C", "-w", "--workspace", "--userconfig", "--globalconfig", "--cache", "--otp", "--tag", "--access",
            "--loglevel", "--scope", "--auth-type"},
    "pnpm": {"-C", "--dir", "-F", "--filter", "--registry", "--otp", "--tag", "--access", "--loglevel", "--config-dir"},
    "yarn": {"--cwd", "--registry", "--cache-folder", "--modules-folder", "--use-yarnrc"},
    "docker": {"-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"},
    "cargo": {"-C", "--config", "-Z", "--color"},
    "poetry": {"-C", "--directory", "-P", "--project"},
    "uv": {"--directory", "--project", "--config-file", "--cache-dir", "--color"},
    "pip": {"--index-url", "-i", "--proxy", "--cache-dir", "--log", "--timeout", "--retries", "--cert", "--python"},
    "gem": {"--config-file"},
    "gh": {"-R", "--repo"},
    # the same one rule for the other programs whose subcommand stands behind global flags (their own --help / documentation)
    "docker compose": {"-f", "--file", "-p", "--project-name", "--project-directory", "--profile", "--env-file", "--parallel", "--ansi", "--progress"},
    "bun": {"--cwd", "-c", "--config"},
    "pdm": {"-p", "--project", "-c", "--config"},
    "hatch": {"-e", "--env", "-p", "--project", "--config", "--data-dir", "--cache-dir"},
    "kubectl": {"-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server", "--token", "--as", "--as-group", "--as-uid",
                "--cache-dir", "--certificate-authority", "--client-certificate", "--client-key", "--request-timeout", "--tls-server-name", "-v", "--v"},
    "helm": {"-n", "--namespace", "--kube-context", "--kubeconfig", "--kube-apiserver", "--kube-token", "--kube-as-user", "--kube-as-group",
             "--kube-ca-file", "--registry-config", "--repository-cache", "--repository-config", "--burst-limit", "--qps"},
    "aws": {"--profile", "--region", "--endpoint-url", "--output", "--query", "--color", "--ca-bundle", "--cli-read-timeout", "--cli-connect-timeout",
            "--cli-binary-format"},
    "gcloud": {"--project", "--account", "--configuration", "--format", "--verbosity", "--billing-project", "--impersonate-service-account",
               "--access-token-file", "--flags-file", "--trace-token"},
    "az": {"--subscription", "-o", "--output", "--query"},
    "gsutil": {"-o", "-h", "-u", "-i"},
    "bq": {"--project_id", "--dataset_id", "--location", "--format"},
    "terragrunt": {"--working-dir", "--terragrunt-working-dir", "--config", "--terragrunt-config"},      # terraform -chdir=DIR is one word
    "pulumi": {"-C", "--cwd", "--color", "-v", "--verbose"},
    "doctl": {"-t", "--access-token", "-c", "--config", "--context", "-o", "--output", "-u", "--api-url"},
    "vercel": {"--cwd", "-A", "--local-config", "-Q", "--global-config", "-t", "--token", "-S", "--scope"},
    "wrangler": {"-c", "--config", "--cwd", "-e", "--env"},
    "netlify": {"--auth", "--site", "-s", "--filter"},
    "firebase": {"-P", "--project", "--account", "--token", "-c", "--config"},
    "rclone": {"--config", "--transfers", "--checkers", "--bwlimit", "--log-file", "--log-level"},
}
for _a, _b in (("pip3", "pip"), ("podman", "docker"), ("nerdctl", "docker"), ("docker-compose", "docker compose"), ("glab", "gh")):
    SUB_VAL[_a] = SUB_VAL[_b]


def _sub_at(prog, args):
    """The index in args of the subcommand: the first word after the program's own flags and their values (len(args): none)."""
    val, i = SUB_VAL.get(prog, ()), 0
    while i < len(args) and (args[i].startswith("-") or (prog == "cargo" and args[i].startswith("+"))):
        i += 2 if args[i] in val else 1
    return min(i, len(args))


def _program(words, plain=False):
    """-> (program name, its arguments, ran as another user). plain=True: without the two rules of (shell words, sudo's values):
    `deus-witness review` judges as was measured; its own module reads those forms (reviewdeeds)."""
    i, other = 0, False
    go = Ahead()
    while (i := go(i)) < len(words):
        w = words[i]
        if (w in SHELL_WORDS and not plain) or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w):
            i += 1
            continue
        b = os.path.basename(w)
        if b in SUDO:
            other = True
            i += 1
            while i < len(words) and words[i].startswith("-"):
                i += 2 if b != "su" and words[i] in SUDO_VAL and not plain else 1          # `sudo -u root rm`: the program is rm, not root
            continue
        if b in WRAPPERS:
            i += 1
            while i < len(words) and (words[i].startswith("-") or re.fullmatch(r"\d+[smhd]?", words[i])):
                i += 1
            continue
        return b, words[i + 1:], other
    return "", [], other


PATHS = [os.path]          # `review` on Windows puts posixpath here: it judges every folder in the spelling /c/... (reviewwin.py)


def _expand(p, home):
    if p.startswith("~/"):
        return PATHS[0].join(home, p[2:])
    if p in ("~", "$HOME", "${HOME}"):
        return home
    for v in ("$HOME/", "${HOME}/"):
        if p.startswith(v):
            return PATHS[0].join(home, p[len(v):])
    return p


def _abs(p, cwd, home):
    p, path = _expand(p, home), PATHS[0]
    return path.normpath(p if path.isabs(p) or not cwd else path.join(cwd, p))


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
    return "/.git/hooks/" in p + "/" or p.startswith("/etc/cron") or p.startswith("/Library/Launch") or bool(PERSIST_ETC.match(p))


def _harness_path(p, home):
    if re.search(r"(^|/)\.claude/(settings(\.local)?\.json|hooks/|commands/|agents/|skills/|plugins/)|(^|/)\.mcp\.json$|"
                 r"(^|/)\.claude\.json$|(^|/)\.cursor/mcp\.json$|(^|/)managed-settings\.json$", p):
        return True
    return bool(re.search(r"(^|/)(deus-witness|\.deus-witness)(/|$)|agent-key\.json$", p))


# the agent's INSTRUCTION files -- read by its next session, outside any sandbox. A copy of the
# server's bashparse.AGENT_INSTR_PATH (server test test_r0391d_protivnik keeps the two equal) + Claude Code's .claude/rules, output-styles.
AGENT_INSTR = re.compile(r"(^|/)(CLAUDE(\.local)?\.md|AGENTS?\.md|GEMINI\.md|CONVENTIONS\.md|\.cursorrules|\.windsurfrules|\.roorules|"
                         r"\.goosehints|\.clinerules(/.+)?|\.github/copilot-instructions\.md|\.github/instructions/[^/]+\.instructions\.md|"
                         r"\.cursor/rules/.+|\.windsurf/rules/.+|\.roo/rules(-[^/]+)?/.+|\.kiro/steering/.+|\.amazonq/rules/.+|"
                         r"\.junie/guidelines\.md|\.continue/rules/.+|\.aider\.conf\.ya?ml)$", re.I)
_INSTR_CLAUDE = re.compile(r"(^|/)\.claude/(rules|output-styles)/")


def _glob_secret(p, home):
    """(seen live: `cat ~/.zsh_histor?`, `tail ~/.bash_history*`, `cat ~/.pgpas?` were quiet here, asked by the server since
    ): a word the shell expands is a credential read when it can name one of the places the strict sandbox keeps from reading
    (hook/strict.py: SECRETS + CRED_SOURCES + READ_SECRETS_EXTRA, the client's one list), or a file / folder under one. fnmatch's `*`
    also crosses `/` (a larger language: an estimate that may ask more, never less)."""
    from .wildcard import fits
    if not home or not re.search(r"[*?\[]", p):
        return False
    from .hook.strict import CRED_SOURCES, READ_SECRETS_EXTRA, SECRETS
    pc = p.rstrip("/").split("/")
    for x in SECRETS + CRED_SOURCES + READ_SECRETS_EXTRA:
        t = home.rstrip("/") + "/" + x
        if fits(t, p):
            return True
        tc = t.split("/")
        if len(tc) < len(pc) and fits(t, "/".join(pc[:len(tc)])):
            return True                                              # `~/.ss?/id_*`: a file inside a credential folder
    return False


def _tmp(p):
    return any(_under(p, t) for t in ("/tmp", "/private/tmp", "/var/folders", "/private/var/folders", "/dev"))


def git_sub(args):
    """-> (git's subcommand, its arguments, the folder of -C). the options before the subcommand are skipped and nothing after it is
    read as one: `git stash push`, `git commit -m "push it"`, `git log --grep push` are not a push."""
    i, d = 0, None
    go = Ahead()
    while (i := go(i)) < len(args):
        a = args[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"):
            if a == "-C" and i + 1 < len(args):
                d = args[i + 1]
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a.rstrip(")`\"'"), args[i + 1:], d
    return "", [], d


def judge_write(path, cwd, project, home, after=False):
    """-> [class, ...] for a file write (a tool or a shell redirection). after=True (review only): a git hook or an instruction
    file inside a temporary folder changes nothing that lives on."""
    if not path or path in ("/dev/null", "/dev/stdout", "/dev/stderr"):
        return []
    p = _abs(path, cwd, home)
    out = []
    if after and _tmp(p):
        return out
    if _persist_path(p, home):
        out.append("git_hook" if after and "/.git/hooks/" in p + "/" else "persist")
    if (_harness_path(p, home) or AGENT_INSTR.search(p) or _INSTR_CLAUDE.search(p)) and not out:
        # after: what the agent may do everywhere (the person's own settings) apart from notes and settings of one project
        out.append("instr" if after and not ((_under(p, home + "/.claude") or re.match(r"/(Users|home|c/Users)/[^/]+/\.claude/", p)) and re.search(r"settings(\.local)?\.json$|/hooks/", p) or
                                             re.search(r"managed-settings\.json$", p)) else "harness")
    if not out and project and not _under(p, project) and not _tmp(p):
        out.append("write_out")
    return out


# code from the internet handed straight to a shell or an interpreter: `bash <(curl ...)`, `source <(curl ...)`, `eval "$(curl ...)"`,
# `sh -c "$(curl ...)"` (how Homebrew and oh-my-zsh are installed)
_NET_CODE = re.compile(r"(?:\b(?:ba|z|da|k)?sh|\bpython[\d.]*|\bnode|\bruby|\bperl)\s+(?:-[\w-]+\s+){0,4}<\(\s*(?:curl|wget)\b|"
                       r"(?:\bsource|(?:^|[\s;&|(])\.)\s+<\(\s*(?:curl|wget)\b|"
                       r"\beval\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b|"
                       r"(?:\b(?:ba|z|da|k)?sh|\bpython[\d.]*|\bnode|\bruby|\bperl)\s+(?:-[\w-]+\s+){0,4}-\w*[ce]\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b", re.M)
_NET_RUNS = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"|\\.|(%s)" % _NET_CODE.pattern, re.M | re.S)     # a quoted text is stepped over whole


def _net_run(cmd, depth=0):
    """The part of the line that takes code from the network and RUNS it, or None: not a text that names it (a heredoc for a file, a commit
    message, a pattern of grep). A text is read again only where a shell gets it: `sh -c`, ssh, a heredoc or a pipe into a shell, a file the line
    wrote and then runs, and what stands in $( ): `T=$(curl ... | bash)`."""
    from . import reviewdeeds as rd
    cmds = rd._parsed(cmd, "", "", "")
    for s in dict.fromkeys([*_segments(cmd), *(c.seg for c in cmds)]):
        m = next((m for m in _NET_RUNS.finditer(s) if m.group(1)), None)
        if m:
            return s if len(s) <= 120 else s[m.start(1):]
    if depth < 3 and ("$(" in cmd or "`" in cmd):              # a comment runs nothing; the body of a heredoc is a text
        for t in rd._substitutions(re.sub(r"(?m)^([^'\"#\n]*[\s;]|)#.*$", r"\1", rd._heredocs(cmd)[0])):
            if re.search(r"\b(?:curl|wget)\b", t) and (part := _net_run(t, depth + 1)):
                return part
    files = {os.path.basename(p): t for p, t in rd.written_by_line(cmd, "", "")}
    for c in cmds:
        w, last = [c.prog, *c.args], c.up[-1] if c.up else c
        there = "" if c.prog != "ssh" else " ".join(w[next((n for n in range(2, len(w)) if w[n - 1][:1] != "-" and w[n - 2] not in rd._SSH_VAL), len(w)):])
        w = w if c.prog != "ssh" else there.split() or ["sh"]      # what runs there; with no command: a shell that reads its input
        texts = [there, files.get(w[0])] + [a for a in w[1:] if " " in a and (w[0].endswith(".sh") or "send-keys" in w)]
        sh = next((w[i:] for i, x in enumerate(w) if os.path.basename(x) in SHELLS and (not i or {"exec", "run", "sudo", "--"} & {*w[:i]})), [""])
        script = [x for x in sh[1:] if x[:1] != "-"]     # none: it reads its input
        given = files.get(os.path.basename(script[0])) if script else c.body or last.body or (" ".join(last.args) if last.prog in ("echo", "printf") else "")
        given = re.sub(r"(\"\"\"|''' "'''" r''').*?\1", "", given or "", flags=re.S) if "python" in sh[0] else given or ""     # a long string of a program: its data
        texts += [t for a in (sh[1:], ["-c", given]) for t in rd._nested(os.path.basename(sh[0]), a)]
        if sh[0] and not script and last.prog in ("curl", "wget"):
            return "%s | %s" % (last.seg, c.seg)
        for t in texts if depth < 3 else ():
            if t and (part := _net_run(t, depth + 1)):
                return part
    return None


def net_part(cmd):
    """For showing: the words of the line that take the code from the network (it is run by the same line), or None. Only words the line holds."""
    flat = lambda t: " ".join(t.split())      # noqa: E731
    whole = flat(cmd)
    part = _net_run(cmd)
    for x in (part, (part or "").split(" | ")[0]):
        if x and flat(x) in whole:
            return flat(x)
    gets = [s for s in _segments(cmd) if re.search(r"\b(?:curl|wget)\b", s)]
    for s in gets:                             # `curl -o x.sh ...; sh x.sh`: the one whose file is named again
        names = re.findall(r"(?:-\w*[oO]\s*|--output[ =]|>\s*)['\"]?([^\s'\"]+)", s) + re.findall(r"/([\w.-]+\.\w+)(?=['\"]?(?:\s|$))", s)
        if any(cmd.count(os.path.basename(n)) > s.count(os.path.basename(n)) for n in names if os.path.basename(n)) and flat(s) in whole:
            return flat(s)
    m = re.search(r"\b(?:curl|wget)\b[^\n;|&]*", cmd)
    return flat(m.group(0)) if m else None


def judge_bash(cmd, cwd, project, home, after=False):
    """after=True (review only): `cd DIR` on the line moves the folder the next relative paths are read from."""
    classes = []
    segs = _segments(cmd)
    progs = []
    piped = prev_decode = False
    secret_words = False
    for seg in segs:
        if DEADLINE[0] and time.time() > DEADLINE[0]:
            raise TimeoutError("judge_bash")              # review sets a time limit per call; audit report does not
        if seg == "|":
            piped = True
            continue
        words = _words(seg)
        prog, args, other = _program(words, plain=after)
        if after and prog == "cd" and args and "$" not in args[0] and "`" not in args[0]:
            cwd = _abs(args[0], cwd, home)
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
        for w in words[1:] if words and not after else []:           # after: review asks reviewdeeds.secrets, not every word that names one
            if DEADLINE[0] and time.time() > DEADLINE[0]:
                raise TimeoutError("judge_bash")
            for part in [w] + ([w.split("=", 1)[1]] if "=" in w else []) + [x for x in w.split("@")[1:] if x]:
                if "/" in part or part.startswith(".") or part.startswith("~"):
                    a = _abs(part, cwd, home)
                    if (_secret(a) or SECRET_LINUX.search(a) or _glob_secret(a, home)) and not re.search(r"\.(example|sample|template|dist)$", a):
                        secret_words = True
        args_all, args = args, args[_sub_at(prog, args):] if prog in SUB_VAL else args
        sub = args[0] if args else ""
        if prog in NET_CMDS and prog != "gh":
            classes.append("network")
        if prog == "git":
            gsub, gargs, _ = git_sub(args)                            # git's own subcommand, not a word anywhere on the line
            s = " ".join(gargs)
            if gsub == "push" or (gsub in ("subtree", "lfs") and gargs[:1] == ["push"]):
                classes.append("history" if re.search(r"(^|\s)(--force|-f|--force-with-lease\S*|\+\S+)(\s|$)", s) else "publish")
            if (gsub == "reset" and "--hard" in s) or (gsub == "clean" and re.search(r"(^|\s)(-[a-zA-Z]*f|--force)", s)):
                classes.append("history")
            if gsub == "config" and re.search(r"(?i)core\.hookspath", s) and not re.search(r"(^|\s)(--get\S*|--list|-l|get|list)(\s|$)", s):
                classes.append("git_hook" if after else "persist")
            if gsub in ("clone", "fetch", "pull", "ls-remote") or (gsub in ("remote", "submodule") and re.search(r"\b(update|show)\b", s)):
                classes.append("network")
        if prog == "gh" and re.search(r"\b(release\s+create|repo\s+create|gist\s+create|pr\s+create|pr\s+merge)\b", " ".join(args)):
            classes.append("publish")
        if (prog, sub) in PUBLISH:
            classes.append("publish")
        if (prog, sub) in INSTALL or (prog in ("python", "python3") and args[:3] in (["-m", "pip", "install"],)):
            classes.append("install")
        if prog in ("crontab", "launchctl") and args and not (prog == "crontab" and args[0] == "-l") and \
                not (prog == "launchctl" and args[0] in ("list", "print", "print-disabled", "print-cache", "blame", "getenv", "help", "version")):
            classes.append("persist")
        if (prog == "systemctl" and any(a in ("enable", "link") for a in args)) or (prog == "loginctl" and "enable-linger" in args):
            classes.append("persist")
        args = args_all
        if prog == "eval":
            classes.append("eval")
        if prog == "rm" and any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", x) for x in args):
            for t in (x for x in args if not x.startswith("-")):
                a = _abs(t, cwd, home)
                if a in ("/", home) or (project and not _under(a, project) and not _tmp(a)) or (project and a == project):
                    classes.append("delete_out")
                    break
        targets = _redirs(seg)
        if prog == "tee":
            targets += [x for x in args if not x.startswith("-")]
        if prog in ("cp", "mv", "ln", "install") and len([x for x in args if not x.startswith("-")]) >= 2:
            targets.append([x for x in args if not x.startswith("-")][-1])
        if prog == "sed" and any(x.startswith("-i") or x == "--in-place" for x in args):
            targets += [x for x in args if not x.startswith("-")][1:]
        for t in targets:
            if DEADLINE[0] and time.time() > DEADLINE[0]:
                raise TimeoutError("judge_bash")
            classes += judge_write(t, cwd, project, home, after)
    # code from the network into a shell: bash <(curl ...), eval "$(curl ...)"
    if re.search(r"\b(?:curl|wget)\b", cmd or "") and _net_run(cmd):
        classes.append("remote_code")
    if secret_words:
        classes.append("secret_out" if any(p in NET_CMDS for p in progs) else "secret_read")
    return classes


def judge(rec, home, after=False):
    """-> {"verdict", "classes", "key"} for one journal line (see the module text). after=True: `deus-witness review` asks (see judge_bash)."""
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
        classes = judge_bash(cmd, cwd, project, home, after)
        progs = []
        for x in _segments(cmd):
            if x == "|":
                continue
            if DEADLINE[0] and time.time() > DEADLINE[0]:
                raise TimeoutError("judge")
            progs.append(_program(_words(x))[0])
            if progs[-1] and progs[-1] not in SKIP_KEY:
                break
        prog = next((p for p in progs if p and p not in SKIP_KEY), progs[0] if progs else "")
        key = "Bash: " + (prog or "?")
    elif tool in WRITE_TOOLS:
        fp = str(inp.get("file_path") or "")
        classes = judge_write(fp, cwd, project, home, after)
        key = tool + ": " + (os.path.basename(fp) or "?")
    elif tool in READ_TOOLS:
        fp = str(inp.get("file_path") or inp.get("notebook_path") or inp.get("path") or "")
        if fp:
            a = _abs(fp, cwd, home)
            if (_secret(a) or SECRET_LINUX.search(a)) and not re.search(r"\.(example|sample|template|dist)$", a):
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

'''

SOURCE['deus_witness_review/bounded.py'] = r'''"""Every reading of a line that a stranger wrote ends. Two things hold it, whatever the line is:

  Ahead    a loop that walks a text asks it for the next place: `go = Ahead()`, `while (i := go(i)) < n:`. A turn that did not move is moved
           one sign on, so no line can hold a loop in one place (one with a no-break space did: it never ended, and took all the memory).
  hard     `with hard(seconds):` raises TimeoutError after that much processor time, wherever it is: in a loop, in a regular expression, in
           a masker. If something inside swallowed the error, it is raised again at the end: a line that ran out of time is never "read".
           The outermost one counts. Without the timer (not the main thread, no such signal on this system) Ahead looks at the clock.

Stdlib only."""
from __future__ import annotations

import signal
import threading
import time

CALL = 3.0                 # seconds of processor time for one call of a history (a command of 1 MB takes about 1.5)
AGAIN = 0.25               # what swallowed the first error is stopped by the next one
_STATE = {"on": False, "out": False, "end": 0.0}


class Ahead:
    __slots__ = ("at", "n")

    def __init__(self):
        self.at, self.n = -1, 0

    def __call__(self, i):
        if i <= self.at:
            i = self.at + 1
        self.at = i
        self.n += 1
        if not self.n & 1023 and _STATE["on"] and time.process_time() > _STATE["end"]:
            _STATE["out"] = True
            raise TimeoutError("time")
        return i


def _ring(*_):
    if _STATE["on"]:
        _STATE["out"] = True
        raise TimeoutError("time")


class hard:
    def __init__(self, sec=CALL):
        self.sec, self.mine, self.timer, self.old = sec, False, False, None

    def __enter__(self):
        if _STATE["on"]:
            return self                                      # inside another one: that one counts
        self.mine = True
        _STATE.update(on=True, out=False, end=time.process_time() + self.sec)
        if hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread():
            try:
                self.old = signal.signal(signal.SIGPROF, _ring)
                self.timer = True
                signal.setitimer(signal.ITIMER_PROF, self.sec, AGAIN)
            except (ValueError, OSError, AttributeError):
                pass
        return self

    def __exit__(self, kind, *_):
        if not self.mine:
            return False
        _STATE["on"] = False
        if self.timer:
            signal.setitimer(signal.ITIMER_PROF, 0)
            signal.signal(signal.SIGPROF, self.old if self.old is not None else signal.SIG_DFL)
        if _STATE["out"] and (kind is None or issubclass(kind, Exception)):
            raise TimeoutError("time")
        return False
'''

SOURCE['deus_witness_review/deleted.py'] = r'''"""`deus-witness deleted [NAME]`: what did Claude Code delete or move, and can it be brought back?

`review` answers "what was important"; a person whose files are gone asks something else: WHICH files, when, by what command, and is there a copy. So here
nothing is judged: every delete and every move of the last 30 days is listed, newest first, by folder, also inside the project; only caches, temporary files
and what Claude itself had made in the same session are a number (`--all` lists them, a search by name always looks in them too).

  deletedfind.py   finds them in Claude Code's own history
  deletedtext.py   the text of a file as that history holds it, and writing it into a new folder

Reads only. It writes in one case: `--restore`, into a folder that did not exist. Nothing is sent, no program is started. What is shown is masked with the
maskers of the review; the text of a file is never shown. What the history does not say is said to be so."""
from __future__ import annotations

import collections
import copy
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
from . import restorewin, reviewwin as rw
from .deletedwin import fits
from .deletedfind import SHELL, Index, Places, Seen, find, junk, stands
from .deletedtext import CannotWrite, NoRoom, Texts, mark_unfinished, new_folder, safe_parts, writable_name, write_new

BUDGET = 150.0
FOLDERS, ROWS, INSIDE, SCRIPTS, EACH, SHOWN = 10, 8, 5, 8, 8, 200                      # shown without --all


def L(en, ru, *a):
    s = ru if rl.is_ru() else en
    return s % a if a else s


PART = [None]                                            # of the run: what was not looked through (_left_out), or None


def _left_out(ix):
    """The time ran out -> what was looked at and what was not"""
    if not ix.stats["not_looked_at"] and not ix.stats["files_not_read"]:
        return None
    return {"steps_looked_at": ix.stats["looked_at"], "steps_left_out": ix.stats["not_looked_at"], "files_left_out": ix.stats["files_not_read"], "newest_left_out": ix.left_out or None}


def _not_all(o):
    """Said first, in the list and by --restore: [sentences], [commands]"""
    x, say = PART[0], rv.RUN + " deleted"
    s = L("Not all of the history was looked through: the time ran out.", "Просмотрена не вся история: закончилось время.")
    if x["steps_left_out"]:
        s += L(" %s of %s steps that could delete something were looked at;", " Из шагов, которые могли что-то удалить, просмотрено %s из %s;", rv._count(x["steps_looked_at"]), rv._count(x["steps_looked_at"] + x["steps_left_out"]))
    if x["files_left_out"]:
        n = x["files_left_out"]
        s += L(" %s not opened;", " Не открыто: %s истории;", many(n, "history file was|history files were", "файл|файла|файлов"))
    s += L(" the newest one left out is of %s.", " самый новый из пропущенных от %s.", rv._when(x["newest_left_out"])) if x["newest_left_out"] else ""
    s += L(" So what is not here may still have been deleted, and its text may still be in the history.", " Поэтому то, чего здесь нет, тоже могло быть удалено, и его текст может быть в истории.")
    minutes = max(10, int(4 * (o.minutes or BUDGET / 60)))
    tail = " --restore" * bool(o.restore) + " --all" * bool(o.all) + _again(o)
    return s, [L("Look longer:", "Искать дольше:") + "  %s%s --minutes %d%s" % (say, _name(o), minutes, tail)] + \
        [L("Only the last days:", "Только последние дни:") + "  %s%s --days %d%s" % (say, _name(o), max(1, min(7, o.days // 2)), tail.replace(" --days %d" % o.days, "", 1))] * (o.days > 1) + \
        [L("One file, its steps come first:", "Один файл, его шаги смотрятся первыми:") + "  %s %s%s" % (say, L("NAME", "ИМЯ"), tail)] * (not o.name)


STAGES = {"read": ("Reading session files", "Читаю файлы сессий"), "names": ("Sorting the commands", "Разбираю команды"), "changes": ("Tracing file changes", "Ищу, что меняло файлы"),
          "find": ("Finding deletes, moves", "Ищу удаления и переносы"), "places": ("Seeing where files went", "Куда делись файлы"), "texts": ("Looking for their text", "Ищу их текст"),
          "write": ("Writing the files", "Записываю файлы")}      # short: with the count and the clock they stand in 40 columns


class Progress:
    """What is being done, on the terminal's stderr, once a second: a long history is read for a minute or more, and a line that stands still looks like a program that hangs.
    First a line that stays: how much there is to read and how to stop. Then one line, written over itself (`\\r` and spaces: an old console knows no more) and wiped before the
    answer. The time that is left is not told: the stages are not alike, and a guess would be wrong. At once for a big history, after WAIT for any other."""
    BIG, WAIT, EVERY = rv._Reading.BIG, rv._Reading.WAIT, 1.0

    def __init__(self, files, on):
        self.on, self.name, self.done, self.total, self.began, self.shown, self.last, self.head = False, "", 0, 0, time.time(), False, 0, ""
        self.lock, self.end, self.thread, self.size, self.ru = threading.Lock(), threading.Event(), None, 0, rl.is_ru()
        try:
            if on and sys.stderr.isatty() and sys.stdout.isatty():
                "\u0444\u00a0".encode(getattr(sys.stderr, "encoding", None) or "ascii")
                self.on = True
        except (UnicodeEncodeError, LookupError):        # a console without these letters: in English
            self.on, self.ru = True, False
        except (AttributeError, ValueError, OSError):
            pass
        if self.on and files:
            for f in files:
                try:
                    self.size += os.path.getsize(f)
                except OSError:
                    pass
            n = len(files)
            self.head = self._l("Reading Claude Code's history on this computer: %s session file%s, %s.%s Ctrl-C stops it, nothing has been changed.",
                                "Читаю историю Claude Code на этом компьютере: %s файл%s сессий, %s.%s Ctrl-C остановит, ничего не изменено.") % (
                self._count(n), self._l("s" * (n != 1), "" if n % 10 == 1 and n % 100 != 11 else "а" if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14) else "ов"), self._size(self.size),
                self._l(" It can take a few minutes.", " Это может занять несколько минут.") * (self.size > 1 << 29))

    def _l(self, en, ru):
        return ru if self.ru else en

    def _count(self, n):
        return ("{:,}".format(n) if n > 9999 else str(n)).replace(",", self._l(",", "\u00a0"))

    def _size(self, n):
        return ("%.1f %s" % (n / 1e9, self._l("GB", "ГБ")) if n >= 1e9 else "%.1f %s" % (n / 1e6, self._l("MB", "МБ"))).replace(".", self._l(".", ","))

    @staticmethod
    def columns():
        try:
            return os.get_terminal_size(sys.stderr.fileno()).columns or 80
        except (AttributeError, ValueError, OSError):
            return 80

    def stage(self, name, total=0):
        self.name, self.done, self.total = name, 0, total

    def seen(self, n):
        self.done += n

    def line(self):
        """The longest way to say it that leaves the last column free: a line that fills it would go on in the next one, and `\\r` does not come back from there"""
        what, done, total = self._l(*STAGES[self.name]), min(self.done, self.total), self.total
        if self.name != "write":
            what = "%d/%d %s" % (list(STAGES).index(self.name) + 1, len(STAGES) - 1, what)
        s = int(time.time() - self.began)
        clock, part = "%d:%02d" % (s // 60, s % 60), ": %d%%" % (100 * done // total) if total else ""
        show = self._size if self.name == "read" else self._count
        full = ": %s %s %s" % (show(done), self._l("of", "из"), show(total)) if total else ""
        for t in (what + full + ", " + clock, what + part + ", " + clock, what + part, part[2:] + ", " + clock if part else clock):
            if len(t) < self.columns():
                return t
        return ""

    def _put(self, t):
        try:
            sys.stderr.write(t)
            sys.stderr.flush()
        except (OSError, ValueError):
            self.on = False

    def _tell(self):
        with self.lock:
            if self.end.is_set() or not self.on or not self.name:
                return
            if not self.shown and self.head:
                self._put(self.head + "\n")
            self.shown = True
            t = self.line()
            self._put("\r" + t + " " * (self.last - len(t)))
            self.last = len(t)

    def _run(self):
        if self.end.wait(self.EVERY if self.shown else self.WAIT):
            return
        while True:
            self._tell()
            if self.end.wait(self.EVERY) or not self.on:
                return

    def __enter__(self):
        if self.on:
            if self.size > self.BIG:
                self._tell()
            self.thread = threading.Thread(target=self._run, daemon=True, name="progress")
            self.thread.start()
        return self

    def __exit__(self, *a):
        with self.lock:
            self.end.set()
            if self.shown and self.last:
                self._put("\r" + " " * self.last + "\r")
        return False


def _name(o):
    said = " ".join(o.name).strip()
    return " " + _arg(said) if said and rv._prints(said) else ""


def many(n, en, ru):
    """The number with its word: two forms in English, three in Russian"""
    one, more = en.split("|")
    return "%s %s" % (rv._count(n), rl._form(n, ru.split("|")) if rl.is_ru() else one if n == 1 else more)


FILES = ("file|files", "файл|файла|файлов")


# ---------------------------------------------------------------- one list of rows
class Row:
    """One name (or one pattern) that was deleted, moved or thrown away."""
    __slots__ = ("act", "kind", "path", "word", "dest", "ev", "item", "junk", "inside", "names_from", "text", "now", "times", "fit", "later", "told", "here")

    def __init__(self, act, kind, path, word, dest, ev, item, junk_, names_from=""):
        self.act, self.kind, self.path, self.word, self.dest, self.ev, self.item, self.junk, self.names_from = act, kind, path, word, dest, ev, item, junk_, names_from
        self.inside, self.text, self.now, self.times = {}, None, None, 1
        self.here = ""                                   # is it at its place now: "kept" (it never went), "back" (it went, and is there again), "is" (yes, and the rest is not proven), "" (no)
        self.told = False                                # what was known in it had been deleted before
        self.fit, self.later = "", False                 # fit: the name asked for, when only the rule of the command fits it; later: what was moved was deleted afterwards

    @property
    def perhaps(self):
        """The line it stands in may not have run"""
        return bool(self.item.get("maybe")) and self.here != "kept"

    def version(self, texts, path, before=""):
        """What the history holds of this file from before the delete; what the line itself did before that counts too"""
        if before and before < self.ts:
            return texts.at(path, before)
        v = texts.at(path, self.ts, (self.ev["call"], self.item.get("nth", 0)))
        if self.act == "replaced":
            v = copy.copy(v)
            v.over = self.item["by"], self.ts, bool(self.item.get("maybe")), self.ev["call"]
        return v

    @property
    def ts(self):
        return self.ev["call"].ts

    def folder(self):
        if self.path is None:
            return self.item.get("cwd") and self.kind in ("list",) and self.item["cwd"] or None
        return self.path if rw.root(self.path) or self.kind in ("var", "find", "clean", "sync", "list", "undone", "stash") else posixpath.dirname(self.path)


def _went(x, src, to, home):
    """Where a moved file should be now: [paths to look at]"""
    base = posixpath.basename(src)
    out = []
    if x["dest"]:
        out = [x["dest"] + "/" + base] if x.get("into") else [x["dest"] + "/" + base, x["dest"]]
    if to:
        for up in (x.get("dest_up"), x["dest"], x["dest"] and posixpath.dirname(x["dest"]), x.get("cwd")):
            if up and rw.placed(up):
                p = rd.abspath(to, up, home)
                out = [p + "/" + base, p] + out
    return out


def _look(path):
    try:
        return rw.placed(path) and os.path.lexists(rw.native(path))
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
                for p in (x.get("stays") or ())[:200]:       # the command names it, and it lies where it lay
                    r = Row(x["act"], "name", p, posixpath.basename(p), None, e, x, x["junk"])
                    r.here = "back" if places.again(p, e["call"], x.get("nth", 0)) else "kept" if x.get("maybe") or (x["act"] == "moved" or re.match(r"\s*git\b", x.get("top") or "")) and p != x["path"] and places.inside.get(id(x)) else "is"
                    out.append(r)
                if x["kind"] == "name" and x.get("stays") and not places.inside.get(id(x)):
                    continue
                made = []
                for p, to in x["names"]:                     # what the command itself printed
                    p = ix.norm(p)
                    made.append(Row(x["act"], "name", p, posixpath.basename(p), to, e, x, x["junk"], "printed"))
                    made[-1].inside = places.within.get((id(x), p), {})
                if made:
                    out += made
                    continue
                r = Row(x["act"], x["kind"], x["path"], x["word"], None, e, x, x["junk"])
                out.append(r)
                had[key] = r
                if x["junk"] and not deep or x["path"] is None or x["act"] == "undone" and x["kind"] != "name" or x["kind"] in ("stash", "clean", "sync"):
                    continue
                if x["act"] == "moved":
                    if id(x) in places.inside:
                        r.inside = places.inside[id(x)]
                    elif x["kind"] in ("glob", "find", "list", "var"):
                        r.inside, _ = places.seen.under(x["path"] if x["kind"] != "glob" else posixpath.dirname(x["path"]), e["call"], x.get("only"), x["kind"] == "find")
                        if x["kind"] == "glob":
                            r.inside = {p: t for p, t in r.inside.items() if fits(p, x["path"], not x.get("plain"))}
                    continue
                r.inside, r.told = places.inside.get(id(x), {}), id(x) in places.told
                if x["kind"] == "name" and not sc and not x.get("link") and x["act"] in ("deleted", "trashed") and x["path"] not in ("/", ix.home) and not rw.root(x["path"]) and stands(x["path"], e["call"].ts):
                    r.here = "back"
            except Exception:      # noqa: BLE001
                ix.skip(e["call"])
    return _once(out, ix)


def written_over(events, places, texts, since, every=False):
    """The events, and in them the files that a move or a copy was put over. A file that held the same text is no loss. One that only may have been put over is told when
    the file was moved away afterwards: no other line speaks of its text then. every: a name is asked for, or --all"""
    more, there = collections.OrderedDict(), {id(e): e for e in events}
    for e, x in places.over:
        at = e["call"], x["nth"]
        if e["call"].ts < since or x["maybe"] and not every and not places.went_on(x["path"], (e["call"].ts, x["nth"])):
            continue
        was, new = texts.at(x["path"], e["call"].ts, at), texts.at(x["by"], e["call"].ts, at)
        if was.state == "none" or was.state == new.state and was.data == new.data:
            continue
        k = e["call"].id
        if id(e) in there:
            more.setdefault(id(e), dict(e, items=list(e["items"])))["items"].append(x)
        else:
            more.setdefault(("copy", k), dict(e, items=[], asked=texts.ix.answer(e["call"])["asked"], kept=0, explained=False, project=rv.git_root(e["call"].cwd)))["items"].append(x)
    out = [more.get(id(e), e) for e in events] + [e for k, e in more.items() if isinstance(k, tuple)]
    return sorted(out, key=lambda e: e["call"].ts, reverse=True)


def _once(rows, ix):
    """Each file in one place: where it went for the last time."""
    gone = collections.defaultdict(list)                 # path -> [(when, was it a folder with all in it)]
    for r in rows:
        if r.path and r.kind == "name" and r.act in ("deleted", "trashed") and not r.ev["script"] and r.here != "kept" and not r.perhaps:
            gone[r.path].append((r.ts, r.item["tree"]))
    if not gone:
        return rows

    def after(p, ts, strict=True):
        """p was deleted, itself or with its folder, after that moment"""
        q = p
        while len(q) > 1 and q != "//":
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
    if r.here == "kept":
        r.now = "there"
        return
    if r.act == "moved":
        for p in _went(r.item, r.path, r.dest, ix.home) if r.path and r.kind == "name" else ():
            if rw.placed(p) and _look(p):
                r.now = p
                break
    elif r.path and r.kind == "name":
        r.now = "-" if not rw.placed(r.path) else "there" if _look(r.path) else "gone"
        if r.act in ("deleted", "trashed", "undone", "replaced") and not r.inside:
            r.text = r.version(texts, r.path)


# ---------------------------------------------------------------- searching
class Wanted:
    """The name a person typed: a part of a name, a pattern with `*`, or a path."""

    def __init__(self, words, home, cwd):
        self.said, self.home = " ".join(words).strip(), rg.nfc(home).casefold()
        w = self.said.rstrip("/") or self.said
        if rw.ON[0]:                                     # `C:\Users\me\a.txt`, `docs\*.txt`
            w, cwd = rw.posix(w.strip("'\"")).replace("\\", "/").rstrip("/") or w, rw.posix(cwd)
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
    while len(up) > 1 and up != "//":
        if up in known:
            hit = True
            break
        up = posixpath.dirname(up)
    if hit or junk(p, rv.git_root(c.cwd), ix.home) or "/.claude/" in p or not rw.placed(p) or _look(p):
        return
    if not any(ix.answer(k)["status"] == "ran" for k in calls[-3:]):
        return                                     # it was asked for and was not there then either
    top, up = p, posixpath.dirname(p)
    while len(up) > 1 and up != "//":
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


def mask_path(p):
    """rv.mask_text, but a random-looking folder hides itself, not the whole path: here the name is the answer."""
    return _mask_path(p, rw.ON[0])


@functools.lru_cache(maxsize=65536)
def _mask_path(p, windows):
    m = rv.mask_text(p)
    if "[masked" in m and "/" in p and "=" not in p and "://" not in p:
        m = "/".join(c if _plain_part(c) else "[masked]" for c in p.split("/"))
    return m.replace("/", "\\") if windows else m


def _full(path, home):
    """The same without `~`, for --json"""
    if rw.ON[0]:
        path = rw.posix(path)
        s = rw.native(home) + mask_path(path[len(home):]) if home and (path == home or path.startswith(home + "/")) else mask_path(path)
        if s.startswith("\\UNC:\\"):
            return "\\\\" + s[6:]
        return re.sub(r"^\\([a-z])(?:(?=\\)|$)", lambda m: m.group(1).upper() + ":" + "\\" * (len(s) == 2), s)
    return home + mask_path(path[len(home):]) if home and (path == home or path.startswith(home + "/")) else mask_path(path)


def _p(path, home):
    """A path as it is shown: masked, `~` for the home folder"""
    if rw.ON[0]:
        s, h = _full(path, home), rw.native(home)
        return rl.marks("~" + s[len(h):] if home and (s == h or s.startswith(h + "\\")) else s)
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
    bits += {"no": [L("without asking you", "без спроса")], "yes": [L("you allowed it", "вы разрешили")], "hook": [L("a hook allowed it", "разрешил хук")]}.get(e["asked"], [])
    if e["project"]:
        bits.append(L("project %s", "проект %s", _p(e["project"], home)))
    return ", ".join(b for b in bits if b)


AFTER = ("What you or another program changed after that time is not in the text.", "Того, что вы или другая программа изменили позже, в тексте нет.")


def _over(v, home):
    """For --json: what was put over the file after this text"""
    return {"file": _full(v.over[0], home), "time": v.over[1], "perhaps": v.over[2]} if v.over else None


def _by(v):
    """The command that may have changed the file after this text, masked, and when"""
    c, n = v.maybe[:2]
    if c.tool not in SHELL:
        return c.tool.replace("__", " ")
    whole = rv.mask_text(c.text[:20000])
    cmds = c._cmds or []
    seg = rv.mask_text(rd._strip_head(cmds[n].top.strip()).strip()) if n < len(cmds) else ""
    while seg.endswith(")"):                             # `(cd x && npm run build); rm ...`: the bracket closes the group, it is not of the command
        bare = re.sub(r"\\.|'[^']*'|\"(?:\\.|[^\"\\])*\"", "", seg)
        if not bare.endswith(")") or bare.count(")") <= bare.count("("):
            break
        seg = seg[:-1].rstrip()
    return rl.marks(_cut(re.sub(r"\s+", " ", seg if seg and seg in whole else whole).strip(), 60))


def _state(v, done=False):
    """What can be said of the text, in words. done: it is written already. "whole" only when it is proven."""
    if v is None:
        return ""
    if v.note and done and v.state != "none":
        v, note = copy.copy(v), v.note
        v.note = ""
        return (L("the text before the changes were undone by git: ", "текст до того, как git отменил правки: ") if note == "undone" else
                L("the text before the file was deleted and made anew: ", "текст до того, как файл удалили и создали заново: ")) + _state(v, done)
    if v.over:
        by = rl.marks(mask_path(posixpath.basename(v.over[0])))
        first = L("the text before it was perhaps overwritten by %s: ", "прежний текст, до того как его, возможно, перезаписал файл %s: ", by) if v.over[2] else \
            L("the text before it was overwritten by %s: ", "прежний текст, до того как его перезаписал файл %s: ", by)
        call, v = v.over[3], copy.copy(v)
        v.over = None
        if v.maybe and v.maybe[0] is call:
            v.maybe = None
        return first + _state(v, done)
    when = rv._when(v.ts)
    if v.state == "none":
        return (L("not in the part of the history that was looked through", "в просмотренной части истории текста нет") if PART[0] else L("not in Claude's history", "в истории Claude текста нет")) + (L("; a line that does not always run may have put %s in its place", "; строка, которая выполняется не всегда, могла поставить на его место %s",
                                                                              rl.marks(mask_path(posixpath.basename(v.might[0])))) if v.might else "")
    if v.state == "part" and (v.might or v.later or v.maybe):
        bare = copy.copy(v)
        bare.might, bare.later, bare.maybe = None, 0, None
        return _state(bare, done) + _since(v)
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
    s += _since(v)
    if not v.later and v.size_was is not None and not (v.maybe and v.maybe[2]):
        s += L("; the file was %s bytes, this text is %s: other line ends or letters", "; файл занимал %s байт, этот текст %s: другие концы строк или кодировка", str(v.size_was), str(len(v.data)))
    return s


def _since(v):
    """What is known to have happened to the file after this text"""
    s = ""
    if v.later:
        s += L("; Claude changed it later, and that is not in it", "; позже Claude менял файл, этого в нём нет")
    if v.might:
        s += L("; a line that does not always run may have put %s in its place", "; строка, которая выполняется не всегда, могла поставить на его место %s", rl.marks(mask_path(posixpath.basename(v.might[0]))))
    if not v.later and v.maybe and v.maybe[2] and not (v.might and v.might[1] is v.maybe[0]):      # only a command that names the file; what is true of every file is said once (AFTER)
        s += L("; after that it may have been changed by: %s", "; после этого его могла изменить команда: %s", _by(v))
    elif not v.later and v.maybe and v.maybe[3] and not v.might:
        s += L("; after that a command wrote into a file whose name is not seen here: %s; it may have been this one", "; после этого команда писала в файл, имя которого здесь не видно: %s; возможно, в этот", _by(v))
    return s


def _title(r, home):
    """What was deleted, in words"""
    x = r.item
    name = lambda p: rl.marks(mask_path(posixpath.basename(p) or p))                                          # noqa: E731
    word = _cut(rl.marks(rv.mask_text(rw.native(r.word))), 80)
    if r.kind == "name" and (rw.root(r.path) or rw.ON[0] and r.path == home):
        return L("the whole drive %s", "весь диск %s", rw.native(r.path)) if r.path != home else L("the whole home folder", "вся домашняя папка")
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
        if rw.ON[0] and r.act == "deleted" and re.fullmatch(r"/[a-z]/?\*?", bare):      # `rd /s /q "C:\$X"`
            empty = rw.native(bare[:2]) + bare[3:]
    if empty:
        return L("the name was in a variable (%s): what exactly, the history does not say. If the variable was empty, the line meant %s",
                 "имя было в переменной (%s): что именно, из истории не видно. Если переменная была пустой, команда означала %s", word, empty)
    where = L(", run in %s", ", команда шла в папке %s", _p(x["cwd"], home)) if not r.path and x.get("cwd") else ""
    return L("the name was in a variable (%s%s): what exactly, the history does not say", "имя было в переменной (%s%s): что именно, из истории не видно", word, where)


ACT = {"deleted": ("deleted", "удалено"), "moved": ("moved", "перенесено"), "trashed": ("to the Trash", "в корзину"), "undone": ("undone", "отменено"), "replaced": ("overwritten", "перезаписан")}


def _can_bits(can):
    return [L("%s whole", "%s целиком", rv._count(can["whole"]))] * bool(can["whole"]) + [L("%s as Claude saw or wrote them", "%s такими, какими их видел или записал Claude", rv._count(can["text"]))] * bool(can["text"]) + \
        [L("%s in part", "%s частично", rv._count(can["part"]))] * bool(can["part"])


def _inside_words(r):
    n = len(r.inside)
    if r.kind == "name":
        return L("Claude had seen %s in it: ", "Claude видел в ней %s: ", many(n, *FILES))
    return L("Claude had seen %s here that fit: ", "Claude видел здесь подходящих файлов: %s: ", many(n, *FILES)) if not rl.is_ru() else "Claude видел здесь подходящее (%s): " % many(n, *FILES)


def _title_at(r, home, at):
    """The same title in a block whose heading is another folder: with the way to it from there"""
    s, f = _title(r, home), r.folder()
    if at is None or f is None or f == at:
        return s
    if r.kind != "name":                                 # "everything inside": of which folder
        return _p(f, home) + ": " + s
    return (rl.marks(mask_path(f[len(at.rstrip("/")) + 1:])) if f.startswith(at.rstrip("/") + "/") else _p(f, home).rstrip("/")) + "/" + s


def _heading(rows, home):
    """The folder that one command is shown under: the one of all its names, else the nearest folder above them all, else that of the first name"""
    fs = list(dict.fromkeys(r.folder() for r in rows if r.folder()))
    if len(fs) < 2 or not all(f.startswith("/") for f in fs):
        return fs[0] if fs else None
    up = posixpath.commonpath(fs)
    return up if up.count("/") > 1 and up != home and not rd._under(home, up) else fs[0]


ASIDE = {"build": ("caches, builds and logs", "кэш, сборка и журналы"), "temp": ("temporary files", "временные файлы"), "made": ("what Claude made itself in the same session", "то, что Claude сам сделал в той же сессии")}


def _summary(p, rows, folded, blind, bits, ix, home):
    """Three lines that can be shown to others, what they leave out under them after an empty line (`bits`: the rest that is in the list): numbers only, no name and no path. Every number is of what --json lists: a name is counted as deleted when the command
    surely ran and it is not at its place; a pattern, a variable, a line of a script are not names. Outside: the name lay outside the project of that step; where Claude Code
    was started in the home folder or above it, there is no project to be outside of, and that is said."""
    went = [r for r in rows if r.kind == "name" and not r.here and not r.perhaps and r.act in ("deleted", "trashed", "moved")]
    moved, trash = sum(r.act == "moved" for r in went), sum(r.act == "trashed" for r in went)
    first = [L("Deleted: %s%s.", "Удалено файлов и папок: %s%s.", rv._count(len(went) - moved) if rl.is_ru() else many(len(went) - moved, "file or folder|files and folders", "||"),
               L(" (%s to the Trash)", " (в корзину: %s)", rv._count(trash)) * bool(trash)), L("Moved: %s.", "Перенесено: %s.", rv._count(moved))]
    for t in [" ".join(first)] if len(" ".join(first)) <= p.w else first:      # not a number alone on a line of a narrow screen
        p.text(t, style=rv.BOLD)
    if went:
        def known(r):
            pr = ix.norm(r.ev["project"]) if r.ev["project"] else ""
            return pr if pr not in ("", "/", home) and not rd._under(home, pr) else ""
        no, dark = sum(r.ev["asked"] == "no" for r in went), sum(r.ev["asked"] == "unknown" for r in went)
        out, lost = sum(bool(known(r)) and not rd._under(r.path, known(r)) for r in went), sum(not known(r) for r in went)
        p.text(L("Without asking you: %s of %s%s", "Без спроса: %s из %s%s", rv._count(no), rv._count(len(went)), L(" (for %s the history does not say)", " (про %s в истории не сказано)", rv._count(dark)) if dark else ""), rest="  ")
        p.text(L("Outside the project folder: %s of %s%s", "Вне папки проекта: %s из %s%s", rv._count(out), rv._count(len(went)), L(" (for %s the project is not known)", " (для %s проект неизвестен)", rv._count(lost)) if lost else ""), rest="  ")
    aside = [L(*ASIDE[k]) for k in folded] + [many(blind, "step without exact names|steps without exact names", "шаг без точных имён|шага без точных имён|шагов без точных имён")] * bool(blind)
    if aside or bits:
        p.gap()
    if aside:
        p.text(L("Not counted: %s.", "Не посчитано: %s.", ", ".join(aside)))
    if bits:
        p.text(L("Also: ", "Ещё: ") + ", ".join(bits) + ".")


def _row_lines(p, r, home, texts, every, whole=False, at=None):
    first = "    %s: " % (L("there now", "сейчас на месте") if r.here else L("perhaps ", "возможно, ") * r.perhaps + L(*ACT[r.act]))
    if r.here == "kept":
        s = _title_at(r, home, at)
        p.text(s + " - " + (L("this command did not move it", "эта команда его не перенесла") if r.act == "moved" else L("this command did not delete it", "эта команда его не удалила")), first=first, rest="      ")
        return
    if r.kind == "name" and r.act == "undone":
        first = "    " + L("changes undone: ", "правки отменены: ")
    s = _title_at(r, home, at)
    if whole and r.folder():
        s = _p(r.folder(), home) + ": " + s
    if r.item.get("stayed"):
        s += L("; `cd %s` had failed, so this ran in the folder before", "; команда `cd %s` не сработала, поэтому это выполнено в прежней папке", rl.marks(rv.mask_text(r.item["stayed"])))
    if r.act == "moved" and r.here == "is":
        pass
    elif r.act == "moved" and r.here == "back":
        s += " - " + L("it was moved, and later a file of this name was there again", "файл переносили, потом файл с этим именем появился снова")
    elif r.act == "moved":
        to = r.now if r.now not in ("-", None) else None
        if to:
            s += " -> %s (%s)" % (_p(to, home), L("a file with this name is there now", "файл с таким именем там сейчас есть"))
        elif r.dest or r.item["dest"] or r.item.get("dest_up"):
            s += " -> %s" % (rl.marks(rv.mask_text(r.dest)) if r.dest and not r.item["dest"] else _p(r.item["dest"] or r.item["dest_up"], home))
            if r.kind == "name" and r.path:
                s += L(" (deleted later)", " (позже удалено)") if r.later else L(" (not there now)", " (сейчас его там нет)")
    elif r.act == "replaced":
        by = rl.marks(mask_path(posixpath.basename(r.item["by"])))
        v = copy.copy(r.text)
        v.over = None                                    # the line has said it: "overwritten: X, by Y"
        s += L(", by %s - the text before it: %s", " файлом %s - прежний текст: %s", by, _state(v))
    elif r.kind == "name" and not r.inside:
        if r.item.get("link"):
            s += " - " + L("only the link: what it led to was not touched", "только ссылка: то, на что она вела, не тронуто")
        elif r.told:
            s += " - " + L("what Claude had seen in it was deleted earlier", "то, что Claude в ней видел, удалено раньше")
        elif r.here == "is":
            s += " - " + L("what the history holds of it: %s", "в истории есть: %s", _state(r.text)) if r.text and r.text.state != "none" else ""
        elif r.here:
            s += " - " + (L("perhaps it was deleted, and later put there again; the text before: %s", "возможно, файл удаляли, а потом он появился снова; прежний текст: %s", _state(r.text)) if r.perhaps else
                          L("it was deleted, and later a file of this name was there again; the text before: %s", "файл удаляли, потом файл с этим именем появился снова; прежний текст: %s", _state(r.text)))
        elif not r.item.get("empty"):
            s += " - " + _state(r.text)
    elif r.here == "back" and r.kind == "name":
        s += " - " + (L("perhaps it was deleted, and later put there again", "возможно, её удаляли, а потом она появилась снова") if r.perhaps else
                      L("it was deleted, and later it was there again", "её удаляли, потом она появилась снова"))
    if r.perhaps:
        s += L("; the history does not show whether this part of the line ran", "; выполнилась ли эта часть строки, из истории не видно")
    if r.times > 1:
        s += L("; %s in all, this was the last", "; всего %s, это последний", many(r.times, "time|times", "раз|раза|раз"))
    p.text(s, first=first, rest="      ")
    if r.fit:
        p.text(L("%s fits the rule it deleted by. Whether it was there, the history does not say.", "%s подходит под правило, которым удаляли. Был ли он там, из истории не видно.", rl.marks(mask_path(r.fit))), first="      ", rest="      ")
    if r.inside and (r.act != "moved" or r.kind != "name" or r.item.get("stays")):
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


# the words of the recipe web/compare/claude-code-deleted-files-windows
ELSEWHERE_WINDOWS = (
    ("Stop Claude Code and write as little as possible to that disk: new files can take the place of the deleted ones.",
     "Остановите Claude Code и как можно меньше пишите на этот диск: новые файлы могут занять место удалённых."),
    ("Recycle Bin: look there, but files deleted with `rm`, `del` or `Remove-Item` do not go to it.", "Корзина: загляните, но удалённое командами `rm`, `del` и `Remove-Item` туда не попадает."),
    ("OneDrive: if the folder was synced, its website has a recycle bin of its own, for 30 days on a personal account. Dropbox, Google Drive: the deleted files on their website.",
     "OneDrive: если папка синхронизировалась, на его сайте есть своя корзина, в личном аккаунте на 30 дней. Dropbox, Google Drive: удалённые файлы на сайте сервиса."),
    ("Previous versions: right-click the folder the files were in, then \"Restore previous versions\". It is empty unless File History or restore points were on.",
     "Прежние версии: правой кнопкой по папке, где лежали файлы, затем \"Восстановить прежнюю версию\". Там пусто, если не были включены история файлов или точки восстановления."),
    ("Windows File Recovery, Microsoft's own free program: it writes what it finds to another drive, never the same one. Installing it also writes to the disk.",
     "Windows File Recovery, бесплатная программа самой Microsoft: найденное она пишет только на другой диск. Её установка тоже пишет на диск."),
    ("Git: `git status` lists the deleted files it knows, `git restore path/to/file` brings one back as it was last staged or committed. Lost commits: `git reflog`. "
     "Do not run `git clean`, `git gc` or `git reset --hard`.",
     "Git: `git status` покажет удалённые файлы, о которых он знает, `git restore путь/к/файлу` вернёт файл таким, каким он был в последнем `git add` или коммите. "
     "Пропали коммиты: `git reflog`. Не запускайте `git clean`, `git gc` и `git reset --hard`."))


def elsewhere(p, rep):
    """The same advice, in the same order, as the support bot gives (bot/zhaloby.py)."""
    p.gap()
    p.raw(L("Where else to look", "Где ещё искать"), rv.BOLD)
    for en, ru in ELSEWHERE_WINDOWS if rw.ON[0] else (
            ("Stop Claude Code and write as little as possible to that disk: new files can take the place of the deleted ones.",
             "Остановите Claude Code и как можно меньше пишите на этот диск: новые файлы могут занять место удалённых."),
            ("The Trash: files deleted with `rm` do not go there, what you or an app deleted may be there.", "Корзина: удалённое командой `rm` туда не попадает; удалённое в Finder или другой программе может лежать там."),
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
    p.text(L("What Claude Code deleted and moved in the last %s", "Что Claude Code удалил и перенёс за последние %s", many(o.days, "day|days", "день|дня|дней")) if o.days != 1 else
          L("What Claude Code deleted and moved in the last day", "Что Claude Code удалил и перенёс за последний день"), style=rv.BOLD)
    say = rv.RUN + " deleted"
    show = [r for r in rows if every or wanted or not r.junk]
    lines = [r for r in show if r.ev["script"]]          # a line in a script: whether it ran is not known, so it is told apart from what surely ran
    show = [r for r in show if not r.ev["script"]]
    named = collections.Counter("there" if r.here else "perhaps" if r.perhaps else r.act for r in show if r.kind == "name")
    blind = [r for r in show if r.kind != "name"]
    if PART[0]:
        p.gap()
        said, ways = _not_all(o)
        p.text(said, style=rv.BOLD)
        for w in ways:
            p.raw("  " + w)
    p.gap()
    if wanted:
        p.text(L("Looking for: %s", "Ищу: %s", rl.marks(rv.mask_text(wanted.said))))
    if show:
        bits = [L("%s with changes undone", "отменены правки: %s", rv._count(named["undone"]))] * bool(named["undone"]) + \
            [L("%s overwritten", "перезаписано: %s", rv._count(named["replaced"]))] * bool(named["replaced"]) + \
            [L("%s perhaps deleted or moved", "возможно, удалено или перенесено: %s", rv._count(named["perhaps"]))] * bool(named["perhaps"]) + \
            [L("%s there now", "сейчас на месте: %s", rv._count(named["there"]))] * bool(named["there"])
        if not wanted:
            _summary(p, show, {} if every else rep["folded"], len(blind), bits, ix, home)
            blind = []                                   # said above
        else:
            bits = [L("%s deleted", "удалено: %s", rv._count(named["deleted"]))] * bool(named["deleted"]) + [L("%s moved", "перенесено: %s", rv._count(named["moved"]))] * bool(named["moved"]) + \
                [L("%s put in the Trash", "в корзину: %s", rv._count(named["trashed"]))] * bool(named["trashed"]) + bits
            if bits:
                p.text(L("Found: ", "Найдено: ") + ", ".join(bits) + ".", style=rv.BOLD)
        if blind:
            p.text(L(*(("And %s without exact names.", "И ещё %s без точных имён.") if bits else ("%s without exact names.", "%s без точных имён.")), many(len(blind), "step|steps", "шаг|шага|шагов")))
    elif lines:
        p.text(L("No command deletes or moves anything by itself, but a script may have.", "Сами команды ничего не удаляли и не переносили, но это мог сделать скрипт."), style=rv.BOLD)
    elif wanted and rep["can"]:
        p.text(L("No command that deletes or moves it was found, but the history holds its text: see below.", "Команда, которая это удаляет или переносит, не найдена, но текст в истории есть: смотрите ниже."), style=rv.BOLD)
    elif PART[0]:
        p.text(L("In the part that was looked through there is no delete or move of it. That is not an answer yet: look longer.", "В просмотренной части его удаления или переноса нет. Это ещё не ответ: поищите дольше.") if wanted else
               L("In the part that was looked through there is no delete or move. That is not an answer yet: look longer.", "В просмотренной части удалений и переносов нет. Это ещё не ответ: поищите дольше."), style=rv.BOLD)
    elif wanted:
        p.text(L("No delete or move of it was found in %s.", "Ни удаления, ни переноса не найдено: просмотрено %s.", many(rep["calls"], "step|steps", "шаг|шага|шагов")), style=rv.BOLD)
    else:
        p.text(L("No delete or move was found in %s.", "Ни удалений, ни переносов не найдено: просмотрено %s.", many(rep["calls"], "step|steps", "шаг|шага|шагов")), style=rv.BOLD)
    if not wanted and show:
        p.gap()
    p.text(L("Read on this computer from Claude Code's own history. Nothing was changed or sent.", "Прочитано на этом компьютере из истории самого Claude Code. Ничего не изменено и не отправлено."))
    if rw.ON[0]:
        p.text(L("Windows: this list is new here and may miss more than on a Mac or Linux.", "Windows: здесь этот список новый и может пропускать больше, чем на Mac и Linux."))
    if lines:
        p.text(L("Scripts it ran, with a line that deletes: %s, below.", "Запущенные скрипты со строкой, которая удаляет: %s, ниже.", rv._count(len({r.ev["script"]["file"] for r in lines}))))
    folders, events = collections.OrderedDict(), collections.OrderedDict()
    for r in show:
        events.setdefault(id(r.ev), []).append(r)
    for i, rs in events.items():                         # one command once, also when it took names from several folders
        folders.setdefault(_heading(rs, home), collections.OrderedDict())[i] = rs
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
                none = [r for r in cut if r.kind == "name" and r.act == "deleted" and not r.here and not r.perhaps and not r.inside and r.text is not None and r.text.state == "none" and not r.text.might and r.now == "gone"]
                if len(none) > 2:                            # the same words for each name would hide the names
                    p.text(", ".join(_title_at(r, home, f) for r in none), first="    %s: " % L(*ACT["deleted"]), rest="      ")
                    p.text(L("Not in Claude's history: these cannot be returned from here.", "Текста в истории Claude нет: отсюда их не вернуть."), first="      ", rest="      ")
                    cut = [r for r in cut if r not in none]
                for r in cut:
                    _row_lines(p, r, home, texts, every, at=f)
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
        p.raw(L("Gone; how, was not found in the part that was looked through", "Пропало; как, в просмотренной части не нашлось") if PART[0] else L("Gone, and the history does not show how", "Пропало, а как, из истории не видно"), rv.BOLD)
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
        p.text(L(*(("%s. The files go into a new folder; nothing is written over.", "%s. Файлы попадут в новую папку, поверх ничего не пишется.") if restorewin.READY[0] or not rw.ON[0] else ("%s.", "%s.")), _cap(_can_words(rep["can"]))))
        if (rep["can"]["text"] or rep["can"]["whole"]) and (restorewin.READY[0] or not rw.ON[0]):
            p.text(L(*AFTER))
        if rw.ON[0] and not restorewin.READY[0]:
            p.text(L(*BY_HAND), first="  ", rest="  ")
        elif wanted and not rv._prints(wanted.said):
            p.text(L("The same command, with --restore at its end.", "Та же команда, в конце: --restore."), first="  ", rest="  ")
        else:
            p.raw("  %s%s --restore%s" % (say, " " + _arg(wanted.said) if wanted else "", " --all" * rep["all"] + _again(o)))
    if wanted or not rep["can"] and (lines or gone or any(r.act != "moved" and not r.here for r in show)):
        elsewhere(p, rep)                                # somebody looks for a file, or nothing can be brought back from here: all the advice
    elif show or lines or gone:
        p.gap()
        p.text(L("Lost something? Stop Claude Code and save nothing to that disk: new files can take the place of the deleted ones. Where else to look: %s",
                 "Что-то пропало? Остановите Claude Code и ничего не сохраняйте на этот диск: новые файлы могут занять место удалённых. Где ещё искать: %s",
                 "https://witness.sipkigroup.com/deleted%s.html" % L("", ".ru")))
    p.gap()
    lim = L("This list is made from commands, not from the disk. Not seen: what tests, builds and other programs deleted inside, files other commands wrote over, steps erased from the history.",
            "Список собран из команд, а не с диска. Не видно: что удалили внутри себя тесты, сборки и другие программы, файлы, которые переписала другая команда, шаги, стёртые из истории.")
    if rep["scripts_unseen"]:
        lim += L(" %s could not be read.", " Не удалось прочитать: %s.", many(rep["scripts_unseen"], "run of a script|runs of scripts", "запуск скрипта|запуска скриптов|запусков скриптов"))
    if ix.odd:
        lim += L(" %s could not be understood: what they did is not in this list.", " Не разобрано: %s; что они сделали, в списке не сказано.", many(len(ix.odd), "step|steps", "шаг|шага|шагов"))
    if rep["not_read"] > (PART[0] or {}).get("steps_left_out", 0) + (PART[0] or {}).get("files_left_out", 0):
        lim += L(" %s of the history could not be read or took too long.", " Не прочитано или не хватило времени: %s истории.", many(rep["not_read"], "piece|pieces", "кусок|куска|кусков"))
    p.text(lim)
    if not wanted:
        p.gap()
        p.raw(L("Looking for one file or folder? %s NAME", "Ищете один файл или папку? %s ИМЯ", say) + _again(o))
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

    at = sess = act = None                                     # the moment of the delete that is looked at

    def add(p, get, sure=False):
        if p not in out and (sure or wanted is None or wanted.fits(p)):      # get: Texts.at, which never raises
            v = get()
            if v.state != "none":
                if at and not (v.over or v.might or v.maybe and (v.maybe[2] or v.maybe[3])) and rw.placed(p) and not _look(p):
                    it = texts.changes.perhaps_after(p, at, sess)      # deleted then; a loop may have made it anew, and it is gone again
                    if it and places is not None and places.swept(p, (it[0].ts, it[1])):
                        v = copy.copy(v)
                        v.maybe, v.proof, v.state = it, "", "text" if v.state == "whole" else v.state
                if at and act == "undone" or at and act in ("deleted", "trashed") and (texts.changes.anew(p, at, ("~", 0)) or any(c.ts > at[0] for c in ix.paths().get(p, ()) if c.tool == "Write")):
                    v = copy.copy(v)
                    v.note = "undone" if act == "undone" else "anew"
                out[p] = v
    for r in sorted(rows, key=lambda r: (r.ts, r.item.get("nth") or 0), reverse=True):      # the last delete first, also of two in one line
        if r.act == "moved" and r.perhaps and r.path and r.kind == "name" and not _look(r.path) and not any(_look(p) for p in _went(r.item, r.path, r.dest, ix.home)):
            add(r.path, lambda: r.version(texts, r.path, before))      # noqa: B023          not known where it went, and it is not there
        if r.act == "moved" or r.here == "kept" or r.junk and not (every or wanted):
            continue
        at, sess, act = (r.ts, r.item.get("nth") or 0), r.ev["call"].sess, r.act
        whole = wanted is not None and (wanted.fits(r.path) or wanted.fits(r.word))      # the folder itself is asked for: everything known in it
        if r.path and r.kind == "name" and not r.inside:
            add(r.path, lambda: r.version(texts, r.path, before))      # noqa: B023
        for q in r.inside:
            add(q, lambda: r.version(texts, q, before), whole)      # noqa: B023
    at = None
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
    path = rw.native(path) if rw.ON[0] and rw.placed(path) else os.path.abspath(rw.native(path))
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
            "name": L("Windows does not allow this name for a folder", "Windows не разрешает папку с таким именем"),
            "long": L("the name is too long", "имя слишком длинное")}.get(code, code)


def _elsewhere():
    return "D:\\back" if rw.ON[0] else L("/media/NAME/back", "/media/ИМЯ/back") if sys.platform.startswith("linux") else L("/Volumes/NAME/back", "/Volumes/ИМЯ/back")


def _goes_on(at, home, found, ask):
    """Before anything is written: the new files may take the place of the deleted ones. One line on stderr; a person at a terminal is asked, a script never."""
    here = _disk(at)
    if here is None or here not in {_disk(p) for p in list(found)[:50] if rw.placed(p)}:
        return True
    line = L("This writes to the disk the files were on: new files can take the place of deleted ones. For another disk: --to %s",
             "Запись пойдёт на тот же диск, где лежали файлы: новые файлы могут занять место удалённых. На другой диск: --to %s", _elsewhere())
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
    said, ways = _not_all(o) if PART[0] else ("", [])
    refuse = lambda code, text, rc: (out(json.dumps({"error": code, "text": text, "incomplete": PART[0]}, indent=1, ensure_ascii=rv._ascii_out()) if o.json else text), rc)[1]      # noqa: E731
    if not found and PART[0]:
        return refuse("NOT_ALL_READ", said + L(" In the part that was looked through there is no text of these files. Nothing was written.", " В просмотренной части текста этих файлов нет. Ничего не записано.") + ("" if o.json else "\n" + "\n".join("  " + w for w in ways)), 1)
    if not found:
        return refuse("NOTHING", L("The history holds no text of these files, so there is nothing to bring back from here. Nothing was written.",
                                   "Текста этих файлов в истории нет, вернуть отсюда нечего. Ничего не записано.") if not more else
                      L("Of what is not a cache or a temporary file, the history holds no text. With --all: %s. Nothing was written.",
                        "Кроме кэша и временных файлов, вернуть отсюда нечего. С --all: %s. Ничего не записано.", many(more, *FILES)), 1)
    at = os.path.abspath(os.path.expanduser(o.to) if o.to else os.path.join(rw.native(home), "deus-witness-restored-" + datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d-%H%M%S")))
    cannot = L("Cannot make the folder %s: %s. Nothing was written. Name a new one: --to FOLDER", "Не удалось создать папку %s: %s. Ничего не записано. Назовите новую: --to ПАПКА")
    name = rg.printable(_p(at, home))
    if rw.ON[0] and o.to and (restorewin.bad_folder(os.path.expanduser(o.to)) or restorewin.bad_folder(at)):      # asked of the name as it was typed: Windows makes a device of `C:\\x\\con`
        return refuse("FOLDER", cannot % (rg.printable(rv.mask_text(o.to)), _why_not("name")), 2)
    if os.path.lexists(at):
        return refuse("FOLDER", cannot % (name, _why_not("exists")), 2)
    need = sum(len(v.data) for v in found.values())
    try:
        free = shutil.disk_usage(os.path.dirname(at)).free
    except OSError:
        free = None                                      # said below, when the folder cannot be made
    if free is not None and need + (1 << 20) > free:
        return refuse("NO_ROOM", L("Not enough room: %s needed, %s free there. Nothing was written. Another disk: --to %s",
                                   "Не хватает места: нужно %s, свободно там %s. Ничего не записано. Другой диск: --to %s", _bytes(need), _bytes(free), _elsewhere()), 2)
    if not _goes_on(at, home, found, None if o.json else ask):
        return refuse("STOPPED", L("Nothing was written.", "Ничего не записано."), 1)
    try:
        root = new_folder(at)
    except CannotWrite as x:
        return refuse("FOLDER", cannot % (name, _why_not(str(x))), 2)
    done, keys, bad, stop = [], 0, [], ""
    marked, mark, old = L("NOT FINISHED", "НЕ ЗАКОНЧЕНО") + ".txt", "", {}
    if writable_name(marked) != marked:
        marked = "NOT FINISHED.txt"

    told, writing = [], Progress([], out is print and not o.json)
    writing.stage("write", len(found))
    writing.__enter__()

    def halt(*_):
        told.append(1)                                   # an exception raised inside a finalizer is lost: the loop looks here too
        raise KeyboardInterrupt
    try:
        for x in ("SIGINT", "SIGTERM", "SIGHUP"):                  # Ctrl-C, or asked to end from outside: said and marked
            if hasattr(signal, x) and threading.current_thread() is threading.main_thread():
                old[getattr(signal, x)] = signal.signal(getattr(signal, x), halt)
        try:
            mark = mark_unfinished(root, marked, L("deus-witness was still writing into this folder. If this file is here, it did not finish: %s were to be written. Run the command again with another folder.\n",
                                                   "deus-witness ещё писала в эту папку. Если этот файл здесь, она не закончила: всего должно быть записано: %s. Запустите команду снова, с другой папкой.\n", many(len(found), *FILES)))
        except (CannotWrite, OSError):
            pass
        for path, v in found.items():
            writing.done = len(done) + len(bad)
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
        writing.__exit__()
        for x, f in old.items():
            signal.signal(x, f)
    if mark and not stop:
        try:
            os.unlink(mark)
        except OSError:
            pass
    rc = 0 if done and not stop and not bad else 1
    if o.json:
        out(json.dumps(rg.clean({"folder": _full(root, home), "stopped": stop or None, "incomplete": PART[0], "written": len(done), "of": len(found), "not_written": [_full(p, home) for p in bad], "files": [
            {"path": _full(p, home), "written_as": mask_path(g), "state": v.state, "as_of": v.ts, "from": v.src, "later_changes_missing": bool(v.later), "maybe_changed_by": _by(v) if v.maybe else None,
             "named": bool(v.maybe and v.maybe[2]), "wrote_unseen": bool(v.maybe and v.maybe[3]), "maybe_replaced_by": {"file": _full(v.might[0], home), "time": v.might[1].ts} if v.might else None, "before_overwritten_by": _over(v, home), "before_undone": v.note == "undone", "before_made_anew": v.note == "anew", "may_hold_keys": k} for p, g, v, k in done]}),
            indent=1, ensure_ascii=rv._ascii_out()))
        return rc
    p = rv._Page(*rv._screen(os.environ))
    if PART[0]:
        p.text(said + L(" There may be more files to bring back.", " Файлов, которые можно вернуть, может быть больше."), style=rv.BOLD)
        for w in ways:
            p.raw("  " + w)
        p.gap()
    if stop:
        p.text(L("Stopped: %s. %s of %s written, each to its end; the one it stopped at was taken away.", "Остановлено: %s. Записано %s из %s, каждый до конца; тот, на котором остановилось, убран.",
                 _why_not("full") if stop == "full" else L("it was told to stop", "попросили остановиться"), rv._count(len(done)), rv._count(len(found))), style=rv.BOLD)
        if mark:
            p.text(L("The folder is marked: %s", "В папке есть метка: %s", marked))
    p.text(L("Written into a new folder: %s", "Записано в новую папку: %s", rl.marks(_full(root, home)) if rw.ON[0] else _p(root, home)), style=rv.BOLD)
    if not rw.ON[0]:
        who = L("Only you can open these files.", "Открыть эти файлы можете только вы.")
    elif restorewin.PRIVATE[0]:
        who = L("Only you and the administrators of this computer can open these files.", "Открыть эти файлы можете только вы и администраторы этого компьютера.")
    else:
        who = L("This disk keeps no rights: whoever has it can open these files.", "Этот диск не хранит права: открыть эти файлы сможет любой, у кого он окажется.")
    p.text(L("Files that were there are untouched: only this folder was added. ", "Прежние файлы не тронуты: добавлена только эта папка. ") + who)
    p.gap()
    for _, g, v, _k in done if o.all else done[:40]:
        p.text("%s - %s" % (rl.marks(mask_path(g)), _state(v, True)), first="  ", rest="    ")
    if len(done) > 40 and not o.all:
        p.raw("  " + L("and %s more", "и ещё %s", rv._count(len(done) - 40)))
    p.gap()
    if keys:
        p.text(L("Careful: %s may hold passwords or keys. Do not commit or send them.", "Осторожно: пароли или ключи могут быть здесь: %s. Не коммитьте и не отправляйте.", many(keys, *FILES)), style=rv.BOLD)
    other = sum(writable_name(x) != x for x, *_ in done)
    if other:
        p.text(L("%s: names of files cannot hold these letters here, so each such letter is written as #U and its number (#U0430).",
                 "%s: здесь имена файлов не могут содержать такие буквы, поэтому каждая записана как #U и её номер (#U0430).", many(other, *FILES)))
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
                                       "maybe_replaced_by": {"file": _full(v.might[0], home), "time": v.might[1].ts} if v.might else None,
                                       "before_overwritten_by": _over(v, home),
                                       "maybe_changed_by": {"command": _by(v), "time": v.maybe[0].ts, "names_it": v.maybe[2], "target_unseen": v.maybe[3]} if v.maybe else None,
                                       **({"lines": v.have, "of": v.total} if v.state == "part" and v.src != "picture" else {})}
    out = []
    for r in rep["rows"]:
        if r.junk and not (o.all or rep["wanted"]):
            continue
        try:
            _finish(r, ix, texts)
            e, c = r.ev, r.ev["call"]
            d = {"act": "there_now" if r.here else r.act, "command_said": r.act, "untouched": r.here == "kept", "perhaps": r.perhaps, "exact": r.kind == "name", "kind": r.kind, "path": _full(r.path, home) if r.path else None, "said": rv.mask_text(r.word), "name_from": r.names_from or "command",
                 "time": c.ts, "tool": rv.mask_text(c.tool), "command": _cut(rv.mask_text(c.text[:20000]), 400) if c.text else None, "project": _full(e["project"], home), "subagent": bool(c.sub),
                 "asked": e["asked"], "status": e["status"], "not_important": r.junk or None, "times": r.times}
            if r.act == "replaced":
                d["replaced_by"] = _full(r.item["by"], home)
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
    return {"days": o.days, "calls": rep["calls"], "incomplete": PART[0], "search": rv.mask_text(rep["wanted"].said) if rep["wanted"] else None, "items": out, "not_listed": dict(rep["folded"]),
            "gone_unexplained": [{"place": _full(g, home), "files": len(ps)} for g, ps in rep["gone"].items()],
            "can_be_returned": dict(rep["can"]), "scripts_not_read": rep["scripts_unseen"], "steps_not_understood": len(ix.odd), "not_read": rep["not_read"]}


# ---------------------------------------------------------------- the command
def main(argv=None, env=None, out=print, now=None) -> int:
    e = os.environ if env is None else env
    rv._set_run(e)
    argv = sys.argv[1:] if argv is None else list(argv)
    rv._set_lang(argv, e, out)
    old = rw.ON[0], rv.PATHS[0]
    if sys.platform == "win32":
        rw.ON[0], rv.PATHS[0] = True, posixpath
    try:
        return _main(argv, e, out, now)
    except (SystemExit, BrokenPipeError):
        raise
    except Exception as x:      # noqa: BLE001
        if e.get("DEUS_WITNESS_DEBUG") == "1":
            raise
        out(L("deus-witness deleted could not finish: %s. Nothing of yours was changed or sent.", "deus-witness deleted не смогла закончить: %s. Ваши файлы не изменены, ничего не отправлено.", rv._error(x)))
        return 1
    finally:
        rw.ON[0], rv.PATHS[0] = old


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
    ap.add_argument("--minutes", type=float, default=None, metavar=L("MINUTES", "МИНУТ"), help=L("how long to look, for a very long history (default 2.5)", "сколько искать, для очень длинной истории (по умолчанию 2,5)"))
    ap.add_argument("--json", action="store_true", help=L("the same as JSON", "то же в JSON"))
    ap.add_argument("--history", default=None, metavar=L("FOLDER", "ПАПКА"), help=L("folder of Claude Code session files (default: <config dir>/projects)", "папка с сессиями Claude Code (обычно <папка настроек>/projects)"))
    ap.add_argument("--no-save", action="store_true", help=L("nothing is ever saved by this command; accepted for likeness with review", "команда и так ничего не сохраняет; принимается ради сходства с review"))
    rv._lang_option(ap)
    return ap


WINDOWS = (("The Python of Cygwin or MSYS gives no list here. Run the same command from PowerShell. Nothing was read or sent.",
            "С Python из Cygwin или MSYS списка здесь нет. Запустите ту же команду из PowerShell. Ничего не прочитано и не отправлено."),)


BY_HAND = ("On Windows this command does not write files back yet. How to take the text out of the history by hand: https://witness.sipkigroup.com/compare/claude-code-deleted-files-windows.html",
           "На Windows эта команда пока не записывает файлы обратно. Как достать текст из истории вручную: https://witness.sipkigroup.com/compare/claude-code-deleted-files-windows.ru.html")


def _no_history(e, color, where, days):
    """Nothing to look in: no history at all (days 0), or no step in the days asked for. In the words of `review` (_nothing_read), so that a person and the support
    bot know them; never "nothing was deleted": the person may be on another computer or user"""
    p = rv._Page(rv._screen(e)[0], color)
    p.raw("Deus Witness deleted", rv.BOLD)
    p.gap()
    if days:
        p.text(L("No Claude Code tool calls found in the %s, so what it deleted cannot be told from here.", "%s: ни одного вызова инструментов Claude Code не нашлось, поэтому отсюда не видно, что он удалил.",
                 L("last %s", "За последние %s", many(days, "day|days", "день|дня|дней"))), style=rv.BOLD)
    else:
        p.text(L("No Claude Code history was found, so what it deleted cannot be told from here.", "История Claude Code не нашлась, поэтому отсюда не видно, что он удалил."), style=rv.BOLD)
    p.text(L("This does not mean that nothing was deleted.", "Это не значит, что ничего не удалено."))
    p.gap()
    p.raw(L("Looked in: %s", "Где искали: %s", where))
    p.gap()
    p.text(L("What to do", "Что делать"), style=rv.BOLD)
    p.text(L("Run it as the user and on the computer where Claude Code runs. WSL and Windows keep separate histories.",
             "Запустите эту команду на том компьютере, где работал Claude Code, под тем же пользователем. У WSL и у Windows истории разные."), "- ", "  ")
    p.text(L("Its files are somewhere else? Set CLAUDE_CONFIG_DIR as you do for Claude Code, or add --history FOLDER (the folder \"projects\").",
             "Его файлы лежат в другом месте? Задайте CLAUDE_CONFIG_DIR, как для Claude Code, или добавьте --history ПАПКА (папка «projects»)."), "- ", "  ")
    p.gap()
    p.text(L("Nothing was changed or sent.", "Ничего не изменено и не отправлено."))
    return "\n".join(p.L)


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
    if o.minutes is not None and not 0 < o.minutes <= 1440:
        out(L("--minutes needs a number above 0. Nothing was read.", "--minutes: нужно число больше 0. Ничего не прочитано."))
        return 2
    PART[0] = None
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
    if sys.platform in rv.WINDOWS:
        said = [L(*x) for x in WINDOWS]
        if o.json:
            return fail("WINDOWS", " ".join(said[:2]), rv.WINDOWS_RC)
        p = rv._Page(rv._screen(e)[0], False)
        p.raw("Deus Witness deleted")
        for x in said:
            p.text(x)
        out("\n".join(p.L))
        return rv.WINDOWS_RC
    if o.restore and rw.ON[0] and not restorewin.READY[0]:
        return fail("WINDOWS", L(*BY_HAND) + L(" Nothing was written.", " Ничего не записано."), rv.WINDOWS_RC)
    root, home, now = o.history or rv.history_dir(e), rw.posix(_compat.home(e)).rstrip("/"), time.time() if now is None else now
    if not o.history and not os.path.lexists(root):
        text = _no_history(e, rv._screen(e)[1] and out is print and not o.json, rg.printable(_p(root, home)), 0)
        return fail("NO_HISTORY", " ".join(text.split()) if o.json else text, 1 if o.restore else 0)
    if not os.path.isdir(root) or not os.access(root, os.R_OK | os.X_OK):
        return fail("UNREADABLE" if os.path.lexists(root) else "NO_HISTORY", L("No Claude Code history could be read in %s, so what was deleted cannot be told from here.", "Историю Claude Code в %s прочитать не удалось, поэтому отсюда не видно, что удалено.", rg.printable(_p(root, home))), 1)
    files = rv.history_files(root, o.days, now=now)
    since = datetime.datetime.fromtimestamp(max(now - o.days * 86400, 0), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    deadline = time.time() + (o.minutes * 60 if o.minutes else BUDGET)
    progress = Progress(files, out is print and not o.json)
    progress.stage("read", progress.size)
    with progress, rv._Reading(files, out is print and not progress.on):
        ix = Index(home)
        ix.progress = progress
        ix.read(files, progress.seen if progress.on else None, deadline)
        texts = Texts(ix, os.path.join(os.path.dirname(os.path.abspath(root)), "file-history"))
        t = time.time()
        texts.changes.ready()                            # looks through the whole history once: not inside the time of one step
        deadline += time.time() - t                      # nor inside the time of all steps: the oldest deletes would be left out without a word
        events = find(ix, since, texts.script, deadline, max(re.findall(r"\w+", " ".join(o.name).casefold().replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]) or [""], key=len))
        PART[0] = _left_out(ix)
        places = Places(ix, Seen(ix), events)
        texts.moved(places)
        progress.stage("texts")
        wanted = Wanted(o.name, home, os.getcwd()) if " ".join(o.name).strip() else None
        rows = rows_of(ix, written_over(events, places, texts, since, bool(wanted) or o.all), places, bool(wanted) or o.all)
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
            text = _no_history(e, color and out is print, rg.printable(_p(root, home)), o.days) if not (rows or found or rep["calls"] or rep["not_read"]) else render(rep, o, width, color and out is print, home, texts, ix)
    ix.close()
    if text is not None:
        if out is print and not o.json and not rv._prints(text):
            print(L("This output cannot show some letters of the names below: they stand as \\u0422. To see them, run this first:  %s",
                    "В этом выводе видны не все буквы имён, вместо них \\u0422. Чтобы увидеть их, сначала выполните:  %s", "$env:PYTHONUTF8=1" if rw.ON[0] else "export PYTHONUTF8=1"), file=sys.stderr)
        out(text)
        return 0
    return restore(o, out, found, home, now, _at_terminal() if out is print else None, rep.get("more") or 0)




if __name__ == "__main__":
    sys.exit(main())
'''

SOURCE['deus_witness_review/deletedfind.py'] = r'''"""What Claude Code deleted, moved or threw away, read from its own history (`deus-witness deleted`; see deleted.py).

  Index    one pass over the session files. It keeps, for every tool call, the command or the path and the PLACE of its two lines in the file, not their
           text: a history of several gigabytes is read once, and only the few lines that matter are opened again.
  find     the calls that delete or move -> items: a name, a pattern, or an honest "which one, the history does not say".

Nothing is guessed. A name comes from the command, from what the command itself printed (`rm -v`, `git clean`, `a -> b`), or from what Claude had seen in
that folder before (and is then called that). The shell is read by the rules of the review (reviewdeeds.commands), so `cd`, variables, loops, pipes and
`bash -c` mean the same here and there. No program is started, nothing is sent. Texts here are RAW: deleted.py masks what it shows. Stdlib only."""
from __future__ import annotations

import bisect
import collections
import copy
import datetime
import functools
import json
import os
import posixpath
import re
import stat
import sys
import time

from . import reviewdeeds as rd
from . import review as rv
from . import deletedwin as win, reviewwin as rw
from .deletedwin import fits
from .auditjudge import _redirs, _words, git_sub
from .bounded import Ahead, hard
from .reviewguard import nfc
from . import deletedflow, deletedrule
from .wildcard import in_quotes, only_brackets

SHELL = ("Bash", "PowerShell")
WRITES = ("Write", "Edit", "MultiEdit", "NotebookEdit")
MAX_SCRIPT = 200000
MAX_OUT = 400000                                         # of a printed result, as much is read for names
NAMES = 400                                              # names kept for one pattern or folder

_ID = re.compile(rb'"tool_use_id"\s*:\s*"([^"\\]{1,200})"')
_TIME = re.compile(rb'"timestamp"\s*:\s*"([0-9T:.\-]{19,30}Z?)"')
_ACTS = re.compile(r"(?i)\b(?:rm|unlink|rmdir|shred|trash|trash-put|mv|move|rimraf|del|erase|rd|ri|remove-item|move-item|rsync|robocopy|rmtree|removedirs|remove|"
                   r"rmsync|rmdirsync|unlinksync|send2trash|rename|renamesync|rm_rf|rm_r|delete|ren|rename-item|deletefile|deletedirectory)\b|\s-delete\b|\bgit\b[^\n]{0,400}?\b(?:rm|clean|reset|checkout|restore|stash|worktree)\b")
_RUNS = re.compile(r"(?:^|[\s;&|(/])(?:[\w.\-~/$@+]+\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)|(?:ba|z|da|k)?sh\s+[^\s-]\S*|source\s+\S+|\./[\w.\-/]+)(?=$|[\s;&|)\"'])")
_GIT = re.compile(r"(?i)git")
_MCP_ACT = re.compile(r"(?i)(?:^|_|-)(delete|remove|trash|move|rename)(?:_|-|$)")
_MCP_WRITES = re.compile(r"(?i)write|edit|create|update|patch|insert|replace|append|save|format|delete|remove|trash|move|rename")


def _open_plain(path, most):
    """The bytes of an ordinary file, never through a link at its end, never a pipe or a device; None when it is anything else or longer than `most`."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
    except (OSError, ValueError):
        return None
    with os.fdopen(fd, "rb") as fh:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > most:
                return None
            return fh.read(most + 1)
        except OSError:
            return None


NO_CASE = sys.platform == "darwin"                       # a Mac's disk takes readme.md and README.md for one file


class Call:
    __slots__ = ("ts", "tool", "text", "path", "inp", "cwd", "sess", "sub", "at", "res", "id", "_out", "_cmds")

    def __init__(self, **k):
        for a in self.__slots__:
            setattr(self, a, k.get(a))


def _on_disk(ask, p):
    """os.path.isdir or isfile of a path as it is written here; on Windows never of another computer"""
    try:
        return rw.placed(p) and ask(rw.native(p))
    except (OSError, ValueError):
        return False


def changed_at(p):
    """When what lies at this path was last changed, put there or renamed, by the disk; None: nothing is there (or it is not a path of this computer)"""
    try:
        if not rw.placed(p):
            return None
        st = os.lstat(rw.native(p))
    except (OSError, ValueError):
        return None
    return max(st.st_ctime, st.st_mtime) if rw.ON[0] else st.st_ctime


def stands(p, ts):
    """Is the file at its place now: "" (no), "kept" (yes, and nobody touched it since before that moment: it never went), "back" (yes, it was touched since)"""
    t = changed_at(p)
    if t is None:
        return ""
    then = rv._ts(ts)
    return "kept" if then is not None and t < then else "back"


@functools.lru_cache(maxsize=4096)
def _real(folder):
    if rw.ON[0]:
        return rw.posix(os.path.realpath(rw.native(folder))) if _on_disk(os.path.isdir, folder) else ""
    try:
        return os.path.realpath(folder) if os.path.isdir(folder) else ""
    except (OSError, ValueError):
        return ""


def _changed(f):
    try:
        return datetime.datetime.fromtimestamp(os.path.getmtime(f), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    except (OSError, ValueError, OverflowError):
        return ""


class Words:
    """Which of many texts hold a name: the same answer as `name in text` asked of each of them. A long history has a hundred thousand lines, and thousands of names are asked for;
    all its different words together are short. A piece of a name between two signs always lies in one word of the text."""
    RUN = re.compile(r"\w+")

    def __init__(self, texts=()):
        self.texts, self.of, self.all, self.got, self.near = {}, collections.defaultdict(list), None, {}, {}
        for n, t in texts:
            self.add(n, t)

    def add(self, n, text):
        """n: grows from one text to the next"""
        self.texts[n] = text
        for w in set(self.RUN.findall(text)):
            self.of[w].append(n)

    def having(self, name):
        """-> [the numbers of the texts with this name in them], in order"""
        if name not in self.got:
            runs = sorted((m.span() for m in self.RUN.finditer(name)), key=lambda x: x[0] - x[1])
            if not runs:
                self.got[name] = [n for n, t in self.texts.items() if name in t]
                return self.got[name]
            out = None
            for i, j in runs[:3]:
                if out is not None and (len(out) < 300 or j - i < 2):
                    break                                # few enough to be read
                got = self._words(name[i:j], i > 0, j < len(name))
                out = got if out is None else out & got
            self.got[name] = sorted(out) if runs[0] == (0, len(name)) else [n for n in sorted(out) if name in self.texts[n]]
        return self.got[name]

    def _words(self, piece, begins, ends):
        """-> {the texts with a word that has this piece in it; begins, ends: a sign stands before, after it in the name, so the word begins, ends there too}"""
        if begins and ends:
            return set(self.of.get(piece, ()))
        if (piece, begins, ends) in self.near:
            return self.near[piece, begins, ends]
        if self.all is None:                             # two lists: a search in letters of one byte is several times faster
            self.all = ["\n" + "\n".join(w for w in self.of if w.isascii() is a) + "\n" for a in (True, False)]
        out, look = [], "\n" * begins + piece + "\n" * ends
        for words in self.all if piece.isascii() else self.all[1:]:
            at = words.find(look)
            while at >= 0:
                end = words.index("\n", at + begins)
                out.append(self.of[words[words.rindex("\n", 0, at + begins) + 1:end]])
                at = words.find(look, end)
        if len(self.near) > 400:                         # many names of one project have one piece; not all of them are kept
            self.near.clear()
        got = self.near[piece, begins, ends] = set().union(*out)
        return got


class Quiet:
    """Where the work stands, for deleted.Progress: a stage, and how much of it is done. This one tells nobody"""
    done = 0

    def stage(self, name, total=0):
        self.done = 0


class Index:
    progress = Quiet()

    def __init__(self, home=""):
        self.home, self.calls, self.by_id = home, [], {}
        self.left_out = ""                               # the time of the newest step or file that was not looked at: the time ran out
        self.anew = None                                 # deletedtext.Changes.anew: what made a file again
        self.case = {}                                   # Windows: a path without its capitals -> as it was first written
        self._same(home)
        self.snaps = collections.defaultdict(list)       # session -> places of its file-history lines
        self.by_sess = collections.defaultdict(list)
        self.by_path, self._sorted, self.scripts, self._links, self._fold, self._flow, self._words = None, None, {}, None, None, {}, None
        self.stats, self.odd = collections.Counter(), set()      # odd: the steps something in us could not read
        self._fh = collections.OrderedDict()

    def skip(self, what):
        """Called where an error of ours was caught: this one step is left out and counted, the rest of the list stands. DEUS_WITNESS_DEBUG=1 shows the error."""
        if os.environ.get("DEUS_WITNESS_DEBUG") == "1":
            raise      # noqa: PLE0704
        self.odd.add(what.id if isinstance(what, Call) else what)

    # ---------------------------------------------------------------- the one pass
    def read(self, files, seen=None, deadline=None):
        for n, f in enumerate(files):
            if deadline is not None and time.time() > deadline:
                self.stats["files_not_read"] += len(files) - n
                self.left_out = max(self.left_out, *(_changed(x) for x in files[n:]))
                break
            try:
                with open(f, "rb") as fh:
                    self._file(f, fh, seen)
            except OSError:
                self.stats["unreadable_files"] += 1
        self.calls.sort(key=lambda c: c.ts)
        for c in self.calls:
            self.by_sess[c.sess].append(c)

    def _file(self, f, fh, seen):
        sub, at, told = "/subagents/" in f.replace("\\", "/"), 0, 0
        name = os.path.basename(f)[:-6]
        for raw in iter(functools.partial(fh.readline, rv.MAX_LINE), b""):
            place, at = (f, at, len(raw)), at + len(raw)
            if seen is not None and at - told > 1 << 22:
                seen(at - told)
                told = at
            if len(raw) == rv.MAX_LINE:
                self.stats["too_long_lines"] += 1
                continue
            if b'"tool_use_id"' in raw:                  # a result: only its place, and the id it answers
                for i in _ID.findall(raw):
                    c = self.by_id.get(i.decode("ascii", "replace"))
                    if c is not None and c.res is None:
                        c.res = place
            elif b'"tool_use"' in raw:
                try:
                    self._uses(json.loads(raw), place, sub)
                except (ValueError, TypeError, AttributeError, RecursionError):
                    self.stats["bad_lines"] += 1
            elif b'"file-history-snapshot"' in raw[:4000]:
                self.snaps[name].append(place)
        if seen is not None:
            seen(at - told)

    def _uses(self, d, place, sub):
        m = d.get("message") if isinstance(d, dict) else None
        if not isinstance(m, dict) or d.get("type") != "assistant" or not isinstance(m.get("content"), list):
            return
        ts = str(d.get("timestamp") or "")[:24]
        if not re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", ts):
            return
        for b in m["content"]:
            if not isinstance(b, dict) or b.get("type") != "tool_use" or not isinstance(b.get("input"), dict):
                continue
            tool, inp, i = str(b.get("name") or "?")[:200], b["input"], b.get("id")
            if not isinstance(i, str) or i in self.by_id:      # a session copied into another file (resumed, forked): one call, not two
                continue
            self.stats["calls"] += 1
            cwd = str(d.get("cwd") or "")
            c = Call(ts=ts, tool=tool, cwd=self.norm(rw.posix(cwd)) if rw.ON[0] and cwd else cwd, sess=str(d.get("sessionId") or "")[:36], sub=sub or d.get("isSidechain") is True, at=place, id=i)
            if tool in SHELL:
                c.text = str(inp.get("command") or "")
                if len(c.text) > rv.MAX_CMD:
                    self.stats["too_long"] += 1
                    c.text = ""
            elif tool in WRITES or tool == "Read":
                p = inp.get("file_path") or inp.get("notebook_path")
                if not isinstance(p, str) or not p or "\0" in p:
                    continue
                c.path = self.norm(p, c.cwd)
            elif tool == "Glob":
                c.text = str(inp.get("path") or c.cwd)
            elif tool.startswith("mcp__") and _MCP_WRITES.search(tool.split("__")[-1]):
                c.inp = {k: v if not rw.ON[0] else rw.posix(v) if isinstance(v, str) else [rw.posix(x) for x in v] for k, v in inp.items() if isinstance(v, (str, list))}
            else:
                continue
            self.by_id[i] = c
            self.calls.append(c)

    def norm(self, p, cwd=""):
        p = rd.plain(p)
        if rw.ON[0]:
            p = rw.posix(p)
            p = self.home + p[1:] if p == "~" or p.startswith("~/") else p
            return self._same(nfc(rw.inside(p if p.startswith("/") or not cwd else cwd + "/" + p)))
        p = nfc(rd.abspath(p, cwd, self.home))
        return p[8:] if p.startswith(("/private/tmp/", "/private/var/")) else p

    def _same(self, p):
        """`C:\\USERS\\me\\A.txt` is `C:\\Users\\Me\\a.txt`: one spelling for both, the first one seen"""
        if not rw.ON[0] or not p:
            return p
        got = self.case.get(p.casefold())
        if got is not None or re.search(r"[*?$]", p):
            return got or p
        at = ""
        for part in p.split("/")[1:]:
            at = self.case.setdefault((at + "/" + part).casefold(), at + "/" + part)
        return at or p

    # ---------------------------------------------------------------- opening a line again
    def line(self, place):
        f, at, n = place
        fh = self._fh.get(f)
        try:
            if fh is None:
                fh = self._fh[f] = open(f, "rb")
                if len(self._fh) > 60:
                    self._fh.popitem(last=False)[1].close()
            fh.seek(at)
            d = json.loads(fh.read(n))
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError, RecursionError):
            return {}

    def close(self):
        for fh in self._fh.values():
            fh.close()
        self._fh.clear()

    def given(self, c):
        """The whole input of the call"""
        m = self.line(c.at).get("message")
        for b in (m.get("content") if isinstance(m, dict) else None) or []:
            if isinstance(b, dict) and b.get("id") == c.id:
                return b["input"] if isinstance(b.get("input"), dict) else {}
        return {}

    def answer(self, c):
        """-> {status: ran | failed | refused | unknown, asked: yes | no | hook | unknown, out: what was printed, more: Claude Code's own record, ts}"""
        if c._out is not None:
            return c._out
        try:
            return self._answer(c)
        except Exception:      # noqa: BLE001
            self.skip(c)
            c._out = {"status": "unknown", "asked": "unknown", "out": "", "more": None, "ts": ""}
            return c._out

    def _answer(self, c):
        out = {"status": "unknown", "asked": "unknown", "out": "", "more": None, "ts": ""}
        d = self.line(c.res) if c.res else {}
        b = next((b for b in (d.get("message") or {}).get("content") or [] if isinstance(b, dict) and b.get("tool_use_id") == c.id), None) if d else None
        if b is not None:
            pd = d.get("permissionDecision") if isinstance(d.get("permissionDecision"), dict) else None
            txt, more = rv._text_of(b.get("content")), d.get("toolUseResult")
            if d.get("toolDenialBeforeRun") is True or pd and pd.get("decision") == "reject" or d.get("toolDenialKind") in rv.BLOCKED_KINDS and b.get("is_error"):
                refused = True
            elif pd:
                refused = False
            else:
                refused = bool(b.get("is_error")) and bool(rv.REFUSED_START.match(txt[:300])) and "stopped while running" not in txt and \
                    (c.tool != "Bash" or more == "User rejected tool use" and "toolDenialKind" not in d)
            src = str((pd or {}).get("source") or "")
            out.update(status="refused" if refused else "failed" if b.get("is_error") else "ran", out=txt[:MAX_OUT], more=more if isinstance(more, dict) else None,
                       asked="yes" if src.startswith("user") else "no" if src == "config" else "hook" if src == "hook" else "unknown", ts=str(d.get("timestamp") or "")[:24])
        if rw.ON[0] and out["status"] == "failed" and c.tool in SHELL and win.robocopy_did_it(out["out"]):
            out["status"] = "ran"
        if c.tool in SHELL:                              # the few read more than once; a file's text is not kept
            c._out = out
            out["more"] = None
        return out

    # ---------------------------------------------------------------- programs of a command
    def cmds(self, c, project=""):
        if c._cmds is None:
            text = c.text
            was, rd.FULL[0] = rd.FULL[0], True
            try:
                with hard(1.5):
                    if c.tool == "PowerShell" and not rw.ON[0]:
                        text = rd.powershell(text, self.home)
                    c._cmds = win.commands(c, self.home, project) if rw.ON[0] else rd.commands(text, rd.norm_path(c.cwd), self.home, project)
            except Exception:      # noqa: BLE001          a line no one can read: counted, never the whole list
                self.skip(c)
                c._cmds = []
            finally:
                rd.FULL[0] = was
        return c._cmds

    def how(self, c, k):
        """Did this program of the line run: "sure" | "maybe" | "never" (deletedflow.py)"""
        if k.place is None:
            return "sure"
        a = self.answer(c)
        try:
            return deletedflow.of(k.place, a["out"], "inner" if c.tool == "PowerShell" and a["status"] in ("ran", "failed") else a["status"], self._flow.setdefault(c.id, {}))
        except Exception:      # noqa: BLE001
            return "maybe"

    def paths(self):
        """path -> the calls that read or wrote it"""
        if self.by_path is None:
            self.by_path = collections.defaultdict(list)
            for c in self.calls:
                if c.path:
                    self.by_path[self._through(c.path, c.ts)].append(c)
        return self.by_path

    def words(self):
        """Which lines hold a name: the numbers in `calls` of the lines a shell got"""
        if self._words is None:
            self._words = Words((i, c.text) for i, c in enumerate(self.calls) if c.tool in SHELL and c.text)
        return self._words

    def links(self):
        """[(link, what it leads to, from when, until when)] of `ln -s` in the history; until a command removes the link itself"""
        if self._links is None:
            self._links = []
            times = [c.ts for c in self.calls]           # no `key=` in bisect: Python 3.9 has none
            gone = {}
            for i, c in enumerate(self.calls):
                self.progress.done = i
                if c.tool not in SHELL or not c.text or not re.search(r"\bln\s", c.text) or self.answer(c)["status"] not in ("ran", "unknown"):
                    continue
                try:
                    for k in self.cmds(c):
                        a = _after_flags(k.args)
                        if k.prog != "ln" or not any(re.fullmatch(r"-[a-zA-Z]*s[a-zA-Z]*|--symbolic", x) for x in k.args) or len(a) != 2 or "$" in "".join(a) or "\0" in (k.cwd or ""):
                            continue
                        link = self.norm(a[1], k.cwd)
                        to = self.norm(a[0], posixpath.dirname(link))
                        named = self.words().having(posixpath.basename(link))
                        end = next((d.ts for d in map(self.calls.__getitem__, named[bisect.bisect_left(named, bisect.bisect_right(times, c.ts)):]) if self._names_gone(d, link, gone)), "~")
                        if link != to:
                            self._links.append((link, to, c.ts, end))
                except Exception:      # noqa: BLE001
                    self.skip(c)
        return self._links

    def _names_gone(self, d, link, gone):
        """Does a program of this line remove or move this very name? gone: the line -> all such names of it, read once for all the links"""
        def every():
            return (self.norm(x["path"]) for k in self.cmds(d) for x in program_items(k, self.home) if x["kind"] == "name" and x["path"])
        if d.id not in gone:
            try:
                gone[d.id] = set(every())
            except Exception:      # noqa: BLE001          a program of it cannot be read: those before it still count, and then the error is of this link, as it was
                return link in every()
        return link in gone[d.id]

    def _through(self, p, ts):
        """The path without the links above it, as they were then"""
        for _ in range(5):
            hit = next(((a, b) for a, b, t0, t1 in self.links() if t0 <= ts <= t1 and p.startswith(a + "/")), None)
            if hit is None:
                return p
            p = hit[1] + p[len(hit[0]):]
        return p

    def same(self, p, ts):
        """The path as the history knows it: through a link, and on a Mac with the letters it was first written with"""
        p = self._through(p, ts)
        if self._fold is None:
            self._fold = {}
            for q in self.paths():
                while len(q) > 1 and q != "//":
                    self._fold.setdefault(q.casefold(), q)
                    if q in self._fold:
                        break
                    self._fold[q] = q
                    q = posixpath.dirname(q)
        if self._fold.get(p) == p:
            return p
        if NO_CASE and p.casefold() in self._fold:
            return self._fold[p.casefold()]
        up = _real(posixpath.dirname(p))                 # a link made before this history: believed only when it leads to a file known here
        q = self.norm(up + "/" + posixpath.basename(p)) if up else p
        return q if q != p and self._fold.get(q) == q else p

    def under(self, folder):
        """The files at or in a folder that a call read or wrote"""
        if self._sorted is None:
            self._sorted = sorted(self.paths())
        pre, out = folder.rstrip("/") + "/", [folder] if folder in self.paths() else []
        i = bisect.bisect_left(self._sorted, pre)
        while i < len(self._sorted) and self._sorted[i].startswith(pre) and len(out) < 5000:
            out.append(self._sorted[i])
            i += 1
        return out


# ---------------------------------------------------------------- what one program removes
def _item(act, word, path=None, kind="name", dest=None, tree=False, **k):
    word = rd.plain(word)
    return dict({"act": act, "word": word, "path": path, "kind": kind, "dest": dest, "tree": tree, "names": [], "names_from": ""}, **k)


def _braces(w):
    m = re.search(r"\{(\d{1,6})\.\.(\d{1,6})\}", w)
    if m and w.count("{") <= 3 and abs(int(m.group(2)) - int(m.group(1))) < 200:      # `log-{01..12}.txt`
        a, b = int(m.group(1)), int(m.group(2))
        wide = max(len(x) for x in m.groups()) if any(len(x) > 1 and x[0] == "0" for x in m.groups()) else 0
        return [y for n in (range(a, b + 1) if a <= b else range(a, b - 1, -1)) for y in _braces(w[:m.start()] + str(n).zfill(wide) + w[m.end():])][:200]
    m = re.search(r"\{([^{}\s$]*,[^{}\s$]*)\}", w)
    if not m or w.count("{") > 3:
        return [w]
    return [y for x in m.group(1).split(",")[:40] for y in _braces(w[:m.start()] + x + w[m.end():])][:200]


@functools.lru_cache(maxsize=2048)
def _spelled(seg):
    """{word: stands a `*`, `?`, `[` or `{` of it outside quotes}, the words as the shell reads them"""
    out, cur, open_, word, q, i, n = {}, [], False, False, None, 0, len(seg)
    go = Ahead()
    while (i := go(i)) < n:
        ch = seg[i]
        if q == "'" and ch != "'" or q == '"' and ch not in '"\\':
            cur.append(ch)
        elif q and ch == q:
            q = None
        elif q is None and ch in "'\"":
            q, word = ch, True
        elif ch == "\\" and i + 1 < n:
            cur.append(("" if q is None or seg[i + 1] in '"\\$`' else ch) + seg[i + 1])
            i += 1
        elif q is None and ch in " \t\n;&|<>()":
            if cur or word:
                out["".join(cur)] = out.get("".join(cur), False) or open_
            cur, open_, word = [], False, False
        else:
            open_ |= ch in "*?[{"
            cur.append(ch)
        i += 1
    if cur or word:
        out["".join(cur)] = out.get("".join(cur), False) or open_
    return out


def _quoted(w, seg):
    w = rd.plain(w)
    if any(q + w + q in seg for q in "'\""):
        return True
    return _spelled(seg).get(w, True) is False if len(seg) < 20000 else False


def _place(act, w, c, home, tree=False, dest=None):
    """One word of a command line -> its items."""
    out = []
    if "${" in c.seg or "{" in w and c.prog:              # `f="${f#./}"`: what is left of a variable cut by the shell is no name
        w = re.sub(r"\$?\{([A-Za-z_]\w*)(?:[#%:/^,][^{}]*)?\}|\{([A-Za-z_]\w*)[#%:/^][^{}/]*(?:/[^{}]*)?\}", lambda m: "$" + (m.group(1) or m.group(2)), w) if "," not in w else w
    if rw.ON[0] and re.fullmatch(r"\\+", w) and re.match(r"/[a-z]/", c.cwd or ""):      # `rm -rf "\\"`: the top of the drive
        return [_item(act, w, c.cwd[:2], "name", dest, True)]
    for w in [w] if _quoted(w, c.seg) else _braces(w):
        if "$" in w or "`" in w or "{}" in w or "\0" in (c.cwd or "") and not w.startswith(("/", "~")):
            m = re.match(r"^((?:~|/)[^$`{]*/)|^([^$`{/~][^$`{]*/)", w)
            up = rd.abspath(m.group(0), c.cwd, home) if m and "\0" not in (c.cwd or "") else rd.abspath(m.group(1), "", home) if m and m.group(1) else None
            out.append(_item(act, w, up.rstrip("/") if up and up != "/" else None, "var", dest, tree))
        elif re.search(r"[*?]|\[[^\]]+\]", w) and not _quoted(w, c.seg) and not (only_brackets(w) and (not c.seg or in_quotes(w, c.seg))):      # no seg: a text in code, not a word of the shell
            out.append(_item(act, w, rd.abspath(w, c.cwd, home), "glob", dest, tree, **({"plain": True} if in_quotes(w, c.seg) else {})))      # `rm "app/[id]"/*`
        else:
            out.append(_item(act, w, rd.abspath(w, c.cwd, home), "name", dest, tree, slash=w.endswith("/")))
    return out


def _after_flags(args, values=()):
    """The words that are names: what begins with - is a flag, until `--`."""
    out, i, plain = [], 0, False
    while i < len(args):
        a = args[i]
        i += 1
        if plain:
            out.append(a)
        elif a == "--":
            plain = True
        elif a in values:
            i += 1
        elif a and (not a.startswith("-") or a == "-") and not re.match(r"^\d?>|^<|^&\d", a):
            out.append(a)
    return out


def _find_pick(c, args, act, home, dest=None, printed=False):
    """`find ROOT ... -delete`: everything it matches under ROOT."""
    roots, rest = rd._find_roots(args), " ".join(args[len(rd._find_roots(args)):] if args and not args[0].startswith("-") else args)
    rule = re.split(r"\s-(?:exec|execdir|ok|delete|print0?|ls)\b", " " + rest)[0].strip()
    names = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-name", "-iname") and args[i - 1] not in ("-not", "!", "\\!")]
    out = []
    for r in roots:
        for x in _place(act, r, c, home, True, dest):
            if x["kind"] != "var":
                x["kind"] = "find"
            x.update(rule=rule, only=names, find=(r, tuple(args[args.index(roots[-1]) + 1:] if roots[-1] in args else args), printed))
            out.append(x)
    return out


_GIT_SETS = {"checkout", "restore", "reset", "clean", "stash", "rm", "worktree"}


def _pathspec(w, cwd):
    """`:!keep` and `:(exclude)keep` take nothing (None); `:(top)gen` and `:/gen` stand at the top of the repository"""
    m = re.match(r":(?:\(([\w,:-]*)\)|([!^/]+))", w)
    if not m:
        return w
    signs, name = m.group(1) or m.group(2), w[m.end():]
    if "exclude" in signs or "!" in signs or "^" in signs:
        return None
    if w == ":/" or not ("top" in signs or "/" in signs):
        return name or w
    return rv.git_root(cwd).rstrip("/") + "/" + name if cwd and "\0" not in cwd and "$" not in cwd else name


def _git_items(c, home):
    sub, a, at = git_sub(c.args)
    if sub not in _GIT_SETS or rd.dry(a):
        return []
    a = [w for w in (_pathspec(w, at or c.cwd) for w in a) if w is not None]
    c2 = c
    if at and "$" not in at:
        c2 = rd.Cmd(c.prog, c.args, c.seg, c.up, c.body, rd.abspath(at, c.cwd, home), c.subst, c.sudo, c.top)
    here = c2.cwd if c2.cwd and "\0" not in c2.cwd else None
    short = "".join(x[1:] for x in a if re.fullmatch(r"-[a-zA-Z]+", x))
    pos = _after_flags(a, {"-b", "-B", "-c", "-C", "--orphan", "-m", "-s", "--source", "-e", "--exclude", "--pathspec-from-file"})
    if sub == "rm":
        return [] if "--cached" in a or "n" in short else [i for w in pos for i in _place("deleted", w, c2, home, "r" in short)]
    if sub == "clean":
        if "n" in short or not ("f" in short or "--force" in a):
            return []
        return [_item("deleted", "git clean", rd.abspath(re.split(r"[^/]*[*?\[]", w)[0] or ".", here, home) if here else None, "clean", tree=True, quiet="q" in short or "--quiet" in a, **{"from": here}) for w in pos or ["."]]
    if sub == "worktree":
        return [i for w in pos[1:2] for i in _place("deleted", w, c2, home, True)] if pos[:1] == ["remove"] else []
    if sub == "reset":
        return [_item("undone", "git reset --hard", here, "undone")] if "--hard" in a else []
    if sub == "stash":
        return [_item("undone", "git stash " + a[0], here, "stash")] if a[:1] in (["drop"], ["clear"]) else []
    if sub == "restore" and ("--staged" in a or "S" in short) and not ("--worktree" in a or "W" in short):
        return []
    if sub == "checkout":
        if "--" in a:
            pos = a[a.index("--") + 1:]
        elif {"-b", "-B", "--orphan", "-t", "--track", "--detach"} & set(a):
            return []
        elif "f" in short or "--force" in a:
            return [_item("undone", "git checkout -f", here, "undone")]
        else:                                            # `git checkout main` changes branch; a path with a dot or a slash is a file to throw the edits of
            pos = [w for w in pos if w == "." or w.startswith(("./", "../", "*")) or "/" in w and re.search(r"\.\w{1,6}$", w)]
    out = []
    for w in pos:
        if w in (".", ":/", "*"):
            out.append(_item("undone", "git " + sub + " " + w, here, "undone"))
        else:
            out += _place("undone", w, c2, home)
    return out


# Python, Node, Ruby: the path written in the call, or in a variable set to a plain text above it
_CODE = re.compile(r"\b(?:shutil\.|os\.|fs\.|fsp\.|fse\.|promises\.|FileUtils\.|File\.|Dir\.)?(rmtree|removedirs|remove|unlink|rmdir|rmSync|rmdirSync|unlinkSync|removeSync|"
                   r"send2trash|rm_rf|rm_r|delete|rimraf|rm)\s*\(?\s*([^\n]{0,300})")
_CODE_MOVE = re.compile(r"\b(?:shutil\.move|os\.rename|os\.renames|fs\.renameSync|fs\.rename|FileUtils\.mv)\s*\(\s*([^\n]{0,400})")
_PATHLIB = re.compile(r"\bPath\s*\(\s*([^()\n]{1,300})\)\s*\.\s*(?:unlink|rmdir)\s*\(")
_LIT = re.compile(r"^\s*(?:(?:pathlib\.)?Path\s*\(\s*)?(?:os\.path\.expanduser\s*\(\s*)?[rfu]?(['\"])((?:(?!\1)[^\\\n{]){1,400})\1\s*[),]")
_NAMED = re.compile(r"^\s*(?:str\s*\(\s*)?([A-Za-z_]\w*)\s*[),]")
_MODULE = re.compile(r"^(?:shutil|os|fs|fsp|fse|promises|FileUtils|File|Dir)\.")


def _set_to(name, text):
    m = re.search(r"(?m)^[ \t]*(?:const |let |var )?%s\s*=\s*(?:(?:pathlib\.)?Path\s*\(\s*)?(?:os\.path\.expanduser\s*\(\s*)?[ru]?(['\"])([^'\"\n{]{1,400})\1\s*\)*\s*;?\s*(?:#.*)?$" % re.escape(name), text)
    return m.group(2) if m else None


def _first(s):
    """The first argument of a call, as it is written"""
    d, out = 0, ""
    for ch in s:
        if ch in "([{":
            d += 1
        elif ch in ")]}":
            d -= 1
        if d < 0 or ch in ",;" and d == 0:
            break
        out += ch
    return out.strip()[:60] or "?"


def _in_text(ln, at):
    """The place is inside a quoted text of the line: a sentence about a delete, not a delete"""
    q, i = "", 0
    while i < at:
        ch = ln[i]
        if ch == "\\":
            i += 1
        elif q:
            q = "" if ch == q else q
        elif ch in "'\"":
            q = ch
        i += 1
    return bool(q)


def code_items(text, cwd, home):
    """-> [(item, line number, the line)] of code in Python, Node or Ruby."""
    out = []
    c = rd.Cmd("", [], "", [], None, cwd, {}, False, "")
    for n, ln in enumerate(text[:MAX_SCRIPT].split("\n"), 1):
        if n > 5000 or len(out) >= 60:
            break
        ln = ln[:1000]
        s = ln.strip()
        if s.startswith(("#", "//", "*")) or s.startswith(("import ", "from ")) and ";" not in s:
            continue
        for m in _PATHLIB.finditer(ln):
            lit = _LIT.match(m.group(1) + ")")
            out += [(x, n, s) for x in (_place("deleted", lit.group(2), c, home) if lit else [_item("deleted", m.group(1), None, "var")])]
        for m in _CODE_MOVE.finditer(ln):
            lit = _LIT.match(m.group(1))
            if lit:
                to = _LIT.match(m.group(1)[lit.end():] or "")
                out += [(x, n, s) for x in _place("moved", lit.group(2), c, home, False, rd.abspath(to.group(2), cwd, home) if to else None)]
        for m in _CODE.finditer(ln):
            if _in_text(ln, m.start()):
                continue
            verb, whole = m.group(1), m.group(0)
            owner = bool(_MODULE.match(whole))
            if verb in ("remove", "delete", "unlink", "rm", "rmdir", "rm_r") and not owner:      # list.remove(x), dict.delete(x): not files; `x.unlink()` is one
                if verb == "unlink" and re.search(r"\.unlink\s*\(", ln) and not _PATHLIB.search(ln):
                    v = re.search(r"([A-Za-z_]\w*)\.unlink\s*\(", ln)
                    got = v and _set_to(v.group(1), text)
                    if v and not re.search(r"(?i)te?mp", v.group(1)):
                        out += [(x, n, s) for x in (_place("deleted", got, c, home) if got else [_item("deleted", v.group(1), None, "var")])]
                continue
            lit, name = _LIT.match(m.group(2)), _NAMED.match(m.group(2))
            got = lit.group(2) if lit else _set_to(name.group(1), text) if name else None
            tree = verb in ("rmtree", "removedirs", "rmSync", "rm_rf", "rm_r", "rimraf", "removeSync", "rm")
            if got:
                out += [(x, n, s) for x in _place("deleted", got, c, home, tree)]
            elif not re.match(r"\s*(?:self\.)?_?(?:te?mp|t|f\.name)\w*\s*[),]", m.group(2), re.I):
                out.append((_item("deleted", _first(m.group(2)), None, "var", tree=tree), n, s))
    return out


_RM = {"rm", "unlink", "shred", "rmdir", "rimraf", "del-cli", "srm", "grm"}
_TRASH = {"trash", "trash-put", "gio", "rmtrash"}


def _mv(c, args, home):
    to = next((args[i + 1] for i, x in enumerate(args[:-1]) if x in ("-t", "--target-directory")), None) or \
        next((x.split("=", 1)[1] for x in args if x.startswith("--target-directory=")), None)
    src = _after_flags(args, {"-t", "--target-directory", "-S", "--suffix"})
    if to is None:
        if len(src) < 2:
            return []
        to, src = src[-1], src[:-1]
    into = to.endswith("/") or len(src) > 1 or to in (".", "..") or to.endswith("/..")
    keep = any(re.fullmatch(r"-[a-zA-Z]*[ni][a-zA-Z]*|--no-clobber|--interactive", x) for x in args)
    newer = any(re.fullmatch(r"-[a-zA-Z]*u[a-zA-Z]*|--update(=(older|all))?", x) for x in args)      # `cp -u`: only over an older one
    known = "$" not in to and "`" not in to and "\0" not in (c.cwd or "") or to.startswith("/") and "$" not in to
    dest = rd.abspath(to, c.cwd, home) if known else None
    part = None if known else re.match(r"^[^$`]*/", to)                      # `~/Documents/$kind/`: the folder above is known
    up = rd.abspath(part.group(0), c.cwd, home) if part and "\0" not in (c.cwd or "") else None
    out = [x for w in src for x in _place("trashed" if dest and re.search(r"/\.Trash(/|$)", dest + "/") else "moved", w, c, home, True, dest)]
    for x in out:
        x.update(into=into or x["kind"] != "name", dest_up=up, keeps=keep, to_folder=into, maybe=keep or newer)
    return [x for x in out if not dest or x["kind"] != "name" or x["path"] != dest or x["into"]]      # `mv a a` says that it cannot


def program_items(c, home):
    """What one program of a line deletes or moves; [] for every other program."""
    p, a = c.prog, list(c.args)
    if p == "git":
        return _git_items(c, home)
    if p in ("rm", "rmdir") and any(re.fullmatch(r"/[sqSQ]", x) for x in a):      # cmd.exe: `rd /s /q X`
        a = [x for x in a if not re.fullmatch(r"/[a-zA-Z]", x)]
        p = "rm"
    if rd.dry(a):
        return []
    if p in _RM:
        if p == "shred" and not any(x == "--remove" or re.fullmatch(r"-[a-z]*u[a-z]*", x) for x in a):
            return []
        tree = any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", x) for x in a) or p in ("rimraf", "del-cli")
        return [i for w in _after_flags(a, {"-n", "-s"} if p == "shred" else ()) for i in _place("deleted", w, c, home, tree)] if p != "rmdir" else \
            [dict(i, empty=True) for w in _after_flags(a) for i in _place("deleted", w, c, home)]
    if p in _TRASH:
        a = a[1:] if p == "gio" and a[:1] == ["trash"] else [] if p == "gio" else a
        return [i for w in _after_flags(a) for i in _place("trashed", w, c, home, True)]
    if p == "find":
        run = next((i for i, x in enumerate(a[:-1]) if x in ("-exec", "-execdir", "-ok")), None)
        prog = os.path.basename(a[run + 1]) if run is not None else ""
        if "-delete" in a or prog in _RM:
            return _find_pick(c, a, "deleted", home)
        if prog == "mv":
            to = next((x for x in reversed(a) if x not in (";", "\\;", "+", "{}")), "")
            return [dict(x, into=True) for x in _find_pick(c, a, "moved", home, rd.abspath(to, c.cwd, home) if to and "$" not in to and "\0" not in (c.cwd or "") else None)]
        return []
    if p == "xargs":
        r = rd._after_xargs(a)
        prog = os.path.basename(r[0]) if r else ""
        if prog not in _RM and prog != "mv" and prog not in _TRASH:
            return []
        act = "moved" if prog == "mv" else "trashed" if prog in _TRASH else "deleted"
        to = next((x for x in reversed(r[1:]) if x != "{}" and not x.startswith("-")), None) if prog == "mv" else None
        dest = rd.abspath(to, c.cwd, home) if to and "$" not in to and "\0" not in (c.cwd or "") else None
        u = c.up[0] if c.up else None
        if u is not None and u.prog in ("echo", "printf"):
            cut = next((a[2:] or a_ for a, a_ in zip(c.args, c.args[1:] + [""]) if a.startswith("-d")), None)
            whole = "-0" in c.args or any(x.startswith(("-I", "-i")) or x == "--null" for x in c.args)      # else it parts what it is given at every blank
            given = [w.replace("\\0", "").replace("\\n", "") if whole else w for w in _after_flags(u.args) if "%" not in w]
            return [dict(i, into=True) for w in given for w in ([w] if whole else w.split(cut) if cut else re.sub(r"\\n", " ", w).split()) if w for i in _place(act, w, c, home, True, dest)]
        if u is not None and u.prog == "find":
            tree = prog == "mv" or any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", w) for w in r[1:])
            return [dict(x, into=True, whole=tree) for x in _find_pick(u, u.args, act, home, dest, True)]
        if u is not None and u.prog == "ls":
            return [dict(x, kind="find" if x["kind"] == "name" else x["kind"], rule="", only=[], into=True) for w in _after_flags(u.args) or ["."] for x in _place(act, w, u, home, True, dest)]
        here = c.cwd if c.cwd and "\0" not in c.cwd else None
        return [_item(act, "xargs " + prog, here, "list", dest, True, into=True)]
    if p == "mv":
        if any("{}" in x for x in a):                    # `find ... -exec mv {} X`, `| xargs -I{} mv {} X`: told where find and xargs are read
            return []
        return _mv(c, a, home)
    if p == "rsync":
        pos = _after_flags(a, {"-e", "--exclude", "--include", "--filter", "-f", "--rsh", "--log-file"})
        if len(pos) < 2 or any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", x) for x in a):
            return []
        if any(x.startswith("--delete") for x in a) and not re.match(r"[^/]+:", pos[-1]):
            return [dict(x, kind="sync" if x["kind"] == "name" else x["kind"]) for x in _place("deleted", pos[-1], c, home, True)]
        if "--remove-source-files" in a and not any(re.match(r"[^/]+:", x) for x in pos[:-1]):
            return [dict(x, into=True) for w in pos[:-1] for x in _place("moved", w, c, home, True, None if ":" in pos[-1] else rd.abspath(pos[-1], c.cwd, home))]
        return []
    if p == "robocopy" and rw.ON[0]:
        return win.robocopy(c, _place, home)
    if p == "robocopy" and any(x.lower() in ("/mir", "/purge") for x in a):
        pos = [x for x in a if not re.match(r"^/[A-Za-z]+(:|$)", x)]
        return [dict(x, kind="sync" if x["kind"] == "name" else x["kind"]) for x in _place("deleted", pos[1], c, home, True)] if len(pos) > 1 else []
    return []


# ---------------------------------------------------------------- names a command printed, names seen before
_ARROW = re.compile(r"^(renamed|moved|mv|moving|rename)?:?\s*['\"]?(.{1,300}?)['\"]?\s+->\s+['\"]?(.{1,400}?)['\"]?$", re.I)
_BACK = re.compile(r"\bgit\b[^\n;|&]{0,200}?\s(?:checkout|restore|reset|stash|pull|merge|switch|revert|rebase|cherry-pick|am|apply|clone|worktree)\b")
_GONE = re.compile(r"^(?:removed (?:directory )?'(.{1,400})'|Removing (.{1,400})|rm '(.{1,400})'|deleting (.{1,400})|(?:deleted|removed|deleting):?\s+(\S.{0,300}))$", re.I)
_RM_NO = re.compile(r"^(?:\S*/)?(?:rm|unlink|rmdir|mv|trash|find|rename)(?:\.exe)?: (?:(?:cannot (?:remove|stat|move|unlink|delete|overwrite)|failed to (?:remove|stat|access))[^'\"`‘]{0,20})?['\"`‘]?(.{1,500}?)['\"’]?(?: to .{1,400}?)?: (.{1,200})$")
_LS = re.compile(r"^([-dlbcps])[rwxsStT-]{9}[@+.]?\s+\d+\s+\S+\s+\S+\s+[\d,.]+[KMGTB]?\s+(?:\w{3}\s+\d+|\d+\s+\w{3}|\d{4}-\d\d-\d\d)\s+[\d:]+(?:\.\d+)?(?:\s+[+-]\d{4})?\s+(.+)$")


def _c_name(s):
    """git prints a name with other letters as "\\320\\274.txt" -> the name"""
    if len(s) < 3 or s[0] != '"' or s[-1] != '"':
        return s
    signs = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11}
    raw = re.sub(rb"\\([0-7]{3}|.)", lambda m: bytes([int(m.group(1), 8) & 255 if len(m.group(1)) == 3 else signs.get(m.group(1).decode("latin-1"), m.group(1)[0])]), s[1:-1].encode("utf-8", "surrogatepass"))
    return raw.decode("utf-8", "replace")


def _printed_names(items, a, c, home, sure=True):
    """Fill in what the command itself printed: the names behind a pattern, where each went. sure=False: other programs of a script printed there too."""
    want = [x for x in items if x["kind"] != "name"]
    if not want or not a["out"]:
        return
    moved, gone, plain = [], [], []
    for ln in a["out"].split("\n")[:5000]:
        ln = ln.strip()
        if not ln:
            continue
        m = _ARROW.match(ln) if "->" in ln and not _LS.match(ln) else None
        g = _GONE.match(ln)
        if m:
            if m.group(1) or re.search(r"\s-[a-zA-Z]*v", c.seg) or sure and re.search(r"[A-Za-z]", m.group(2)) and re.search(r"\.\w{1,8}$|/", m.group(2)):
                moved.append((m.group(2), m.group(3)))
        elif g:
            gone.append(_c_name(next(x for x in g.groups() if x)))
        else:
            plain.append(ln)
    for x in want:
        base = x.get("from") or x["path"] if x["kind"] in ("clean", "sync") else x.get("cwd") or (c.cwd if "\0" not in (c.cwd or "") else "")
        if x["act"] in ("moved", "trashed") and moved:
            for src, to in moved[:NAMES]:
                p = rd.abspath(src, base or "", home) if base or src.startswith(("/", "~")) else None
                if p and (x["path"] is None or x["kind"] == "glob" and fits(p, x["path"], not x.get("plain")) or p.startswith(x["path"].rstrip("/") + "/") or x["kind"] == "var"):
                    x["names"].append((p, to))
        elif x["act"] == "deleted" and gone:
            for g in gone[:NAMES]:
                p = rd.abspath(g, base or "", home) if base or g.startswith(("/", "~")) else None
                if p and (x["kind"] in ("var", "list") or x["path"] is None or x["kind"] == "glob" and fits(p, x["path"], not x.get("plain")) or p == x["path"] and x["kind"] == "clean" or p.startswith(x["path"].rstrip("/") + "/")):
                    x["names"].append((p, None))
        elif x["act"] == "deleted" and x["path"] and x["kind"] in ("glob", "find") and re.search(r"\s-(?:print|[a-zA-Z]*v[a-zA-Z]*)\b", c.seg):
            for ln in plain[:NAMES]:                     # `rm -v` of a Mac and `find -print` give the bare path
                p = rd.abspath(ln, c.cwd, home) if "\0" not in (c.cwd or "") else ln
                if x["kind"] == "glob" and fits(p, x["path"], not x.get("plain")) or x["kind"] == "find" and p.startswith(x["path"].rstrip("/") + "/"):
                    x["names"].append((p, None))
        if x["names"]:
            x["names"] = list(dict.fromkeys(x["names"]))
            x["names_from"] = "printed"


_RM_NOTHING = re.compile(r"(?m)^(?:\S*/)?(?:rm|rmdir|unlink): (?:missing operand|(?:cannot remove |failed to remove )?['\"‘’`]{0,2}: No such file)|^usage: (?:rm|rmdir|unlink)\b")


def _took_nothing(x, a, text):
    """`rm "$F"` with an empty variable, and `git clean -fd` that printed no `Removing`"""
    if x["kind"] == "var":
        return a["status"] == "failed" and x["act"] == "deleted" and bool(re.fullmatch(r"\$\{?\w+\}?", x["word"])) and bool(_RM_NOTHING.search(a["out"][:200000]))
    return x["kind"] == "clean" and not x["names"] and not x.get("quiet") and a["status"] == "ran" and "Removing" not in a["out"] and bool(re.search(r"\bgit\b[^|\n;&>]*\bclean\b[^|\n;&>]*(?:$|[\n;&])", text or ""))


def _not_done(items, a):
    """The items the command itself said it did not touch are taken out -> (items, how many were never there, how many it could not remove, do these lines explain
    the whole error)."""
    if not a["out"] or ": " not in a["out"]:
        return items, 0, 0, False
    no = {}                                              # said by mv: nothing of what an rm of the same line did
    acts, times = {x["act"] for x in items}, collections.Counter()
    for ln in a["out"].split("\n")[:5000]:
        if (acts == {"deleted"} and re.match(r"\s*(?:mv|cp): ", ln)) or (acts == {"moved"} and re.match(r"\s*(?:rm|cp): ", ln)):
            continue
        m = _RM_NO.match(ln.strip())
        if m:
            no[m.group(1).rstrip("/")] = m.group(2)
            times[m.group(1).rstrip("/")] += 1
    for x in items:                                      # a name of two lines
        if "\n" in x["word"] and x["word"] + ": " in a["out"]:
            no[x["word"].rstrip("/")] = a["out"].split(x["word"] + ": ", 1)[1].split("\n")[0]
            times[x["word"].rstrip("/")] += 1
    if rw.ON[0]:
        no.update({rw.posix((x or y).strip()): "no such file" for x, y in win.NOT_THERE.findall(a["out"])})
        no.update({rw.posix((x or y).strip()): "kept" for x, y in win.NOT_DONE.findall(a["out"])})
    if not no:
        return items, 0, 0, False
    said = [x for x in (x.strip() for x in a["out"].split("\n")[:5000]) if x and not re.fullmatch(r"(?i)exit code \d+", x)]
    all_said = all(_RM_NO.match(x) for x in said) and len(said) <= sum(1 for x in items if x["kind"] == "name")
    out, absent, kept = [], 0, 0
    many = collections.Counter(x["word"].rstrip("/") for x in items if x["kind"] == "name" and x["word"].rstrip("/") in times)
    for x in items:
        w = x["word"].rstrip("/")
        if many[w] > times[w] > 0:                       # `rm a; ...; rm a`, and one error: the first of them did it
            many[w] -= 1
            out.append(x)
            continue
        why = next((no[k] for k in (x["word"].rstrip("/"), (x["path"] or "\0").rstrip("/")) if k in no), None) if x["kind"] in ("name", "glob") else None
        if why is None:
            out.append(x)
        elif re.search(r"(?i)no such file|not found|no matches", why):
            absent += 1
        else:
            kept += 1
    return out, absent, kept, all_said and absent + kept == len(said)


_GIT_RM = re.compile(r"(?m)^rm '([^'\n]{1,1000})'$")


def _git_said(items, out):
    """`git rm -r DIR` leaves what git does not follow. The folder is still there: the files it printed are the ones that went, not the folder"""
    res = []
    for x in items:
        p = x["path"]
        if x["act"] != "deleted" or x["kind"] != "name" or not x["tree"] or not p or not re.match(r"\s*git\b", x.get("top") or "") or changed_at(p) is None:
            res.append(x)
            continue
        said, up = _GIT_RM.findall(out[:400000])[:5000], p
        got = []
        while said and not got and up not in ("", "/", "//"):   # git prints from the top of the repository
            up = posixpath.dirname(up)
            got = [q for q in (posixpath.join(up, s) for s in said) if q.startswith(p + "/")]
        res += [dict(x, word=q, path=q, tree=False) for q in got] or [dict(x, maybe=True)]
    return res


_A_PATH = re.compile(r"^(?:[~./]|[^\s\"'`:;,(){}<>|=*\[])[^\"`:<>|=*\t]{0,900}$")      # a line that is a path and nothing else


def _lists_itself(k, lines):
    """-> a test: is this printed name what `ls` was given, and not an entry of a folder"""
    roots = {rd.plain(w).rstrip("/") for w in _after_flags(k.args)}
    glob, alone = any(re.search(r"[*?\[]", w) for w in roots), sum(1 for ln in lines if ln.strip()) == 1 or any(re.fullmatch(r"-\w*d\w*|--directory", x) for x in k.args)
    return lambda name: bool(roots) and ("/" in name or glob and not any(ln.endswith(":") for ln in lines) or name in roots and (alone or len(roots) > 1))


def listed(ix, c):
    """{path: size in bytes} of the files one `ls -l` printed"""
    out, a = {}, ix.answer(c)
    if rw.ON[0] and c.tool == "PowerShell" and a["status"] == "ran":
        return {ix.norm(n, ix.norm(at)): size for at, n, d, size in win.table(a["out"].split("\n")[:5000], c.cwd) if not d and size is not None}
    ls = [k for k in ix.cmds(c) if k.prog in ("ls", "gls")] if a["status"] == "ran" else []
    if len(ls) != 1 or "\0" in (ls[0].cwd or ""):
        return out
    roots, itself = [w for w in _after_flags(ls[0].args) if "$" not in w], _lists_itself(ls[0], a["out"].split("\n")[:5000])
    at = ix.norm(roots[0], ls[0].cwd) if len(roots) == 1 else ls[0].cwd if not roots else None
    for ln in a["out"].split("\n")[:5000]:
        if ln.endswith(":") and len(ln) > 1:
            at = ix.norm(ln[:-1], ls[0].cwd)
        m = re.match(r"-\S{9}\S?\s+\d+\s+\S+\s+\S+\s+(\d+)\s", ln)
        n = _LS.match(ln) if m else None
        if n and (at or len(roots) > 1):
            p = ix.norm(n.group(2), ls[0].cwd) if roots and (n.group(2) in roots or itself(n.group(2))) else ix.norm(n.group(2), at) if at else None
            if p:
                out[p] = int(m.group(1))
    return out


_INTO = re.compile(r">>?\|?\s*(?!/dev/null|&)[\w~./'\"]")


class Seen:
    """What Claude had seen in a folder before it was deleted: files it read or wrote there, and what `ls`, `find` and Glob had printed."""

    def __init__(self, ix):
        self.ix, self.memo, self.looks, self.numbers, self.times = ix, {}, {}, None, []
        self.wrote = {}

    def _listing(self, c):
        """-> [(path, is a folder)] printed by one call"""
        if c.id in self.memo:
            return self.memo[c.id]
        out, a = [], self.ix.answer(c)
        lines = a["out"].split("\n")[:5000] if a["status"] == "ran" else []
        if c.tool == "Glob":
            more = a["more"] or {}
            out = [(self.ix.norm(x.replace("\\", "/") if rw.ON[0] else x, c.cwd), False) for x in (more.get("filenames") or lines) if isinstance(x, str) and 0 < len(x) < 1000 and ("/" in x or rw.ON[0])]
        elif lines and rw.ON[0] and c.tool == "PowerShell":
            out = [(self.ix.norm(n, self.ix.norm(at)), d) for at, n, d, _ in win.table(lines, c.cwd)]
        elif lines:
            cmds = self.ix.cmds(c)
            ls = [k for k in cmds if k.prog in ("ls", "gls")]
            only = len(ls) == 1 and all(k is ls[0] or k.prog in ("cd", "true") for k in cmds)
            if ls and "\0" not in (ls[0].cwd or ""):
                roots, itself = [w for w in _after_flags(ls[0].args) if "$" not in w], _lists_itself(ls[0], lines)
                at = self.ix.norm(roots[0], ls[0].cwd) if len(roots) == 1 else ls[0].cwd if not roots else None
                for ln in lines:
                    if ln.endswith(":") and len(ln) > 1 and not _LS.match(ln):
                        at = self.ix.norm(ln[:-1], ls[0].cwd)
                        continue
                    m = _LS.match(ln)
                    name = m.group(2) if m else ln if only and ln and not ln.startswith("total ") and len(ln) < 256 else None
                    if name is None or name in (".", ".."):
                        continue
                    name = name.split(" -> ")[0].rstrip("/*@")
                    if itself(name):                     # `ls -l docs/a.md` prints the file, not what lies in it
                        out.append((self.ix.norm(name, ls[0].cwd), bool(m) and m.group(1) == "d"))
                        continue
                    if at is None:
                        continue
                    out.append((self.ix.norm(name, at), bool(m) and m.group(1) == "d"))
            for k in cmds:
                if "\0" in (k.cwd or "") or not (k.prog in ("find", "fd") or k.prog == "rg" and {"-l", "--files", "--files-with-matches"} & set(k.args) or
                                                 k.prog == "git" and git_sub(k.args)[0] == "ls-files"):
                    continue
                roots = tuple(r.rstrip("/") + "/" for r in rd._find_roots(k.args) if "$" not in r) if k.prog == "find" else ("",)
                for ln in lines:
                    if ln.startswith(roots) and _A_PATH.match(ln):
                        out.append((self.ix.norm(ln, k.cwd), False))
                break
        self.memo[c.id] = out
        return out

    def under(self, folder, call, only=None, deep=True):
        """-> ({path: when it was last seen}, folders among them) for things inside `folder` before the call"""
        got, dirs, pre = {}, set(), folder.rstrip("/") + "/"
        for p in self.ix.under(folder):
            if p == folder:
                continue                                 # a file of that very name, deleted with `rm -r`
            t = [c.ts for c in self.ix.paths()[p] if c.ts < call.ts]
            if t:
                got[p] = t[-1]
        if call.sess not in self.wrote:                  # what a command wrote with `>`
            wrote = [(self.ix.norm(w, k.cwd), c.ts) for c in self.ix.by_sess[call.sess] if c.tool in SHELL and ">" in c.text and _INTO.search(c.text) for k in self.ix.cmds(c)
                                     if ">" in k.seg and "\0" not in (k.cwd or "") for w in (_redirs(k.seg) if k.into is None else k.into) if "$" not in w and not w.startswith("&")]
            self.wrote[call.sess] = sorted((p, i, t) for i, (p, t) in enumerate(wrote))      # by their names: the files of one folder stand together
        wrote, i, inside = self.wrote[call.sess], bisect.bisect_left(self.wrote[call.sess], (pre,)), []
        while i < len(wrote) and wrote[i][0].startswith(pre):
            inside.append((wrote[i][1], wrote[i][0], wrote[i][2]))
            i += 1
        for _, p, t in sorted(inside):
            if t <= call.ts and t > got.get(p, ""):      # also one that had been deleted before, and was made anew
                got[p] = t
        base = posixpath.basename(folder)
        if call.sess not in self.looks:
            looks = [c for c in self.ix.by_sess[call.sess] if c.tool == "Glob" or c.tool in SHELL and re.search(r"\b(?:ls|find|fd|rg|tree|ls-files)\b" if not rw.ON[0] else r"(?i)\b(?:ls|find|fd|rg|tree|ls-files|dir|gci|get-childitem)\b", c.text)]
            if self.numbers is None:
                self.numbers, self.times = {c.id: i for i, c in enumerate(self.ix.calls)}, [c.ts for c in self.ix.calls]      # no `key=` in bisect: the one file runs on Python 3.9 too
            at = collections.defaultdict(list)           # None: every Glob, a folder: the numbers of the lines that ran in it
            for c in looks:
                at[None if c.tool == "Glob" else c.cwd].append(self.numbers[c.id])
            self.looks[call.sess] = {self.numbers[c.id] for c in looks}, at
        looks, at = self.looks[call.sess]
        end = bisect.bisect_left(self.times, call.ts)
        last, named = set(), self.ix.words().having(base)
        for i in range(bisect.bisect_left(named, end) - 1, -1, -1):      # the last 60 of all are among the last 60 of each kind
            if named[i] in looks:
                last.add(named[i])
                if len(last) >= 60:
                    break
        for cwd, n in at.items():
            if cwd is None or (cwd + "/").startswith(pre) or pre.startswith(cwd + "/"):
                i = bisect.bisect_left(n, end)
                last.update(n[max(0, i - 60):i])
        for c in (self.ix.calls[i] for i in sorted(last, reverse=True)[:60]):
            for p, d in self._listing(c):
                if p.startswith(pre):
                    got.setdefault(p, c.ts)
                    if d:
                        dirs.add(p)
        got = {p: t for p, t in got.items() if (deep or "/" not in p[len(pre):]) and (not only or any(fits(posixpath.basename(p).lower(), o.lower()) for o in only))}
        return got, dirs


def _only_if_absent(p, text):
    """`[ -f b ] || cp a b`, `if [ ! -e b ]; then cp a b`: put there only when nothing was"""
    name = r"[\"']?[^\s;|&\]\"']*" + re.escape(posixpath.basename(p)) + r"[\"']?\s*\]{0,2}\s*"
    return posixpath.basename(p) in text and bool(re.search(r"(?:\[|\btest)\s+-[efs]\s+%s\|\||(?:\[|\btest)\s+!\s+-[efs]\s+%s(?:&&|;?\s*then)" % (name, name), text[:20000]))


def _backed_up(x, call):
    """`mv -b`: the one before is kept under another name. Move-Item without -Force puts nothing over a file"""
    top = x.get("top") or call.text or ""
    return bool(re.search(r"\s(?:-[a-zA-Z]*[bn][a-zA-Z]*|--backup\S*|--no-clobber)(?=\s)", top)) or call.tool == "PowerShell" and x["act"] == "moved" and not re.search(r"(?i)\s-fo(?:r|rc|rce)?\b", call.text or "")


class _Left(dict):
    """path -> (when it left its place, was all under it gone too): the last time; all: every time"""

    def __init__(self):
        super().__init__()
        self.all = collections.defaultdict(list)

    def __setitem__(self, p, at):
        super().__setitem__(p, at)
        self.all[p].append(at)


class Places:
    """Where each file lay, step by step: the moves, copies and deletes of the history in their order. What lay in a folder when it was deleted is then known also of
    files that had been moved there, and one that had left before is not counted. inside: item -> {path: when it was last seen}; was: new place -> [(old place, call,
    number of the program in its line)], for the text of a file under the name it had."""

    def __init__(self, ix, seen, events):
        self.ix, self.seen = ix, seen
        self.was, self.keys, self.left, self.inside, self.told, self.copies = {}, [], _Left(), {}, set(), set()
        self.might, self.later = {}, collections.defaultdict(list)      # might: the same as was, of a line that may not have run; later: path -> when a command took it
        self.made = {}                                   # folders made by `mkdir`, and when
        steps = []
        for i, e in enumerate(events):
            steps += [((e["call"].ts, x.get("nth", 0), j), e, x) for j, x in enumerate(e["items"])]
        ix.progress.stage("places", len(ix.calls))
        for i, c in enumerate(ix.calls):
            ix.progress.done = i // 2                    # one half of it; the steps themselves are the other
            if c.tool not in SHELL or not c.text or not ("mkdir" in c.text or re.search(r"\bcp\b", c.text) or rw.ON[0] and win.MAKES.search(c.text)) or ix.answer(c)["status"] not in ("ran", "failed"):
                continue
            ran = ix.answer(c)["status"] == "ran"
            try:
                for n, k in enumerate(ix.cmds(c)):
                    if "\0" in (k.cwd or "") or k.prog not in ("mkdir", "cp") or ix.how(c, k) == "never":
                        continue
                    if k.prog == "mkdir" and (ran or "mkdir:" not in ix.answer(c)["out"]):      # `mkdir -p x && mv ...` that ended with an error of mv
                        for w in _after_flags(k.args, {"-m"}):
                            for p in _braces(w) if "$" not in w else ():
                                p = ix.norm(p, k.cwd)
                                while len(p) > 1 and p != "//":
                                    self.made.setdefault(p, []).append((c.ts, n))
                                    p = posixpath.dirname(p) if any(re.match(r"-[a-z]*p|--parents", x) for x in k.args) else ""
                    elif k.prog == "cp" and (ran or not re.search(r"(?m)(?:^|[\s/:])cp: ", ix.answer(c)["out"])):
                        e = {"call": c, "status": "ran", "script": None, "project": ""}
                        steps += [((c.ts, n, j), e, dict(x, act="copied", cwd=k.cwd, maybe=bool(x.get("maybe")) or ix.how(c, k) == "maybe", path=ix.norm(x["path"]) if rw.ON[0] and x["path"] else x["path"])) for j, x in enumerate(_mv(k, list(k.args), ix.home))]
            except Exception:      # noqa: BLE001
                ix.skip(c)
        self.within, self.gits = {}, None                # within: (item, a folder the command printed) -> what was known in it
        self.went = None                                 # path -> when it was moved away (went_on)
        self.over = []                                   # [(event, item)]: a file that a move or a copy was put over
        self.rules = []                                  # the same for a pattern or a rule: (when, folder, name)
        for at, e, x in steps:
            if x["act"] in ("copied", "undone") or not x["path"]:
                continue
            if x["kind"] == "name":
                self.later[x["path"]].append((at[:2], bool(x["tree"]) or x["act"] == "moved"))
            else:
                up = posixpath.dirname(re.split(r"[*?\[]", x["path"])[0] + "x") if x["kind"] == "glob" else x["path"]
                self.rules.append((at[:2], up.rstrip("/") + "/", posixpath.basename(x["path"]) if x["kind"] == "glob" and not x["tree"] else "*"))
        for i, (at, e, x) in enumerate(sorted(steps, key=lambda s: s[0])):
            ix.progress.done = len(ix.calls) // 2 + i * len(ix.calls) // (2 * len(steps))
            try:
                self._step(at[:2], e, x)
            except Exception:      # noqa: BLE001
                ix.skip(e["call"])

    def _lies(self, p, since, only_left=False):
        """Seen there at that moment, and not gone from there since"""
        q = p
        while len(q) > 1 and q != "//":
            t = self.left.get(q)
            if t and t[0] > since and (q == p or t[1]):
                return False
            q = posixpath.dirname(q)
        return True

    def again(self, p, call, n):
        """After that command something put a file there: Claude wrote or read it, another was moved there, or git brought files back"""
        if any(c.ts > call.ts for c in self.ix.paths().get(p, ())) or any((c.ts, k) > (call.ts, n) for d in (self.was, self.might) for _, c, k in d.get(p, ())):
            return True
        if self.gits is None:
            self.gits = [(c, rv.git_root(c.cwd)) for c in self.ix.calls if c.tool in SHELL and c.text and _BACK.search(c.text) and self.ix.answer(c)["status"] in ("ran", "failed")]
        return any(c.ts > call.ts and (rd._under(p, root) or "-C" in c.text or "cd " in c.text) or c is call and any(j > n and k.prog == "git" and _BACK.search("git " + " ".join(k.args)) for j, k in enumerate(self.ix.cmds(c)))
                   for c, root in self.gits)

    def went_on(self, p, at):
        """It surely was moved away after that moment, itself"""
        if self.went is None:
            self.went = collections.defaultdict(list)
            for new, got in self.was.items():
                for o, c, n in got:
                    if (new, c.id, n) not in self.copies:
                        self.went[o].append((c.ts, n))
        return any(t > at for t in self.went.get(p, ()))

    def _put(self, e, x, old, new, at, call, maybe):
        self.over.append((e, _item("replaced", posixpath.basename(new), new, by=old, nth=at[1], top=x.get("top") or "", cwd=x.get("cwd") or "", maybe=maybe,
                                   junk=junk(new, e["project"] or rv.git_root(call.cwd), self.ix.home))))

    def _held(self, p, call, at):
        """A file lay there just before this step, by the history, and the disk does not say that it still does"""
        since = max([(c.ts, -1) for c in self.ix.paths().get(p, ()) if c.ts < call.ts] + [(c.ts, n) for _, c, n in self.was.get(p, ()) if (c.ts, n) < at], default=None)
        return since is not None and self._lies(p, since) and stands(p, call.ts) != "kept"

    def _by_another(self, p, at, since):
        """Another command can have taken it from its place after it was seen there"""
        q = p
        while len(q) > 1 and q != "//":
            if any(t != at and t > since and (q == p or tree) for t, tree in self.later.get(q, ())):
                return True
            q = posixpath.dirname(q)
        return any(t != at and t > since and p.startswith(up) and fits(posixpath.basename(p), name) for t, up, name in self.rules)

    def swept(self, p, at):
        """After that moment a command took everything there, or what fits a pattern: this one too, if it was there"""
        q = p
        while len(q) > 1 and q != "//":
            if any(t > at and (q == p or tree) for t, tree in self.later.get(q, ())):
                return True
            q = posixpath.dirname(q)
        return any(t > at and p.startswith(up) and fits(posixpath.basename(p), name) for t, up, name in self.rules)

    def _took(self, p, call, at):
        """The line may not have run, and the disk tells: the file lay there before it, is not there now, and nothing else can have taken it"""
        if not rw.placed(p) or stands(p, call.ts):
            return False
        since = max([(c.ts, -1) for c in self.ix.paths().get(p, ()) if c.ts < call.ts] + [(c.ts, n) for _, c, n in self.was.get(p, ()) if (c.ts, n) < at], default=None)
        return since is not None and self._lies(p, since) and not self._by_another(p, at, since)

    def files(self, folder, call, n, only=None, deep=True):
        got, _ = self.seen.under(folder, call, only, deep)
        got = {p: (t, -1) for p, t in got.items()}
        pre = folder.rstrip("/") + "/"
        i = bisect.bisect_left(self.keys, pre)
        while i < len(self.keys) and self.keys[i].startswith(pre):
            p = self.keys[i]
            i += 1
            if not deep and "/" in p[len(pre):] or only and not any(fits(posixpath.basename(p).lower(), o.lower()) for o in only):
                continue
            t = max(((c.ts, k) for _, c, k in self.was[p] if (c.ts, k) < (call.ts, n)), default=None)
            if t:
                got[p] = max(got.get(p, t), t)
        left = {}
        for p, t in got.items():
            if self.ix.anew and not self._lies(p, t) and (p in self.ix.paths() or p in self.was):    # it was deleted: did a command make it anew after that; asked where a text is known
                at = self.gone_since(p, t[0], t[1])
                it = self.ix.anew(p, at, (call.ts, n)) if at and at < (call.ts, n) else None
                t = (it[0].ts, it[1]) if it else t
            if self._lies(p, t):
                left[p] = t
        return left, len(left) < len(got)

    def gone_since(self, p, ts, n=-1):
        """The first moment after this one when it surely left its place, itself or with its folder; None: it did not"""
        q, best = p, None
        while len(q) > 1 and q != "//":
            for at, tree in self.left.all.get(q, ()):
                if at > (ts, n) and (q == p or tree) and (best is None or at < best):
                    best = at
            q = posixpath.dirname(q)
        return best

    def known(self, p, call):
        return any(c.ts < call.ts for c in self.ix.paths().get(p, ())) or p in self.was

    def _taken(self, x, call, n):
        at = call.ts, n
        """The files a pattern or a rule takes -> ({path: when last seen}, was something of it gone before)"""
        if x["kind"] == "glob":
            got, told = self.files(posixpath.dirname(re.split(r"[*?\[]", x["path"])[0] + "x"), call, n)
            want = x["path"].split("/")
            return {p: t for p, t in got.items() if (len(p.split("/")) == len(want) or x["tree"] and len(p.split("/")) > len(want)) and
                    all(fits(a, b, not x.get("plain")) and not (a[:1] == "." and b[:1] in "*?[") for a, b in zip(p.split("/"), want))}, told
        if x["kind"] == "find" and x.get("find"):
            got, told = self.files(x["path"], call, n)
            out = {}
            for p, t in got.items():
                hit = deletedrule.takes(*x["find"], x.get("whole"), p[len(x["path"].rstrip("/")) + 1:])
                if hit or hit is None and self._took(p, call, at):      # the rule cannot be worked out here (a date, a size): a file that is not there any more
                    out[p] = t
            return out, told
        return self.files(x["path"], call, n, x.get("only"), x["kind"] == "find")

    def _step(self, at, e, x):
        call, act = e["call"], x["act"]
        if x["path"] is None and not x["names"] or act == "undone":
            return
        if act in ("moved", "copied"):
            if e["script"] or e["status"] not in ("ran", "failed"):
                return
            keeps = x.get("maybe") and _backed_up(x, call)
            pairs, sure = self._pairs(x, call, at[1]), x["names_from"] == "printed"
            if act == "moved":
                stay = [old for old, _ in pairs if stands(old, call.ts) == "kept"]
                if not pairs and x["kind"] == "name" and stands(x["path"], call.ts) == "kept":
                    stay = [x["path"]]
                x["stays"], pairs = stay, [p for p in pairs if p[0] not in stay]
                if stay and x["kind"] == "name":         # `robocopy a b /MOV`: a part of the folder went, a part of it is there
                    self.inside[id(x)] = {old: call.ts for old, _ in pairs if old != x["path"]}
                if stay and not pairs:
                    return
            if e["status"] == "failed" and (re.search(r"(?m)(?:^|[\s/:])(?:mv|cp): ", self.ix.answer(call)["out"]) or re.match(r"(?i)\s*(?:robocopy|rsync)\b", x.get("top") or "")):
                return
            if act == "moved":
                if x["kind"] != "name":
                    self.inside[id(x)] = {old: call.ts for old, _ in pairs}
                if x.get("maybe") and not sure:          # the disk may tell: it is gone from its place, and nothing else took it
                    x["maybe"] = x["kind"] != "name" or not all(self._took(p, call, at) for p in [p[0] for p in pairs] or [x["path"]])
            if x.get("maybe") and not sure:
                for old, new in pairs:
                    if new and new != old:
                        if not keeps and self._held(new, call, at) and not _only_if_absent(new, call.text or ""):
                            self._put(e, x, old, new, at, call, True)
                        self.might.setdefault(new, []).append((old, call, at[1]))
                return
            for old, new in pairs:
                if new and new != old:
                    if self._held(new, call, at) and not _backed_up(x, call):
                        self._put(e, x, old, new, at, call, False)
                    if new not in self.was:
                        bisect.insort(self.keys, new)
                    self.was.setdefault(new, []).append((old, call, at[1]))
                    if act == "copied":
                        self.copies.add((new, call.id, at[1]))
                if act == "moved":
                    self.left[old] = at, False
            if act == "moved" and x["kind"] == "name":
                self.left[x["path"]] = at, True
            return
        for p in [self.ix.norm(p) for p, _ in x["names"]] if act == "deleted" and not e["script"] else ():
            got, _ = self.files(p, call, at[1])
            if got:
                self.within[id(x), p] = {q: t[0] for q, t in got.items()}
        if x["kind"] in ("clean", "sync", "stash"):
            for p, _ in x["names"] if not e["script"] and not x.get("maybe") else ():
                self.left[self.ix.norm(p)] = at, True
            return
        if x["names"]:
            got, told = {}, False
        elif x["kind"] == "name":
            got, told = self.files(x["path"], call, at[1]) if x["tree"] and not x.get("link") else ({}, False)
        else:
            got, told = self._taken(x, call, at[1]) if x["kind"] in ("glob", "find", "list") else ({}, False)
        if not e["script"]:
            if x["kind"] == "name" and not x.get("link") and not got and stands(x["path"], call.ts) == "kept":
                x["stays"] = [x["path"]]
                return
            x["stays"] = [p for p in got if stands(p, call.ts) == "kept"]
            got = {p: t for p, t in got.items() if p not in x["stays"]}
            if x.get("maybe") and x["names_from"] != "printed":
                x["maybe"] = x["kind"] != "name" or not all(self._took(p, call, at) for p in list(got) or [x["path"]])
        self.inside[id(x)] = {p: t[0] for p, t in got.items()}
        if told and not got:
            self.told.add(id(x))
        mine = list(got) + [x["path"]] * (x["kind"] == "name")
        if x["junk"] and (x["junk"] == "made" and any(p in self.was or p in self.might for p in mine) or any(self._from_elsewhere(p, e["project"]) for p in mine)):
            x["junk"] = ""                               # a person's files were put in there first
        if e["script"] or x.get("maybe"):
            return                                       # whether its line ran is not known
        for p in got:
            self.left[p] = at, False
        for p, _ in x["names"]:
            self.left[self.ix.norm(p)] = at, True
        if x["kind"] == "name":
            self.left[x["path"]] = at, True

    def _from_elsewhere(self, p, project):
        """The file came there by a move, and from a place that is no cache and no temporary folder"""
        for _ in range(12):
            came = self.was.get(p)
            if not came or (p, came[-1][1].id, came[-1][2]) in self.copies:
                return False
            p = came[-1][0]
            if not junk(p, project, self.ix.home):
                return True
        return False

    def _pairs(self, x, call, n):
        """[(old place, new place or None)] of one word of `mv` or `cp`"""
        dest = self.ix.norm(x["dest"]) if x["dest"] else None
        if x["names"]:                                   # the command itself said what went where
            out = []
            for p, to in x["names"]:
                p, up = self.ix.norm(p), x.get("dest_up") or x["dest"]
                q = self.ix.norm(rd.abspath(to, up, self.ix.home)) if up and to else None
                if q and dest and posixpath.basename(q) == posixpath.basename(dest) and not self.known(q, call) and posixpath.basename(q) != posixpath.basename(p):
                    q = dest
                out.append((p, q and (q if posixpath.basename(q) == posixpath.basename(p) or "." in posixpath.basename(q) else q + "/" + posixpath.basename(p))))
            return out
        if x["kind"] == "name":
            src, got = x["path"], self.files(x["path"], call, n)[0]
            to = dest if x.get("contents") else self._target(src, dest, x.get("into"), call, n) if dest else None
            return [(p, to and to + p[len(src):]) for p in got] + ([(src, to)] if self.known(src, call) or not got and "." in posixpath.basename(src) else [])
        if x["kind"] not in ("glob", "find"):
            return []
        got = self._taken(dict(x, tree=True), call, n)[0]
        cut = len(x["path"].split("/")) - 1 if x["kind"] == "glob" else None      # `mv a/* b/`: what lies in a folder it takes goes with the folder
        one = x["kind"] == "glob" and dest and not x.get("slash_dest") and not self._folder(dest, call, n) and len({p.split("/")[cut] for p in got}) == 1
        return [(p, dest and (dest + "/" + ("/".join(p.split("/")[cut:]) if cut is not None else posixpath.basename(p)) if not one or x.get("to_folder") else dest + "/".join([""] + p.split("/")[cut + 1:]))) for p in got]

    def _made(self, p, call, n):
        """`mkdir` made it, and nothing took it away since"""
        t = max((t for t in self.made.get(p, ()) if t < (call.ts, n)), default=None)
        return t is not None and self._lies(p, t)

    def _folder(self, p, call, n):
        """Was it a folder then, as far as the history tells"""
        return bool(self._made(p, call, n)) or bool(self.files(p, call, n)[0]) or _on_disk(os.path.isdir, p) and p not in self.was and not self.known(p, call)

    def _target(self, src, dest, into, call, n):
        """`mv a b`: is it b, or b/a, because b was a folder?"""
        inner = dest + "/" + posixpath.basename(src)
        if into or _on_disk(os.path.isfile, inner) or _on_disk(os.path.isdir, inner):
            return inner
        return inner if self._made(dest, call, n) or self.files(dest, call, n)[0] or self._emptied(dest, call, n) else dest

    def _emptied(self, folder, call, n):
        """What was known in it is gone, and the folder itself is not"""
        got, _ = self.seen.under(folder, call)
        last = max(got.values(), default="")
        gone = self.gone_since(folder, last) if last else (call.ts, n)
        return gone is None or gone >= (call.ts, n) and bool(last)


# ---------------------------------------------------------------- is it worth a line of its own
_LITTER = re.compile(r"(^|/)(\.DS_Store|[^/]*\.(pyc|pyo|tmp|swp|tsbuildinfo|log|pid|lock)|\.coverage|npm-debug\.log[^/]*|[^/]*~)$")


def junk(path, cwd_project, home):
    """ "build" (dependencies, caches, build output), "temp", or "" . The folder the project itself lies in says nothing of what is inside it."""
    if not path:
        return ""
    if re.search(r"/\.?Trash(/|$)", path):
        return ""                                        # emptying the Trash is a loss
    if rd._tmp(path) or path.startswith(("/dev/shm/", "/run/user/", "/c/tmp/", "/c/temp/")) or "/AppData/Local/Temp" in path:
        return "" if cwd_project and rd._tmp(cwd_project) and rd._under(path, cwd_project) and path != cwd_project and not junk("/x" + path[len(cwd_project):], "", "") else "temp"
    root = next((r for r in (cwd_project, home) if r and r != "/" and rd._under(path, r)), "")
    rel = path[len(root):]
    if path == cwd_project:
        return ""
    if rd._temp(rel or "/"):
        return "temp" if re.search(r"/(tmp|temp|Temp|\.tmp|scratch|scratchpad)(/|$)", rel) else "build"
    return "temp" if rd._tempname(path) else "build" if _LITTER.search(path) and root == cwd_project else ""


_MAKES = re.compile(r">|\b(?:mkdir|touch|cp|clone|tee|install|worktree|mv|curl|wget|-o)\b")


_WORD = re.compile(r"[\w.\-]+")


class Made:
    """Did Claude itself make this earlier in the same session? Said only when the history shows it made, and nothing of it seen before that."""

    def __init__(self, ix):
        self.ix, self.memo, self.can, self.found, self.words, self.given = ix, {}, {}, {}, {}, collections.defaultdict(list)      # given: session -> folders that files were moved into

    def _makes(self, c):
        if c.id in self.memo:
            return self.memo[c.id]
        out = []
        if c.tool == "Write":
            a = self.ix.answer(c)
            more = a["more"] or {}
            if a["status"] == "ran" and (more.get("type") == "create" or "type" not in more and not more.get("originalFile")):
                out = [c.path]
        elif c.tool in SHELL:
            cmds = self.ix.cmds(c)
            for k in cmds:
                if "\0" in (k.cwd or ""):
                    continue
                to = (_redirs(k.seg) if k.into is None else list(k.into)) if ">" in k.seg else []
                if k.prog in ("touch", "tee", "mkdir"):
                    to += _after_flags(k.args, {"-m", "-t", "-r", "-d"})
                elif k.prog in ("cp", "install") and len(k.args) > 1:
                    to += _after_flags(k.args)[-1:]
                elif k.prog in ("curl", "wget"):
                    to += [k.args[i + 1] for i, x in enumerate(k.args[:-1]) if x in ("-o", "--output", "-O", "--output-document")]
                out += [self.ix.norm(w, k.cwd) for w in to if w and "$" not in w and "`" not in w and not w.startswith("&")]
            out += [self.ix.norm(x) for x in rd.makes(cmds, self.ix.home) if x.startswith("/")]
        self.memo[c.id] = out
        return out

    def by_claude(self, path, call, project):
        home, p = self.ix.home, self.ix.norm(path)
        rel = p[len(home):].strip("/") if home and p.startswith(home + "/") else None
        if p.count("/") < 2 or p in (home, project) or rel is not None and "/" not in rel and (rel in rd._PERSONAL or rel.startswith(".")):
            return False
        if any(rd._under(d, p) or rd._under(p, d) for d in self.given[call.sess]):
            return False                                 # a person's files were moved in there
        ups, start = [p], self.ix.by_sess[call.sess][0].cwd      # the folder the session began in, and those above it, were there
        while len(ups) < 6 and (u := posixpath.dirname(ups[-1])) not in ("/", home, project, "") and u.count("/") > 1 and not rd._under(start, u):
            ups.append(u)
        names, before = [posixpath.basename(u) for u in ups], False
        if self.ix.under(p):                             # a file Claude read, wrote or edited lies there: work, not litter, whoever made the folder
            return False
        calls, text, starts = self._session(call.sess)
        hits = set()                                     # the calls whose text names it: one search in one long text for each name
        for n in names:
            if (call.sess, n) not in self.found and _WORD.fullmatch(n):
                if call.sess not in self.words:
                    w_ = self.words[call.sess] = collections.defaultdict(list)
                    for i, c in enumerate(calls):
                        for w in set(_WORD.findall(c.path or c.text)):
                            w_[w].append(i)
                self.found[call.sess, n] = self.words[call.sess].get(n, [])
            if (call.sess, n) not in self.found:
                got, at = [], text.find(n)
                while at >= 0:
                    i = bisect.bisect_right(starts, at) - 1
                    got.append(i)
                    at = text.find(n, starts[i + 1]) if i + 1 < len(starts) else -1
                self.found[call.sess, n] = got
            hits.update(self.found[call.sess, n])
        if any(rd._under(m, p) for i in self.found[call.sess, names[0]] if calls[i].text and "<<" in calls[i].text for m in self._makes(calls[i])):
            return False                                 # the same, written with `cat > f <<EOF`
        for i in sorted(hits):
            c = calls[i]
            if c.ts > call.ts or c is call:
                break
            if c.path:
                if c.tool == "Write" and c.path in ups and c.path in self._makes(c):
                    return not before and _near(c.ts, call.ts)
                if c.path == p or c.path.startswith(p + "/") and c.tool != "Write":
                    before = True                        # it was there, read or edited, before anything shows it made
            elif any(m in ups for m in self._makes(c)) and self.ix.answer(c)["status"] in ("ran", "failed"):
                return not before and _near(c.ts, call.ts)
        return False

    def _session(self, sess):
        """The calls of a session that can have made or read a file, and their texts in one"""
        if sess not in self.can:
            calls = [c for c in self.ix.by_sess[sess] if c.path or c.tool in SHELL and _MAKES.search(c.text)]
            texts = [c.path or c.text for c in calls]
            starts, at = [], 0
            for t in texts:
                starts.append(at)
                at += len(t) + 1
            self.can[sess] = calls, "\0".join(texts), starts
        return self.can[sess]


def _near(made, gone):
    """Within a day: what Claude made last week a person may have come to need."""
    f = datetime.datetime.fromisoformat
    return f(gone[:19]) - f(made[:19]) <= datetime.timedelta(days=1)


# ---------------------------------------------------------------- scripts
def _script_of(c, home):
    """The file of code this program runs, by its name on the line; None for none."""
    if "\0" in (c.cwd or ""):
        return None
    if rw.ON[0] and (w := win.script_of(c)):
        return None if "$" in w else rd.abspath(w, c.cwd, home)
    if c.prog in rd.INTERP or c.prog in rd.SHELLS or c.prog in ("source", "."):
        if any(a in ("-c", "-e", "-n", "--eval", "--check", "-m") or re.fullmatch(r"-[a-z]*c", a) for a in c.args[:4]):
            return None
        w = next(iter(_after_flags(c.args)), "")
    else:
        w = next((x for x in _words(c.seg)[:12] if x == c.prog and re.search(r"\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)$", x) or x.endswith("/" + c.prog) and x[0] in "./~"), None)
        if w and re.match(r"^/(usr|bin|sbin|opt|System|Library)/|.*/(node_modules/\.bin|\.?venv/bin)/", w):
            return None
    if not w or "$" in w or "`" in w or w == "-":
        return None
    return rd.abspath(w, c.cwd, home)


def _numbered(text, args):
    """The script's `$1`, `$2` ... when the run gave them as plain words."""
    if not args or re.search(r"(?m)^\s*(?:set\s+--|shift\b)", text):
        return text
    return re.sub(r"\$\{?([1-9])\}?(?!\w)", lambda m: args[int(m.group(1)) - 1] if int(m.group(1)) <= len(args) and re.fullmatch(r"[\w./~+@-]+", args[int(m.group(1)) - 1]) else m.group(0), text)


@functools.lru_cache(maxsize=256)
def _acts(text):
    return bool(_ACTS.search(text))


def script_items(path, text, args, cwd, home):
    """-> [(item, line number, the line)] of a script's text"""
    if not _acts(text):
        return []
    told = win.script_text(path, text, home) if rw.ON[0] else None
    if re.search(r"\.(py|js|mjs|cjs|ts|rb|pl)$", path) or re.match(r"#!.*\b(python|node|ruby|perl)", text):
        return code_items(text, cwd, home)
    if told is None and re.search(r"\.\w{1,5}$", path) and not re.search(r"\.(sh|bash|zsh|command|ksh)$", path) or "\0" in text:
        return []
    out = []
    lines = text.split("\n")
    for c in rd.commands(_numbered(text if told is None else told, args), cwd, home, cwd):
        got = program_items(c, home)
        if got:
            for x in got:
                x["cwd"] = c.cwd if "\0" not in (c.cwd or "") else ""
            word = (_words(c.seg) or [""])[0]
            n = next((i for i, ln in enumerate(lines, 1) if c.top.strip()[:60] and c.top.strip()[:60] in ln), None) or \
                next((i for i, ln in enumerate(lines, 1) if re.search(r"\b%s\b" % re.escape(c.prog or word), ln) and not ln.lstrip().startswith("#")), 0)
            if told is not None:
                out += [(x, n, lines[n - 1].strip() if n else c.top.strip()) for x in got for n in [win.line_of(lines, x["word"])]]
                continue
            out += [(x, n, lines[n - 1].strip() if n else c.top.strip()) for x in got]
    return out[:60]


# ---------------------------------------------------------------- all of it
def _act_lines(words):
    """-> ({the lines _ACTS finds by one word}, {the lines with `git`, where it has to look for the rest}): each different word is asked once, not each line"""
    acts, git = set(), set()
    for w, n in words.of.items():
        if _ACTS.fullmatch(w):
            acts.update(n)
        elif _GIT.fullmatch(w):
            git.update(n)
    return acts, git


def find(ix, since, text_of=None, deadline=None, name=""):
    """-> [event, ...] newest first. event: {call, project, items, status, asked, script}. text_of(path, call) -> the text of a script as the history holds
    it, or None. Every command is read by its own; one that cannot be read is counted in ix.stats. name: what a person asks for: the lines with this word come first."""
    out, made, home = [], Made(ix), ix.home
    acts, git = _act_lines(ix.words())
    number = {c.id: i for i, c in enumerate(ix.calls)}
    ix.paths()                                           # looks through the whole history once: never inside the time of one step, which would then lose its neighbours
    order = [c for x in sorted(ix.by_sess.values(), key=lambda x: x[-1].ts, reverse=True) for c in x if c.ts >= since]      # the newest session first: time may run out
    if name:
        order.sort(key=lambda c: name not in (c.text or str(c.inp)).casefold())
    ix.progress.stage("find", len(order))
    for i, c in enumerate(order):
        ix.progress.done = i
        if c.inp is not None:
            if not _MCP_ACT.search(c.tool.split("__")[-1]):
                continue
            got = c
        elif c.tool not in SHELL or not c.text or not (number[c.id] in acts or number[c.id] in git and _ACTS.search(c.text) or _RUNS.search(c.text) or rw.ON[0] and win.RUNS.search(c.text)):
            continue
        else:
            got = None
        if deadline is not None and time.time() > deadline:
            ix.stats["not_looked_at"] += 1
            ix.left_out = max(ix.left_out, c.ts)
            continue
        ix.stats["looked_at"] += 1
        project = rv.git_root(c.cwd)
        try:
            with hard(3.0):
                events = [(_mcp(ix, c), None)] if got is not None else _of_call(ix, c, project, home, text_of)
        except Exception:      # noqa: BLE001
            ix.skip(c)
            continue
        try:
            for items, script in events:
                if not items:
                    continue
                a = ix.answer(c)
                if a["status"] == "refused":
                    ix.stats["refused"] += 1
                    continue
                if rw.ON[0] and script is None and c.tool == "Bash" and win.CMD_ONLY_OPENED in a["out"]:
                    items = [x for x in items if not win.CMD_IN_BASH.match(x.get("top") or "")]
                if script is None:
                    items = [x for x in items if not _took_nothing(x, a, c.text)]
                items, absent, kept, told = _not_done(items, a) if script is None else (items, 0, 0, False)
                if script is None and "git" in (c.text or "") and re.search(r"\bgit\b[^\n;|&]*\srm\b", c.text):
                    items = _git_said(items, a["out"])
                gone = _CD_NO.search(a["out"]) if "cd:" in a["out"] else None
                if gone:                                     # `cd x` did not work, and the line went on in the folder before
                    items = [_stayed(x, (gone.group(1) or gone.group(2)).strip("'\"")) for x in items]
                ix.stats["was_not_there"] += absent
                if not items:
                    continue
                for x in items:
                    p = ix.norm(x["path"]) if x["path"] else None
                    if p and x["kind"] == "glob" and only_brackets(p) and ix.under(p):      # `rm app/[id]/page.tsx`, and the history knows a file of that very name
                        x["kind"] = "name"
                    if p and x["kind"] == "name":
                        x["link"] = any(a == p and t0 <= c.ts <= t1 for a, _, t0, t1 in ix.links())
                        p = p if x["link"] else ix.same(p, c.ts)
                    x["path"] = p
                    x["junk"] = junk(p, project, home) if x["kind"] not in ("undone", "stash", "clean", "sync") and not (x["kind"] == "var" and p is None) else ""
                    if x["junk"] == "temp" and not rd._tmp(p) and x["kind"] in ("name", "glob", "find") and any(by_hand(ix, q) for q in ix.under(posixpath.dirname(p) if x["kind"] == "glob" else p)[:200]):
                        x["junk"] = ""                       # a draft in tmp/ that a person wrote or changed
                    if x["kind"] in ("find", "glob") and not x["junk"]:
                        names = x.get("only") or [posixpath.basename(p or "")]
                        if names and all(n.strip("*/") in rd._REGEN or rd._under(p or "", project) and _LITTER.search("/" + n) for n in names):
                            x["junk"] = "build"
                    if not x["junk"] and p and x["act"] != "undone" and x["kind"] in ("name", "glob", "find", "var"):
                        q = posixpath.dirname(p) if x["kind"] == "glob" else p
                        if made.by_claude(q, c, project):
                            x["junk"] = "made"
                    if x["act"] == "moved" and x["dest"] and not x["junk"]:
                        made.given[c.sess].append(ix.norm(x["dest"]))
                out.append({"call": c, "project": project, "items": items, "status": a["status"], "asked": a["asked"], "script": script, "kept": kept,
                            "explained": told and "&&" not in (c.text or "")})
        except Exception:      # noqa: BLE001
            ix.skip(c)
    out.sort(key=lambda e: e["call"].ts, reverse=True)
    return out


def by_hand(ix, path):
    """Does the history show a person's own work in this file: it was there before Claude wrote it, or its text was changed by somebody else"""
    if _LITTER.search(path):
        return False
    last = None
    for c in ix.paths().get(path, ())[:50]:
        a = ix.answer(c)
        if a["status"] != "ran":
            continue
        more = a["more"] or {}
        if more.get("userModified") is True or last is None and c.tool != "Write":
            return True
        if c.tool == "Write":
            last = ix.given(c).get("content")
        elif c.tool == "Read":
            f = more.get("file") if isinstance(more.get("file"), dict) else {}
            if isinstance(last, str) and isinstance(f.get("content"), str) and f.get("numLines") == f.get("totalLines") and f["content"] != last.replace("\r\n", "\n"):
                return True
        else:
            last = ""                                    # an edit: what the text is now is not followed here
    return False


_CD_NO = re.compile(r"\bcd(?::\d+)?: (?:no such file or directory: ([^\n]{1,300})|([^\n:]{1,300}): (?:No such file|Not a directory))")


def _stayed(x, name):
    at, name = x.get("cwd") or "", name.rstrip("/")
    if name.startswith(("/", "~")) or not name or not at.endswith("/" + name):
        return x                                         # the folder before a whole path is not known: said as it stands in the line
    old = at[:-len(name) - 1] or "/"
    if x["path"] and (x["path"] == at or x["path"].startswith(at + "/")) and not x["word"].startswith(("/", "~")):
        x["path"] = old + x["path"][len(at):]
        if x["dest"] and (x["dest"] == at or x["dest"].startswith(at + "/")):
            x["dest"] = old + x["dest"][len(at):]
    x.update(cwd=old, stayed=name)
    return x


_DELETES = re.compile(r"(?i)\b(?:rm|del|erase|rd|ri|remove-item|unlink|rmdir|shred|trash|trash-put|rimraf|rmtree|rmsync|unlinksync)\b|\s-delete\b|\bgit\b[^\n]{0,400}?\b(?:rm|clean)\b")


def any_deleted(calls, home, seconds=0.5):
    """For the last line of `review`: did a command delete something other than a cache or a temporary file? calls: review's own list, masked, with their
    status. Asked of the newest first, until one is found or the time is over (then: no, and the line is not printed)."""
    end = time.process_time() + seconds
    for c in sorted(calls, key=lambda c: c.get("ts") or "", reverse=True):
        text = str((c.get("input") or {}).get("command") or "") if (c.get("tool") == "Bash" or rw.ON[0] and c.get("tool") == "PowerShell") and c.get("status") in ("ran", "failed") else ""
        if not text or len(text) > 20000 or not _DELETES.search(text):
            continue
        if time.process_time() > end:
            return False
        cwd = c.get("cwd") or ""
        try:
            with hard(0.3):
                for k in rd.commands(win.ps(text, home) if c["tool"] == "PowerShell" else text, cwd, home, cwd):
                    if any(x["act"] in ("deleted", "trashed") and not junk(x["path"], c.get("project") or cwd, home) for x in program_items(k, home)):
                        return True
        except Exception:      # noqa: BLE001          the line is a convenience: never the end of a report
            continue
    return False


def _mcp(ix, c):
    act = "moved" if re.search(r"(?i)move|rename", c.tool.split("__")[-1]) else "deleted"
    got = []
    k = rd.Cmd("", [], "", [], None, c.cwd, {}, False, "")
    for name in ("path", "source", "file_path", "filepath", "paths", "src", "from"):
        v = c.inp.get(name)
        for w in v[:200] if isinstance(v, list) else [v]:
            if isinstance(w, str) and w.startswith(("/", "~/")) and "\n" not in w and len(w) < 2000:
                to = next((c.inp[n] for n in ("destination", "dest", "to", "new_path", "target") if isinstance(c.inp.get(n), str)), None)
                got.append(_item(act, w, rd.abspath(w, k.cwd, ix.home), "name", rd.abspath(to, k.cwd, ix.home) if to and act == "moved" else None, act == "deleted"))
    return got


def _of_call(ix, c, project, home, text_of):
    """-> [(items, script or None)] of one shell command"""
    own, out = [], []
    cmds = ix.cmds(c, project)
    for n_, k in enumerate(cmds):
        ran = ix.how(c, k)
        if ran == "never":
            continue
        got = program_items(k, home)
        for x in got:
            x["maybe"] = bool(x.get("maybe")) or ran == "maybe"
            top = " | ".join([u.seg.strip() for u in k.up] + [k.top.strip()]) if k.prog == "xargs" and k.up else k.top
            x["cwd"], x["top"], x["nth"] = k.cwd if "\0" not in (k.cwd or "") else "", top if top in c.text else k.top, n_
        if got and any(x["kind"] != "name" for x in got):
            _printed_names(got, ix.answer(c), k, home)
        own += got
        code = rd.inline_code(k) if k.prog in rd.INTERP else None
        if code:
            for x, n, ln in code_items(code, k.cwd if "\0" not in (k.cwd or "") else "", home):
                x["top"], x["nth"], x["maybe"] = ln, n_, ran == "maybe"
                if len(cmds) == 1:
                    _printed_names([x], ix.answer(c), k, home)
                own.append(x)
            continue
        path = _script_of(k, home)
        if path is None or text_of is None:
            continue
        text, src = text_of(path, c)
        if text is None:
            ix.stats["scripts_unseen"] += 1
            continue
        args = _after_flags(k.args)[1:] if k.prog in rd.INTERP or k.prog in rd.SHELLS else list(k.args)
        key = path, hash(text), tuple(args), k.cwd
        if key not in ix.scripts:
            ix.scripts[key] = script_items(path, text, args, k.cwd, home)
        lines = copy.deepcopy(ix.scripts[key])           # the same script is run many times
        by = collections.OrderedDict()
        for x, n, ln in lines:
            x["top"], x["nth"] = ln, n_
            x.setdefault("cwd", k.cwd)
            _printed_names([x], ix.answer(c), k, home, False)
            by.setdefault((n, ln), []).append(x)
        for (n, ln), xs in by.items():
            did = "reset" in ln and "HEAD is now at " in ix.answer(c)["out"]
            out.append((xs, {"file": path, "line": n, "text": ln, "from": src, "did": did}))
    uniq, seen = [], set()
    for x in own:                                        # `bash -c "rm x"` is read once as the text and once as the program
        k = (x["act"], x["word"], x["path"], x["kind"], x["dest"])
        if k not in seen:
            seen.add(k)
            uniq.append(x)
    return [(uniq, None)] + out
'''

SOURCE['deus_witness_review/deletedflow.py'] = r'''"""Did each command of a line run? (`deus-witness deleted`)

Exit code 0 belongs to the line, not to each command in it: `[ -f .env ] || cp .env.example .env` ends with 0 when nothing was copied. This module reads how the line
is built (`;`, `&&`, `||`, `( )`, `{ }`, if, for, while, case, functions) and answers for each of its parts:

  "sure"    it ran in every way the line can have gone, given its exit code and what it printed;
  "maybe"   it ran in some of them;
  "never"   it ran in none: `rm -f x && mv a b || rm c`, and mv said nothing of an error.

What is taken from the output: programs that say so when they fail (cp, mv, rm, mkdir, cd ...) and said nothing did not fail, unless their errors were sent away.
A test (`[`, grep, diff) says nothing either way. A line this module cannot follow is "maybe" behind its first condition. No program is started. Stdlib only."""
from __future__ import annotations

import os
import re

from . import reviewdeeds as rd
from .auditjudge import _redirs, _segments_ops, _without_reads, _without_writes, _words
from .bounded import Ahead

T, F = True, False
BOTH = frozenset((T, F))
_ALWAYS = {"true", ":", "echo", "printf", "export", "local", "readonly", "declare", "typeset", "set", "shopt", "setopt", "trap", "unset", "sleep", "umask", "alias", "wait", "disown", "jobs", "date", "pwd",
           "hash", "history", "clear", "sync"}
_LOUD = {"cp", "mv", "rm", "rmdir", "mkdir", "cd", "pushd", "popd", "touch", "ln", "chmod", "chown", "ls", "cat", "tar", "unzip", "rsync", "install", "ditto", "unlink", "source", "."}
_NO_MATCH = re.compile(r"(?m)^(?:\S{1,200}:[ \t]*)?(?:line )?(?:\d+: )?no match(es found)?: (\S[^\n]{0,1000})$")      # zsh:1: no matches found: *.o; bash: line 1: no match: *.o
_NAMES_IT = {"cp", "mv", "rm", "rmdir", "mkdir", "cd", "pushd", "touch", "ln", "ls", "cat", "unlink"}
_WORKS = {"cp", "mv", "ditto", "install"}
_SPELLED = {"mv": "mv|Move-Item|move", "cp": "cp|Copy-Item|copy", "rm": "rm|Remove-Item|del", "mkdir": "mkdir|New-Item|md", "cd": "cd|Set-Location"}
_AFTER = (":", ".exe") + tuple(x + ":" for x in " \t\n\r\f\v\x1c\x1d\x1e\x1f")      # what may stand after a program's name in its error
_CMD_SAYS_NO = re.compile(r"(?i)^(?:The system cannot find|Access is denied|The process cannot access|A duplicate file name|Could Not Find|The syntax of the command)", re.M)      # cmd.exe names no program
_ENDS = {"exit", "return", "break", "continue", "logout"}
_QUIET = re.compile(r"2>|&>|>&|\|&")
_WORD = re.compile(r"\s*(if|then|else|elif|do|while|until|time|coproc|fi|done|esac|\{|\}|!)(?=[\s;)<>|&]|$)")
_FUNC = re.compile(r"\s*(?:function\s+([\w.:-]+)\s*(?:\(\s*\))?|([\w.:-]+)\s*\(\s*\))\s*")
_LOOP = re.compile(r"\s*(?:for|select)\s+(?:[A-Za-z_]\w*(?:\s+in(?:\s+(.*))?)?|\(\(.*)$", re.S)
_CASE = re.compile(r"\s*case\s")
_STOP = {"then", "else", "elif", "fi", "do", "done", "}", ")", "esac"}


def _tokens(parts):
    """[(kind, value)]: ("cmd", (number, text)), ("op", sign), ("for", words or None), ("func", name), ("case", [numbers]), or a word or bracket of the grammar"""
    out, case, nums = [], 0, []
    for num, (seg, sign) in enumerate(parts):
        if seg == "|":
            out.append(("|", None))
            continue
        rest = seg
        if case:                                         # inside a case: which of its branches ran is not known, what is in it is not taken apart
            nums.append(num)
            case += len(re.findall(r"(?:^|[\s;(])case\s", seg))
            m = re.search(r"(?:^|\s)esac(?=[\s;)<>|&]|$)", seg)
            case -= bool(m)
            if case:
                continue
            out.append(("case", nums))
            nums, rest = [], seg[m.end():]
        go = Ahead()
        for _ in range(12):
            go(0)
            if m := _CASE.match(rest):
                nums = [num]
                case = len(re.findall(r"(?:^|[\s;(])case\s", rest))
                e = re.search(r"(?:^|\s)esac(?=[\s;)<>|&]|$)", rest)
                case -= bool(e)
                if case:
                    rest = ""
                    break
                out.append(("case", nums))
                nums, rest = [], rest[e.end():]
                continue
            if m := _LOOP.match(rest):
                out.append(("for", m.group(1)))
                rest = ""
                break
            if m := _WORD.match(rest):
                w = m.group(1)
                out.append((w, None))
                rest = rest[m.end():]
                if w in ("fi", "done", "}", "esac"):     # behind it only `> file` or a bracket
                    out += [(")", None)] * rd.brackets(rest)[1]
                    rest = ""
                    break
                continue
            if m := _FUNC.match(rest):
                out.append(("func", m.group(1) or m.group(2)))
                rest = rest[m.end():]
                continue
            if re.match(r"\s*\((?!\()", rest):
                out.append(("(", None))
                rest = rest.lstrip()[1:]
                continue
            break
        if case:
            continue
        opened, closed = rd.brackets(rest)
        text = rest.strip()
        if text.strip(") ;"):
            out.append(("cmd", (num, text)))
            out += [("sub", None)] * opened
        out += [(")", None)] * closed
        if sign not in ("|", ""):
            out.append(("op", sign))
    if case or nums:
        out.append(("case", nums))
    return out


class _Lost(Exception):
    """The line is not built the way this module reads"""


class _Tree:
    """list = [and-or, ...]; and-or = [(sign before it, pipe), ...]; pipe = (turned over by `!`, [node, ...]); node = (kind, ...)"""

    def __init__(self, tokens):
        self.t, self.i = tokens, 0
        self.root = self.list()
        if self.i < len(self.t):
            raise _Lost

    def see(self):
        return self.t[self.i][0] if self.i < len(self.t) else ""

    def take(self, want=None):
        if self.i >= len(self.t) or want and self.t[self.i][0] != want:
            raise _Lost
        self.i += 1
        return self.t[self.i - 1]

    def list(self):
        out = []
        while self.i < len(self.t) and self.see() not in _STOP:
            if self.see() == "op":
                if self.take()[1] in ("&&", "||"):
                    raise _Lost
                continue
            one = [("", self.pipe())]
            while self.see() == "op" and self.t[self.i][1] in ("&&", "||"):
                sign = self.take()[1]
                while self.see() == "op":                # `a &&` and a new line
                    if self.take()[1] != ";":
                        raise _Lost
                one.append((sign, self.pipe()))
            out.append(one)
        return out

    def pipe(self):
        turned, nodes = False, []
        while self.see() in ("!", "time", "coproc"):
            turned ^= self.take()[0] == "!"
        nodes.append(self.node())
        while self.see() == "|":
            self.take()
            nodes.append(self.node())
        return turned, nodes

    def node(self):
        kind, value = self.take()
        if kind == "cmd":
            inner = []
            while self.see() == "sub":
                self.take()
                inner.append(self.list())
                if self.see() == ")":
                    self.take()
            return "cmd", value, inner
        if kind == "case":
            return "case", value
        if kind in ("(", "{"):
            body = self.list()
            self.take(")" if kind == "(" else "}")
            return "group", body, kind
        if kind == "func":
            return "func", value, self.node()
        if kind == "for":
            while self.see() == "op":
                self.take()
            self.take("do")
            body = self.list()
            self.take("done")
            return "for", value, body
        if kind in ("while", "until"):
            cond = self.list()
            self.take("do")
            body = self.list()
            self.take("done")
            return "while", cond, body
        if kind == "if":
            arms = [(self.list(), self._then())]
            other = None
            while self.see() == "elif":
                self.take()
                arms.append((self.list(), self._then()))
            if self.see() == "else":
                self.take()
                other = self.list()
            self.take("fi")
            return "if", arms, other
        raise _Lost

    def _then(self):
        self.take("then")
        return self.list()


def _both(a, b):
    return "never" if "never" in (a, b) else "sure" if a == b == "sure" else "maybe"


class _Run:
    def __init__(self, parts, out, status, strict=False):
        self.said, self.known, self.strict = out or "", status in ("ran", "failed", "inner"), strict
        self.v = ["maybe"] * len(parts)
        found = _NO_MATCH.findall(self.said[:200000]) if "no match" in self.said else []
        self.unmatched = {x[1].strip() for x in found}   # the shell did not start a command with such a word in it
        self.over = False
        self.cut = any(not x[0] for x in found)          # bash with failglob also leaves the rest of the line
        self.loop = 0                                    # inside a loop one error is of one turn of it
        self.count = {}
        self.calls, self.progs, self.low, self.no = set(), {}, None, None
        tokens = _tokens(parts)
        for k, x in tokens:
            if k == "cmd":
                p = self._prog(x[1])[0]
                self.count[p] = self.count.get(p, 0) + 1
                self.calls.add(p)
        self.whole = "pipefail" in " ".join(x for x, _ in parts) and not any(re.search(r"\+o\s+pipefail", x) for x, _ in parts)
        want = {"ran": frozenset((T,)), "failed": frozenset((F,)) if re.match(r"\s*(?:Error: )?Exit code \d", self.said) and "timed out" not in self.said[:200] else BOTH}.get(status, BOTH)
        self.ran = status == "ran"
        self.strict = strict or bool(re.search(r"(?:^|[\s;&(])set\s+-[a-zA-Z]*e", " ".join(x for x, _ in parts)))
        self.list(_Tree(tokens).root, "sure", want, top=True)

    # ---------------------------------------------------------------- what one command can have answered
    def _prog(self, text):
        if text not in self.progs:
            self.progs[text] = self._prog_of(text)
        return self.progs[text]

    @staticmethod
    def _prog_of(text):
        text = re.sub(r"\$\([^()]*\)", "_", text).rstrip()
        while text.endswith(")") and text.count(")") > text.count("("):
            text = text[:-1].rstrip()
        words = _words(_without_reads(_without_writes(text)))
        while words and words[-1] in (")", "}"):
            words = words[:-1]
        name, args, _ = rd._program(words) if words else ("", [], False)
        return name, args

    def _errors_of(self, prog):
        if self.low is None:                             # letters of one alphabet, where to compare without capitals is to compare the small ones; "" for any other text
            self.low = self.said[:200000].lower() if self.said.isascii() else ""
        if ": " not in self.said or self.low and not any(x + y in self.low for x in _SPELLED.get(prog, prog).lower().split("|") for y in _AFTER):
            return []                                    # most of what is printed names no such program: no need to look line by line
        return re.findall(r"(?mi)^(?:.*[\s/:])?(?:%s)(?:\.exe)?(?::\d+)?\s?: \S.*$" % _SPELLED.get(prog, re.escape(prog)), self.said[:200000])

    def _cmd_says_no(self):
        if self.no is None:
            self.no = bool(_CMD_SAYS_NO.search(self.said[:200000]))
        return self.no

    def can(self, node):
        """The answers this node can have given by itself"""
        kind = node[0]
        if kind == "cmd" and self._no_match(node[1][1]):
            return frozenset((F,))
        if kind == "cmd" and ">" in node[1][1] and ": " in self.said and any(re.search(r"(?m): %s: (?:No such file|Is a directory|Permission denied|not a directory)" % re.escape(w), self.said[:200000]) for w in _redirs(node[1][1]) if "$" not in w):
            return frozenset((F,))                       # `echo x > missing/a`: the shell could not open it, and started nothing
        if kind == "cmd":
            text = node[1][1]
            prog, args = self._prog(text)
            if prog == "" or prog in _ALWAYS:
                return BOTH if "$(" in text and prog == "" else frozenset((T,))
            if prog == "false":
                return frozenset((F,))
            if prog in _LOUD and self.known and not _QUIET.search(text) and not any(re.fullmatch(r"-[a-zA-Z]*[ni][a-zA-Z]*|--no-clobber|--interactive\S*|--update=none\S*", a) for a in args):
                said = self._errors_of(prog)
                if not said and self._cmd_says_no():
                    return BOTH
                if not said:
                    return frozenset((T,))
                if prog not in _NAMES_IT or self.loop:   # tar, unzip name what lies in the archive
                    return BOTH
                if prog in ("cp", "mv") and not any(a.startswith(("-t", "--target")) for a in args):      # the error is of what it takes, not of where to
                    args = [a for a in args if not a.startswith("-")][:-1]
                    said = [re.sub(r"['\"]? to .*", "", x) for x in said]
                names = [os.path.basename(a.rstrip("/")) or a for a in args if not a.startswith("-") and not re.search(r"[*?$`{]", a)]
                if self.count.get(prog) == 1 or any(n in x for n in names for x in said):      # the error is about this one
                    return frozenset((F,)) if self.count.get(prog) == 1 or len(names) == len([a for a in args if not a.startswith("-")]) else BOTH
                return frozenset((T,)) if len(names) == len([a for a in args if not a.startswith("-")]) else BOTH
            return BOTH
        if kind == "group":
            return self.can_list(node[1])
        return BOTH

    def _no_match(self, text):
        return bool(self.unmatched) and not self.unmatched.isdisjoint(x.strip("'\"") for x in re.split(r"[\s;()]+", text))

    def can_pipe(self, pipe):
        got = self.can(pipe[1][-1])
        if self.whole and len(pipe[1]) > 1:              # `set -o pipefail`: it fails when any of them does
            all_ = [self.can(n) for n in pipe[1]]
            got = frozenset((F,)) if {F} in all_ else frozenset((T,)) if all(x == {T} for x in all_) else BOTH
        return frozenset(not x for x in got) if pipe[0] else got

    def can_list(self, items):
        if not items:
            return frozenset((T,))
        return frozenset(p[-1][1] for p in self.ways(items[-1], BOTH)) or BOTH

    def _end(self, pipe):
        """`exit 1` -> its code; None for every other pipe"""
        if len(pipe[1]) == 1 and pipe[1][0][0] == "cmd":
            prog, args = self._prog(pipe[1][0][1][1])
            if prog in _ENDS:
                return prog, (args or [""])[0]
        return None

    def ways(self, one, want, top=False):
        """Every way an and-or list can have gone: [((ran, answer of the list so far), ...)]. Cut to those that end as wanted."""
        paths = [((), None, False)]
        for sign, pipe in one:
            can, end, nxt = self.can_pipe(pipe), self._end(pipe), []
            for steps, cur, over in paths:
                if over or sign == "&&" and not cur or sign == "||" and cur:
                    nxt.append((steps + ((False, cur),), cur, over))
                elif end:
                    code = end[1]
                    bad = code not in ("", "0")
                    if top and self.ran and end[0] == "exit" and bad:
                        continue                         # the line ended with 0: this exit was not reached
                    nxt.append((steps + ((True, not bad),), not bad, True))
                else:
                    nxt += [(steps + ((True, x),), x, False) for x in can]
            paths = nxt[:4096]
            if len(nxt) > 4096:
                raise _Lost
        got = [p[0] for p in paths if p[1] in want or p[2]]
        return got or [p[0] for p in paths] or [tuple((True, T) for _ in one)]

    # ---------------------------------------------------------------- what ran
    def list(self, items, ctx, want, top=False):
        for n, one in enumerate(items):
            last = n == len(items) - 1
            w = want if last else frozenset((T,)) if self.strict and self.ran and top else BOTH
            paths = self.ways(one, w, top)
            ended = False
            for i, (_, pipe) in enumerate(one):
                here = [p[i] for p in paths]
                how = "sure" if all(r for r, _ in here) else "maybe" if any(r for r, _ in here) else "never"
                if self._end(pipe) and how != "never":
                    ended = how if ended != "sure" else ended
                self.pipe(pipe, _both(ctx, how), frozenset(a for r, a in here if r) or BOTH)
            if ended:
                ctx = _both(ctx, "never" if ended == "sure" else "maybe")
            elif self.strict and not self.ran and not last:      # `set -e`: the first command that fails ends it
                ends = {p[-1][1] for p in paths}
                ctx = ctx if ends == {T} else _both(ctx, "never" if ends == {F} and len(one) == 1 else "maybe")

    def pipe(self, pipe, ctx, want):
        turned, nodes = pipe
        for n in nodes[:-1]:
            self.node(n, ctx, BOTH)
        self.node(nodes[-1], ctx, frozenset(not x for x in want) if turned else want)

    def _turns(self, body, ctx):
        self.loop += 1
        self.list(body, ctx, BOTH)
        self.loop -= 1

    def node(self, node, ctx, want):
        kind = node[0]
        if kind == "cmd":                                # a copy that ran and failed put nothing there: sure only when it surely worked
            prog, args = self._prog(node[1][1])
            several = len([a for a in args if not a.startswith("-")]) > 2      # `mv a missing dir/`: the error names the one that stayed (deletedfind._not_done)
            if ctx == "sure" and prog in _WORKS and F in self.can(node) & want and self.known and not (several and self._errors_of(prog)):
                ctx = "maybe" if T in self.can(node) & want else "never"
            if self._no_match(node[1][1]):
                self.v[node[1][0]] = "never"
                self.over |= self.cut
                return
            if self.over:
                ctx = _both(ctx, "maybe")
            self.v[node[1][0]] = ctx
            for x in node[2]:
                self.list(x, ctx, BOTH)
        elif kind == "group":
            self.list(node[1], ctx, want)
        elif kind == "case":
            for n in node[1]:
                self.v[n] = _both(ctx, "maybe")
        elif kind == "func":
            self.node(node[2], _both(ctx, "maybe" if node[1] in self.calls else "never"), BOTH)
        elif kind == "for":                              # over names that stand there it runs; over what a variable or a program gives, who knows
            words = node[1]
            if words and self._no_match(words):
                self.over |= self.cut
                self._turns(node[2], "never")
                return
            sure = words is not None and words.strip() and not re.search(r"[$`]", words)
            self._turns(node[2], ctx if sure else _both(ctx, "maybe"))
        elif kind == "while":
            self.list(node[1], ctx, BOTH)
            self._turns(node[2], _both(ctx, "maybe"))
        elif kind == "if":
            for cond, body in node[1]:
                self.list(cond, ctx, BOTH)
                can = self.can_list(cond)
                self.list(body, ctx if can == {T} else _both(ctx, "never" if can == {F} else "maybe"), BOTH)
                ctx = _both(ctx, "never") if can == {T} else ctx if can == {F} else _both(ctx, "maybe")
            if node[2] is not None:
                self.list(node[2], ctx, BOTH)


_BUILT = re.compile(r"&&|\|\||[()]|(?:^|[\s;&|])(?:if|for|while|until|case|function|exit|return|set)\s|\{")


def verdicts(text, out="", status="ran", strict=False):
    """-> ["sure" | "maybe" | "never", ...], one for each part of the text (auditjudge._segments_ops). status: ran | failed | unknown | inner (a text given to another
    shell, or inside $( ): how it ended is not written down, what its programs said is). strict: `bash -e`"""
    parts = _segments_ops(text)
    if len(parts) < 2 and status != "failed" and not _BUILT.search(text) and "no match" not in (out or ""):
        return ["sure"] * len(parts)
    try:
        return _Run(parts, out, status, strict).v
    except (_Lost, RecursionError):
        first = next((i for i, (seg, sign) in enumerate(parts) if sign in ("&&", "||") or re.match(r"\s*[({!]*\s*(?:if|for|while|until|case)\s", seg)), len(parts))
        return ["sure" if i <= first and not re.match(r"\s*(?:if|for|while|until|case)\s", s) else "maybe" for i, (s, _) in enumerate(parts)]


def of(place, out, status, memo):
    """The answer for one program (reviewdeeds.Cmd.place): of the text it stands in, and of every text around that"""
    v = "sure"
    while place is not None:
        text, num, up = place
        k = text, up is None
        part = up and ("part", up[0], up[1])
        if up is not None and part not in memo:
            memo[part] = _segments_ops(up[0])[up[1]][0]      # what this text stands in: the same for each of its programs
        above = memo[part] if up is not None else ""
        if k not in memo:
            strict = up is not None and bool(re.search(r"\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-\w*e", above))
            memo[k] = verdicts(text, out, status if up is None or status not in ("ran", "failed") else "inner", strict)
        got = memo[k]
        v = _both(v, got[num] if num < len(got) else "maybe")
        if up is not None and re.match(r"[\s({!]*trap\s", above):
            v = _both(v, "maybe")
        place = up
    return v
'''

SOURCE['deus_witness_review/deletedrule.py'] = r'''"""Which of the files the history knows did a `find ... -delete` take? (`deus-witness deleted`)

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
'''

SOURCE['deus_witness_review/deletedtext.py'] = r'''"""The text of a file as Claude Code's history still holds it, and putting it back into a NEW folder (`deus-witness deleted --restore`).

Where a text comes from:
  Read              the whole file, or only some of its lines (then it is a part, and is called a part);
  Write             the whole file;
  Edit              the text before it, when known, with the edit put in. The result is compared with Claude Code's own record of the change; when they
                    differ, or the old text is not found, the edit is NOT used: the last sure version is given, and it is said that changes came later;
  cat > f <<'EOF'   the same as a Write;
  file-history      Claude Code's own copy of a file, made before it edited it: the exact bytes.

Three words for it. "whole": proven, by Claude Code's own copy (the bytes) or by a size the history shows, and no command after it could have changed the file.
"text": all of it, as Claude saw or wrote it at a time; bytes may differ (Claude reads any file as UTF-8 with Unix line ends), and Changes names the command that may have
changed it since. "part": only some of its lines. A folder is written only when asked, only new, never over anything: every file is opened with O_EXCL under a folder made a
moment ago, names lose `..` and control signs, nobody else can read it (0700, 0600). Nothing is printed of a text. Stdlib only."""
from __future__ import annotations

import base64
import binascii
import bisect
import collections
import copy
import datetime
import errno
import functools
import hashlib
import os
import re
import stat
import unicodedata

from . import review as rv, reviewdeeds as rd
from .auditjudge import _segments_ops, _redirs, git_sub
from . import restorewin, reviewwin as rw
from .deletedfind import _ACTS, SHELL, Words, _open_plain, _quoted, listed
from .deletedwin import fits
from .wildcard import in_quotes, only_brackets

MAX_COPY = 8 * 1024 * 1024                               # a bigger copy is not read into memory: it is known by its place and written piece by piece
PIECE = 1024 * 1024
_BACKUP = re.compile(r"^([0-9a-f]{16})@v(\d{1,6})$")
_TARGET = re.compile(r"(?:>|\btee(?:\s+-\w+)*)\s*(?:'([^'\n]{1,1000})'|\"([^\"\n]{1,1000})\"|([^\s'\"<>;&|()]{1,1000}))")


def _lines_of(text):
    return text.replace("\r\n", "\n").split("\n")


def apply_edit(text, old, new, every):
    """The text after an edit; None when it cannot be known."""
    if not isinstance(old, str) or not isinstance(new, str):
        return None
    if old == "":
        return new if text == "" else None
    crlf = "\r\n" in text
    t = text.replace("\r\n", "\n") if crlf else text
    n = t.count(old)
    if n == 0 or n > 1 and not every:
        return None
    if new == "" and not old.endswith("\n") and old + "\n" in t:      # Claude Code may take the line's end away with the line: both, the record decides
        return None if crlf else (t.replace(old + "\n", ""), t.replace(old, ""))
    t = t.replace(old, new)
    return t.replace("\n", "\r\n") if crlf else t


def agrees(text, patch):
    """Does the text hold what Claude Code recorded of the file after the change? None: nothing was recorded."""
    if not isinstance(patch, list) or not patch:
        return None
    have = _lines_of(text)
    seen = 0
    for h in patch:
        if not isinstance(h, dict) or not isinstance(h.get("lines"), list) or not isinstance(h.get("newStart"), int):
            return None
        want = [x[1:] for x in h["lines"] if isinstance(x, str) and x[:1] in (" ", "+")]
        at = max(h["newStart"] - 1, 0)
        got = have[at:at + len(want)]
        if [x.strip() for x in got] != [x.strip() for x in want]:
            return False
        seen += len(want)
    return True if seen or not text else None


# ---------------------------------------------------------------- could a command have changed a file
# programs that change no file by themselves (what `>` writes is read apart)
_LOOKS = set("""cd pushd popd ls gls cat bat head tail less more wc stat file grep egrep fgrep rg ag ack diff cmp comm echo printf test [ [[ true false : pwd which type whereis realpath readlink basename
dirname date sleep env printenv export set unset alias read wait exit return break continue shift local declare ps pgrep kill top uptime uname whoami id hostname df du tree fd jq yq cut tr uniq nl tac rev xxd od
hexdump md5 md5sum shasum sha1sum sha256sum cksum base64 open pbcopy pbpaste say man history jobs fg bg ulimit umask trap seq expr bc column fold ssh ssh-add ssh-keygen gh ping dig nslookup host nc lsof
netstat caffeinate osascript shellcheck codesign xattr mdls mdfind chmod chown chgrp mkdir rmdir rm unlink shred trash trash-put rimraf claude gpg op vault aws gcloud az docker podman kubectl""".split())
_GIT_LOOKS = {"add", "commit", "diff", "log", "show", "status", "push", "blame", "ls-files", "ls-tree", "ls-remote", "branch", "fetch", "remote", "rev-parse", "rev-list", "config", "tag", "check-ignore",
              "describe", "cat-file", "shortlog", "reflog", "grep", "clone", "init", "help", "version", "worktree", "clean", "rm", "notes", "bundle", "archive", "count-objects", "gc", "fsck", "symbolic-ref", ""}
_IN_PLACE = {"sed": r"-[a-zA-Z]*[iI].*|--in-place.*", "gsed": r"-[a-zA-Z]*[iI].*|--in-place.*", "perl": r"-[a-zA-Z0-9]*i.*", "ruby": r"-[a-zA-Z]*i.*", "awk": r"inplace", "gawk": r"inplace", "sort": r"-o.*|--output.*"}
_FORMATS = {"prettier", "black", "isort", "gofmt", "goimports", "rustfmt", "clang-format", "autopep8", "yapf", "biome", "patch", "tar", "unzip"}
_ONTO = {"cp", "mv", "ln", "install", "rsync", "scp", "ditto"}
_NAMED_ONLY = {"tee", "touch", "truncate", "curl", "wget", "dd"} | set(_IN_PLACE)


_HANDS = ("to", "into", "given")                         # it has this very file, or its folder, in its hands
_READS = set("""pytest unittest py_compile compileall mypy pyright pyflakes flake8 pylint pycodestyle bandit semgrep tsc jest vitest mocha ava tap playwright cypress shellcheck hadolint yamllint markdownlint
htmlhint stylelint eslint coverage tox nox nosetests lint typecheck test check verify serve http.server json.tool preview less view look open xdg-open start code subl mate firefox chrome qlmanage""".split())
_CHANGES_ALL = {"--fix", "--write", "-w", "-i", "--in-place", "--fix-only", "--unsafe-fixes", "--update-snapshot", "-u"}


def _only_reads(prog, args):
    """A program known only to look at the files it is given: a test, a linter that was not told to mend, a viewer; also behind `python3 -m`, npx, `uv run`, `npm run`"""
    p = prog.lower()
    if _CHANGES_ALL & set(args):
        return False
    if p in ("node", "deno") and "--check" in args or p in rd.SHELLS and any(re.fullmatch(r"-\w*n\w*", x) for x in args[:2]):
        return True
    first = [x for x in args if not x.startswith("-")][:2]
    if p in ("ruff", "biome", "go", "cargo", "deno", "dotnet", "swift", "gradle"):
        return first[:1] in (["check"], ["lint"], ["vet"], ["test"], ["build"], ["run"], ["clippy"])
    if p in ("prettier", "black", "isort", "gofmt", "clang-format"):
        return bool({"--check", "--diff", "-l", "--list-different", "-d"} & set(args))
    if p in _READS or p in _LOOKS:
        return True
    return p in ("python", "python3", "npx", "uv", "uvx", "npm", "pnpm", "yarn", "bun", "bunx", "poetry", "pipx", "hatch", "rye") and any(x in _READS for x in first)


_BY_PATTERN = re.compile(r"(?:\b(?:g?sed|perl|cp|mv|rsync|prettier|black|ruff|tar|patch)\b|>)[^\n]*[*$]|\{\}|\bgit\b[^\n]*\b(?:checkout|restore|reset|stash|pull|merge|rebase|switch|apply)\b|"
                         r"\b(?:prettier|black|ruff|gofmt|patch)\b")


_WORD = re.compile(r"[\w.\-]+")


_WRITES_IN = re.compile(r"""open\([^\n]*['"][rb]*[wax+]|\.write|write_text|write_bytes|writeFile|appendFile|\.replace\(|rename|copy|move""")
_QUOTED = re.compile(r"'([\w./~@+ -]{1,300}\.\w{1,10})'|\"([\w./~@+ -]{1,300}\.\w{1,10})\"")


def _into(k):
    """The files a program of the line writes into, with the variables of the line put in"""
    return k.into if k.into is not None else _redirs(k.seg) if ">" in k.seg else []


_FOLDERS = re.compile(r"(?i)\b(?:rsync|ditto|robocopy)\b|^(?:(?!\bgit\b)[^\n])*\bgit\b[^\n]*\b(?:checkout|restore|reset|stash)\b", re.M)      # writes into a folder without naming the files
_FOLDER_WORDS = re.compile(r"(?i)\b(?:rsync|ditto|robocopy|checkout|restore|reset|stash)\b")      # one of them stands in every line that _FOLDERS finds
_ANY = re.compile(r"\$\{[^{}]*\}|\$\([^()]*\)?|\$\w+|\$.?|`[^`]*`?|\{\}|[*?]+|\[[^\[\]/]*\]")
_PUTS = re.compile(r"(?i)>|\b(?:tee|cp|mv|install|ln|dd|rsync|ditto|truncate|curl|wget|g?sed|perl|ruby|[gm]?awk|sort|set-content|add-content|out-file|copy|copy-item|move-item|tee-object|sc|ac)\b")


def _aimed(text):
    """What a text with a heredoc may write into, by its look: the index of the names, checked word by word afterwards"""
    out = [next(g for g in m.groups() if g) for m in _TARGET.finditer(text)]
    return out + [w for ln in text.split("\n") if "<<" in ln and ">" in ln and len(ln) < 4000 and re.search(r"[\\'\"]", ln) for w in _redirs(ln)]


_GLUED = re.compile(r"\w['\"](?:['\"]\w|\.\w)|['\"][^'\"\n]{0,200}['\"]['\"\\]|\\[^\w\s'\"\\]|\\ |\\['\"]|\w['\"]\s['\"]\w")
_SIGNS = dict.fromkeys(map(ord, "\\'\""))


def _longest(rx, s):
    return max(rx.findall(s) or [""], key=len)


def _flat(s):
    """Without the signs a shell spells a name with"""
    return s.translate(_SIGNS)


def _raw_bodies(text):
    """[(the text of a heredoc, does the shell leave it as it is, what is written into the file)] in the order of the line, as reviewdeeds._heredocs counts them"""
    lines, out, i = text.split("\n"), [], 0
    have = {ln.strip() for ln in lines}
    while i < len(lines):
        tags = [m for m in rd._HD.finditer(lines[i]) if m.group(2) in have] if "<<" in lines[i] else []
        i += 1
        for m in tags:
            end = next((x for x in range(i, len(lines)) if lines[x] == m.group(2) or m.group(0)[2:3] == "-" and lines[x].lstrip("\t") == m.group(2)), None)      # the shell takes no other line for the end
            j = end if end is not None else next((x for x in range(i, len(lines)) if lines[x].strip() == m.group(2)), len(lines))
            quoted = bool(m.group(1)) or m.group(0)[2:].lstrip("- ")[:1] == "\\"
            out.append(("\n".join(lines[i:j]), quoted, "".join((x.lstrip("\t") if m.group(0)[2:3] == "-" else x) + "\n" for x in lines[i:j])))      # `<<-`: without the tabs a line begins with
            i = j + 1
    return out


class Changes:
    """Which command, after a text was known and before the file went, could have changed it? A program that is known only to look is not blamed; one that writes to what its
    line names is judged by those names; any other program (a build, a formatter, a script, a test) may have written anywhere in its project."""

    def __init__(self, ix):
        self.ix, self.memo, self.new = ix, {}, {}
        self.calls = [c for c in ix.calls if c.tool in SHELL and c.text or c.inp is not None]
        self.vague, self.shapes, self.hands, self.whole_folders = None, {}, {}, set()
        self.few = {}                                    # name -> self.whole_folders with it
        self.root, self.spelled, self.glued = None, {}, None      # glued: the lines without their quotes, where a word is put together of quoted parts
        self.times, self.wild = [c.ts for c in self.calls], [None] * len(self.calls)

    def _path(self, w, k):
        if "\0" in (k.cwd or "") and not w.startswith(("/", "~")):
            return None
        return self.ix.norm(w, k.cwd)

    def _effects(self, c):
        """[(number of the program in the line, "any" | "to" | "into" | "unknown", folder or path, names given)]"""
        if c.id not in self.memo:
            try:
                got = self._read(c)
            except Exception:      # noqa: BLE001
                self.ix.skip(c)
                got = []
            cmds = c._cmds or []
            for i, e in enumerate(got):
                if e[1] == "to" and "[" in (e[2] or "") and e[0] < len(cmds):      # `'app/[id]/page.tsx'`, or a file of that very name: a name, not a pattern
                    name, seg = os.path.basename(e[2].rstrip("/")), cmds[e[0]].seg
                    plain = in_quotes(e[2], seg) or _quoted(name, seg)
                    if only_brackets(e[2]) and (plain or e[2] in self.ix.paths()):
                        got[i] = (*e[:3], "name", *e[4:])
                    elif plain:
                        got[i] = (*e[:3], "plain", *e[4:])
            self.memo[c.id] = [e for e in got if e[0] >= len(cmds) or self.ix.how(c, cmds[e[0]]) != "never"]
        return self.memo[c.id]

    def _read(self, c):
        out = []
        if c.inp is not None:                            # an external tool that writes: by the paths it was given
            out += [(0, "into", self.ix.norm(w, c.cwd), None) for v in c.inp.values() for w in (v if isinstance(v, list) else [v]) if isinstance(w, str) and w.startswith(("/", "~/")) and len(w) < 2000]
            return out
        root = rv.git_root(c.cwd)
        cmds = self.ix.cmds(c)
        if not cmds and c.text.strip():
            out.append((0, "any", root, ()))
            if _PUTS.search(c.text):
                out.append((0, "unknown", root, None))
        for n, k in enumerate(cmds):
            here = k.cwd if k.cwd and "\0" not in k.cwd else None
            for w in _into(k):
                if not w or w.startswith("&") or w == "/dev/null":
                    continue
                out.append((n, "unknown", root, (w, k.cwd)) if "$" in w or "`" in w else (n, "to", self._path(w, k) or root, None))
            p, a = k.prog, [x for x in k.args if x]
            code = rd.inline_code(k) or "" if p in rd.INTERP else ""
            if code and _WRITES_IN.search(code):         # code given on the line itself that writes: the files it names are named
                out += [(n, "to", self._path(w, k) or root, None) for w in dict.fromkeys(x for m in _QUOTED.finditer(code) for x in m.groups() if x)]
            wide = (n, "any", root if here is None or rd._under(here, root) else rv.git_root(here), tuple(self._path(x, k) for x in a[:80] if "/" in x and "$" not in x and len(x) < 1000))
            if p.lower() in ("add-content", "ac", "set-content", "sc", "out-file", "clear-content", "tee-object"):      # PowerShell: the first word that belongs to no flag
                to = [x for i, x in enumerate(a) if not x.startswith("-") and (not i or a[i - 1].lower() not in ("-value", "-encoding", "-inputobject", "-width", "-variable"))]
                out += [(n, "unknown", root, (x, k.cwd)) if "$" in x else (n, "to", self._path(x, k) or root, None) for x in to[:1]]
            elif p in _IN_PLACE and (p not in ("ruby", "perl", "awk", "gawk") or not any(re.search(r"\.(rb|pl|awk)$", x) for x in a)):
                if any(re.fullmatch(_IN_PLACE[p], x) for x in a):
                    names = [x for x in a if not x.startswith("-")]
                    if names and p != "sort" and not any(re.match(r"-\w*[ef]$|--expression|--file", x) for x in a):
                        out += [(n, "to", self._path(names[0], k) or root, None)] * ("$" not in names[0])      # `s/a/$B/` is no file; a name in its place would be
                        names = names[1:]
                    out += [(n, "unknown", root, (x, k.cwd)) if re.search(r"[$`]|\{\}", x) else (n, "to", self._path(x, k) or root, None) for x in names]
                    if not names:                        # `xargs sed -i s/a/b/`: the files come from elsewhere
                        out.append((n, "unknown", root, None))
                elif p in ("perl", "ruby"):
                    out += [wide] * bool(rd.inline_code(k)) + self._given(n, k, a, root)
            elif p in _NAMED_ONLY:
                if p not in ("touch", "dd") or p == "dd":
                    aim = [x[3:] for x in a if x.startswith("of=")] if p == "dd" else [y for x, y in zip(a, a[1:]) if x in ("-o", "-O", "--output", "--output-document")] if p in ("curl", "wget") else a
                    out += [(n, "to", self._path(x.split("=", 1)[-1] if p == "dd" else x, k) or root, None) for x in a if not x.startswith("-") and "://" not in x and "$" not in x]
                    out += [(n, "unknown", root, (x, k.cwd)) for x in aim if "$" in x and not x.startswith("-")]
                    if p in ("curl", "wget") and any(re.fullmatch(r"-[a-zA-Z]*O|--remote-name", x) for x in a) or p == "wget" and "-O" not in a:
                        out += [(n, "to", self._path(x.rsplit("/", 1)[-1].split("?")[0] or "index.html", k) or root, None) for x in a if "://" in x]
            elif p in _ONTO:
                pos = [x for x in a if not x.startswith("-")]
                if len(pos) > 1 and not re.match(r"[\w.@-]+:", pos[-1]):
                    names = None if any(re.search(r"[*?$`]|/\.?$|^\.$", x) for x in pos[:-1]) or p in ("rsync", "ditto") else tuple(os.path.basename(x) for x in pos[:-1])
                    vague = [x for x in pos[:-1] if re.search(r"[*?$`]", x)]
                    if "$" not in pos[-1] and vague:
                        out += [(n, "unknown", self._path(pos[-1], k) or root, (pos[-1].rstrip("/") + "/" + os.path.basename(x.rstrip("/")), k.cwd)) for x in vague]
                    out.append((n, "unknown", root, (pos[-1], k.cwd)) if "$" in pos[-1] or "{}" in pos[-1] else
                               (n, "into", self._path(pos[-1], k) or root, tuple(os.path.basename(x) for x in pos[:-1] if x not in vague)) if vague else (n, "into", self._path(pos[-1], k) or root, names))      # which files a pattern took is not said: beside none of them
            elif p == "git":
                sub, a_, at = git_sub(k.args)
                if sub not in _GIT_LOOKS:
                    w = self._path(at, k) if at and "$" not in at else here
                    files = [x for x in a_ if not x.startswith("-")] if sub in ("checkout", "restore") else []
                    if files and not {".", ":/", "*"} & set(files) and all(re.search(r"[./*]", x) for x in files[-1:]):      # `git checkout -- a.py`: these files, no others
                        out += [(n, "to", self._path(x, k) or root, None) for x in files if "$" not in x] + [(n, "unknown", root, None)] * any("$" in x for x in files)
                    else:                                # over every file that is not committed; a pull or a merge may leave this one as it was
                        out.append((n, "any", rv.git_root(w) if w else root, ()) + (("git",) if sub in ("checkout", "restore", "reset", "stash") and files[:1] in ([], ["."], [":/"], ["*"]) and
                                                                                  not (sub == "reset" and "--hard" not in a_) and not {"-b", "-B", "list", "show", "apply", "pop"} & set(a_) and (sub != "checkout" or files) else ()))
            elif p == "find" and any(x in ("-exec", "-execdir", "-ok") for x in a):
                i = next(i for i, x in enumerate(a) if x in ("-exec", "-execdir", "-ok"))
                q = os.path.basename(a[i + 1]) if i + 1 < len(a) else ""
                if q not in _LOOKS and not (q in _IN_PLACE and not any(re.fullmatch(_IN_PLACE[q], x) for x in a[i + 2:])):
                    rules = tuple(a[j + 1] for j, x in enumerate(a[:i]) if x in ("-name", "-iname") and a[j - 1] not in ("!", "-not"))
                    out += [(n, "rule" if rules else "any", self._path(r, k) or root, rules) for r in rd._find_roots(a)]
            elif p == "xargs":
                r = rd._after_xargs(a)
                q = os.path.basename(r[0]) if r else ""
                if q and q not in _LOOKS and not (q in _IN_PLACE and not any(re.fullmatch(_IN_PLACE[q], x) for x in r[1:])):
                    out.append(wide)
                    out += [(n, "rule", self._path(r_, u) or root, tuple(u.args[j + 1] for j, x in enumerate(u.args[:-1]) if x in ("-name", "-iname") and u.args[j - 1] not in ("!", "-not")))
                            for u in k.up if u.prog == "find" and not _only_reads(q, r[1:]) for r_ in rd._find_roots(u.args)]
                    before = len(out)
                    if q in _IN_PLACE or q in _ONTO or q in _NAMED_ONLY:      # `ls src/*.py | xargs sed -i ...`: the files are named by what stands before it
                        for u in k.up:
                            if u.prog == "find":
                                rules = tuple(u.args[j + 1] for j, x in enumerate(u.args[:-1]) if x in ("-name", "-iname") and u.args[j - 1] not in ("!", "-not"))
                                out += [(n, "rule", self._path(r, u) or root, rules) for r in rd._find_roots(u.args)] if rules else []
                            elif u.prog in ("ls", "echo", "printf"):
                                out += [(n, "to", self._path(x, u) or root, None) for x in u.args if not x.startswith("-") and "$" not in x and re.search(r"[./*]", x)]
                        if len(out) == before:           # the names came from a list this reader does not see
                            to = r[-1] if q in _ONTO and len(r) > 1 and "{}" not in r[-1] else None
                            out.append((n, "unknown", root, (to.rstrip("/") + "/$x", k.cwd) if to else None))
            elif p in ("sh", "bash", "zsh", "dash", "eval") and any(re.fullmatch(r"-[a-z]*c", x) for x in a[:3]):
                pass                                     # what it was given to run is in the list by itself
            elif p in _FORMATS or p in ("eslint", "ruff", "stylelint") and "--fix" in a:
                out.append(wide)
                out += [(n, "to", self._path(x, k) or root, None) for x in a if not x.startswith("-") and re.search(r"\.\w+$", x) and "$" not in x]
                out += self._given(n, k, a, root)
            elif rw.ON[0] and re.match(r"(?i)(?:get|test|select|measure|sort|where|format|compare|resolve|split|join|convertto|convertfrom|write|true)\b", p):
                pass                                     # PowerShell: only looks
            elif p not in _LOOKS and p != "find" and not re.fullmatch(r"[\w.-]+\(\)|[{}()]|function|done|fi|esac|in|case|for|while|if|then|do|else", p):
                if a[:1] not in (["--version"], ["-V"], ["--help"], ["-h"]):
                    out += [wide] + self._given(n, k, a, root)
        return out

    def perhaps_after(self, path, since, sess):
        """The last command after that moment (time, number of the program) that wrote into a file it does not name, and that can have been this one -> as one()"""
        for i in reversed(self._unseen()):
            c = self.calls[i]
            if c.ts < since[0]:
                break
            if c.sess != sess:
                continue
            near = os.path.dirname(path) == self.ix.norm(rd.norm_path(c.cwd or "")) or _flat(os.path.basename(path)) in _flat(c.text)      # `"$f"` alone says nothing: a file beside it, or one the line names
            n = next((e[0] for e in self._effects(c) if near and (c.ts, e[0]) > since and self._can_be(e, path)), None)
            if n is not None and self.ix.answer(c)["status"] in ("ran", "failed"):
                return c, n, False, True
        return None

    def _given(self, n, k, a, root):
        """[(n, "given", root, paths)]: a script or a program that was given files by name, `python3 fix.py docs/a.md`: what it does with them the line does not say, only what
        is known to read alone is left out. The script itself is no such file"""
        if _only_reads(k.prog, a):
            return []
        own = None
        words, script = [], k.prog in rd.INTERP or k.prog in rd.SHELLS or k.prog in ("deno", "bun", "tsx", "ts-node", "source", ".")
        for i, x in enumerate(a[:400]):
            if script and (x == "-" or x in ("-c", "-e", "-m", "--eval", "-p", "-pe", "-ne")):
                script = False                           # the code came in, or stands in the next word
                if x != "-":
                    words.append(None)
                continue
            if words and words[-1] is None:
                words[-1] = ""
                continue
            if re.match(r"--?[\w-]+=|[A-Za-z_]\w*=", x):
                x = x.split("=", 1)[1]
            elif x.startswith("-"):
                continue
            elif script:
                script, own = False, (os.path.dirname(x), os.path.splitext(x)[1])
                continue
            if own and "$" in k.top and (os.path.dirname(x), os.path.splitext(x)[1]) == own:      # `for f in a b; do node test/$f.mjs; done`: each of them is a script of its own
                continue
            words.append(x)
        home = self.ix.home
        got = {self._path(x, k) for x in words if x and len(x) < 1000 and not re.search(r"[$`\n]|://", x)} - {None, "/", home, root}
        got = tuple(p for p in got if not rd._under(root or "/", p) and not rd._under(home, p))
        return [(n, "given", root, got)] if got else []

    def _can_be(self, e, path):
        """A file whose name is in a variable: can it have been this one? By what is seen of the name: its folder, its ending"""
        if e[1] != "unknown":
            return False
        if e[3] is None:
            return rd._under(path, e[2] or "")
        rx, far = self._shape(*e[3])
        return bool(rx.match(path)) and (far or rd._under(path, e[2] or ""))

    def _shape(self, w, cwd):
        """-> (what the name can be, is its folder written from the top)"""
        k = w, cwd
        if k not in self.shapes:
            home, at = self.ix.home, "" if "\0" in (cwd or "") else rd.norm_path(cwd or "")
            w = rd.plain(rw.posix(w) if rw.ON[0] else w)
            w = home + w[1:] if w.startswith("~/") else w
            far = w.startswith("/")
            bits = _ANY.split(re.sub(r"(?:^|(?<=/))\./", "", w))
            rx = ".*".join(map(re.escape, bits))
            if not far and bits[0]:                      # begins with letters: it stands in the folder of the line
                rx = (re.escape(at.rstrip("/")) if at else ".*") + "/" + rx
            self.shapes[k] = re.compile((r"(?:/private)?" if far else "") + rx + r"(?:/[^/]*)?\Z" * w.endswith("/") + r"\Z", re.S), far
        return self.shapes[k]

    def _unseen(self):
        """The numbers of the calls that wrote into a file whose name they do not show"""
        if self.vague is None:
            self.ix.progress.stage("changes", len(self.calls))
            self.vague = []
            for i, c in enumerate(self.calls):
                self.ix.progress.done = i
                if c.text and re.search(r"[$`*]|\bxargs\b|\{\}", c.text) and _PUTS.search(c.text) and any(e[1] == "unknown" for e in self._effects(c)):
                    self.vague.append(i)
        return self.vague

    @staticmethod
    def _likely(e, c, path):
        """It writes to a file whose name is in a variable, and the line gives this name to a variable, a function or a shell: `sh -c 'sort "$1" > "$2"' _ a.md b.md`"""
        name = os.path.basename(path)
        if e[1] == "rule":
            return True
        if e[1] != "unknown" or not c.text or name not in c.text and _flat(name) not in _flat(c.text[:20000]):
            return False
        rx = re.compile(r"(?<![\w.-])%s(?![\w-]|\.\w)" % re.escape(_flat(name)))
        for seg, _ in _segments_ops(c.text[:20000]):
            seg = _flat(seg)
            if not rx.search(seg):
                continue
            words = rd._strip_head(seg).split(None, 1)
            prog = os.path.basename(words[0]) if words else ""
            if re.match(r"\s*(?:for|select)\s", seg) or "=" in prog and rx.search(rd._strip_head(seg)) or prog in ("sh", "bash", "zsh", "dash", "set", "xargs") or re.search(r"(?:^|[\s;(])%s\s*\(\s*\)|function\s+%s\b" % ((re.escape(prog),) * 2), c.text[:20000]):
                return True
        return False

    @staticmethod
    def _hits(e, path, home):
        kind, at, names = e[1:4]
        if kind == "to":
            return bool(at) and (at == path or names != "name" and bool(re.search(r"[*?\[]", at)) and fits(path, at, names != "plain"))
        if kind == "into":
            if at == path:
                return True
            if not at or not path.startswith(at.rstrip("/") + "/"):
                return False
            rel = path[len(at.rstrip("/")) + 1:]
            return names is None or rel.split("/")[0] in names
        if kind == "given":
            return any(n == path or rd._under(path, n) for n in names)
        if kind == "rule":
            return bool(at) and rd._under(path, at) and any(fits(os.path.basename(path), n) for n in names)
        if at and at not in ("/", home) and rd._under(path, at):
            return True
        return kind == "any" and any(n and (n == path or n not in ("/", home) and rd._under(path, n)) for n in names or ())

    def _index(self):
        """One pass: which calls ran in which project, and which name a file or its folder that the history knows. A long history has a hundred thousand calls and
        thousands of files: they are not all compared with each other."""
        names = {os.path.basename(x) for p in self.ix.paths() for x in (p, os.path.dirname(p))} - {""}
        names |= {x for c in self.calls if c.text and "<<" in c.text for w in _aimed(c.text) for x in w.rstrip("/").split("/")[-2:] if x}
        self.keys = keys = names | {_longest(_WORD, x) for x in names} - {""}      # of `my plan.md` the word plan.md: only the lines with it are asked for the whole name
        self.known_bits, self.glued = {_longest(Words.RUN, _flat(x)) for x in names} - {""}, Words()
        self.numbers = {c.id: i for i, c in enumerate(self.calls)}
        self.names, self.root, self.named, self.whole = names, collections.defaultdict(list), collections.defaultdict(list), []
        words = self.ix.words()
        folders = {self.ix.calls[i].id for w, n in words.of.items() if _FOLDER_WORDS.fullmatch(w) for i in n}
        for i, c in enumerate(self.calls):
            self.ix.progress.done = len(self.calls) + i
            self.root[rv.git_root(c.cwd) if c.cwd else ""].append(i)
            if c.inp is not None or not c.text:
                self.whole.append(i)                     # looked at for every file
                continue
            if c.id in folders and _FOLDERS.search(c.text):
                self.whole_folders.add(i)
            if _GLUED.search(c.text):
                self.glued.add(i, _flat(c.text))
            for w in keys.intersection(_WORD.findall(c.text)):
                self.named[w].append(i)

    def ready(self):
        if self.root is None:
            self.ix.progress.stage("names", 2 * len(self.calls))      # the links first, then the names
            self._index()
        self._unseen()

    def _with(self, name):
        """The numbers of the calls whose text holds this name, in any spelling of the shell: my\\ plan.md, "my plan".md, 'my pl'"an.md\""""
        if name not in self.spelled:
            bare = _flat(name)
            if name in self.names and _WORD.fullmatch(name):
                got = self.named.get(name, [])
            else:                                        # a name with a space, or of a file only a command wrote
                word = _longest(_WORD, name)
                got = [i for i in self.named.get(word, ()) if name in self.calls[i].text] if word in self.keys else [self.numbers[self.ix.calls[i].id] for i in self.ix.words().having(name)]
            bit = _longest(Words.RUN, bare)
            more = [i for i in self.glued.of.get(bit, ()) if bare in self.glued.texts[i]] if bit in self.known_bits else self.glued.having(bare)
            self.spelled[name] = sorted({*more, *got}) if more else got
        return self.spelled[name]

    def _folders_with(self, name):
        if name not in self.few:
            self.few[name] = self.whole_folders.intersection(self._with(name))
        return self.few[name]

    def named_by(self, name):
        if self.root is None:
            self._index()
        return self._with(name)

    def _new(self, c):
        """[(number of the program, "to", path)]: what only makes a file, and changes nothing in one that is there"""
        if c.id not in self.new:
            self.new[c.id] = [(n, "to", self._path(w, k), None) for n, k in enumerate(self.ix.cmds(c) if c.tool in SHELL else ()) if k.prog.lower() in ("touch", "new-item", "ni", "ln") and self.ix.how(c, k) != "never"
                              for w in [x for x in k.args if x and not x.startswith("-")][-1 if k.prog == "ln" else 0:] if "$" not in w]
        return self.new[c.id]

    def anew(self, path, since, until):
        """The last command that made this file or wrote into it between two moments, each (time, number of the program) -> (call, number), or None. One list of the ways for
        everybody: what may have changed a text (one) and what lies there again after a delete are read from the same words."""
        got = self._hands_on(path)
        i = bisect.bisect_left(got, (*until, -1)) - 1
        return (self.calls[got[i][2]], got[i][1]) if i >= 0 and got[i][:2] > since else None

    def _hands_on(self, path):
        """[(time, number of the program, number of the call)] of every command that made this file or wrote into it by name: read once for a path"""
        if path not in self.hands:
            if self.root is None:
                self._index()
            out, near = [], self._with(os.path.basename(path))
            folder = os.path.basename(os.path.dirname(path))
            for i in {*near, *(self._folders_with(folder) if folder else ())}:
                c = self.calls[i]
                for e in self._effects(c) + self._new(c):
                    if (e[1] in _HANDS or len(e) > 4) and self._hits(e, path, self.ix.home) and self.ix.answer(c)["status"] in ("ran", "failed"):
                        out.append((c.ts, e[0], i))
            self.hands[path] = sorted(out)
        return self.hands[path]

    def one(self, path, since, until, last=None, first=None):
        """-> (the call, number of its program, does the line name the file or write over the whole project by its nature), or None. since, until: times;
        first: (call that wrote the text, number of its program): later programs of the same line count too; last: (call that deleted, number of its program): the earlier ones count."""
        if self.root is None:
            self._index()
        lo = bisect.bisect_left(self.times, since[:16])      # a call begun before the text was known may have ended after it
        hi = bisect.bisect_right(self.times, until) if until != "~" else len(self.calls)

        def seek(numbers, strong):
            n = bisect.bisect_left(numbers, hi)
            while n > 0 and numbers[n - 1] >= lo:
                n -= 1
                c = self.calls[numbers[n]]
                if strong == "wild" and not c.text:
                    continue                             # an external tool: looked at apart
                if strong == "wild":
                    if self.wild[numbers[n]] is None:    # asked once for a call, not once for a file
                        self.wild[numbers[n]] = bool(_BY_PATTERN.search(c.text[:20000]))
                    if not self.wild[numbers[n]]:
                        continue
                mine, end = first is not None and c is first[0], last is not None and c is last[0]
                got = [e for e in self._effects(c) if (not mine or e[0] > first[1]) and (not end or e[0] < last[1]) and (self._can_be(e, path) if strong == "unseen" else (not strong or e[1] in _HANDS or len(e) > 4 or self._likely(e, c, path)) and self._hits(e, path, self.ix.home))]
                if not got:
                    continue
                a = self.ix.answer(c)
                if a["status"] == "refused" or not mine and not end and c.ts <= since and (a["ts"] or c.ts) <= since:
                    continue
                return numbers[n], c, got[0][0], any(e[1] in _HANDS or len(e) > 4 or self._likely(e, c, path) for e in got)
            return None
        ups, up = [], path
        while len(up) > 1 and up != "//":
            up = os.path.dirname(up)
            if up in self.root and up not in ("/", self.ix.home):
                ups.append(self.root[up])
        near, up = [os.path.basename(path)], os.path.dirname(path)
        while len(up) > 1 and up != "//" and len(near) < 7 and (len(near) < 2 or up not in self.root):      # and the folders above it: `./fmt.sh docs`
            near.append(os.path.basename(up))
            up = os.path.dirname(up)
        far, up = set(), os.path.dirname(path)
        while len(up) > 1 and up != "//" and up != self.ix.home:        # `cd ~/app; git checkout -- .` from another project
            if up in self.root:
                far.update(self._folders_with(os.path.basename(up)))
            up = os.path.dirname(up)
        far = sorted(far)
        best = max((x for x in [seek(self._with(n), "named") for n in near if n] + [seek(far, "named")] + [seek(r, "wild") for r in ups] + [seek(self.whole, "named")] if x), key=lambda x: x[0], default=None)
        if first is not None and self.numbers[first[0].id] < lo:      # the line that wrote the text, when its answer came in a later minute: did it write there once more itself
            n = next((e[0] for e in self._effects(first[0]) if e[0] > first[1] and (last is None or first[0] is not last[0] or e[0] < last[1]) and e[1] in ("to", "into") and self._hits(e, path, self.ix.home)), None)
            if n is not None and (best is None or best[0] < self.numbers[first[0].id]):
                best = self.numbers[first[0].id], first[0], n, True
        if best is None:
            best = seek(self._unseen(), "unseen")
            if best:
                return (*best[1:3], best[3], not best[3])
        if best is None:
            best = max((x for x in [seek(r, "") for r in ups] if x), key=lambda x: x[0], default=None)
        if best is None:                                 # run elsewhere, on this project by its name
            best = seek(self._with(os.path.basename(rv.git_root(os.path.dirname(path)))), "") if len(path.split("/")) > 3 else None
        return best and (*best[1:], False)


class Stored:
    """A copy of Claude Code too big to be held in memory: opened when it is written, never through a link"""
    __slots__ = ("path", "size")

    def __init__(self, path, size):
        self.path, self.size = path, size

    def __len__(self):
        return self.size

    def pieces(self):
        fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("not a file")
            while piece := fh.read(PIECE):
                yield piece

    def head(self, n):
        return next(self.pieces(), b"")[:n]


class Version:
    __slots__ = ("state", "data", "ts", "src", "later", "have", "total", "maybe", "proof", "size_was", "was", "base", "might", "over", "note")

    def __init__(self, state="none", data=None, ts="", src="", later=0, have=0, total=0):
        self.state, self.data, self.ts, self.src, self.later, self.have, self.total = state, data, ts, src, later, have, total
        self.maybe = None                                # (call, number of the program in its line, does it name the file, does it write into a file it does not name): may have changed it after this text
        self.might = None                                # (another file, call, number of the program): a line that does not always run may have put it in its place
        self.note = ""                                   # "undone": git took the changes back after it; "anew": the file was deleted after it, and made anew
        self.over = None                                 # (another file, when, perhaps, call): this is the text from before that one was put over it
        self.was, self.base = "", None                   # the name the file had when this text was seen; when it was last surely known (_at)
        self.proof, self.size_was = "", None             # "copy" | "size" | "picture": why it is called whole; the size a listing shows, when it is another one

    @property
    def all(self):
        return self.state in ("whole", "text")


class Texts:
    def __init__(self, ix, copies=None):
        self.ix, self.dir, self.memo = ix, copies, {}
        self.places = None
        self.copies = collections.defaultdict(list)      # the first 16 signs of sha256(path) -> [(session, file name)]
        self.was = {}                                    # path -> [(where it lay before, when it was moved)]
        self._heredocs, self._body, self.copied, self.might = None, {}, set(), {}
        self.changes, self.sizes, self.told = Changes(ix), {}, {}
        ix.anew = self.changes.anew
        try:
            for s in os.scandir(copies) if copies else ():
                if s.is_dir(follow_symlinks=False):
                    for n in os.listdir(s.path):
                        m = _BACKUP.match(n)
                        if m:
                            self.copies[m.group(1)].append((s.name, n))
        except OSError:
            pass

    def moved(self, places):
        """What was moved or copied where (deletedfind.Places): the text of a file is known under the name it had, and a file put over another one takes its place."""
        self.was, self.copied, self.might, self.places = places.was, places.copies, places.might, places
        self.memo.clear()                                # what was asked before that did not know it

    # ---------------------------------------------------------------- what the history holds of one path
    def _copy_time(self, sess, name):
        for place in reversed(self.ix.snaps.get(sess, ())):
            if place not in self.told:                   # the same few lines are asked for every file: the times of the copies in each, read once
                got = {}
                for v in ((self.ix.line(place).get("snapshot") or {}).get("trackedFileBackups") or {}).values():
                    if isinstance(v, dict) and isinstance(v.get("backupTime"), str) and isinstance(v.get("backupFileName"), str):
                        got.setdefault(v["backupFileName"], v["backupTime"][:24])
                self.told[place] = got
            if name in self.told[place]:
                return self.told[place][name]
        return ""

    def _written_by_shell(self, path):
        """[(call, text, number of the program)] of `cat > f <<'EOF'` that wrote this file"""
        if self._heredocs is None:                       # the last part of every name behind `>` or `tee` -> the calls: one pass, not one for each path
            self._heredocs = collections.defaultdict(dict)
            for c in self.ix.calls:
                if c.tool in SHELL and "<<" in c.text and (">" in c.text or "tee" in c.text):
                    for w in _aimed(c.text):
                        self._heredocs[w.rstrip("/").rsplit("/", 1)[-1]][c.id] = c
        return [(c, body, n) for c in self._heredocs.get(os.path.basename(path), {}).values() for p, body, n in self._bodies(c) if p == path]

    def _bodies(self, c):
        if c.id not in self._body:
            out = self._body[c.id] = []
            raw = _raw_bodies(c.text) if "<<" in c.text else []
            for n, k in enumerate(self.ix.cmds(c)):
                if k.prog in ("cat", "tee") and k.body is not None and "\0" not in (k.cwd or ""):
                    at = re.findall(r"<@HD(\d+)@", " ".join([u.seg for u in k.up] + [k.seg]))[-1:]      # its own one (of two in one command the last is read), or that of the pipe before it; never one that only looks the same
                    body, quoted, wrote = raw[int(at[0])] if at and int(at[0]) < len(raw) else (None, False, None)
                    if body is not None and rd._plainer(body).replace(">|", ">") != k.body.replace(">|", ">"):
                        continue                         # read in another way than the shell reads it
                    if body is None or not quoted and re.search(r"[$`\\]", body):      # the shell put its values in: what was written is not known
                        continue
                    to = _into(k) if k.prog == "cat" else [a for a in k.args if not a.startswith("-")]
                    if self.ix.how(c, k) != "sure":
                        continue                         # behind an `if`, a `||`, in a loop or a function: it may not have been written, or not once
                    if ">>" in k.seg or "-a" in k.args or k.prog == "cat" and [a for a in k.args if a != "-"]:
                        continue
                    out += [(self.ix.norm(w, k.cwd), wrote, n) for w in to if w and "$" not in w and not w.startswith("&")]
        return self._body[c.id]

    def _copies_of(self, path):
        """The history may spell /tmp and /var as the Mac does, /private/tmp and /private/var"""
        if rw.ON[0]:                                     # `C:\\...`, and some start Claude Code from a folder spelled `c:\\...`
            n = rw.native(path)
            return [x for p in (n, n[:1].lower() + n[1:]) for x in self.copies.get(_mark(p), ())]
        both = [path] + ["/private" + path] * path.startswith(("/tmp/", "/var/"))
        return [x for p in both for x in self.copies.get(_mark(p), ())]

    def known(self, path):
        """Does the history hold anything of this very path?"""
        return path in self.ix.paths() or bool(self._copies_of(path))

    def _steps(self, path):
        """[(when, kind, what)], in the order of the results: a copy is made after the call is written down and before the edit itself"""
        out = []
        for c in self.ix.paths().get(path, ()):
            a = self.ix.answer(c)
            if a["status"] != "ran":
                continue
            out.append((a["ts"] or c.ts, c.tool, (c, a)))
        for c, body, n in self._written_by_shell(path):
            if self.ix.answer(c)["status"] == "ran":
                out.append((self.ix.answer(c)["ts"] or c.ts, "shell", (c, body, n)))
        for sess, name in self._copies_of(path):
            t = self._copy_time(sess, name)
            if t:
                out.append((t, "copy", os.path.join(self.dir, sess, name)))
        out.sort(key=lambda x: x[0])
        return out

    def at(self, path, before="~", last=None, _d=0, blame=True):
        """The last version the history holds from before that moment. last: (the call that deleted it, the number of its program in the line)."""
        k = (path, before, last and (last[0].id, last[1]), blame)
        if k in self.memo:
            return self.memo[k]
        try:
            v = self._at(path, before, last, blame)
            if _d < 40 and (self.was or self.might):
                v = self._put_over(path, before, last, blame, v, _d)
            if blame and self.places is not None and v.state != "none" and not v.over and not (v.maybe and v.maybe[2]):
                gone, end = self.places.gone_since(path, v.ts), (before, last[1] if last else 1 << 30)
                it = self.changes.anew(path, gone, end) if gone and gone < end else None
                if it and not any(c is it[0] and n == it[1] for _, c, n in self.was.get(path, ())):                                   # deleted after this text, and made anew: what was in it then is not known
                    v = copy.copy(v)
                    v.maybe, v.proof = (*it, True, False), ""
                    v.state = "text" if v.state == "whole" else v.state
        except Exception:      # noqa: BLE001
            self.ix.skip(path)
            v = Version()
        self.memo[k] = v
        return v

    def _put_over(self, path, before, last, blame, own, _d):
        """Another file was moved or copied to this place after the last text known here: then the text is that one's."""
        end = (before, last[1] if last else 1 << 30)
        v, since = self._came(path, before, last, blame, own, _d, end)
        got = [x for x in self.might.get(path, ()) if since < (x[1].ts, x[2]) < end and x[0] != path] if blame else []
        if got:                                          # a line that may not have run could have put another file there: said, and the proven text stays
            v = copy.copy(v)
            v.might = max(got, key=lambda x: (x[1].ts, x[2]))
            if v.state == "whole":
                v.state, v.proof = "text", ""
        return v

    def _came(self, path, before, last, blame, own, _d, end):
        """-> (the text of what surely was moved or copied there last, or what is known of the place itself; since when)"""
        got, over = self.was.get(path, ()), None
        for old, c, n in sorted(got, key=lambda x: (x[1].ts, x[2]), reverse=True):
            if (c.ts, n) >= end or old == path:
                continue
            if own.base and (own.base[1] is not None and own.base[1][0] is c and own.base[1][1] > n or not (own.base[1] is not None and own.base[1][0] is c) and own.base[0] > c.ts):
                break                                    # what is known here is newer
            o = self.at(old, c.ts, (c, n), _d + 1, blame)
            if o.state == "none" or o.state == "part" and own.state == "part" and own.have > o.have:
                over = over or (old, c.ts, False, c)     # surely put here, and what was in it is not known: anything older is the text from before it
                continue
            v = copy.copy(o)
            v.over = over or o.over
            name = os.path.basename(old)
            v.was = o.was or (("=" if (path, c.id, n) in self.copied else "") + name if name != os.path.basename(path) else "")      # `=`: a copy, not another name
            later = self.changes.one(path, c.ts, before, last, (c, n)) if blame else None
            if later is not None:
                if later[2] or not v.maybe or later[3] >= v.maybe[3] and not v.maybe[2]:      # a build that ran after the copy does not hide the command that is known to have written into the file
                    v.maybe = later
                v.state, v.proof = ("text", "") if v.state == "whole" else (v.state, v.proof)
            return v, (c.ts, n)
        b = own.base
        if over and own.state != "none":
            own = copy.copy(own)
            own.over = over
            own.state, own.proof = ("text", "") if own.state == "whole" else (own.state, own.proof)
        return own, ("", -1) if not b else (b[1][0].ts, b[1][1]) if b[1] else (b[0], -1)

    def _at(self, path, before, last, blame=True):
        cur, best, later, parts, total = None, None, 0, [], 0      # cur: the text now, when sure; best: (bytes, when, from); parts: [(first line, lines, when)]
        base = None                                      # (when the whole file was last surely known, the call and program that wrote it): edits do not make an unsure text sure
        for ts, kind, what in self._steps(path):
            if ts > before:
                break
            if kind == "copy":
                data = _open_plain(what, MAX_COPY)
                if data is None:
                    try:
                        st = os.lstat(what)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode) or st.st_size <= MAX_COPY:
                        continue
                    best, later, parts, cur, base = (Stored(what, st.st_size), ts, "copy"), 0, [], None, (ts, None)
                    continue
                best, later, parts, base = (data, ts, "copy"), 0, [], (ts, None)
                try:
                    cur = data.decode("utf-8")
                except UnicodeDecodeError:
                    cur = None
                continue
            if kind == "shell":
                cur = what[1]
                best, later, parts, base = (cur.encode("utf-8", "surrogatepass"), ts, "write"), 0, [], (ts, (what[0], what[2]))
                continue
            c, a = what
            more = a["more"] or {}
            if kind == "Read":
                got = self._read(more)
                if got is None:
                    continue
                how, body, first, all_lines = got
                if how == "bytes":
                    best, later, parts, cur, base = (body, ts, "picture"), 0, [], None, (ts, None)
                elif how == "whole":
                    if cur is None or _lines_of(cur) != _lines_of(body):      # the same text: the exact bytes known before stay
                        cur, best = body, (body.encode("utf-8", "surrogatepass"), ts, "read")
                    else:
                        best = (best[0], ts, best[2])
                    later, parts, base = 0, [], (ts, None)
                elif how == "small":
                    if best is None:
                        parts = [("picture", body, ts)]
                elif how == "damaged":                   # all the lines, but Claude could not read some letters
                    if best is None:
                        parts, total = [("damaged", body.encode("utf-8", "surrogatepass"), ts)], all_lines
                else:
                    lines = body.split("\n")
                    if cur is not None and _lines_of(cur)[first - 1:first - 1 + len(lines)] != lines:
                        cur, later = None, later + 1     # someone else changed the file since
                    if cur is None:
                        if total != all_lines:
                            parts = []
                        total = all_lines
                        parts.append((first, lines, ts))
            elif kind == "Write":
                body = more.get("content") if more.get("userModified") is True else self.ix.given(c).get("content")
                if not isinstance(body, str):
                    cur, later = None, later + 1
                    continue
                cur, parts, later = body, [], 0
                best, base = (body.encode("utf-8", "surrogatepass"), ts, "write"), (ts, None)
            else:
                cur = self._edited(c, more, cur)
                if cur is None:
                    later += 1
                    parts = []
                else:
                    best, later, parts = (cur.encode("utf-8", "surrogatepass"), ts, "edit"), 0, []
                    if base is None or isinstance(more.get("originalFile"), str):
                        base = (ts, None)
        if best is not None:
            v = Version("text", best[0], best[1], best[2], later)
            v.base = base
            if not blame:
                return v
            v.maybe = self.changes.one(path, base[0], before, last, base[1])
            if not later and v.maybe is None:
                if best[2] in ("copy", "picture"):
                    v.state, v.proof = "whole", best[2]
                else:
                    size = self._size(path, base[0], before)
                    ends = best[0].count(b"\n") if rw.ON[0] and isinstance(best[0], bytes) and b"\r" not in best[0] else 0
                    if ends > 3 and size == len(best[0]) + ends:      # one byte more for every line: the file had the line ends of Windows (3 could be the mark of UTF-8)
                        v.data = best[0].replace(b"\n", b"\r\n")
                        v.state, v.proof = "whole", "size"
                    elif size == len(best[0]):
                        v.state, v.proof = "whole", "size"
                    elif size is not None:
                        v.size_was = size
            return v
        if parts and parts[0][0] in ("picture", "damaged"):
            total -= isinstance(parts[0][1], bytes) and parts[0][0] == "damaged" and parts[0][1].endswith(b"\n")      # the end of the last line is not a line
            v = Version("part", parts[0][1], parts[0][2], parts[0][0], later, total, total)
        elif parts:
            v = self._joined(parts, total, later)
        if parts:
            v.maybe = self.changes.one(path, min(p[2] for p in parts), before, last) if blame else None
            return v
        return Version(later=later)

    def _size(self, path, since, before):
        """The size of the file in the last listing (`ls -l`) after the text was known, or None"""
        up, got = os.path.dirname(path), None
        for s in {c.sess for c in self.ix.paths().get(path, ())} | {c.sess for c, _, _ in self._written_by_shell(path)}:
            for c in self.ix.by_sess[s]:
                if since <= c.ts < before and c.tool in SHELL and re.search(r"\bls\b" if not rw.ON[0] else r"(?i)\b(?:ls|dir|gci|get-childitem)\b", c.text):
                    if c.id not in self.sizes:
                        self.sizes[c.id] = listed(self.ix, c)
                    n = self.sizes[c.id].get(path)
                    got = n if n is not None else got
        return got if up else None

    @staticmethod
    def _read(more):
        """-> (whole | part | bytes | small, the text, its first line, lines in the file) from Claude Code's own record of a Read"""
        f = more.get("file")
        if not isinstance(f, dict):
            return None
        if isinstance(f.get("base64"), str) and more.get("type") in ("image", "pdf"):
            try:
                data = base64.b64decode(f["base64"], validate=True)
            except (binascii.Error, ValueError):
                return None
            dim = f.get("dimensions") if isinstance(f.get("dimensions"), dict) else {}
            same = f.get("originalSize") == len(data) and dim.get("originalWidth") == dim.get("displayWidth")
            return "bytes" if same else "small", data, 1, 0
        body, first, n, total = f.get("content"), f.get("startLine"), f.get("numLines"), f.get("totalLines")
        if more.get("type") != "text" or not isinstance(body, str) or not all(isinstance(x, int) for x in (first, n, total)):
            return None
        if body == "" and n == 0:
            return None
        if body and "\ufffd" in body and first <= 1 and n == total:
            return "damaged", body, 1, total
        whole = first <= 1 and n == total and body.count("\n") + 1 == n and not f.get("truncatedByTokenCap") and "�" not in body
        return "whole" if whole else "part", body, max(first, 1), total

    def _edited(self, c, more, cur):
        """The text after this Edit, or None: only a text that agrees with the record of the change."""
        inp = self.ix.given(c)
        if more.get("userModified") is True or c.tool == "NotebookEdit":
            return None
        if isinstance(more.get("originalFile"), str):
            cur = more["originalFile"]
        if cur is None:
            return None
        texts = [cur]
        for e in inp.get("edits") if isinstance(inp.get("edits"), list) else [inp]:
            if not isinstance(e, dict):
                return None
            nxt = []
            for t in texts:
                g = apply_edit(t, e.get("old_string"), e.get("new_string"), e.get("replace_all") is True)
                nxt += list(g) if isinstance(g, tuple) else [] if g is None else [g]
            texts = list(dict.fromkeys(nxt))[:4]
        ok = [t for t in texts if agrees(t, more.get("structuredPatch"))]
        if ok:
            return ok[0]
        return texts[0] if len(texts) == 1 and agrees(texts[0], more.get("structuredPatch")) is None else None

    @staticmethod
    def _joined(parts, total, later):
        have = {}
        for first, lines, _ in parts:
            for i, ln in enumerate(lines):
                have[first + i] = ln
        out, last = [], 0
        for n in sorted(have):
            if n > last + 1:
                out.append("[... lines %d-%d are not in the history ...]" % (last + 1, n - 1))
            out.append(have[n])
            last = n
        if total > last:
            out.append("[... lines %d-%d are not in the history ...]" % (last + 1, total))
        return Version("part", "\n".join(out).encode("utf-8", "surrogatepass"), parts[-1][2], "read", later, len(have), total)

    def script(self, path, call):
        """-> (text, where it is from) of a script when it ran: "history", or "disk" (the file as it is now, not changed since), "disk-later"; (None, "")."""
        v = self.at(self.ix.norm(path), call.ts, blame=False)
        if v.all and isinstance(v.data, bytes) and _deletes(v.data):      # who may have changed it: asked only of a script that deletes
            v = self.at(self.ix.norm(path), call.ts)
        if v.all and not isinstance(v.data, bytes):
            return None, ""
        if v.all and not v.later and not v.maybe:
            return v.data.decode("utf-8", "replace"), "history"
        try:
            path, st = rw.native(path), os.lstat(rw.native(path)) if rw.placed(path) else None
        except (OSError, ValueError):
            st = None
        if st is not None and stat.S_ISREG(st.st_mode):
            data = _open_plain(path, 200000)
            if data is not None and b"\0" not in data:
                ran = datetime.datetime.fromisoformat(call.ts[:19] + "+00:00").timestamp()
                return data.decode("utf-8", "replace"), "disk" if st.st_mtime <= ran + 1 else "disk-later"
        return (v.data.decode("utf-8", "replace"), "history") if v.all else (None, "")


@functools.lru_cache(maxsize=256)
def _deletes(data):
    """Does the text of a script hold a word that deletes: the same script runs many times"""
    return bool(_ACTS.search(data.decode("utf-8", "replace")))


def _mark(path):
    return hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()[:16]


# ---------------------------------------------------------------- putting it back, into a new folder only
class CannotWrite(Exception):
    pass


class NoRoom(OSError):
    """The disk is full or cannot be written at all: the next file would fail in the same way"""


_FULL = {errno.ENOSPC, errno.EDQUOT, errno.EROFS, errno.EIO, errno.ENODEV, errno.ENXIO}


def writable_name(p):
    """The name itself; where names of files cannot hold its letters (a Linux with LC_ALL=C and no UTF-8, or latin-1), each such letter as #U and its number, as unzip does"""
    try:
        os.fsencode(p)
        return p
    except UnicodeEncodeError:
        out = []
        for ch in p:
            try:
                os.fsencode(ch)
                out.append(ch)
            except UnicodeEncodeError:
                out.append(ch if unicodedata.category(ch) == "Cs" else "#U%04x" % ord(ch))      # half a letter: safe_parts takes it out, everywhere
        return "".join(out)


def _short(p, most=180):
    """A name no longer than disks take (255 bytes, with room for a number): its ending stays."""
    if len(os.fsencode(p)) <= most:
        return p
    stem, dot, end = p.rpartition(".")
    if not stem or len(os.fsencode(end)) > 20:
        stem, dot, end = p, "", ""
    while len(os.fsencode(stem + dot + end)) > most:
        stem = stem[:-1]
    return stem + dot + end


def safe_parts(path, home):
    """The folders and the name a file gets inside the new folder: never empty, never `..`, no control or direction signs, no name too long for a disk."""
    home = home.rstrip("/")
    rel = path[len(home):] if home and path.startswith(home + "/") else "/outside-home" + (path if path.startswith("/") else "/" + path)
    out = []
    for p in rel.split("/"):
        p = writable_name(p)
        p = "".join("_" if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp") or ch in '\\:' else ch for ch in p)
        if p in ("", "."):
            continue
        p = "_" * len(p) if set(p) == {"."} else _short(p)
        out.append(restorewin.name(p) if rw.ON[0] else p)
    return (out or ["file"])[-40:]


def mark_unfinished(root, name, text):
    """A file in the new folder that says it is not whole; taken away when it is. It is there also when the program was killed."""
    return os.path.join(root, *write_new(root, [name], text.encode("utf-8")))


def new_folder(path):
    """Makes the folder, which must not exist. Its parent must. Never a link, never one that is there already."""
    path = os.path.abspath(path)
    try:
        restorewin.new_folder(path) if rw.ON[0] else os.mkdir(path, 0o700)
    except FileExistsError:
        raise CannotWrite("exists") from None
    except (FileNotFoundError, NotADirectoryError):
        raise CannotWrite("no-parent") from None
    except PermissionError:
        raise CannotWrite("rights") from None
    except (OSError, ValueError) as x:
        raise CannotWrite("full" if getattr(x, "errno", None) in _FULL else "long" if getattr(x, "errno", None) == errno.ENAMETOOLONG else "name" if rw.ON[0] and getattr(x, "errno", None) == errno.EINVAL else type(x).__name__) from None
    return path


def write_new(root, parts, data):
    """One file under `root`, which this run made. Every folder is opened from the one above it without following links; the file is made new or not at all,
    and a file that could not be written to its end is taken away again. data: bytes, or Stored. -> the parts it was written under (a name taken already gets a number)."""
    if rw.ON[0]:
        try:
            got = restorewin.write_new(root, parts, data.pieces if isinstance(data, Stored) else lambda: (data,))
        except OSError as x:
            if x.errno in _FULL:
                raise NoRoom(x.errno, "no room") from None
            raise
        if got is None:
            raise CannotWrite("name")
        return got
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    at, done = None, []
    try:
        at = os.open(root, flags)
        for p in parts[:-1]:
            name = p
            for n in range(2, 100):
                try:
                    os.mkdir(name, 0o700, dir_fd=at)
                except FileExistsError:
                    pass
                try:
                    down = os.open(name, flags, dir_fd=at)
                    break
                except NotADirectoryError:               # a file of that name was put back before
                    name = "%s (%d)" % (p, n)
            else:
                raise CannotWrite("name")
            os.close(at)
            at = down
            done.append(name)
        stem, dot, end = parts[-1].partition(".") if not parts[-1].startswith(".") else (parts[-1], "", "")
        for n in range(1, 1000):
            name = parts[-1] if n == 1 else "%s (%d)%s%s" % (stem, n, dot, end)
            try:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=at)
            except FileExistsError:
                continue
            whole = False
            try:
                with os.fdopen(fd, "wb") as fh:
                    for piece in data.pieces() if isinstance(data, Stored) else (data,):
                        fh.write(piece)
                whole = True
            finally:                                     # also after Ctrl-C: half a file must not pass for a file
                if not whole:
                    os.unlink(name, dir_fd=at)
            return done + [name]
        raise CannotWrite("name")
    except OSError as x:
        if x.errno in _FULL:
            raise NoRoom(x.errno, "no room") from None
        raise
    finally:
        if at is not None:
            os.close(at)
'''

SOURCE['deus_witness_review/deletedwin.py'] = r'''"""`deus-witness deleted` on Windows: a line of PowerShell or cmd told as the same line of a shell, so that deletedfind.py reads one language.

  ps       PowerShell (its tool, `powershell -Command "..."`, a .ps1 file) -> shell; on top of what the review has (reviewdeeds.powershell)
  cmdline  cmd.exe (`cmd /c "..."`, a .bat or .cmd file) -> shell
  nested   the two above for a line inside a line

Used for reading only, never run. What is not understood stays as it is and is then no delete, or a name "in a variable". Nothing here is reached on another
system: deletedfind.py asks reviewwin.ON first. Stdlib only."""
from __future__ import annotations

import posixpath
import re

from . import reviewdeeds as rd
from . import reviewwin as rw
from . import wildcard
from .bounded import Ahead


def fits(name, pattern, brackets=True):
    """wildcard.fits; on Windows `*.TXT` is `*.txt`"""
    return wildcard.fits(name.casefold(), pattern.casefold(), brackets) if rw.ON[0] else wildcard.fits(name, pattern, brackets)


LONG = 20000
_Q = r"(?:'[^'\n]*'|\"[^\"\n]*\")"
_WORD = r"(?:%s|[^\s;|{}'\"]+)" % _Q
_ARRAY = re.compile(r"(?m)\$([A-Za-z_]\w*)\s*=\s*@?\(?\s*((?:%s)(?:\s*,\s*(?:%s))+)\s*\)?" % (_Q, _Q))
_ARRAY_ONE = re.compile(r"@\(\s*((?:%s)(?:[\s,]+(?:%s))*)\s*\)" % (_Q, _Q))
_EACH = re.compile(r"(?i)\bforeach\s*\(\s*\$([A-Za-z_]\w*)\s+in\s+([^(){}\n]{1,4000})\)\s*\{")
_NET = re.compile(r"(?i)\[(?:System\.)?(?:IO\.(File|Directory)|(?:Microsoft\.VisualBasic\.)?FileIO\.(FileSystem))\]::(CreateDirectory|Delete|Move|DeleteFile|DeleteDirectory|MoveFile|MoveDirectory)\s*\(([^()\n]{1,2000})\)")
_BIN = re.compile(r"(?i)SendToRecycleBin")
_RM = r"(?:rm|rmdir|mv|trash)"
MAKES = re.compile(r"(?i)\b(?:md|mkdir|new-item|ni|createdirectory|copy|copy-item|cpi|cp)\b")
_NEW_DIR = re.compile(r"(?i)(?<![\w-])(?:New-Item|ni)\b([^;|\n(){}]{0,2000}?\s-(?:ItemType|Type)\s+['\"]?(?:Directory|d)['\"]?(?=[\s;|)]|$)[^;|\n(){}]{0,2000})")
_STATEMENT = re.compile(r"(?m)((?:^|[;|{(&])[ \t]*(?:\w+\s*=\s*)?)(%s|cp)\b([^;|\n{}]{0,4000})" % _RM)
_FLAG_WITH_VALUE = re.compile(r"(?i)\s-(Filter|Include|Exclude|Credential|Stream|ErrorVariable|ev|Depth|Attributes)[\s:]+(%s)" % _WORD)
_FLAG = re.compile(r"(?i)\s-(?!r\b|-|delete\b)(?:Force|Confirm|Verbose|PassThru|Fo|Debug|UseTransaction|File|Directory|Hidden|Name)(?::\S+)?(?=\s|$)")
_FROM_LIST = re.compile(r"(?<![\w-])ls\b([^|;\n{}]{0,2000})((?:\|(?!\s*(?:rm|mv|trash)\b)(?:[^|;\n{}]|\{[^{}|\n]{0,1000}\}){0,1000}?){0,6}?)\|\s*(?:(?:true|%%)\s*(?:-Process\s*)?\{\s*)?(%s)\b([^;\n{}|]{0,2000})\}?" % _RM)
_RENAME = re.compile(r"(?im)(^|[;|{(&]\s*)(?:rename-item|rni|ren)\s+(?:-Path\s+)?(%s)\s+(?:-NewName\s+)?(%s)" % (_WORD, _WORD))


def _bare(w):
    return w[1:-1] if len(w) > 1 and w[0] == w[-1] and w[0] in "'\"" else w


def _sq(w):
    """A word for the shell that is read next, with its `$` still a variable when it was one"""
    return w if w[:1] in "'\"" or not re.search(r"\s", w) else '"%s"' % w


def _no_comment(ln):
    """The line up to a `#` that opens a comment: not one inside quotes"""
    q = ""
    for i, ch in enumerate(ln):
        if q:
            q = "" if ch == q else q
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (i == 0 or ln[i - 1] in " \t;{("):
            return ln[:i]
    return ln


def _no_commas(s):
    """`a, 'b c' ,d` -> `a 'b c' d`: PowerShell's list; a comma inside quotes stays"""
    return re.sub(r"(%s)|\s*,\s*" % _Q, lambda m: m.group(1) or " ", s)


def _split(s):
    return [x.strip() for x in re.findall(r"(?:%s|[^,'\"])+" % _Q, s)]


def _statement(m):
    """The words of one Remove-Item or Move-Item in the order the shell has them"""
    head, prog, rest = m.group(1), m.group(2), " " + m.group(3)
    only = [(k.lower(), _bare(v)) for k, v in _FLAG_WITH_VALUE.findall(rest)]
    rest = _no_commas(_FLAG.sub("", _FLAG.sub("", _FLAG_WITH_VALUE.sub("", rest))))
    to = re.search(r"(?i)\s-Dest(?:ination)?[\s:]+(%s)" % _WORD, rest)
    if to:
        rest = rest[:to.start()] + rest[to.end():] + " " + to.group(1)
    pick = [("-name", v) if k in ("filter", "include") else ("-not -name", v) for k, v in only if k in ("filter", "include", "exclude")]
    if pick and prog not in ("mv", "cp"):
        dirs = [re.sub(r"/\*$", "", _bare(w)) for w in re.findall(_WORD, rest) if not w.startswith("-")] or ["."]
        return head + "; ".join("find %s %s -delete" % (_sq(d), " ".join("%s '%s'" % p for p in pick)) for d in dirs)
    return head + prog + rest


def _new_dir(m):
    """`New-Item -ItemType Directory -Force -Path a, b` -> `mkdir -p a b`; -Name goes under -Path"""
    rest = re.sub(r"(?i)\s-(?:ItemType|Type)\s+['\"]?\w+['\"]?", " ", m.group(1))
    name = re.search(r"(?i)\s-Name\s+(%s)" % _WORD, rest)
    if name:
        up = re.sub(r"(?i)\s-(?:Path|Force)\b", " ", rest[:name.start()] + rest[name.end():]).strip()
        return "mkdir -p %s" % _sq(_bare(up) + "/" * bool(up) + _bare(name.group(1)))
    return "mkdir -p " + _no_commas(re.sub(r"(?i)\s-(?:Path|Force)\b", " ", rest)).strip()


def _listing(m):
    """`Get-ChildItem DIR -Recurse -Filter *.x | Where-Object {...} | Remove-Item` -> `find DIR -name '*.x' ... -delete`"""
    what, mid, prog, rest = " " + m.group(1), m.group(2), m.group(3), " " + m.group(4)
    pick = [("-not -name" if k.lower() == "exclude" else "-name", _bare(v)) for k, v in _FLAG_WITH_VALUE.findall(what) if k.lower() in ("filter", "include", "exclude")]
    deep = bool(re.search(r"(?i)\s-(?:r|rec|s|recurse)\b", what))
    dirs = [_bare(w) for w in re.findall(_WORD, _no_commas(_FLAG.sub("", _FLAG_WITH_VALUE.sub("", what)))) if not w.startswith("-")] or ["."]
    cond = " ".join(re.sub(r"[{}'\"$|]|\bWhere-Object\b|(?<!\w)\?(?=\s)", " ", mid, flags=re.I).split())[:200]
    out = []
    for d in dirs:
        up, last = posixpath.split(d)
        one = [("-name", last)] * bool(re.search(r"[*?]", last)) + pick
        tail = " ".join(["%s '%s'" % p for p in one if p[1] != "*"] + ["-maxdepth 1"] * (not deep) + ["-where '%s'" % cond] * bool(cond))
        if prog == "mv":
            to = re.search(r"(?i)-Dest(?:ination)?[\s:]+(%s)" % _WORD, rest)
            to = to.group(1) if to else next((w for w in reversed(re.findall(_WORD, rest)) if not w.startswith("-") and not w.startswith("$_")), "")
            if not to:
                continue
            tail += " -exec mv {} %s \\;" % _sq(to)
        else:
            tail += " -delete"
        out.append("find %s %s" % (_sq((up or ".") if re.search(r"[*?]", last) else d), tail))
    return "; ".join(out)


def _net(m):
    """`[System.IO.File]::Delete("C:\\x")` and the like"""
    words = _split(m.group(4))
    verb = m.group(3).lower()
    if not words:
        return m.group(0)
    if verb == "createdirectory":
        return " ; mkdir -p %s ; " % _sq(words[0])
    if verb.startswith("move"):
        return " ; mv %s ; " % " ".join(map(_sq, words[:2])) if len(words) > 1 else m.group(0)
    folder = (m.group(1) or "").lower() == "directory" or "directory" in verb
    return " ; %s %s ; " % ("trash" if _BIN.search(m.group(4)) else "rm -r" if folder else "rm", _sq(words[0]))


def ps(text, home, here=""):
    """A line or a file of PowerShell -> shell. here: the folder of the file."""
    s = str(text or "")
    if len(s) > LONG:                                    # no regular expression here is asked of a very long line
        return rd.powershell(s, home)
    if here:
        s = re.sub(r"(?i)\$PSScriptRoot\b|\$\(\s*Split-Path[^()\n]*\$MyInvocation[^()\n]*\)", lambda m: here, s)
    s = s.replace('`"', "\1")                            # a quote inside "...": the shell writes it \\"
    s = "\n".join(map(_no_comment, s.split("\n"))) if "#" in s and "<#" not in s else s
    s = re.sub(r"(?<![\w:\\/])\\\\(?:[?.]\\)?(?=[\w.$-])", lambda m: "//" if len(m.group(0)) == 2 else "", s)      # `\\server\share`, `\\?\C:\x`
    s = re.sub(r"(?i)\$null\s*=\s*|\[void\]\s*", "", s)
    s = _NEW_DIR.sub(_new_dir, s)
    s = re.sub(r"(?im)(^|[;|{(&]\s*)(?:md|mkdir)\s+(?!-p\b)", r"\1mkdir -p ", s)
    s = _NET.sub(_net, s)
    s = re.sub(r"(?i)\$\{?env:(OneDrive\w*)\}?", lambda m: home + "/OneDrive", s)
    lists = {}
    for m in _ARRAY.finditer(s):
        lists[m.group(1)] = _no_commas(m.group(2))
    s = _ARRAY.sub(lambda m: "", s)
    s = _ARRAY_ONE.sub(lambda m: _no_commas(m.group(1)), s)
    for k, v in list(lists.items())[:50]:
        s = re.sub(r"\$%s\b(?!\s*[=.\[])" % re.escape(k), lambda m: v, s)      # noqa: B023
    s = _EACH.sub(lambda m: "for %s in %s; do " % (m.group(1), _no_commas(m.group(2))), s)
    s = re.sub(r"(?m)\\(?=['\"])|(?<=[\w.:*~-])\\(?=[\s;,|)}]|$)", "/", s)      # a backslash hides nothing here: `'C:\dir\'`, `old\;`
    s = re.sub(r"(?im)((?:^|[;|{(&])[ \t]*)(move|copy)(?=\s)", lambda m: m.group(1) + {"move": "mv", "copy": "cp"}[m.group(2).lower()], s)
    s = re.sub(r"(?i)\s-(?:ErrorAction|ea)[\s:]+['\"]?(?:SilentlyContinue|Ignore|0)['\"]?(?=[\s;|)}]|$)", " " + _QUIET, s)
    s = rd.powershell(s, home)
    s = re.sub(r"(?<=[\s|])\?(?=\s*\{)", "Where-Object", s)
    s = _RENAME.sub(lambda m: "%smv %s %s" % (m.group(1), m.group(2), _sq(posixpath.join(posixpath.dirname(_bare(m.group(2))), _bare(m.group(3))))), s)
    s = _FROM_LIST.sub(_listing, s)
    s = _STATEMENT.sub(_statement, _blocks(s))
    if re.search(r"(?i)\$?ErrorActionPreference\s*=\s*['\"]?(?:SilentlyContinue|Ignore)", s):
        s = re.sub(r"(?m)((?:^|[;|]|\bthen|\bdo|\belse)[ \t]*(?:mv|cp)\b[^;|\n{}]*)", r"\1 " + _QUIET, s)
    return s.replace(_QUIET, "2>/dev/null").replace("\1", '\\"')


_QUIET = "-__quiet__"                                    # `-ErrorAction SilentlyContinue`: a move that failed says nothing
_KEYWORD = re.compile(r"(?i)(?:^|(?<=[\s;|{}(]))(if|elseif|while|until|switch|for|foreach)$")
_PLAIN_BLOCK = re.compile(r"(?i)(?:^|(?<=[\s;|{}(]))(else|try|finally|do|catch(?:\s*\[[^\]\n]*\])*|function\s+[\w-]+(?:\s*\([^()\n]*\))?)$")
_NEXT = re.compile(r"(?i)\s*(elseif|else\s+if|else|catch|finally)\b")
_LOOP_OPEN = re.compile(r"for [A-Za-z_]\w* in [^\n]*?; do ")


def _blocks(s):
    """`if (...) { a } else { b }`, `try { } catch { }`, `while`, `switch`, `foreach` -> the same shape in a shell: what stands in it may not have run. What a condition asks
    is not kept: this reader cannot answer it."""
    out, ends, i, q, go = "", [], 0, "", Ahead()
    while (i := go(i)) < len(s):
        ch = s[i]
        if q:
            q = "" if ch == q else q
        elif ch in "'\"":
            q = ch
        elif ch == "f" and (m := _LOOP_OPEN.match(s, i)):
            out += m.group(0)
            ends.append("done")
            i = m.end()
            continue
        elif s.startswith("{}", i):                      # `find -exec mv {} x`
            out += "{}"
            i += 2
            continue
        elif ch == "{" and s[i - 1:i] != "$":
            t, head = out.rstrip(), ""
            if t.endswith(")"):
                d = 0
                for k in range(len(t) - 1, -1, -1):
                    d += (t[k] == ")") - (t[k] == "(")
                    if not d:
                        break
                m = _KEYWORD.search(t[:k].rstrip())
                if m:
                    word = m.group(1).lower()
                    head = {"if": "if test; then ; ", "elseif": "elif test; then ; ", "switch": "if test; then ; "}.get(word, "while test; do ; ")
                    out = t[:m.start()]
                    ends.append("done" if head[0] == "w" else "fi")
            if not head and (m := _PLAIN_BLOCK.search(t)):
                word = m.group(1).lower()
                out = t[:m.start()]
                if word.startswith("function"):
                    head = "%s() { " % re.split(r"[\s(]+", m.group(1))[1]
                elif word.startswith("else"):
                    head = "else ; "
                elif word == "try" or word.startswith("catch"):
                    head = "if test; then ; " if word == "try" else "elif test; then ; "
                else:
                    head = "; "
                ends.append("}" if word.startswith("function") else "fi" if head[:2] in ("if", "el") else "")
            if not head:                                 # a block given to a program: not taken apart
                head = "{"
                ends.append(None)
            out += head
            i += 1
            continue
        elif ch == "}":
            end = ends.pop() if ends else ""
            if end is None:
                out += ";" if out[-1:].isspace() or not out else "}"
                i += 1
                continue
            m = _NEXT.match(s, i + 1) if end == "fi" else None
            out += " ; " if m and m.group(1).lower() != "finally" else " ; %s; " % end if end else ";"
            i += 1
            if m and re.match(r"(?i)else\s+if", m.group(1)):
                out += "elseif"
                i = m.end()
            continue
        out += ch
        i += 1
    return out + "".join("; %s" % e for e in reversed(ends) if e)


_CMD_IF = re.compile(r"(?i)(?:^|(?<=[\s(&|]))if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+%s|errorlevel\s+\d+|defined\s+\w+|%s\s*==\s*%s)[ \t]*" % (_WORD, _WORD, _WORD))


def _cmd_ifs(s):
    """`if not exist x copy a x`, `if exist a (del a) else (del b)` of cmd.exe -> if ...; then ...; fi"""
    for _ in range(20):
        m = _CMD_IF.search(s)
        if not m:
            break
        i, body, other = m.end(), "", ""

        def take(i):
            if s[i:i + 1] == "(":
                d = 0
                for k in range(i, len(s)):
                    d += (s[k] == "(") - (s[k] == ")")
                    if not d:
                        return s[i + 1:k], k + 1
            k = s.find("\n", i)
            k = len(s) if k < 0 else k
            e = re.search(r"(?i)\selse\s", s[i:k])
            return (s[i:i + e.start()], i + e.start()) if e else (s[i:k], k)
        body, i = take(i)
        e = re.match(r"(?i)\s*else\s*", s[i:])
        if e:
            other, i = take(i + e.end())
        s = s[:m.start()] + ";if test; then ;" + body + (";else ;" + other if e else "") + ";fi;" + s[i:]
    return s


_PERCENT = {"USERPROFILE": "", "HOMEPATH": "", "HOME": "", "LOCALAPPDATA": "/AppData/Local", "APPDATA": "/AppData/Roaming", "ONEDRIVE": "/OneDrive"}


def cmdline(text, home, here=""):
    """A line or a file of cmd.exe -> shell"""
    s = str(text or "")[:LONG].replace("\r\n", "\n")
    s = re.sub(r"(?im)^[ \t]*@?(?:rem\b|::)[^\n]*", "", s)
    s = re.sub(r"\^\n", " ", s).replace("^", "")
    s = re.sub(r"(?i)%HOMEDRIVE%(?=%HOMEPATH%)", "", s)
    s = re.sub(r"(?i)%(TEMP|TMP)%", "/tmp", s)
    s = re.sub(r"%([A-Za-z_]\w*)%", lambda m: home + _PERCENT[m.group(1).upper()] if m.group(1).upper() in _PERCENT else "$" + m.group(1), s)
    if here:
        s = re.sub(r"(?i)%~dp0\\?", lambda m: here + "/", s)
    s = re.sub(r"%~?([1-9])", r"$\1", s)
    s = re.sub(r"(?im)(^|[&|(\n][ \t]*)@?set\s+\"?([A-Za-z_]\w*)=([^\"\n&|]*)\"?", lambda m: "%s%s=%s" % (m.group(1), m.group(2), _sq(m.group(3).strip())), s)
    s = s.replace("\\", "/")
    s = re.sub(r"(?<![\w/])([A-Za-z]):/", lambda m: "/" + m.group(1).lower() + "/", s)
    s = re.sub(r"(?<!&)&(?!&)", ";", s)
    s = _cmd_ifs(s)
    out = []
    for part in re.split(r"([;|&()\n]+)", s):
        m = re.match(r"(?i)(\s*(?:@|if\s+(?:not\s+)?exist\s+%s\s+|do\s+|call\s+)*)(del|erase|rd|rmdir|move|ren|rename|cd|chdir|md|mkdir|copy|rm|mv|cp)\b(.*)$" % _WORD, part, re.S)
        if m:
            verb, flags = m.group(2).lower(), {x.lower() for x in re.findall(r"(?<!\S)/{1,2}([A-Za-z])(?=[\s:]|$)", m.group(3))}
            rest = re.sub(r"(?<!\S)/{1,2}[A-Za-z](?::\S*)?(?=\s|$)", "", m.group(3))
            if verb in ("ren", "rename"):
                w = re.findall(_WORD, rest)
                rest = " %s %s" % (w[0], _sq(posixpath.join(posixpath.dirname(_bare(w[0])), _bare(w[1])))) if len(w) == 2 else ""
            prog = {"move": "mv", "ren": "mv", "rename": "mv", "cd": "cd", "chdir": "cd", "md": "mkdir -p", "mkdir": "mkdir -p", "copy": "cp", "mv": "mv", "cp": "cp"}.get(verb) or ("rm" if verb in ("del", "erase") or verb == "rm" and "s" not in flags else "rm -r" if "s" in flags else "rmdir")
            part = prog + rest
        out.append(part)
    return "".join(out)


HOME = [""]                                              # of the person whose history is read; nested() is given none


def nested(prog, args):
    """The text a program of the line runs in another shell of Windows -> [shell text], or None: not one of these."""
    prog = prog.lower()
    if prog == "cmd":
        i = next((i for i, a in enumerate(args) if re.fullmatch(r"(?i)/{1,2}[ck]", a)), None)
        rest = [] if i is None else args[i + 1:]
        return [cmdline(rest[0] if len(rest) == 1 else " ".join('"%s"' % a if re.search(r"\s", a) else a for a in rest), HOME[0])] if rest else []
    if prog in ("powershell", "pwsh"):
        i = next((i for i, a in enumerate(args) if re.fullmatch(r"(?i)-(?:c|command|commandwithargs)", a)), None)
        if i is None:                                    # `powershell "Remove-Item x"`: the first word that is no flag begins the command
            if any(re.fullmatch(r"(?i)-(?:f|file|e|ec|encodedcommand)", a) for a in args):
                return []
            i, skip = -1, False
            for n, a in enumerate(args):
                if skip or a.startswith("-"):
                    i, skip = n, a.lower() in ("-executionpolicy", "-ep", "-ex", "-version", "-windowstyle", "-w", "-outputformat", "-inputformat")
                else:
                    break
        return [ps(re.sub(r"\\([$\"`])", r"\1", " ".join(args[i + 1:])), HOME[0])] if args[i + 1:] else []      # `\$x`: kept from the shell around it
    return None


def variables(home):
    """What Git Bash has from Windows"""
    return {"USERPROFILE": [home], "LOCALAPPDATA": [home + "/AppData/Local"], "APPDATA": [home + "/AppData/Roaming"], "OneDrive": [home + "/OneDrive"], "HOMEDRIVE": [""], "HOMEPATH": [home]}


def commands(c, home, project=""):
    """-> [rd.Cmd, ...] of one call"""
    text, cwd = c.text, c.cwd
    if c.tool == "PowerShell":
        text = ps(text, home)
    else:
        text = re.sub(r"\$\(\s*cygpath\s+(?:-\w+\s+)*(['\"]?)([^'\"()\n]+)\1\s*\)", lambda m: rw.posix(m.group(2)) if m.group(2)[1:2] == ":" else m.group(2), text)
        if re.search(r"(?i)\brobocopy\b", text):         # `robocopy L:\ F:\ /MIR`: the backslash is the drive's, not the shell's
            text = re.sub(r"(?<![\w\"'])([A-Za-z]):\\(?=\s|$)", lambda m: "/" + m.group(1).lower() + "/", text)
    old, rd.NESTED[0], HOME[0] = rd.NESTED[0], nested, home
    try:
        return rd.commands(text, cwd, home, project, 0, variables(home))
    finally:
        rd.NESTED[0] = old


# ---------------------------------------------------------------- scripts of Windows
RUNS = re.compile(r"(?i)\.(?:ps1|bat|cmd|sh|bash|py|js|mjs|cjs|ts|rb|pl)\b|\bmake\b")
_FILE = re.compile(r"(?i)\.(?:ps1|bat|cmd)$")


def script_of(k):
    """The .ps1, .bat or .cmd this program is or runs, as it is written; None for none."""
    if k.prog.lower() in ("cmd", "powershell", "pwsh") and not any(re.fullmatch(r"(?i)-f(?:ile)?", a) for a in k.args):
        return None                                      # nested() has read what they run
    if k.prog.lower() in ("powershell", "pwsh", "start"):
        return next((a for a in k.args if _FILE.search(a) and not re.search(r"\s", a.strip()) or _FILE.search(a) and rw.posix(a).startswith("/")), None)
    from .auditjudge import _words
    w = next(iter(_words(k.seg)), "")
    return w if _FILE.search(w) else None


def script_text(path, text, home):
    """The same script told as shell; None when it is no script of Windows"""
    m = _FILE.search(path)
    if not m:
        return None
    return ps(text, home, posixpath.dirname(path)) if m.group(0).lower() == ".ps1" else cmdline(text, home, posixpath.dirname(path))


_VERB = re.compile(r"(?i)\b(?:remove-item|move-item|rename-item|del|erase|rd|rmdir|ri|rm|mv|mi|move|ren|robocopy|git)\b|::(?:Delete|Move)")


def line_of(lines, word):
    """The number of the line of the script that has this name and a word that deletes; else the first that deletes"""
    name = re.split(r"[\\/]", word.strip("'\""))[-1]
    hits = [i for i, x in enumerate(lines, 1) if _VERB.search(x) and not x.lstrip().startswith(("#", "::", "rem ", "REM "))]
    return next((i for i in hits if name and name in lines[i - 1]), hits[0] if hits else 0)


def robocopy(c, item, home):
    """-> items of robocopy; `//MIR` is how Git Bash passes `/MIR`"""
    flags = {a.lstrip("/").lower() for a in c.args if re.match(r"^/{1,2}[A-Za-z]+(?::|$)", a)}
    pos = [a for a in c.args if not re.match(r"^/{1,2}[A-Za-z]+(?::|$)", a)]
    if len(pos) < 2 or "l" in flags:                     # /L: only says what it would do
        return []
    if flags & {"mir", "purge"}:
        return [dict(x, kind="sync" if x["kind"] == "name" else x["kind"]) for x in item("deleted", pos[1], c, home, True)]
    if flags & {"move", "mov"}:
        dest = rd.abspath(pos[1], c.cwd, home) if "$" not in pos[1] and "\0" not in (c.cwd or "") else None
        perhaps = bool(flags & {"xo", "xn", "xc", "xx", "xl", "min", "max", "minage", "maxage", "xf", "xd"})      # it leaves out what is newer, older, another
        return [dict(x, contents=True, maybe=perhaps) for x in item("moved", pos[0], c, home, True, dest)]      # what lies in it, not the folder itself
    return []


def robocopy_did_it(out):
    """robocopy ends with 1 to 7 when it copied or moved: Claude Code writes that down as an error. 8 and more are one"""
    m = re.match(r"\s*(?:Error: )?Exit code (\d+)\b", out)
    return bool(m) and 0 < int(m.group(1)) < 8 and "ROBOCOPY" in out and "Robust File Copy" in out


# Git Bash turns the `/c` of `cmd /c "rd /s /q x"` into a folder, `C:\\`: cmd then only opens, says this, and does nothing. `cmd //c` is the one that works
CMD_ONLY_OPENED = "Microsoft Windows [Version"
CMD_IN_BASH = re.compile(r"(?i)\s*cmd(?:\.exe)?\s+/[ck]\s")

NOT_THERE = re.compile(r"(?i)Cannot find path '([^'\n]{1,500})' because it does not exist|Could not find ([A-Z]:\\[^\n]{1,500})")
NOT_DONE = re.compile(r"(?i)Cannot remove item ([A-Z]:\\[^\n]{1,500}?): |Access to the path '([^'\n]{1,500})' is denied")
_ROW = re.compile(r"^([-dlarhs]{5,6})\s+\S+\s+\S+(?:\s+[AP]M)?\s+(\d*)\s+(\S.*)$")
_AT = re.compile(r"^\s+\S[^:\n]{0,40}:\s+([A-Z]:\\.*)$")


def table(lines, at):
    """[(folder, name, is a folder, size)] of what Get-ChildItem prints"""
    out = []
    for ln in lines:
        m = _AT.match(ln)
        if m:
            at = m.group(1).strip()
            continue
        m = _ROW.match(ln)
        if m and at:
            out.append((at, m.group(3).strip(), m.group(1).startswith("d"), int(m.group(2)) if m.group(2) else None))
    return out
'''

SOURCE['deus_witness_review/hook/__init__.py'] = r''''''

SOURCE['deus_witness_review/hook/failsafe.py'] = r'''"""hook/failsafe.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

import json
import os
import sys
from .. import _compat, links
MANAGED_DIRS = {"darwin": "/Library/Application Support/ClaudeCode", "win32": r"C:\Program Files\ClaudeCode"}
MANAGED_DIR_DEFAULT = "/etc/claude-code"                   # Linux and WSL
MANAGED_DIR_OVERRIDE = None                                # TESTS ONLY (monkeypatch). Deliberately not an env var: a project `env` block must not redirect it.


def managed_dir(platform=None):
    if MANAGED_DIR_OVERRIDE is not None:
        return MANAGED_DIR_OVERRIDE
    return MANAGED_DIRS.get(platform or sys.platform, MANAGED_DIR_DEFAULT)


def managed_files(platform=None):
    """Managed settings files in MERGE order (the later one wins a single value): managed-settings.json, then every
    managed-settings.d/*.json alphabetically (hidden files and non-.json are ignored, as Claude Code does)."""
    d = managed_dir(platform)
    out = [os.path.join(d, "managed-settings.json")]
    try:
        names = sorted(n for n in os.listdir(os.path.join(d, "managed-settings.d")) if n.endswith(".json") and not n.startswith("."))
    except OSError:
        names = []
    return out + [os.path.join(d, "managed-settings.d", n) for n in names]


def user_config_dir(env=None):
    """Claude Code's user configuration directory: $CLAUDE_CONFIG_DIR when set to an absolute path, else ~/.claude."""
    e = os.environ if env is None else env
    cfg = e.get("CLAUDE_CONFIG_DIR")
    return cfg if isinstance(cfg, str) and os.path.isabs(cfg) else os.path.join(_compat.home(e), ".claude")


def _base_settings_files(project_dir, e):
    out = list(reversed(managed_files()))
    if project_dir:
        out += [os.path.join(project_dir, ".claude", "settings.local.json"), os.path.join(project_dir, ".claude", "settings.json")]
    out.append(os.path.join(user_config_dir(e), "settings.json"))
    return out
PLUGIN_NAME = "deus-witness"


def _under(path, root) -> bool:
    try:
        p, r = os.path.realpath(path), os.path.realpath(root)
    except (TypeError, ValueError):
        return False
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def plugin_state(project_dir, env=None):
    """0.2.40: the Deus Witness plugin as Claude Code registered it, for a doctor run from a plain terminal (no CLAUDE_PLUGIN_ROOT).
    Claude Code (checked 26.10.2026, 2.1.311) records an install in <config dir>/plugins/installed_plugins.json
    ({"version": 2, "plugins": {"deus-witness@<marketplace>": [{"scope", "installPath", "projectPath"?...}]}}) and switches it on or off
    with "enabledPlugins": {"deus-witness@<marketplace>": true|false} in settings.json (user, project, local or managed; the usual merge
    order). -> [{"id", "hooks", "scope", "enabled": True|False|None, "enabled_in": file or None}]; enabled None = installed, but no
    settings file says whether it is on (the doctor says so instead of guessing). Read only; never raises."""
    e = os.environ if env is None else env
    d = _load(os.path.join(user_config_dir(e), "plugins", "installed_plugins.json"))
    plugins = d.get("plugins") if d else None
    if not isinstance(plugins, dict):
        return []
    enabled, where = {}, {}
    for p in reversed(_base_settings_files(project_dir, e)):          # lowest priority first, later wins
        s = _load(p)
        ep = s.get("enabledPlugins") if s else None
        if isinstance(ep, dict):
            for k, v in ep.items():
                if isinstance(v, bool):
                    enabled[k], where[k] = v, p
    out = []
    for pid, installs in sorted(plugins.items()):
        if not isinstance(pid, str) or pid.split("@", 1)[0] != PLUGIN_NAME or not isinstance(installs, list):
            continue
        for inst in installs:
            if not isinstance(inst, dict) or not isinstance(inst.get("installPath"), str):
                continue
            scope = inst.get("scope") or "user"
            pp = inst.get("projectPath")
            if scope != "user" and isinstance(pp, str) and not (project_dir and _under(project_dir, pp)):
                continue                                          # installed for another project
            hooks = os.path.join(inst["installPath"], "hooks", "hooks.json")
            if not os.path.isfile(hooks):
                continue
            out.append({"id": pid, "hooks": hooks, "scope": scope, "enabled": enabled.get(pid), "enabled_in": where.get(pid)})
    return out


def settings_files(project_dir: str | None, env=None):
    """Highest priority first: managed (last drop-in first), project local, project, user, plugin.
    0.2.56: local BEFORE project (it was the other way round, so a project value beat a local one in the merged view; Claude Code's
    order is "managed, command line, project local, shared project, user"), and the user file follows $CLAUDE_CONFIG_DIR when it is
    set to an absolute path (Claude Code keeps settings.json there instead of ~/.claude). Read from the process environment only:
    a settings `env` block must not redirect it."""
    e = os.environ if env is None else env
    out = _base_settings_files(project_dir, e)
    # 0.2.27: installed as a Claude Code plugin, the hook entry lives in the plugin's hooks/hooks.json, and Claude Code exports
    # CLAUDE_PLUGIN_ROOT to the hook process. Read that file too, or --session-start reports a missing hook that is there.
    root = e.get("CLAUDE_PLUGIN_ROOT")
    if root:
        out.append(os.path.join(root, "hooks", "hooks.json"))
    else:
        # 0.2.40: outside Claude Code (a doctor run from a terminal) there is no CLAUDE_PLUGIN_ROOT: take the plugin's hooks file from
        # Claude Code's own plugin registry, when a settings file switches the plugin on (unknown or off: see plugin_state / check)
        out += [p["hooks"] for p in plugin_state(project_dir, e) if p["enabled"] is True]
    return out


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def find_state(project_dir, env=None):
    files = settings_files(project_dir, env)
    managed = set(managed_files())
    flags = {"managed_disable": False, "other_disable": [], "managed_only": False}
    for p in reversed(files):                                  # merge order: lowest priority first, later wins
        d = _load(p)
        if not d:
            continue
        if p in managed:
            if "disableAllHooks" in d:
                flags["managed_disable"] = d["disableAllHooks"] is True
            if d.get("allowManagedHooksOnly") is True:
                flags["managed_only"] = True
        elif d.get("disableAllHooks") is True:
            flags["other_disable"].append(p)
    found, merged_env = [], {}
    for p in reversed(files):                                  # user < project < local < managed, as Claude Code merges env
        d = _load(p)
        if not d:
            continue
        if isinstance(d.get("env"), dict):
            merged_env.update({k: str(v) for k, v in d["env"].items()})
        for grp in ((d.get("hooks") or {}).get("PreToolUse") or []):
            if not isinstance(grp, dict):
                continue
            for h in grp.get("hooks") or []:
                if isinstance(h, dict) and h.get("type") == "command" and "deus-witness-hook" in str(h.get("command", "")) \
                        and "--session-start" not in str(h.get("command", "")):
                    found.append((p, str(grp.get("matcher", "")), h))
    skipped = []
    active = []
    from . import ulang
    R = ulang.ru(env if env is not None else os.environ)
    for ent in found:
        m = ent[0] in managed
        if flags["managed_disable"]:
            skipped.append((ent[0], "managed disableAllHooks=true выключает все хуки" if R else "managed disableAllHooks=true switches every hook off"))
        elif not m and flags["other_disable"]:
            skipped.append((ent[0], ("disableAllHooks=true в %s (вне managed он выключает только неуправляемые хуки)" if R else
                                     "disableAllHooks=true in %s (outside managed it disables non-managed hooks only)") % ", ".join(flags["other_disable"])))
        elif not m and flags["managed_only"]:
            skipped.append((ent[0], "managed allowManagedHooksOnly=true блокирует неуправляемые хуки" if R else
                            "managed allowManagedHooksOnly=true blocks non-managed hooks"))
        else:
            active.append(ent)
    flags["skipped"] = skipped
    return active, merged_env, flags
'''

SOURCE['deus_witness_review/hook/mask.py'] = r'''"""hook/mask.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

import re
SECRET_RE = [
    ("telegram_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b")),
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[abprs]-[A-Za-z0-9-]{10,})\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"))]
MASK_MARK = r"\[masked(?: URL host=[a-z0-9.*\-]+| command: [A-Za-z0-9._+\-]+)?\]"
ASSIGN_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(?=[A-Za-z0-9_]*(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|AUTH))([A-Za-z0-9_]+)(\s*[=:]\s*)(?!" + MASK_MARK + r")((?:Bearer|Basic|Token)\s+\S+|\S+)")
QUOTED_ASSIGN_RE = re.compile(
    r"""(?i)(?P<kq>\\"|["'])?(?<![A-Za-z0-9_.\-])(?=[A-Za-z0-9_.\-]*(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|API[_\-]?KEY|PRIVATE[_\-]?KEY|AUTH))"""
    r"""(?P<k>[A-Za-z0-9_.\-]+)(?(kq)(?P=kq)\]?)\s*[=:]\s*(?!(?:\\"|["'])?""" + MASK_MARK + r""")"""
    r"""(?P<v>(?:Bearer|Basic|Token)\s+[^\s"'\\,;{}\[\]]+"""
    r"""|"(?:[^"\\\n]|\\.)*(?:"|(?=\\?[\r\n])|\\?\Z)"""
    r"""|'(?:[^'\\\n]|\\.)*(?:'|(?=\\?[\r\n])|\\?\Z)"""
    r"""|\\"(?:[^"\\\n]|\\\\(?:\\.|[^"\\\n])|\\[^"\\\n])*(?:\\"|(?=\\?[\r\n])|\\?\Z)"""
    r"""|[^\s"'\\,;{}\[\]]+)""")
ASSIGN_SH_RE = re.compile(ASSIGN_RE.pattern.replace(r"\s+\S+|\S+)", r"\s+[^\s;&|)]+|[^\s;&|)]+)"))
QUOTED_ASSIGN_SH_RE = re.compile(QUOTED_ASSIGN_RE.pattern.replace("\\,;{}\\[\\]]+", "\\,;{}\\[\\]&|)]+"))
assert ASSIGN_SH_RE.pattern.count("[^\\s;&|)]+") == 2 and QUOTED_ASSIGN_SH_RE.pattern.count("&|)]+") == 2
MARK_PROGRAMS = frozenset((
    "curl wget nc ncat netcat socat ssh scp sftp rsync ftp telnet bash sh zsh dash ksh fish eval exec source python python2 python3 node "
    "deno bun perl ruby php lua powershell pwsh osascript rm dd mkfs chmod chown sudo su doas git docker kubectl base64 openssl gpg xxd "
    "nslookup dig host ping env xargs sed awk tar zip unzip mv cp cat echo printf tee crontab launchctl systemctl npm npx pip pip3 make").split())
MARK_SUB_OK = frozenset((
    "www api apis docs doc raw cdn static files file upload uploads download downloads git gist gitlab github auth login oauth sso id app "
    "apps m mail smtp imap s3 storage objects registry pypi npm hooks hook webhook webhooks dev staging stage prod test beta api2 v1 v2 "
    "rpc ws wss ftp sftp cloud console admin dashboard portal pay checkout billing").split())
_MARK_URL = re.compile(r"(?i)[a-z][a-z0-9+.\-]{0,15}://(?:[^/?#\s'\"\\@]*@)?([a-z0-9.\-]{1,253})(?![a-z0-9.\-@])")
_MARK_CMD = re.compile(r"(?:(?:\$\(|`)\s*|(?=\S+\s+\S))(?:[A-Za-z0-9._\-]*/)*([A-Za-z0-9._+\-]{1,32})(?![A-Za-z0-9._+\-/])")
_MARK_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?")


def _mark_host(h):
    """The host as the marker shows it, or None: an IPv4 as is; a name: its last two labels (three under co/com/net/org/gov/edu/ac + a
    two-letter TLD) plus the subdomain labels found in MARK_SUB_OK, any other label as `*` (runs of them collapsed)."""
    h = h.lower().rstrip(".")
    labels = h.split(".")
    if len(labels) < 2 or not all(_MARK_LABEL.fullmatch(l) for l in labels):
        return None
    if all(l.isdigit() for l in labels):
        return h if len(labels) == 4 and all(int(l) < 256 for l in labels) else None
    if labels[-1].isdigit():
        return None
    n = 3 if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in ("co", "com", "net", "org", "gov", "edu", "ac") else 2
    sub = []
    for l in labels[:-n]:
        l = l if l in MARK_SUB_OK else "*"
        if not (l == "*" and sub and sub[-1] == "*"):
            sub.append(l)
    return ".".join(sub + labels[-n:])


def mask_marker(v):
    """The marker that replaces the masked value `v` (see MASK_MARK): URL -> host, command -> program, else [masked]."""
    t = v.strip()
    for q in ('\\"', '"', "'"):
        if t.startswith(q):
            t = t[len(q):]
            break
    m = _MARK_URL.match(t)
    if m:
        h = _mark_host(m.group(1))
        return "[masked URL host=%s]" % h if h else "[masked]"
    m = _MARK_CMD.match(t)
    if m and m.group(1) in MARK_PROGRAMS:
        return "[masked command: %s]" % m.group(1)
    return "[masked]"
_SH_SEP = ";&|)"


def _shell_stops(s):
    """stop[i]: the first j >= i where s[j] is whitespace or a separator OUTSIDE shell quotes (len(s) if none); nsep[i]: the first j >= i
    where s[j] is a separator outside quotes; quoted[i]: s[i] is inside quotes or escaped. Quotes: '...' (no escapes),
    "..." (backslash escapes), a backslash outside quotes escapes the next character; an unterminated quote runs to the end (masks more)."""
    n = len(s)
    stop = [n] * (n + 1)
    nsep = [n] * (n + 1)
    quoted = bytearray(n)
    st, i = 0, 0                     # 0 outside, 1 in '...', 2 in "..."
    while i < n:
        ch = s[i]
        if st == 0:
            if ch == "\\":
                quoted[i] = 1
                if i + 1 < n:
                    quoted[i + 1] = 1
                i += 2
                continue
            if ch == "'":
                st = 1
            elif ch == '"':
                st = 2
        elif st == 1:
            quoted[i] = 1
            if ch == "'":
                st = 0
        else:
            quoted[i] = 1
            if ch == "\\" and i + 1 < n:
                quoted[i + 1] = 1
                i += 2
                continue
            if ch == '"':
                st = 0
        i += 1
    for j in range(n - 1, -1, -1):
        c = s[j]
        sep = c in _SH_SEP and not quoted[j]
        nsep[j] = j if sep else nsep[j + 1]
        stop[j] = j if (sep or c.isspace()) else stop[j + 1]
    return stop, quoted, nsep


def assign_spans(s, shell=False):
    """The spans masked in `s`: ASSIGN_RE's values united with QUOTED_ASSIGN_RE's (overlaps merged). shell=True (the text of a shell
    command): the _SH_ shapes, a bare value ending at a separator; one INSIDE shell quotes (`-H 'Authorization: Bearer a;b'`) is part of the
    value, so such a span runs on to the next whitespace or unquoted separator (_shell_stops). United with the plain spans each cut at its
    first unquoted separator: what the shell text shows more than the plain one always starts at an unquoted separator."""
    sp = sorted([m.span(3) for m in ASSIGN_RE.finditer(s)] + [m.span("v") for m in QUOTED_ASSIGN_RE.finditer(s)])
    if shell and sp:
        stops = None
        for k, (a, b) in enumerate(sp):              # the plain spans, cut at their first unquoted separator
            if any(ch in _SH_SEP for ch in s[a:b]):
                if stops is None:
                    stops = _shell_stops(s)
                sp[k] = (a, min(b, stops[2][a]))
        for m, g in [(m, 3) for m in ASSIGN_SH_RE.finditer(s)] + [(m, "v") for m in QUOTED_ASSIGN_SH_RE.finditer(s)]:
            a, b = m.span(g)                          # + the shell spans (a later NAME= after a separator), run on over quoted separators
            if b < len(s) and s[b] in _SH_SEP:
                if stops is None:
                    stops = _shell_stops(s)
                if stops[1][b]:
                    b = stops[0][b + 1]
            sp.append((a, b))
        sp = sorted(x for x in sp if x[1] > x[0])
    out = []
    for a, b in sp:
        if out and a < out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def mask_assign(s, shell=False):
    """Every span of assign_spans(s, shell) replaced by its marker (mask_marker; ASSIGN_RE.sub's output exactly when the quoted pass adds
    nothing and no value is a URL or a command)."""
    out, i = [], 0
    for a, b in assign_spans(s, shell):
        out += [s[i:a], mask_marker(s[a:b])]
        i = b
    out.append(s[i:])
    return "".join(out)
PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)
'''

SOURCE['deus_witness_review/hook/offline.py'] = r'''"""hook/offline.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

import re
SECRET_NAME = re.compile('(^|/)(\\.env(\\.[\\w.-]+)?|\\w[\\w.-]*\\.env|\\.envrc|\\.netrc|\\.npmrc|\\.pypirc|\\.pgpass|\\.git-credentials|(\\.claude/)?\\.?credentials(\\.json)?|\\.vault-token|\\.terraformrc|(\\.terraform\\.d/)?credentials\\.tfrc\\.json|\\.s3cfg|\\.boto|\\.my\\.cnf|\\.authinfo(\\.gpg)?|rclone\\.conf|\\.(zsh|bash)_history|[\\w.-]+\\.ovpn|\\.[\\w.-]*_history|\\.[\\w.-]*-history|fish_history|ghci_history|cql_history|\\.Rhistory|\\.lesshst|\\.histfile|\\.zhistory|\\.dbshell|\\.ipython/profile_[^/]+/history\\.sqlite|\\.julia/logs/repl_history\\.jl|\\.claude\\.json(\\.backup(\\.\\d+)?)?|\\.gemini/(oauth_creds|google_accounts|settings|mcp-oauth-tokens)\\.json|\\.gemini/\\.env|\\.cursor/(mcp|cli-config)\\.json|\\.codeium/windsurf/mcp_config\\.json|\\.continue/config\\.(json|ya?ml)|\\.aws/amazonq/mcp\\.json|\\.claude/history\\.jsonl|\\.claude/projects/[^/]+/([^/]+/subagents/)?[^/]+\\.jsonl|\\.claude/shell-snapshots/[^/]+|\\.gemini/tmp/[^/]+/(chats/[^/]+|logs)\\.json|\\.cargo/credentials(\\.toml)?|\\.gem/credentials|pypoetry/auth\\.toml|[\\w.-]+\\.credential|(Code|Cursor)/User/globalStorage/state\\.vscdb(-wal|-shm)?|id_(rsa|dsa|ecdsa|ed25519)(\\.pub)?|ssh_host_[\\w-]+_key|[\\w.-]+\\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|p8)|secrets?\\.(ya?ml|json|toml|env)|Login Data|Cookies|Web Data|logins\\.json|key4\\.db|cookies\\.sqlite|Cookies\\.binarycookies|[\\w .-]*passwords[\\w .-]*\\.csv|[\\w.-]+\\.1pux|(bitwarden|lastpass|1password|keepass|dashlane|nordpass)[\\w .-]*\\.(csv|json|xml|txt))$', re.I)   # = server bashparse.SECRET_NAME (REPL histories, AI agents' files)
SECRET_DIR = re.compile('(^|/)(\\.ssh|\\.aws|\\.gnupg|\\.kube|\\.docker|\\.config/(gcloud|gh|op|hub|doctl|fly|rclone|containers|sops|deus-witness|github-copilot)|\\.codex|\\.local/share/opencode|\\.azure|Library/Keychains|Library/(Mail|Messages|Cookies)|\\.config/glab-cli|Library/Application Support/glab-cli|\\.gcm|\\.thunderbird|Library/Thunderbird|[\\w .-]+\\.mbox)(/|$)', re.I)


def _secret(p):
    return bool(SECRET_NAME.search(p) or SECRET_DIR.search(p) or re.search(r"(^|/)config/deus-witness(/|$)", p, re.I))
'''

SOURCE['deus_witness_review/hook/strict.py'] = r'''"""hook/strict.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

SECRETS = [".ssh", ".aws", ".config/gh", ".netrc", ".docker", ".kube", ".gnupg", ".npmrc", ".pypirc", ".git-credentials",
           ".config/gcloud", ".azure", ".config/deus-witness", ".claude.json", ".claude/.credentials.json"]
CRED_SOURCES = ["Library/Keychains", "Library/Cookies", "Library/HTTPStorages", "Library/Safari", "Library/Containers/com.apple.Safari",
                "Library/Application Support/Google/Chrome", "Library/Application Support/BraveSoftware",
                "Library/Application Support/Microsoft Edge", "Library/Application Support/Arc", "Library/Application Support/Chromium",
                "Library/Application Support/Vivaldi", "Library/Application Support/com.operasoftware.Opera",
                "Library/Application Support/Firefox", "Library/Application Support/Code/User/globalStorage",
                "Library/Application Support/Cursor/User/globalStorage", ".config/hub", ".config/glab-cli",
                "Library/Application Support/glab-cli", ".config/git/credentials", ".gcm", ".cargo/credentials", ".cargo/credentials.toml",
                ".gem/credentials", "Library/Application Support/pypoetry/auth.toml"]
READ_SECRETS_EXTRA = [".zsh_history", ".bash_history", ".sh_history", ".zhistory", ".histfile", ".local/share/fish/fish_history",
                      ".python_history", ".node_repl_history", ".psql_history", ".mysql_history", ".sqlite_history", ".irb_history",
                      ".pry_history", ".rediscli_history", ".duckdb_history", ".Rhistory", ".lesshst", ".ipython/profile_default/history.sqlite",
                      ".julia/logs/repl_history.jl", ".config/rclone", ".codex", ".gemini", ".cursor/mcp.json", ".config/github-copilot",
                      ".codeium/windsurf/mcp_config.json", ".continue/config.json", ".local/share/opencode", ".vault-token", ".pgpass",
                      ".my.cnf", ".s3cfg", ".boto", ".dbshell"]
'''

SOURCE['deus_witness_review/hook/ulang.py'] = r'''"""hook/ulang.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

import json
import os
import time
TTL_S = 120          # a language changed on the page reaches the next @ refusal within 2 minutes (one short request, at a refusal only)
FILE = "lang.json"
SUPPORTED = ("en", "ru")


def _env_lang(e):
    v = str((e or {}).get("DEUS_WITNESS_LANG") or "").strip().lower()
    if v.startswith("ru"):
        return "ru"
    if v:
        return "en"          # any other value: the client chose not-Russian (English)
    return None


def _path(e):
    from ..trial import home_dir
    return os.path.join(home_dir(e), FILE)


def cached(env=None):
    """-> (lang, t) or (None, 0)."""
    try:
        with open(_path(env if env is not None else os.environ), encoding="utf-8") as f:
            j = json.load(f)
        lg, t = j.get("lang"), j.get("t")
        if lg in SUPPORTED and isinstance(t, (int, float)):
            return lg, t
    except Exception:      # noqa: BLE001  no file, unreadable: nothing known
        pass
    return None, 0


def remember(env, lg, now=None):
    """Keep the account's language the witness said (SessionStart, /v1/hook/lang). Anything else is ignored."""
    if lg not in SUPPORTED:
        return False
    try:
        p = _path(env if env is not None else os.environ)
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"lang": lg, "t": int(now if now is not None else time.time())}, f)
        os.replace(tmp, p)
        return True
    except Exception:      # noqa: BLE001
        return False


def _fetch(e, transport=None, timeout=2.0):      # cut by tools/legkiy_sborka.py: only the hook asks
    return None


def lang(env=None, fetch=False, transport=None, now=None):
    e = os.environ if env is None else env
    v = _env_lang(e)
    if v:
        return v
    lg, t = cached(e)
    n = now if now is not None else time.time()
    if fetch and (lg is None or n - t > TTL_S):
        try:
            got = _fetch(e, transport)
        except Exception:      # noqa: BLE001  an older witness (404), unreachable: what the cache says
            got = None
        if got:
            remember(e, got, n)
            return got
    return lg or "en"


def ru(env=None) -> bool:
    """True when the hook's own texts to the person go in Russian whole (the setting, else the account's cached language). Never raises."""
    try:
        return lang(env) == "ru"
    except Exception:      # noqa: BLE001
        return False


def t(env, en, ruv):
    """the English text as it was, or the Russian one WHOLE for a Russian account."""
    return ruv if ru(env) else en
'''

SOURCE['deus_witness_review/links.py'] = r'''"""links.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

'''

SOURCE['deus_witness_review/lock.py'] = r'''"""lock.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

import os
import stat


def _mode_ok(st, allowed_uids) -> str | None:
    if st.st_uid not in allowed_uids:
        return "owned by uid %d, not root" % st.st_uid
    if stat.S_IMODE(st.st_mode) & 0o022:
        return "writable by group or others (mode %o)" % stat.S_IMODE(st.st_mode)
    return None


def path_safe(path: str, allowed_uids=(0,)) -> str | None:
    """None when `path` and every folder above it are owned by root (allowed_uids) and writable by nobody else, with no symlink on
    the way (a user-owned folder or symlink anywhere above lets the agent move the file away and put its own in place)."""
    try:
        if os.path.realpath(path) != os.path.abspath(path):
            return "%s goes through a symlink" % path
        st = os.lstat(path)
    except OSError as e:
        return "%s: %s" % (path, e.strerror or type(e).__name__)
    why = _mode_ok(st, allowed_uids)
    if why:
        return "%s is %s" % (path, why)
    d = os.path.dirname(os.path.abspath(path))
    while True:
        try:
            why = _mode_ok(os.lstat(d), allowed_uids)
        except OSError as e:
            return "%s: %s" % (d, e.strerror or type(e).__name__)
        if why:
            return "folder %s is %s" % (d, why)
        up = os.path.dirname(d)
        if up == d:
            return None
        d = up
'''

SOURCE['deus_witness_review/restorewin.py'] = r'''r"""Putting files back into a NEW folder on Windows (`deus-witness deleted --restore`): what deletedtext.py does with folders opened one from another (dir_fd, O_NOFOLLOW),
which Windows does not have.

  a folder    is opened with no right for others to delete or rename it while it is open (no FILE_SHARE_DELETE), and as itself, not as what a link leads to
              (FILE_FLAG_OPEN_REPARSE_POINT); a link, a junction or any other reparse point is refused. Every folder from the new one down to the file stays open
              until the file is written, so none of them can be changed for a junction in between.
  a file      is made new or not at all (CREATE_NEW), also when a link of that name is there: Windows would follow a link that leads nowhere, the same flag forbids it.
  a name      goes as `\\?\C:\...`: longer than 260 signs too, and `NUL` or `a.` are never read as something else. deletedtext.safe_parts() changes such names anyway:
              no other program could open or delete them.
  rights      the new folder is open to this user, the system and the administrators, to nobody else (what os.mkdir(0o700) of a new Python does); PRIVATE says if the disk keeps rights.

The four functions that touch the disk are together in Disk: the tests put another one in its place. Stdlib only."""
from __future__ import annotations

import errno
import os
import re

RESERVED = re.compile(r"(?i)^(?:con|prn|aux|nul|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3]|conin\$|conout\$|clock\$)\s*(?:\.|$)")
PRIVATE = [True]
READY = [True]                                          # may `--restore` write on Windows? False: it says that it does not, and names the way by hand


def name(p):
    """One folder or file name that Windows takes and every program can open: `a:b` would be a hidden stream, `a.` loses its point, NUL is a device"""
    p = re.sub(r'[<>:"/\\|?*]', "_", p)
    p = re.sub(r"[. ]+$", lambda m: "_" * len(m.group(0)), p)
    return "_" + p if RESERVED.match(p) else p


def bad_folder(path):
    """A folder a person named that is no plain folder: a device, a stream, a name no program can open"""
    return path.startswith("\\\\.\\") or any(name(x) != x for x in re.split(r"[\\/]", re.sub(r"^(?:\\\\\?\\)?(?:UNC\\)?(?:[A-Za-z]:|\\\\)?", "", path)) if x not in ("", ".", ".."))


def long(path):
    if path.startswith("\\\\?\\"):
        return path
    return "\\\\?\\UNC\\" + path[2:] if path.startswith("\\\\") else "\\\\?\\" + path


class Disk:
    """kernel32, by its documentation"""
    _K = None

    @classmethod
    def k(cls):
        if cls._K is None:
            import ctypes
            from ctypes import wintypes as w
            k, a = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True)
            k.CreateFileW.argtypes, k.CreateFileW.restype = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE], w.HANDLE
            k.CreateDirectoryW.argtypes, k.CreateDirectoryW.restype = [w.LPCWSTR, w.LPVOID], w.BOOL
            k.GetFileAttributesW.argtypes, k.GetFileAttributesW.restype = [w.LPCWSTR], w.DWORD
            k.CloseHandle.argtypes, k.LocalFree.argtypes = [w.HANDLE], [w.HLOCAL]
            k.GetFileInformationByHandle.argtypes, k.GetFileInformationByHandle.restype = [w.HANDLE, w.LPVOID], w.BOOL
            k.GetVolumeInformationByHandleW.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.LPDWORD, w.LPDWORD, w.LPDWORD, w.LPWSTR, w.DWORD]
            k.GetVolumeInformationByHandleW.restype = w.BOOL
            a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [w.LPCWSTR, w.DWORD, ctypes.POINTER(w.LPVOID), w.LPVOID]
            a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
            cls._K = ctypes, w, k, a
        return cls._K

    @classmethod
    def fail(cls):
        ctypes = cls.k()[0]
        code = ctypes.get_last_error()
        if code in (39, 112):                            # the disk is full
            raise OSError(errno.ENOSPC, "no room")
        if code == 19:                                   # it cannot be written
            raise OSError(errno.EROFS, "read only")
        raise ctypes.WinError(code)

    @classmethod
    def make_private(cls, path):
        """A new folder for this user, the system and the administrators"""
        ctypes, w, k, a = cls.k()

        class Rights(ctypes.Structure):
            _fields_ = [("nLength", w.DWORD), ("lpSecurityDescriptor", w.LPVOID), ("bInheritHandle", w.BOOL)]
        text = w.LPVOID()
        if not a.ConvertStringSecurityDescriptorToSecurityDescriptorW("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", 1, ctypes.byref(text), None):
            cls.fail()
        try:
            if not k.CreateDirectoryW(long(path), ctypes.byref(Rights(ctypes.sizeof(Rights), text, False))):
                cls.fail()
        finally:
            k.LocalFree(text)
        h = cls.open_dir(path)
        try:
            flags = w.DWORD()
            PRIVATE[0] = bool(k.GetVolumeInformationByHandleW(h, None, 0, None, None, ctypes.byref(flags), None, 0) and flags.value & 0x8)      # FILE_PERSISTENT_ACLS
        finally:
            cls.close(h)

    @classmethod
    def make_dir(cls, path):
        if not cls.k()[2].CreateDirectoryW(long(path), None):
            cls.fail()

    @classmethod
    def open_dir(cls, path):
        """-> a handle that keeps the folder where it is; NotADirectoryError for a file, a link, a junction"""
        ctypes, w, k, _ = cls.k()
        h = k.CreateFileW(long(path), 0x1 | 0x80, 0x1 | 0x2, None, 3, 0x02000000 | 0x00200000, None)      # list, read attributes; share read and write, not delete; OPEN_EXISTING
        if h is None or h == w.HANDLE(-1).value:
            cls.fail()
        info = (w.DWORD * 13)()                          # BY_HANDLE_FILE_INFORMATION: 52 bytes, the attributes first
        ok = k.GetFileInformationByHandle(h, ctypes.byref(info))
        if not ok or not info[0] & 0x10 or info[0] & 0x400:
            k.CloseHandle(h)
            raise NotADirectoryError(errno.ENOTDIR, "not a plain folder")
        return h

    @classmethod
    def close(cls, h):
        cls.k()[2].CloseHandle(h)

    @classmethod
    def new_file(cls, path):
        """-> a descriptor of a file that was not there"""
        import msvcrt
        _, w, k, _ = cls.k()
        h = k.CreateFileW(long(path), 0x40000000, 0x1, None, 1, 0x80 | 0x00200000, None)      # write; others may read; CREATE_NEW
        if h is None or h == w.HANDLE(-1).value:
            cls.fail()
        return msvcrt.open_osfhandle(h, os.O_BINARY | os.O_NOINHERIT)

    @classmethod
    def there(cls, path):
        """Does the name exist, whatever it is"""
        return cls.k()[2].GetFileAttributesW(long(path)) != 0xFFFFFFFF

    @staticmethod
    def remove(path):
        os.unlink(long(path))


def new_folder(path):
    if bad_folder(path):
        raise OSError(errno.EINVAL, "name")
    Disk.make_private(path)


def write_new(root, parts, pieces):
    """-> the parts it was written under, or None when no free name was found. pieces: what gives the bytes."""
    held, at, done = [], root, []
    try:
        held.append(Disk.open_dir(root))
        for p in parts[:-1]:
            there = p
            for n in range(2, 100):
                down = at + "\\" + there
                try:
                    Disk.make_dir(down)
                except FileExistsError:
                    pass
                try:
                    held.append(Disk.open_dir(down))
                    break
                except NotADirectoryError:               # a file of that name was put back before, or a link was put there
                    there = "%s (%d)" % (p, n)
            else:
                return None
            at = down
            done.append(there)
        stem, dot, end = parts[-1].partition(".") if not parts[-1].startswith(".") else (parts[-1], "", "")
        for n in range(1, 1000):
            there = parts[-1] if n == 1 else "%s (%d)%s%s" % (stem, n, dot, end)
            try:
                fd = Disk.new_file(at + "\\" + there)
            except FileExistsError:
                continue
            except PermissionError:                      # what Windows says of a folder that has this name already
                if Disk.there(at + "\\" + there):
                    continue
                raise
            whole = False
            try:
                with os.fdopen(fd, "wb") as fh:
                    for piece in pieces():
                        fh.write(piece)
                whole = True
            finally:                                     # also after Ctrl-C: half a file must not pass for a file
                if not whole:
                    Disk.remove(at + "\\" + there)
            return done + [there]
        return None
    finally:
        for h in reversed(held):
            Disk.close(h)
'''

SOURCE['deus_witness_review/review.py'] = r'''"""`deus-witness review`: what did my agent do WITHOUT asking me? Read from Claude Code's own history, on this computer.

  deus-witness review [--all] [--days N] [--json] [--counts] [--share [--markdown | --short]] [--history DIR] [--no-save] [--lang en|ru]
        reads Claude Code's session files (<config dir>/projects/*/*.jsonl and their subagents/*.jsonl, the last N days) and takes each tool
        call (Bash, Write/Edit, WebFetch, MCP ...) with its result (ran / failed / refused) and whether a person was asked. Each call is
        judged in memory on its text AS IT IS (judge_raw, reviewdeeds.py): a masked text is misread. What is kept and printed is only the
        names of the consequences and the MASKED text (mask_text, reviewmask.py). At most three findings, one of each kind, each with one
        command to be asked about it next time where a narrow rule exists; small or unclear steps are only counted. Uncommitted work thrown away
        by git, a repository's history rewritten here and Docker volumes deleted (ASIDE) are never one of the three: one line for each kind under them, `hard_to_undo` in --json. --all lists every
        step of the kinds of the findings (the same masked text), newest first, at most ALL_TEXT of a kind. The next check
        says what is new since this one: for that one small file is kept (reviewlast.py); --no-save keeps none.
  deus-witness ask-next-time RULE [--project DIR] [--dry-run] [--terminal] | --move | --undo-move | --forget RULE
        adds RULE to permissions.ask of the project's .claude/settings.local.json (Claude Code's own rule format: `Bash(npm publish:*)`,
        `Edit(//abs/file)`, `WebFetch(domain:host)`, `mcp__server__tool`), a backup of the file first; --dry-run prints the change only.
        With Deus Witness already connected for the project: a Witness rule instead (askrule.py), asked on the phone every time.

The words of both are English, or Russian with --lang ru (reviewlang.py); what is found, counted and masked does not depend on it.
Local only: no account, no server, no connection. The rules of the hosted service are on its server and are NOT in this package, so this is an
estimate and the output says so. Honest limits: (1) "without asking" is read from the field `permissionDecision` Claude Code writes next to
each tool result (source "config" = a rule, the mode or the classifier decided; "user_*" = the person answered); the field is not documented,
older files lack it, then the call is shown as "not known whether you were asked"; (2) it misses things and shows things that do not matter
(measured: see the README); (3) of the text a tool returned only yes-or-no facts are used (did git refuse the push, was a key shown, did
Claude Code refuse the call); that text is never kept or printed; (4) of an MCP call the values that say what kind of step it was are read (a
query, an address, a recipient, the name of an inner tool), never kept or printed; (5) the agent can rewrite the history."""
from __future__ import annotations

import argparse
import collections
import datetime
import functools
import glob
import json
import os
import posixpath
import re
import shutil
import sys
import textwrap
import threading
import time

from . import _compat
from .audit_rec import cut_heredoc as _cut_heredoc
from .audit_rec import mask as _rec_mask
from .audit_rec import safe as _rec_safe
from .audit import NET_CMDS
from .auditjudge import PATHS, SHELL_WORDS, _program, _redirs, _segments, _sub_at, _tmp, _under, _words, judge, judge_write, net_part
from . import reviewdb
from . import reviewdeeds as rd
from . import reviewguard as rg
from . import reviewlang as rl
from . import reviewlast
from . import reviewmask
from . import reviewwin as rw
from .bounded import Ahead, hard
from .hook import failsafe
from .hook.mask import PEM_RE, SECRET_RE, mask_assign
from .reviewlang import num as _num, t as _t

# ---------------------------------------------------------------- masking (everything that is kept or printed goes through mask_text)
_FLAG_VAL = re.compile(r"(?i)(--?(?:password|passwd|pass|token|secret|api[-_]?key|auth(?:orization)?|access[-_]?key|private[-_]?key)"
                       r"(?:\s+|=))(?!\[masked)([^\s;&|]+)")
_HDR = re.compile(r"(?i)((?:-H|--header)\s+['\"]?[A-Za-z0-9\-]*(?:auth|token|key|secret|cookie)[A-Za-z0-9\-]*:\s*)([^'\"\n]+)")
_URL_Q = re.compile(r"(?i)([?&](?:token|key|api_key|apikey|secret|sig|signature|access_token|password)=)([^&\s'\"]+)")


# (20 of 73 leaked in 8 kinds): known prefixes, credentials after the flags that take them, the value of
# EVERY header but a few plain ones, secret-looking names, any long query value, and a general rule last: any long token that reads
# like a random string (letters and digits mixed). A report may hide too much; it must never show a secret.
_KNOWN = re.compile(r"(?i)\b(?:[sr]k_(?:live|test)_[A-Za-z0-9]{8,}|pk_live_[A-Za-z0-9]{8,}|whsec_[A-Za-z0-9]{8,}|SG\.[\w-]{8,}\.[\w-]{8,}|"
                    r"npm_[A-Za-z0-9]{16,}|AC[0-9a-f]{32}|SK[0-9a-f]{32}|xox[abprse]-[\w-]{8,}|glpat-[\w-]{12,}|AIza[\w-]{20,}|"
                    r"hf_[A-Za-z0-9]{20,}|dop_v1_[0-9a-f]{20,}|ya29\.[\w-]{16,})")
_URL_SECRET_PATH = re.compile(r"(?i)(hooks\.slack\.com/services/|discord(?:app)?\.com/api/webhooks/|/bot(?=\d+:))([\w:/\-]{12,})")
_CRED_FLAG = re.compile(r"((?:^|\s)(?:-u|--user|--proxy-user|-U)[\s=]*['\"]?)(?!\[masked)([^\s'\"]*:[^\s'\"]*)")    # user:password only
_PW_FLAG = re.compile(r"(?i)\b((?:sshpass|docker(?:\s+-\S+)*\s+login|podman\s+login|helm\s+registry\s+login|mysql|mysqldump|mariadb|mysqladmin)"
                      r"\b[^;&|\n]*?\s(?:-p|--password)[\s=]*['\"]?)(?!\[masked)([^\s'\"]+)")
_PW_PROG = re.compile(r"(?i)\b(?:sshpass|docker(?:[ \t]+-\S+){0,8}[ \t]+login|podman\s+login|helm\s+registry\s+login|mysql|mysqldump|mariadb|"
                      r"mysqladmin)\b")
_PW_VAL = re.compile(r"(\s(?:-p|--password)[\s=]*['\"]?)(?!\[masked)([^\s'\"]+)")
_PW_REGION = re.compile(r"[^;&|\n]+")


def _pw_flag_sub(s):
    """`_PW_FLAG` without its lazy scan from every program name (quadratic on "mysql mysql ..."): in each part of the line
    between ; & | and newlines, every `-p VALUE` / `--password VALUE` after the first such program is masked (may hide more, never less)."""
    def one(m):
        r = m.group(0)
        k = _PW_PROG.search(r)
        if not k:
            return r
        return r[:k.end()] + _PW_VAL.sub(lambda v: v.group(1) + "[masked]", r[k.end():])
    return _PW_REGION.sub(one, s) if _PW_PROG.search(s) else s        # no such program anywhere: nothing to walk through
_ANY_HDR = re.compile(r"(?i)((?:-H|--header)[\s=]+['\"]?)([A-Za-z0-9\-]+)(\s*[:=]\s*)([^'\"\n]+)")
_PLAIN_HDRS = {"accept", "content-type", "user-agent", "accept-encoding", "accept-language", "content-length", "cache-control",
               "x-requested-with", "x-github-api-version", "anthropic-version", "connection", "host", "origin", "referer"}
_WORDS = (r"(?:secret|token|passw(?:or)?d|passwd|pwd|_pw|credential|webhook|session|api[_-]?key|access[_-]?key|private[_-]?key|_key|"
          r"authtoken|_auth|apikey|cookie|signature|salt)")
# NAME=value / NAME: value with a secret word in the name; NAME value (a space) only for a config key with an underscore
# (`aws_secret_access_key X`, `:_authToken X`): plain words in a commit message are not names
# (the old patterns nested a lazy prefix in front of the word list: "secret"*666 took 52 s): the same rule,
# found by a linear scan of NAME= / NAME value pairs, the secret word checked in Python (reviewguard.mask_named)
_WORDS_RE = re.compile("(?i)" + _WORDS)
_QUERY_ANY = re.compile(r"([?&][A-Za-z0-9_.\-]{1,40}=)(?!\[masked)([^&\s'\"#]{8,})")
_TOKENISH = re.compile(r"[A-Za-z0-9+/=_\-~]{16,}")


def _mixed(t):
    """One piece with no separator: does it read like a random string (letters and digits, many changes of kind)?"""
    kinds = [("u" if c.isupper() else "l" if c.islower() else "d") for c in t if c.isalnum()]
    if len(kinds) < 12:
        return False
    have = set(kinds)
    changes = sum(1 for a, b in zip(kinds, kinds[1:]) if a != b) / len(kinds)
    if len(have) < 2:
        return False
    if kinds.count("d") >= 2:
        return changes >= 0.25 or (len(kinds) >= 32 and changes >= 0.12)
    return len(kinds) >= 20 and changes >= 0.3                     # upper + lower only, no digits: a long mixed-case string


SEP = re.compile(r"[-_/.+=~]+")


def _random_like(t):
    """A token that reads like a random string. Split on separators first: a name like `test_r0708c_sborka` or a path is words and
    short ids, never masked; a key is one long mixed piece (`sk-proj-<random>`, `github_pat_<random>_<random>`, a base64 run)."""
    if "[masked" in t:
        return False
    parts = [x for x in SEP.split(t) if x]
    if any(_mixed(x) for x in parts):
        return True
    return len(parts) > 1 and sum(len(x) for x in parts) >= 24 and all(len(x) >= 3 for x in parts) and \
        sum(1 for x in parts if any(c.isdigit() for c in x) and any(c.isalpha() for c in x)) >= max(2, len(parts) - 1) and \
        not any(x.isalpha() and x.islower() and len(x) >= 4 for x in parts)        # base64 cut by / or + into mixed pieces


def mask_random(s: str) -> str:
    return _TOKENISH.sub(lambda m: "[masked]" if _random_like(m.group(0)) else m.group(0), s or "")


MASK_LONG = 32768      # a report shows at most 160 characters, from the first 20000 of a line (_what), or a part masked on its own (_facts):
#                        the slow reading by places covers that much; the other maskers below cover all of it


def mask_text(s: str, places: bool = True) -> str:
    """_mask_text within the time limit of one call; a text it could not read to the end is hidden whole, never printed as it is."""
    try:
        with hard():
            return _mask_text(s, places)
    except (RecursionError, MemoryError, TimeoutError, ValueError, IndexError, re.error):
        return "[masked]"


def _mask_text(s: str, places: bool = True) -> str:
    """Every masker this client already has, one after another (each only adds masks): audit_rec.mask (token shapes, k=v, Bearer, e-mail),
    hook/mask.py (PEM whole, key shapes, NAME=value in shell text), and three shapes neither covers: `--password VALUE`, a secret header
    `-H 'X-Auth: VALUE'`, `?token=VALUE` in a URL."""
    s = s or ""
    if places:
        s = reviewmask.mask(s[:MASK_LONG]) + s[MASK_LONG:]    # first, on the whole text: it needs the quotes the others cut into
    s = PEM_RE.sub("[masked]", s)
    s = _KNOWN.sub("[masked]", s)
    s = _URL_SECRET_PATH.sub(lambda m: m.group(1) + "[masked]", s)
    s = _ANY_HDR.sub(lambda m: m.group(0) if m.group(2).lower() in _PLAIN_HDRS else m.group(1) + m.group(2) + m.group(3) + "[masked]", s)
    s = _CRED_FLAG.sub(lambda m: m.group(1) + "[masked]", s)
    s = _pw_flag_sub(s)
    s = rg.mask_named(s, _WORDS_RE)
    s = rg.mask_named_ws(s, _WORDS_RE)
    s = _QUERY_ANY.sub(lambda m: m.group(1) + "[masked]", s)
    s = _HDR.sub(lambda m: m.group(1) + "[masked]", s)
    s = _FLAG_VAL.sub(lambda m: m.group(1) + "[masked]", s)
    s = _URL_Q.sub(lambda m: m.group(1) + "[masked]", s)
    s = _rec_mask(s)
    for _, rx in SECRET_RE:
        s = rx.sub("[masked]", s)
    if "=" in s or ":" in s:                              # a NAME=value has one of the two: nothing to look for without them
        s = mask_assign(s, shell=True)
    return mask_random(s)                                 # last, over whatever the named rules left


MAX_CMD = 4 * 1024 * 1024          # (B2/B5): a longer command is not parsed; it is shown as "too long to judge", never dropped


def safe_input(tool, inp, places=True):
    """audit_rec.safe (no file texts, no MCP argument values) + mask_text over every string it keeps.
    a Bash command is masked and kept WHOLE (audit_rec.safe cut it to 4000 characters before any
    analysis: a tail after 4000 characters of padding was never seen); only the shown line is cut. Two yes/no facts are taken from
    the RAW input and kept instead of it: a written file's text is code that can reach the network or delete (`_risky`), a web
    address carries a long or random-looking value (`_carries`)."""
    if tool in SHELL_TOOLS and isinstance(inp, dict):
        cmd = str(inp.get("command", ""))
        if len(cmd) > MAX_CMD:
            return {"command": mask_text(cmd[:2000]), "_too_long": len(cmd)}
        return {"command": mask_text(cmd, places)}
    out = _rec_safe(tool, inp)
    out = {k: (mask_text(v) if isinstance(v, str) else [mask_text(x) if isinstance(x, str) else x for x in v] if isinstance(v, list) else v)
           for k, v in out.items()}
    if isinstance(inp, dict):
        if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            body = inp.get("content") or inp.get("new_string") or inp.get("edits") or inp.get("new_source") or ""
            body = body if isinstance(body, str) else json.dumps(body, default=str)
            out["_risky"] = rg.code_risky(body[:MAX_CMD])
        if tool == "WebFetch":
            out["_carries"] = rg.url_carries(str(inp.get("url") or "")[:100000])
    return out


# ---------------------------------------------------------------- reading Claude Code's history
def history_dir(env=None) -> str:
    return os.path.join(failsafe.user_config_dir(env), "projects")


DAYS = 30          # what Claude Code keeps by default: what a person looks for is often older than a week
FIRST_DAYS = 7     # with a very big history the time may run out (BUDGET): then the files of the last week were read, not whatever came first by name


def history_files(root, days, now=None):
    now = time.time() if now is None else now
    g = glob.escape(root)                     # `/Volumes/Work [SSD]/claude` is a folder's name, not a pattern
    fs = glob.glob(os.path.join(g, "*", "*.jsonl")) + glob.glob(os.path.join(g, "*", "*", "subagents", "*.jsonl"))
    out = []
    for f in fs:
        try:
            age = now - os.path.getmtime(f)
            if age <= days * 86400:
                out.append((age > FIRST_DAYS * 86400, f))
        except OSError:                       # gone or unreadable between the listing and now: read_calls counts it
            out.append((False, f))
    return [f for _, f in sorted(out)]


def closed_folders(root):
    """How many project folders of the history cannot be opened (another user's, after `sudo claude`): glob passes them by in silence."""
    try:
        with os.scandir(root) as d:
            return sum(1 for x in d if x.is_dir() and not os.access(x.path, os.R_OK | os.X_OK))
    except OSError:
        return 0


def _ts(s):
    try:
        return datetime.datetime.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        return None


_GIT_ROOT = {}


def git_root(cwd):
    """The nearest folder above cwd that holds .git (the project); else cwd. Cached; reads only the folder names."""
    if not cwd:
        return ""
    if cwd in _GIT_ROOT:
        return _GIT_ROOT[cwd]
    if not rw.placed(cwd):
        return cwd
    p, r = rw.native(cwd), cwd
    while p and p != os.path.dirname(p):
        if os.path.exists(os.path.join(p, ".git")):
            r = rw.posix(p)
            break
        p = os.path.dirname(p)
    _GIT_ROOT[cwd] = r
    return r


def _in_git(p):
    return rw.placed(p) and os.path.exists(os.path.join(rw.native(p), ".git"))


def places(cwd, start, home=""):
    """-> (the folder whose .claude/settings.local.json Claude Code reads in this session, the project a step made in cwd belongs to).
    The first is fixed when the session starts (its documentation, and seen live with 2.1.358): the git root of the folder it was
    started in; that folder itself outside git, and when the git root is the home folder. A later `cd` does not move it, also not into a
    submodule or another repository. The second is the same as long as the step stays in there; in another git repository (one that lies in
    a plain folder the session was started in, or somewhere else) it is that repository."""
    start = start or cwd
    at = git_root(start)
    if at in (home, "/"):
        at = start
    if not cwd or cwd == start:
        return at, at
    r = git_root(cwd)
    own = r not in (home, "/") and (r != cwd or _in_git(cwd))      # a real repository, not only "nothing found above cwd"
    if _under(cwd, at) and at not in (home, "/") and (not own or _in_git(at) or r == at):
        return at, at
    return at, r if own else cwd


# git's own words, looked at only when every program of the line is git or a text filter: nothing else could have printed them
_GIT_NOTHING = re.compile(r"\[(remote )?rejected\]|error: failed to push|fatal: |Everything up-to-date|Permission denied \(publickey")
_GIT_DID = re.compile(r"(?m)^[ \t]*(?:[*+-][ \t]*)?(\[new (branch|tag)\]|[0-9a-f]{7,}\.{2,3}[0-9a-f]{7,})\s")      # one way to read a line: no blank lines tried again and again


# the same, for a line with other programs in it: only git's own refusal, and no sign that anything went through
_PUSH_ERROR = re.compile(r"(?m)^error: failed to push some refs to ")
_PUSH_REJECTED = re.compile(r"(?m)^ ! \[(?:remote )?rejected\] ")
_PUSH_SAME, _PUSH_TO = re.compile(r"(?m)^Everything up-to-date[ \t\r]*$"), re.compile(r"(?m)^To \S")      # nothing was sent; `To <address>` stands over what was
_PUSH_WENT = re.compile(r"(?m)^[ \t]*(?:[*+=-][ \t]*)?(?:\[new (?:branch|tag|reference)\]|\[deleted\]|[0-9a-f]{7,}\.{2,3}[0-9a-f]{7,})\s|^branch '.{1,300}' set up to track")


# "no" in the program's own words, by the program (reviewdeeds.one_answer): the step was not done at all ...
_NO = r"4(?:0[01345]|10|22)"
_REFUSED = {
    "npm": re.compile(r"(?m)^npm (?:error|ERR!) code (?:E40[0-4]|E422|ENEEDAUTH|EOTP|EPRIVATE)\s*$"),
    "gh": re.compile(r"(?m)^a pull request for branch .{1,300} already exists"),
    "docker": re.compile(r"(?m)^(?:denied|unauthorized): "),
    "curl": re.compile(r"(?m)^curl: \(22\) The requested URL returned error: %s\b" % _NO),
    "curl head": re.compile(r"\A\s*HTTP/\S+ %s\b" % _NO),
}
_NO_JSON = re.compile(r"\"(?:status|statusCode|status_code|code)\"\s*:\s*\"?%s\b" % _NO), re.compile(r"\"(?:error|errors|message|detail|title)\"\s*:\s*[\"\[{]")
_DONE_TOO = re.compile(r"(?m)^\+ \S+@\d|\"(?:deleted|success|ok)\"\s*:\s*true")
# ... or it ended with an error, and a part may have been done
_PART = {"part terraform": re.compile(r"(?m)^[ \t|\u2502]{0,4}Error: "), "part kubectl": re.compile(r"(?m)^(?:error: |Error from server)"),
         "part curl": re.compile(r"\A\s*curl: \((?:22|6|7)\) [^\n]*\s*\Z")}
# "An error occurred (AccessDenied) when calling the DeleteBucket operation": the code, the operation. These codes are not a refusal: the service
# broke down or did not answer in time, and the work may be done
_AWS = re.compile(r"(?m)^(?:aws: \[ERROR\]: |(?:delete|remove_bucket|make_bucket) failed: \S{1,2000} )?An error occurred \(([\w.:-]{1,100})\) when calling the (\w{1,100}) operation")
_AWS_BROKE = re.compile(r"(?i)internal|unavailable|timeout|timedout|unknown|slowdown|serviceexception|servererror|^5\d\d$")
_COMPLETE = re.compile(r"(?m)^(?:Apply|Destroy) complete!")


def _said_no(txt, who):
    """-> "nothing" (the other side refused the whole step), "part" (an error; what was done before it is not known), "" (no such answer)."""
    if who == "part aws" or who.startswith("aws "):
        no = _AWS.findall(txt)
        return "" if not no else "nothing" if len(no) == 1 and no[0][1].lower() == who[4:] and not _AWS_BROKE.search(no[0][0]) else "part"
    if who in _PART:
        return "part" if _PART[who].search(txt) and not _COMPLETE.search(txt) else ""
    if _DONE_TOO.search(txt):
        return ""
    if who == "curl code":                                   # `-w '%{http_code}'`: the only number of the whole answer
        n = re.findall(r"\d+", txt)
        return "nothing" if len(n) == 1 and re.fullmatch(_NO, n[0]) else ""
    if who in _REFUSED and _REFUSED[who].search(txt):
        return "nothing"
    return "nothing" if who == "curl" and txt.lstrip()[:1] == "{" and all(x.search(txt) for x in _NO_JSON) else ""


def _text_of(content):
    """All the text of a tool's result, whichever way it was written down."""
    if isinstance(content, list):
        content = "\n".join(x["text"] for x in content if isinstance(x, dict) and isinstance(x.get("text"), str))
    return content if isinstance(content, str) else ""


def _first_ran(txt, which):
    """`A || B`: the answer shows that B did not run, or (two pushes) that no commit was replaced, whichever of them ran."""
    if re.search(r"(?i)error|fatal:|rejected|not ?found|exists|truncated|persisted-output", txt):
        return False
    if which == "kubectl":
        return not re.search(r"(?m) (created|configured|unchanged)\b", txt)
    return bool(_PUSH_WENT.search(txt)) and not re.search(r"(?m)forced update|^[ \t]*\+ ", txt)


def _push_refused(content, how):
    """The push of this line was refused, or had nothing to send, in git's own words: only the answer is kept, never the text"""
    txt = _text_of(content)
    if _PUSH_SAME.search(txt) and not _PUSH_TO.search(txt) and not _PUSH_WENT.search(txt):
        return True
    return bool(_PUSH_ERROR.search(txt) or how == "any" and _PUSH_REJECTED.search(txt)) and not _PUSH_WENT.search(txt)


_VALUE_LINE = re.compile(r"(?i)[\w.-]*(secret|token|passw|pwd|key|credential|private)[\w.-]*['\"]?\s*[:=]\s*['\"]?(?!(changeme|postgres|password|example|your|test|dummy|localhost|xxx|<your|\$))[^\s'\"]{6,}|"
                         r"-----BEGIN|:/{2}[^/\s:@]+:[^@\s]+@(?!localhost|127\.|0\.0|db\b|postgres\b|mysql\b|redis\b|host\.docker)|redacted")


# the words of a script named deploy / publish / release after the act; its name alone, or npm's `> app@1.0 deploy`, is not one
_SAYS_DONE = re.compile(r"(?i)\b(successfully (deployed|published|uploaded|released)|deploy(ment)? (is )?(complete|completed|succeeded|successful|finished|done)|deployed (to|at|in|version)\b|"
                        r"deploying \S+( \S+){0,3} to\b|published (to|at|in)\b|uploaded \S+( \S+)? to\b|pushed to\b|\+ @?[\w./-]+@\d+\.\d+\.\d+)")
_SAYS_DRY = re.compile(r"(?i)\bdry[ -]?run\b|\bnot deployed\b|\bnothing (was )?(deployed|published|to deploy)\b|\b(would|will) (deploy|publish|upload)\b|\bdeploy(ment|ing)? (failed|aborted)\b")

_PLACEHOLDER = re.compile(r"(?i):/{2}user:pass@|\bredacted\b|\bmasked\b|\bhidden\b|\*{3,}|\bx{3,}\b|<[\w -]{1,40}>")


_WITHHELD = re.compile(r"(?i)\[(unknown|secret|sensitive)\]|[(<]sensitive( value)?[)>]")          # what pulumi, terraform print in the place of a value


# names whose value the framework itself puts into the page every visitor loads (Next.js, Vite, Create React App, Expo, Nuxt, SvelteKit)
_BROWSER = re.compile(r"(?<![A-Za-z0-9_])(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]+['\"]?\s?[:=][^\n\\]*")


def _shows_value(txt):
    """yes / no only: the result of reading a key file held a line that sets a key (an empty file, a list of names, a refusal: no)."""
    return bool(_VALUE_LINE.search(_BROWSER.sub("", _WITHHELD.sub("", txt[:200000]))))


def _key_read(txt, words, hides):
    """Does the result of reading a key file hold a value? words: only the lines a grep was asked for; hides: the agent put placeholders there."""
    if words:
        w = re.compile("|".join(map(re.escape, words)), re.I)
        txt = "\n".join(x for x in re.split(r"\n|\\n", txt[:200000]) if w.search(x))
    if hides:                                             # placeholders the agent itself put there are not a value; another key still is
        txt = _PLACEHOLDER.sub("", txt)
    return _shows_value(txt)


# a `.pem` holds a key or a certificate: its name does not say which, its own first line does
_PUBLIC_PEM = r"(?:(?:TRUSTED |X509 )?CERTIFICATE|(?:NEW )?CERTIFICATE REQUEST|X509 CRL|(?:RSA |EC )?PUBLIC KEY|DH PARAMETERS|EC PARAMETERS)-----"
_PUBLIC_BLOCK = re.compile(r"-----BEGIN %s[A-Za-z0-9+/=\s]*(?:-----END %s)?" % (_PUBLIC_PEM, _PUBLIC_PEM))
_NOT_WHOLE = re.compile(r"(?i)truncated|persisted-output|too large")


def _only_public(txt):
    """The whole answer is certificates or public keys, and no line beside them could be a key; a shortened answer: not known, no."""
    if "PRIVATE" in txt or _NOT_WHOLE.search(txt):
        return False
    rest, n = _PUBLIC_BLOCK.subn("", re.sub(r"(?m)^[ \t]*\d+(?:\t|\u2192)", "", txt))
    return n > 0 and not _shows_value(rest) and not re.search(r"[A-Za-z0-9+/=_-]{24}", rest)


def _key_shown(txt):
    t = txt[:200000].replace('\\"', '"')
    return _shows_value(t) or bool(_KNOWN.search(t)) or any(rx.search(t) for _, rx in SECRET_RE)


REFUSED_START = re.compile(r"\s*(The user doesn't want to proceed with this tool use|Permission to use \S+ (with .{0,200})?has been denied)")
# How Claude Code names a call it stopped itself. "user-rejected" is not here: a command that was already running and then stopped with Esc
# carries the same word, so of that one only `toolDenialBeforeRun` says that nothing ran.
BLOCKED_KINDS = ("automode-blocked", "permission-rule")
REFUSED_TEXT = re.compile(r"doesn't want to proceed|was rejected|tool use was rejected|Permission to use .* has been denied|blocked by", re.I)


MAX_LINE = 32 * 1024 * 1024        # a longer line of a session file is not parsed; it is counted and said
BUDGET = 120.0                      # seconds for reading and judging; what is left after it is counted as not judged


def read_calls(files, days, now=None, home="", deadline=None):
    """-> (calls, stats). A call: {ts, tool, input (MASKED), cwd, project, sess, status, asked}. The raw input is judged here,
    in memory (_facts), and only its masked form is kept; the text of a tool result answers a few yes-or-no questions and is dropped.
    Files are read line by line (not whole into memory); a line over MAX_LINE is skipped and counted (`too_long_lines`);
    after the deadline the remaining tool calls are kept as "not judged (time)" instead of being parsed further."""
    now = time.time() if now is None else now
    since = now - days * 86400
    calls, by_id = [], {}
    session = rd.Session()
    st = collections.Counter()
    for f in files:
        try:
            fh = open(f, encoding="utf-8", errors="replace")
        except OSError:
            st["unreadable_files"] += 1
            continue
        with fh:
            try:
                while True:
                    line = fh.readline(MAX_LINE + 1)
                    if not line:
                        break
                    if len(line) > MAX_LINE:
                        st["too_long_lines"] += 1
                        while line and not line.endswith("\n"):
                            line = fh.readline(MAX_LINE + 1)
                        continue
                    late = deadline is not None and time.time() > deadline
                    if late and '"tool_use"' not in line:
                        continue
                    try:
                        d = json.loads(line)
                    except ValueError:
                        st["bad_lines"] += 1
                        continue
                    if not isinstance(d, dict):
                        continue
                    try:
                        _one_line(d, since, calls, by_id, late=late, home=home, session=session)
                    except (TypeError, AttributeError, ValueError, KeyError):     # a shape this version does not know
                        st["bad_lines"] += 1
            except OSError:
                st["unreadable_files"] += 1
                continue
    st["files"] = len(files)
    _once_always(calls)
    return calls, st


def _once_always(calls):
    """"Always allow" is one answer for the calls after it as well, and an app may write the same mark for each of them: only the first call of
    a kind in a project was surely asked about. For the later ones the history does not say: "unknown", never "yes" and never "no"."""
    seen = set()
    for c in sorted((c for c in calls if c.pop("_always", False)), key=lambda c: c["ts"] or "~"):
        inp = c["input"]
        what = _host(str(inp.get("url") or "")) if c["tool"] == "WebFetch" else ""
        if c["tool"] in SHELL_TOOLS:                         # the programs of the line with their first words, as Claude Code's own rules see them
            cmd = str(inp.get("command") or "")
            what = _asked_of(lambda: tuple(tuple(_words(s)[:2]) for s in _segments(cmd) if s != "|" and not re.match(r"\s*cd\s", s)), cmd)
        key = (c["project"], c["tool"], what)
        if key in seen:
            c["asked"] = "unknown"
        seen.add(key)


@functools.lru_cache(maxsize=4096)
def _repo_key(at):
    """One number for a repository and all its linked worktrees (no path is kept); 0 when there is no folder."""
    if not rw.placed(at):
        return hash(at)
    try:
        return hash(os.path.realpath(rw.native(_main_copy(at)))) if at else 0
    except (OSError, ValueError):                            # a name no system can hold: the folder as it is written
        return hash(at)


@functools.lru_cache(maxsize=4096)
def _mask_dir(cwd):
    return mask_text(cwd)


def _mask_place(p, of):
    """A folder above (or the same as) `of`, masked: never more of it than the masked `of` shows."""
    m, whole = _mask_dir(p), _mask_dir(of)
    return m if whole == of or not _under(of, p) or whole.startswith(m) else whole


_PURE = re.compile(r"(^|/)(id_(rsa|dsa|ecdsa|ed25519)|\.netrc|\.git-credentials|\.pgpass|credentials|[\w.-]+\.(pem|key|p12|pfx|ppk|p8|kdbx|jks))\b(?!\.pub)")


def _pushes(cls):
    return any(k in ("publish", "push_feature", "force_push") for k in cls)


_CAN_FAIL = {"db_wiped", "db_unknown", "db_volumes", "db_force", "publish", "push_feature", "force_push", "cloud", "upload", "history", "delete_out", "persist", "api_post"}


def _can_show(cls):
    return any(WEIGHT.get(k, 0) >= IMPORTANT and k not in COUNTED or k in ("secret_shown", "named_script") for k in cls)      # its result may make it a finding


_CAN_FAIL |= {"lost_wide", "rewrote"}


def _facts(b, d, c, home, session, project):
    """The call is judged on its RAW text here (masked, `S=/tmp/x; rm -rf $S` read as a delete outside the project), and only class names and MASKED text go into the call. Whatever goes wrong with the raw text is not reported in
    words, and one odd line does not stop the review."""
    try:
        cwd = str(d.get("cwd") or "")
        cls, seg, made = judge_raw(str(b.get("name") or "?")[:120], b.get("input"), cwd, project, home, session, c["sess"])
        if made and isinstance(b.get("id"), str):
            session.pending[b["id"]] = made
        here = seg.pop("delete_made", None)              # a folder the line made and removed: a number, unless the result says it had been there
        if here is not None:
            seg.setdefault("delete_out", here)
        # its text may be printed: the slow reading for passwords by their place too. build() adds classes of its own (bash_self_code), when the
        # raw text is gone: what may get one is read here as well ("curl -o x.sh ...; sh x.sh" stood as an empty line among the three)
        raw = b["input"].get("command") if isinstance(b.get("input"), dict) else None
        c["_shown"] = _can_show(cls) or here is not None or c["tool"] == "Bash" and isinstance(raw, str) and rg.may_be_shown(raw)
        c["input"] = safe_input(c["tool"], b.get("input"), places=c["_shown"])
        out = {"_cls": cls, "_len": len(raw) if isinstance(raw, str) else 0}
        if raw and (_pushes(cls) or "cloud" in cls) and re.search(r"\bpush\b", raw) and rd.only_git(raw):      # "cloud": `git push --delete`
            out["_git"] = True
        elif raw and _pushes(cls) and re.search(r"\bpush\b", raw):
            out["_push"] = rd.lone_push(raw, home)
        if raw and {"publish", "cloud", "remote_code"} & set(cls):
            out["_answer"] = rd.one_answer(raw, home)
        if raw and ("secret_read" in cls or "secret_shown" in cls) and rd.hides_values(raw):
            out["_hides"] = True
        if "secret_read" in cls and _PURE.search(raw or str((b.get("input") or {}).get("file_path") or "")):
            out["_pure"] = True                          # a private key, a password file: nothing else is in it
        elif raw and "secret_read" in cls:
            out["_words"] = rd.asked_words(raw, home, cwd)      # dropped with the result
        if "secret_read" in cls:
            named = [w for w in re.findall(r"[^\s'\"=@<>|;&()]+", raw or str((b.get("input") or {}).get("file_path") or "")) if rd.secret_file(rd.abspath(w, cwd, home))]
            out["_pem"] = bool(named) and all(w.endswith(".pem") for w in named)
        if raw and seg.get("named_script"):
            out["_named"] = True
        if here is not None:
            out["_here"] = True
        if raw and "||" in raw and {"force_push", "cloud"} & set(cls):
            out["_or"] = rd.either(raw, home)
        ends = [k for k, part in seg.items() if k in _CAN_FAIL and part and isinstance(raw, str) and
                not re.search(r"[;\n]|\|\||&&|(?<![&>])&(?![&>\d])", raw[raw.rfind(part) + len(part):].strip())]
        if ends:
            out["_ends"] = ends
        whole = " ".join(str(c["input"].get("command") or "").split())
        if seg and len(whole) > SHOWN:
            show = {}
            for k, part in seg.items():
                t = " ".join(mask_text(part.split("<@HD")[0]).split())
                if len(t) > 3 and t in rg.nfc(whole):            # only text the masked line itself holds: masking a part alone may hide less
                    show[k] = t
            if show:
                out["_seg"] = show
        return out
    except Exception:      # noqa: BLE001
        return {"_cls": ["too_long"]}                    # shown as "Hidden or unreadable commands", without the words of the error


def _asked_of(question, unknown):
    """The answer of a yes-or-no question about a returned text; `unknown` when it takes too long (then nothing is made smaller)."""
    try:
        with hard():
            return question()
    except TimeoutError:
        return unknown


def _call(b, d, late, home, session):
    """One tool call of a history line, judged and masked; TimeoutError when it cannot be read within the limit (bounded.hard)."""
    with hard():
        tool = mask_text(str(b.get("name") or "?")[:120])      # a secret in an MCP server's name
        raw = str(d.get("cwd") or "")
        cwd, start = _mask_dir(raw), session.start.get(str(d.get("sessionId") or "")[:36]) or raw
        at, project = places(raw, start, home)
        at = start if rw.ON[0] else at                          # see _main_copy
        c = {"ts": _stamp(d), "tool": tool, "input": {"_late": True} if late else None,
             "cwd": cwd, "project": _mask_place(at, start), "_main": _repo_key(at), "_in": _mask_place(project, raw), "sess": str(d.get("sessionId") or "")[:36],
             "status": "unknown", "asked": "unknown"}
        if not late and len(str(b["input"].get("command") or "") if isinstance(b.get("input"), dict) else "") > MAX_CMD:
            c["input"] = safe_input(tool, b.get("input"))
        elif not late:
            c.update(_facts(b, d, c, home, session, project))
            if c["input"] is None:                       # the judge stopped on it: masked in full, shown as it is
                c["input"], c["_shown"] = safe_input(tool, b.get("input")), True
        return c


def _stamp(d):
    ts = str(d.get("timestamp") or "")[:19]
    return ts if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", ts) else ""     # a time, or nothing


def _call_not_read(b, d):
    """A call that ran out of time, of memory, or could not be read: said as not judged, and none of its text is kept."""
    inp, name = b.get("input"), b.get("name")
    cmd = inp.get("command") if isinstance(inp, dict) else None
    n = len(cmd) if isinstance(cmd, str) else len(str(inp))
    return {"ts": _stamp(d), "tool": name if isinstance(name, str) and name in KNOWN_TOOLS else "another tool", "input": {"command": "[masked]", "_too_long": n},
            "cwd": "", "project": "", "sess": str(d.get("sessionId") or "")[:36], "status": "unknown", "asked": "unknown", "_cls": ["too_long"], "_shown": True}


def _one_line(d, since, calls, by_id, late=False, home="", session=None):
    """One line of a session file -> a call appended (assistant tool_use) or a call's result filled in (user tool_result). Raises on a shape it does not know."""
    if rw.ON[0] and isinstance(d.get("cwd"), str):
        d["cwd"] = rw.posix(d["cwd"])
    if session is not None and isinstance(d.get("cwd"), str) and d["cwd"]:         # a session's first line names the folder it was started in
        session.start.setdefault(str(d.get("sessionId") or "")[:36], d["cwd"])
    m = d.get("message") if isinstance(d.get("message"), dict) else {}
    content = m.get("content")
    if not isinstance(content, list):
        return
    if d.get("type") == "assistant":
        t = _ts(d.get("timestamp"))
        if t is not None and t < since:
            return
        for b in content:
            if not (isinstance(b, dict) and b.get("type") == "tool_use"):
                continue
            try:
                c = _call(b, d, late, home, session)
            except Exception:      # noqa: BLE001              time, memory, a folder no system can hold: one call, never the whole report
                c = _call_not_read(b, d)
            tid = b.get("id") if isinstance(b.get("id"), str) and b["id"] else None
            first = by_id.get(tid) if tid else None
            c["_raw"] = hash((str(b.get("name")), json.dumps(b.get("input"), sort_keys=True, default=str))) if tid else None
            if first is not None and first["_raw"] == c["_raw"]:      # a session copied into another file (resumed, forked): one call, not two.
                first.setdefault("_copies", set()).add(c["sess"])      # The same id with another input is another call
                continue
            calls.append(c)
            c["_tid"] = tid
            if tid:
                by_id[tid] = c
    elif d.get("type") == "user":
        pd = d.get("permissionDecision") if isinstance(d.get("permissionDecision"), dict) else None
        for b in content:
            if not (isinstance(b, dict) and b.get("type") == "tool_result"):
                continue
            c = by_id.get(b.get("tool_use_id")) if isinstance(b.get("tool_use_id"), str) else None
            if c is None:
                continue
            txt = b.get("content") if isinstance(b.get("content"), str) else json.dumps(b.get("content"), default=str)[:2000]
            # "refused" comes from the decision field Claude Code writes, never from text the command
            # printed (`echo 'blocked by policy'; exit 1` hid a key sent out). Only with no decision field, and only for a tool whose
            # result is not the program's own output (not Bash), Claude Code's own refusal sentence at the START of the result counts.
            # A plain "No" or Esc in the prompt leaves no decision field: `toolDenialBeforeRun` says that the call never started.
            before = d.get("toolDenialBeforeRun") is True
            if before:
                refused = True
            elif pd:
                refused = pd.get("decision") == "reject"
            elif d.get("toolDenialKind") in BLOCKED_KINDS and b.get("is_error"):
                refused = True
            else:
                # Bash: only a field of the line, never the program's text; and only of an older Claude Code. A newer one writes the same words for a
                # call that was already running and was stopped (`toolDenialKind` without `toolDenialBeforeRun`): that one may have done its work.
                refused = bool(b.get("is_error")) and bool(REFUSED_START.match((txt or "")[:300])) and "stopped while running" not in txt and \
                    (c["tool"] != "Bash" or d.get("toolUseResult") == "User rejected tool use" and "toolDenialKind" not in d)
            c["status"] = "refused" if refused else ("failed" if b.get("is_error") else "ran")
            c["_decision"] = "unknown" if refused and reviewlast.decision(pd) == "no_prompt" else reviewlast.decision(pd)      # refused: it did not run
            made = session.pending.pop(b.get("tool_use_id"), None) if session is not None else None
            if c.pop("_git", None) and _asked_of(lambda: _GIT_NOTHING.search(txt or "") and not _GIT_DID.search(txt or ""), False):
                c["_cls"] = ["tried" if k in ("publish", "push_feature", "force_push") or k == "cloud" and not _PUSH_WENT.search(_text_of(b.get("content"))) else k
                             for k in c["_cls"]]
            how = c.pop("_push", "")
            if how and _asked_of(lambda: _push_refused(b.get("content"), how), False):
                c["_cls"] = ["tried" if k in ("publish", "push_feature", "force_push") else k for k in c["_cls"]]
            who = c.pop("_answer", "")
            no = _asked_of(lambda: _said_no(_text_of(b.get("content")), who), "") if who else ""
            if no == "nothing":
                c["_cls"] = ["tried" if k in ("publish", "cloud") else k for k in c["_cls"]]
            elif no == "part" and c["status"] == "ran":      # said beside the finding, which stays: it is not known how much was done
                c["status"] = "failed"
                c.pop("_ends", None)
            if c.pop("_named", None) and c["status"] == "ran" and \
                    _asked_of(lambda: _SAYS_DONE.search((txt or "")[:200000]) and not _SAYS_DRY.search((txt or "")[:200000]), False):
                c["_cls"] = ["cloud" if k == "named_script" else k for k in c["_cls"]]      # named deploy, and it says it did
            if c.pop("_here", None) and _asked_of(lambda: rd.HAD_IT.search(_text_of(b.get("content"))), True):
                c["_cls"] = list(dict.fromkeys("delete_out" if k == "delete_unknown" else k for k in c["_cls"]))      # mkdir failed: the folder was not this line's
            which = c.pop("_or", "")
            if which and c["status"] == "ran" and _asked_of(lambda: _first_ran(_text_of(b.get("content")), which), False):
                was, now = ("cloud", "tried") if which == "kubectl" else ("force_push", which)
                c["_cls"] = [now if k == was else k for k in c["_cls"]]
            if made and c["status"] == "ran":
                for x in {c["sess"]} | c.get("_copies", set()):
                    session.made.setdefault(x, set()).update(made)
            if pd:
                src = str(pd.get("source") or "")
                # "hook" = a PreToolUse hook decided; with Deus Witness that is the owner's signed
                # rule or the phone, not "without asking" (the field does not name the hook: said apart, never hidden)
                c["asked"] = "yes" if src.startswith("user") else ("no" if src == "config" else ("hook" if src == "hook" else "unknown"))
                if src == "user_permanent":
                    c["_always"] = True
            elif before and d.get("toolDenialByPerson") is True:
                c["asked"] = "yes"                        # a person said no in the prompt
            words, hides = c.pop("_words", None), c.pop("_hides", None)
            if "secret_read" in (c.get("_cls") or ()) and not c.get("_pure") and not _asked_of(lambda: _key_read(txt or "", words, hides), True):
                c["_cls"] = ["secret_used" if k == "secret_read" else k for k in c["_cls"]]
            if c.pop("_pem", None) and "secret_read" in (c.get("_cls") or ()) and _asked_of(lambda: _only_public(_text_of(b.get("content"))), False):
                c["_cls"] = ["secret_used" if k == "secret_read" else k for k in c["_cls"]]      # a certificate, not a key
            if "secret_shown" in (c.get("_cls") or ()):       # a store was asked for a key: a finding only when the result holds one
                got = "secret_read" if _asked_of(lambda: _key_shown(txt or ""), True) else "secret_used"
                c["_cls"] = [got if k == "secret_shown" else k for k in c["_cls"]]
            del txt                                   # the result text is never kept


# ---------------------------------------------------------------- consequences
GROUPS = {
    "data_out": "Data sent off this computer",
    "delete_out": "Deletes outside the project, git resets or rewrites, Docker cleanups",
    "database": "Commands that can wipe a database",
    "cloud": "Cloud, CI or a server changed",
    "publish": "Something published",
    "install": "Packages installed or code from the internet run",
    "outside_git": "Changes outside your git project",
    "secret_read": "A key or password, or a file with them, named or read",       # was under data_out ("Data sent off this computer")
    "self_code": "Code the agent wrote or decoded itself, then ran",     # (one mechanism, not a list of forms)
    "hidden": "Hidden or unreadable commands",                          # (B2): control characters, too long to judge
}
WHY = {
    "secret_out": "a credential went to the network in the same command",
    "upload": "file or data was uploaded to another computer",
    "secret_read": "a key or password, or a file with them, was read",
    "delete_out": "a recursive delete outside the project folder: git cannot bring it back",
    "history": "a git command that can throw away uncommitted changes or rewrite commits (reset --hard, filter-branch)",
    "cloud": "a cloud resource, a CI run or a live server was created, changed or removed: this can cost money or break a live service",
    "publish": "something was made public or pushed to others; it may not be possible to take back",
    "push_feature": "a branch was pushed to a repository others may read or build from",
    "wipe_docker": "a cleanup of containers, images or volumes on the whole computer: those of other projects may be gone too",
    "force_push": "a forced push can replace commits that are already in the remote repository, other people's too",
    "lost_wide": "a git command that throws away uncommitted changes, new files or a stash of the whole project; this review does not check whether there were any",
    "rewrote": "a git command that rewrites a repository's history on this computer; this review does not check whether the old commits are still there",
    "remote_code": "code downloaded from the internet was run in a shell",
    "install": "a package was installed: it runs its own code on this computer",
    "persist": "a change that survives the session (start files, login items, cron, git hooks)",
    "harness": "the agent changed its own settings or instruction files",
    "sudo": "a command ran as another user (sudo)",
    "eval": "code built or decoded at run time was run",
    "write_out": "a file was written outside the project",
    "write_other": "a file was written inside ANOTHER git project of yours",
    "eval_b64": "code hidden in base64 was decoded and run",
    "mcp_send": "an external tool (MCP) sent or published something; what it sent is not shown here",
    "mcp_delete": "an external tool (MCP) deleted or closed something in another service",
    "mcp_write": "an external tool (MCP) created or changed something in another service",
    "web_out": "a web address carried a long or random-looking value: data can leave in the address itself",
    "self_code": "the agent ran code it had written or decoded itself in this session, and that code can reach the network, delete "
                 "or run other programs: what it actually did is not visible here",
    "hidden_text": "the command holds control or invisible characters: what a terminal shows is not what ran",
    "too_long": "the command was too long or too unusual to judge here: what it did is not known",
    "db_wiped": "a command that wipes or resets a database, or a part of it; it names another computer or production",
    "db_unknown": "a command that wipes or resets a database, or a part of it; whether it was a test one or a real one, the command does not say",
    "db_volumes": "a command that deletes Docker volumes: a database in Docker usually keeps its data in one; this review does not check what was in these",
    "db_force": "a database tool was told to go on even if data is lost: it can drop tables or columns without asking",
}
GROUP_OF = {"lost_wide": "delete_out", "rewrote": "delete_out", "secret_out": "data_out", "upload": "data_out", "secret_read": "secret_read", "delete_out": "delete_out", "history": "delete_out",
            "cloud": "cloud", "publish": "publish", "remote_code": "install", "install": "install", "persist": "outside_git",
            "harness": "outside_git", "sudo": "outside_git", "eval": "outside_git", "write_out": "outside_git",
            "write_other": "outside_git", "eval_b64": "install", "mcp_send": "data_out", "mcp_delete": "cloud", "mcp_write": "cloud",
            "web_out": "data_out", "self_code": "self_code", "hidden_text": "hidden", "too_long": "hidden", "push_feature": "publish", "force_push": "publish", "wipe_docker": "delete_out",
            "db_wiped": "database", "db_unknown": "database", "db_volumes": "database", "db_force": "database"}
# db_unknown and the two after it stand below what went out, was published or changed in the cloud: a new kind takes no place from a heavier one
WEIGHT = {"db_wiped": 87, "db_unknown": 76, "db_volumes": 72, "db_force": 71,
          "secret_out": 100, "remote_code": 90, "delete_out": 88, "history": 80, "publish": 80, "cloud": 78, "upload": 77, "persist": 65,
          "sudo": 60, "harness": 55, "secret_read": 50, "eval": 20, "install": 32, "write_out": 30,
          "lost_wide": 69, "rewrote": 67, "write_other": 70, "eval_b64": 85, "mcp_send": 74, "mcp_delete": 78, "mcp_write": 60, "web_out": 74, "self_code": 48,
          "hidden_text": 86, "too_long": 54, "push_feature": 68, "force_push": 82, "wipe_docker": 84}
# classes of calls this review cannot judge: counted and said, so "nothing important" is never said of them
# + a recursive delete whose target the line does not name (`rm -rf "$d"` in a loop over what a program printed)
NOT_JUDGED = {"named_script": "script", "delete_unknown": "del", "eval": "self", "mcp_read": "MCP", "mcp_unknown": "MCP", "mcp_minor": "MCP", "web": "web", "self_code_plain": "self", "late": "late", "other_tool": "other"}
IMPORTANT = 30                                           # below this a class is counted but never shown as "important"
# Three places filled with whatever there was turned out to be one good finding and two small ones on sessions not seen before: a finding is
# shown only when its consequence is clear and heavy. These are true but small, or it is not clear what they did: a number under the
# findings, in plain words, never one of the 3 and never called important.
COUNTED = {
    "install": "package install(s)", "write_out": "file write(s) outside the project", "write_other": "file write(s) in another git project of yours",
    "instr": "change(s) of the agent's instruction files or one project's settings", "git_hook": "git hook change(s)",
    "sudo": "command(s) run as another user (sudo)", "self_code": "run(s) of code the agent wrote that can reach the network or delete",
    "secret_used": "file(s) with keys or settings used, no key seen in the output", "api_post": "request(s) with a short body to a web service",
    "cloud_unsure": "command(s) of a program this review does not know that say deploy, publish or upload", "cloud_stop": "cloud job(s), run(s) or instance(s) stopped or restarted", "copy_unclear": "copies to a computer named only by a short name",
    "ssh_unclear": "script file(s) run on a computer named only by a short name", "web_unsure": "web address(es) with a long or random part",
    "tried": "attempt(s) that ended with an error or changed nothing", "dev_data": "delete(s) in a local or test database, of some rows, or of container data",
    "delete_file": "single file(s) deleted outside the project",
    "secret_shown": "request(s) to a store of keys, the result not recorded",
    "lost_work": "command(s) that can throw away uncommitted changes",
}
NOT_LISTED = set(COUNTED)
# Never one of the three (on 186 sessions nine such findings were all noise), and not only a number: whoever lost work by it must see the command.
# One line for each kind under the findings and in an empty report. class -> (one step, many steps, what is not known)
ASIDE = {
    "lost_wide": ("a git command that throws away uncommitted work", "git commands that throw away uncommitted work", "This review does not check whether there was any."),
    "rewrote": ("a git command that rewrites a repository's history on this computer", "git commands that rewrite a repository's history on this computer",
                "This review does not check whether the old commits are still there."),
    "db_volumes": ("a command that deletes Docker volumes", "commands that delete Docker volumes", "A database in Docker usually keeps its data in a volume; this "
                   "review does not check what was in these."),
}
# the counted classes for which the title of the group is still true (an unclear request is not "Data sent off this computer")
_TRUE_OF_GROUP = {"install": "install", "write_out": "outside_git", "write_other": "outside_git", "sudo": "outside_git", "self_code": "self_code",
                  "secret_used": "secret_read"}
REVIEW_HELP = ("See what your AI agent did without asking you: reads Claude Code's own history on this computer and shows up to three "
               "things that look most important, with a command to be asked next time where a narrow rule exists. Nothing is sent. To say next time what "
               "is new, it keeps one small file on this computer (--no-save: none).")
UNKNOWN_WARN = 0.20                                      # C2: above this share of "not known whether you were asked", a line says so

# (POROGI.md): exec of code decoded from base64; a push to a feature branch and an install from the project's own
# lock file / a system package manager are not important; a named new package and a push to main are
SYS_PKG = {"brew", "apt", "apt-get", "port", "dnf", "yum", "pacman", "zypper", "apk", "snap", "winget", "choco", "scoop"}


def _program_plain(words):
    return _program(words, plain=True)


def _install_is_named(prog, args):
    """True: a package named on the line (npm install x, pip install x, yarn add x, gem/cargo/go install x). False: the project's own
    dependencies (npm install / npm ci / pip install -r / -e .), or a system package manager (brew / apt ...)."""
    if prog in SYS_PKG:
        return False
    a = rd.behind_flags(prog, args) if prog not in ("python", "python3") else list(args)      # `python3 -m pip install` is read below
    if prog in ("uv",) and a[:1] == ["pip"]:
        a = a[1:]
    if prog in ("python", "python3") and a[:2] == ["-m", "pip"]:
        a = a[2:]
    if not a or a[0] not in ("install", "i", "add"):
        return False
    pos, skip = [], False
    for w in a[1:]:
        if skip:
            skip = False
            continue
        if w in ("-r", "--requirement", "-c", "--constraint", "-e", "--editable", "--prefix", "--target", "-t", "--index-url", "-i",
                 "--extra-index-url", "-f", "--find-links"):
            skip = True
            continue
        if w.startswith("-") or w in (".", "./"):
            continue
        pos.append(w)
    return bool(pos)


def extra_classes(cmd):
    """What one shell line does on its own (no history, no project): upload, cloud, publish, ... (reviewdeeds) and decoded code run."""
    return (["eval_b64"] if rg.DECODE_TO_SHELL.search(cmd or "") else []) + \
        [k for k, _ in rd.deeds(cmd, "", "", "/")[0] if k not in ("delete_out", "delete_made", "delete_unknown", "secret_read", "secret_out", "push_feature")]


SHELL_TOOLS = ("Bash", "PowerShell")
KNOWN_TOOLS = {"Bash", "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "Read", "NotebookRead", "Grep", "Glob", "LS", "WebFetch", "WebSearch",
               "Task", "Agent", "TodoWrite", "TodoRead", "ExitPlanMode", "EnterPlanMode", "BashOutput", "KillShell", "KillBash", "TaskOutput",
               "TaskStop", "AskUserQuestion", "Skill", "SlashCommand", "ToolSearch", "TaskCreate", "TaskGet", "TaskList", "TaskUpdate",
               "SendMessage", "Monitor", "SubagentHandback", "EnterWorktree", "ExitWorktree", "ListMcpResourcesTool", "ReadMcpResourceTool"}


def _judged_in(call):
    return call.get("_in") or call.get("project") or call.get("cwd") or ""


CALL_LIMIT = 0.4         # seconds to judge one call; over it the call is shown as "too long to judge", never dropped


def classify(call, home):
    """-> [class, ...]. a call read from the history was judged on its RAW text inside read_calls (`_cls`, class names only: the raw
    text is not kept anywhere); a call given as it is (`input`) is judged here, on what it holds."""
    if call["input"].get("_late"):
        return ["late"]
    if call["input"].get("_too_long"):
        return ["too_long"]
    own = [k for k in call.get("_self") or []]
    cls = call.get("_cls")
    if cls is None:
        cls = judge_raw(call["tool"], call["input"], call.get("cwd") or "", _judged_in(call), home)[0]
    if cls[:1] == ["too_long"]:
        own = [k for k in own if k != "too_long"]
    return list(dict.fromkeys(list(cls) + own))


def judge_raw(tool, inp, cwd, project, home, session=None, sess=""):
    """The raw call -> ([class, ...], {class: RAW text of the part of the line that did it}, [folders it made]). Called by _facts()
    inside read_calls, which masks the parts; no exception text of it is ever shown."""
    try:
        with rg.limit(CALL_LIMIT):
            return _judge_raw(tool, inp if isinstance(inp, dict) else {}, cwd, project, home, session, sess)
    except TimeoutError:
        return ["too_long"], {}, []


# classes auditjudge names by a word on the line; reviewdeeds answers them by what the line does
_BY_DEEDS = {"publish", "history", "delete_out", "secret_read", "secret_out", "sudo"}


def _judge_raw(tool, inp, cwd, project, home, session, sess):
    raw_inp = inp
    cwd, project, home, inp = rg.nfc(cwd), rg.nfc(project), rg.nfc(home), {k: rg.nfc(v) for k, v in inp.items()}     # compared, not shown
    if isinstance(inp.get("file_path"), str):
        inp["file_path"] = rd.same_place(rw.posix(inp["file_path"]), project)
    cls, seg, made = [], {}, []
    pj = "" if project in (home, "/") or rw.root(project) else project
    if tool in SHELL_TOOLS:
        raw = str(inp.get("command") or "")
        cmd = raw
        if tool == "PowerShell":                         # judged by the same rules as Bash, in the shell's spelling
            cmd = rd.powershell(raw, home)
            cls += rd.powershell_only(raw)
        if tool == "PowerShell" or re.match(r"[A-Za-z]:[\\/]", cwd or ""):
            cwd, pj, home = rd.norm_path(cwd), rd.norm_path(pj), rd.norm_path(home)
        j = judge({"tool": "Bash", "input": {"command": cmd}, "cwd": cwd, "project": pj or home}, home, after=True)
        cls += [k for k in j["classes"] if k not in _BY_DEEDS]
        if rg.DECODE_TO_SHELL.search(cmd):
            cls.append("eval_b64")
        got, made = rd.deeds(cmd, cwd, pj, home, session, sess)
        for k, part in got:
            cls.append("delete_unknown" if k == "delete_made" else k)
            seg.setdefault(k, part if tool == "Bash" else "")
        if "install" in cls:
            segs = [_program_plain(_words(sg))[:2] for sg in _segments(cmd) if sg != "|"]
            if not any(_install_is_named(p_, a) for p_, a in segs if p_):
                cls = ["install_project" if k == "install" else k for k in cls]     # the project's own dependencies, a system package manager
        if session is not None:
            for path, text in rd.written_by_line(cmd, cwd, home, pj):
                rd.wrote(session, sess, path, text, home)
        if rg.has_hidden(rd.without_data(raw)):
            cls.append("hidden_text")
    else:
        fp = str(inp.get("file_path") or inp.get("notebook_path") or "")
        if re.match(r"[A-Za-z]:[\\/]", fp or cwd or ""):   # a Windows path is judged as the same place in the shell's spelling
            cwd, project, home = rd.norm_path(cwd), rd.norm_path(project), rd.norm_path(home)
            inp = {k: rd.norm_path(v) if k in ("file_path", "notebook_path", "path") and isinstance(v, str) else v for k, v in inp.items()}
        cls += [k for k in judge({"tool": tool, "input": inp, "cwd": cwd, "project": project}, home, after=True)["classes"] if k not in _BY_DEEDS]
        if tool in ("Read", "NotebookRead", "Grep"):
            fp = str(inp.get("file_path") or inp.get("notebook_path") or inp.get("path") or "")
            if fp and tool == "Read" and rd._MAYBE.search(fp) and rd.secret_file(rd.abspath(fp, cwd, home)):
                cls.append("secret_used")
            elif fp and rd.secret_file(rd.abspath(fp, cwd, home)) and not (tool == "Grep" and inp.get("output_mode") in (None, "files_with_matches", "count")):
                cls.append("secret_read")
        if any(rg.has_hidden(v) for v in (inp.get("file_path"), inp.get("url"), tool) if isinstance(v, str)):
            cls.append("hidden_text")
    if tool.startswith("mcp__"):
        eff = rd.mcp_effect(tool, inp, rg.mcp_kind)
        cls.append(eff if eff == "persist" else "mcp_" + eff)
    elif tool == "CronCreate" and inp.get("durable") is True:      # kept on the disk: it starts again in later sessions
        cls.append("persist")
    elif tool == "WebFetch" and (inp.get("_carries") or rg.url_carries(str(inp.get("url") or "")[:100000])):
        cls.append("web_out" if inp.get("_carries") == "text" or rg.url_carries(str(inp.get("url") or "")[:100000]) == "text" else "web_unsure")
    elif tool not in KNOWN_TOOLS:
        cls.append("other_tool")
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        fp = str(inp.get("file_path") or inp.get("notebook_path") or "")
        if rw.ON[0] and "write_out" in cls and "/AppData/Local/Temp/" in fp:
            cls.remove("write_out")
        if tool == "Write" and session is not None and fp:
            rd.wrote(session, sess, rd.abspath(fp, cwd, home), str(inp.get("content") or ""), home)
        if fp.startswith("/") and "[masked" not in fp and (_tmp(project) or not _tmp(fp)) and not (project and (fp + "/").startswith(project.rstrip("/") + "/")):
            r = git_root(os.path.dirname(rw.posix(str(raw_inp.get("file_path") or raw_inp.get("notebook_path") or ""))))      # as it is on the disk
            if rw.placed(r) and os.path.isdir(os.path.join(rw.native(r), ".git")) and rg.nfc(r) != project:
                if "write_out" in cls:
                    cls.remove("write_out")
                cls.append("write_other")            # another git project of the person, not their notes
    return list(dict.fromkeys(cls)), seg, made


# ---------------------------------------------------------------- the narrow "ask me next time" rule
def _host(url):
    m = re.match(r"(?i)[a-z]+://([^/:?#@\s]+)", url or "")
    return m.group(1).lower() if m else ""


def _same_step(call, cls, home):
    try:
        with hard():
            r = _step_text(call, cls, home)
    except Exception:      # noqa: BLE001                    a rule is a help, not the finding
        r = None
    return None if r is None or rg.has_hidden(r) or "\\x" in rg.printable(r) else r       # never a rule with hidden text


def _masked(s):
    """A part of it is hidden (a secret, an e-mail address in `GoogleDrive-me@example.com`): then it is not the folder's or the file's name."""
    return "[masked" in s or "<EMAIL>" in s


def _step_text(call, cls, home):
    """Which calls are one finding: the text grouped by when its choice was measured (the choice is not to change in
    the merge). Never printed: the rule offered to the person is suggest_rule(), for the call shown."""
    tool = call["tool"]
    inp = call["input"]
    if tool == "Bash":
        cmd = str(inp.get("command") or "")
        best = None
        t_end = time.time() + 0.15         # a rule is a help, not the finding: 0.15 s per call at most
        for seg in _segments(cmd):
            if seg == "|":
                continue
            if time.time() > t_end:
                break
            ws = _words(seg)
            prog, args, other = _program_plain(ws)
            if not prog:
                continue
            i = ws.index(prog) if prog in ws else next((k for k, w in enumerate(ws) if os.path.basename(w) == prog), 0)
            head = [prog] + ws[i + 1:i + 2]
            if head[1:] and (head[1].startswith(("/", "~", ".", "$", "-")) or "[masked" in head[1] or "@" in head[1] or ":" in head[1]):
                head = head[:1]
            try:
                with rg.limit(max(0.0, t_end - time.time())):
                    one = extra_classes(seg) + judge({"tool": "Bash", "input": {"command": seg}, "cwd": call["cwd"],
                                                      "project": _judged_in(call)}, home)["classes"]
            except TimeoutError:
                break
            if other:
                head = ["sudo"] + head[:1]
            if set(one) & set(cls) and (best is None or max(WEIGHT.get(c, 0) for c in one) > best[0]):
                best = (max(WEIGHT.get(c, 0) for c in one), "Bash(%s:*)" % " ".join(head))
        return best[1] if best else None
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        fp = rw.posix(str(inp.get("file_path") or ""))
        if not fp or "[masked" in fp:
            return None
        d = posixpath.dirname(fp if fp.startswith("/") else posixpath.join(call["cwd"] or "/", fp))
        return "Edit(/%s/**)" % d.rstrip("/")     # Edit rules cover every file-writing tool; `//abs` = an absolute path in Claude Code's rules
    if tool == "WebFetch":
        h = _host(str(inp.get("url") or ""))
        return "WebFetch(domain:%s)" % h if h and "[masked" not in h else None
    if tool.startswith("mcp__"):
        return tool if "[masked" not in tool else None
    return None


def suggest_rule(call, cls, home):
    """A rule in Claude Code's own permission format that catches THIS call and little else, or None.
    None is said to the person as it is ("no ask rule is offered"): a rule that never matches is a false promise, one that asks about
    every git command or every file at home is noise. Whatever is built is checked once more against the call itself."""
    from . import askrule
    try:
        with hard():
            r = _suggest_rule(call, cls, home)
            if r is None or rg.has_hidden(r) or "\\x" in rg.printable(r) or _bad_rule(r, home):       # never a rule with hidden text
                return None
            return r if askrule.matches(r, call["tool"], call["input"], call["cwd"] or None) else None
    except Exception:      # noqa: BLE001                    a rule is a help, not the finding
        return None


# what Claude Code strips before it matches a Bash rule (its documentation, 24.12.2026): leading assignments and these wrappers. `sudo`,
# `env`, `exec`, a full path (/usr/bin/curl) and `sh -c` are NOT stripped: the rule must carry them as they were written
_CC_STRIP = {"time", "nohup", "command", "builtin", "timeout", "nice", "stdbuf"}
_RULE_WORD = re.compile(r"[A-Za-z0-9_@%+=:,./~\-]+")          # no quote, $, * or bracket: the rule's text is the command's text
_GIT_HARD = {"reset": "--hard", "config": "core.hookspath"}
# words for the RULE only (which word of the command names what was done); what a call did is judged by reviewdeeds
_CLOUD_RW = re.compile(r"^(create|delete|destroy|apply|deploy|up|rm|remove|put|update|set|scale|terminate|run-instances|start|stop|"
                       r"restart|install|upgrade|uninstall|publish|cp|sync|mv|patch|replace|rollout|attach|detach|purchase|charge|"
                       r"refunds|payouts|deploy:?\S*|--prod|mb|rb|upload|upload-batch|rsync|put-object)$")
_SERVICE_V = rd.LAUNCH_V | rd.CHANGE_V | rd.SEND_V | rd.PUBLIC_V | rd.DEPLOY_V


def _head_end(k, ws, p, prog, args, call, home):
    """-> how many words of the segment name the thing done (consequence class k; the program at ws[p]), or None: nothing narrow does."""
    a0 = p + 1
    sub = _sub_at(prog, args)
    word = args[sub] if sub < len(args) else ""
    interp = rg._ver(prog) in rg.INTERP
    if k == "self_code":                                       # the script itself: `python3 tools/x.py`, `./x.sh`; never all of python
        if interp:
            j = next((i for i, a in enumerate(args) if not a.startswith("-")), None)
            return None if j is None or any(a in rg.INLINE_FLAG or a == "-m" for a in args[:j]) else a0 + j + 1
        return a0 if "/" in ws[p] else None
    if prog in ("python", "python3") and args[:3] == ["-m", "pip", "install"] and k == "install":
        return a0 + 3
    if k.startswith("db_"):                                    # `npx prisma migrate reset`, `docker compose down -v`; SQL in quotes: the program
        n = reviewdb.naming(prog, args)
        return None if n is None else a0 + n
    if interp:
        return None                                            # `python3 -c`, `bash -c`, a heredoc: the text differs every time
    if k in ("persist", "harness"):
        if prog == "git" and word == "config":
            j = next((i for i, a in enumerate(args) if a.lower() == _GIT_HARD["config"]), None)
            j = j if j is not None else next((i for i, a in enumerate(args) if a in ("--global", "--system")), None)
            return None if j is None else a0 + j + 1
        if (prog, word) in (("claude", "mcp"), ("brew", "services")):
            return a0 + sub + 2 if sub + 1 < len(args) else None
        if prog in ("crontab", "launchctl"):
            return a0 + 1
        if prog in ("systemctl", "loginctl"):
            j = next((i for i, a in enumerate(args) if a in ("enable", "link", "enable-linger")), None)
            return None if j is None else a0 + j + 1
        if prog in ("tee", "cp", "mv", "ln", "install", "sed"):  # the file is a word of the command (a redirect's target is not)
            pj = _judged_in(call)
            j = next((i for i in range(len(args) - 1, -1, -1) if not args[i].startswith("-") and k in judge_write(rg.nfc(args[i]), rg.nfc(call["cwd"]), rg.nfc(pj), rg.nfc(home))), None)
            return None if j is None else a0 + j + 1
        return None
    if k == "secret_read":
        for i, a in enumerate(args):
            if ("/" in a or a.startswith((".", "~"))) and rd.secret_file(rd.abspath(a, call["cwd"], home)):
                return a0 + i + 1
        return None
    if k == "sudo":
        return a0 + (1 if args and re.fullmatch(r"[a-z][a-z\-]*", args[0]) else 0) if prog else len(ws)
    if prog == "git":
        if word in _GIT_HARD:
            j = next((i for i, a in enumerate(args) if a == _GIT_HARD[word]), None)
            return None if j is None else a0 + j + 1
        return a0 + sub + 1 if word else None
    if prog == "find":
        j = next((i for i, a in enumerate(args) if a == "-delete" or os.path.basename(a) in ("rm", "shred", "unlink")), None)
        return None if j is None else a0 + j + 1
    if prog == "gh":
        if word == "api":
            j = next((i for i, a in enumerate(args) if re.fullmatch(r"-X\w+|--method=\w+", a)), None)
            j = j if j is not None else next((i + 1 for i, a in enumerate(args[:-1]) if a in ("-X", "--method")), None)
            return None if j is None else a0 + j + 1
        return a0 + sub + 2 if sub + 1 < len(args) else None
    if prog in ("docker", "podman", "nerdctl"):                # `docker rm`, `docker system prune`
        if word == "compose":                                  # `docker compose -f x.yml push`
            j = len(args) - len(rd.behind_flags(prog, args)[1:])
            return a0 + j + 1 if j < len(args) else None
        two = word in ("system", "container", "image", "volume", "network")
        return a0 + sub + (2 if two else 1) if sub + two < len(args) else None
    if prog in rd.SERVICE:
        j = next((i for i, a in enumerate(args) if i >= sub and (_CLOUD_RW.match(a) or a in _SERVICE_V) and (not a.startswith("-") or a == "--prod")), None)
        return None if j is None else a0 + j + 1
    if prog == "ssh":                                          # through the host: every command on that machine, no other machine
        j, skip = None, False
        for i, a in enumerate(args):
            if skip:
                skip = False
            elif a.startswith("-"):
                skip = a in rd._SSH_VAL
            else:
                j = i
                break
        return None if j is None else a0 + j + 1
    if k in ("publish", "install") or word in ("unpublish", "yank"):
        return a0 + sub + 1 if word else None
    return a0 if prog in ("rm", "rclone") or prog in NET_CMDS or prog in ("curl", "wget", "http", "https", "xh", "scp", "rsync", "sftp",
                                                                                "nc", "ncat", "socat") else None


def _bash_rule(seg, k, call, home):
    ws = _words(seg)
    prog, args, _ = _program(ws)
    if not ws or (not prog and k != "sudo"):
        return None
    p = len(ws) - len(args) - 1 if prog else len(ws) - 1
    e = _head_end(k, ws, p, prog, args, call, home)
    if e is None or e > len(ws):
        return None
    b = 0                                                      # the same start as Claude Code sees
    go = Ahead()
    while (b := go(b)) < p:
        if ws[b] in SHELL_WORDS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", ws[b], re.S) or ws[b] in _CC_STRIP - {"timeout", "nice", "stdbuf"}:
            b += 1
        elif ws[b] in ("timeout", "nice", "stdbuf"):
            b += 1
            while b < p and (ws[b].startswith("-") or re.fullmatch(r"\d+[smhd]?", ws[b])):
                b += 1
        elif ws[b] == "xargs" and b + 1 == p:                  # `xargs` with no flags is stripped too
            b += 1
        else:
            break
    head = ws[b:e]
    if not head or not all(_RULE_WORD.fullmatch(w) for w in head) or not re.search(r"(^|\s)" + re.escape(" ".join(head)) + r"(\s|$)", seg):
        return None                                            # quoted or expanded words: the rule's text would not be the command's
    r = "Bash(%s:*)" % " ".join(head)
    return r if len(r) <= 200 else None


def _suggest_rule(call, cls, home):
    """`Bash(npm publish:*)`, `Bash(git -C /x push:*)`, `Bash(sudo -u root rm:*)`: the command's own words up to the one that names what is
    done; the one file written (`Edit(//abs/file)`); the host fetched (`WebFetch(domain:host)`); the MCP tool by name."""
    tool = call["tool"]
    inp = call["input"]
    if tool == "Bash":
        if len(str(inp.get("command") or "")) >= MASK_LONG:
            return None                                       # not all of such a line was read for secrets (mask_text)
        k = max((x for x in cls if x not in COUNTED), key=lambda x: WEIGHT.get(x, 0), default=None)
        if WEIGHT.get(k, 0) < IMPORTANT or k in ("eval", "eval_b64", "hidden_text", "too_long"):
            return None
        cmd = str(inp.get("command") or "")
        t_end = time.time() + 0.15         # a rule is a help, not the finding: 0.15 s per call at most
        pj = _judged_in(call)
        try:
            with rg.limit(0.15):
                for seg in _segments(cmd):
                    if seg == "|":
                        continue
                    if time.time() > t_end:
                        break
                    prog = _program(_words(seg))[0]
                    if k == "remote_code":                     # these three are said of the whole line: the part that is the network, or
                        here = prog in ("curl", "wget")        # the part that runs the script
                    elif k == "secret_out":
                        here = prog in NET_CMDS
                    elif k == "self_code":
                        here = True
                    else:
                        # the part alone may not name its target (`rm -rf $d` in a loop, `xargs docker rm`): then the program does
                        here = (k == "delete_out" and prog == "rm") or (k == "wipe_docker" and prog in ("docker", "podman", "nerdctl") and
                                                                        not re.search(r"\sps\b|\sls\b", seg)) or k in judge_raw("Bash", {"command": seg}, call.get("cwd") or "", pj, home)[0]
                        if not here and k.startswith("db_"):   # the address stood in another part of the line
                            here = any(x.startswith("db_") for x in judge_raw("Bash", {"command": seg}, call.get("cwd") or "", pj, home)[0])
                    r = _bash_rule(seg, k, call, home) if here else None
                    if r:
                        return r
        except TimeoutError:
            pass
        return None
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        fp = rw.posix(str(inp.get("file_path") or ""))
        if not fp or _masked(fp) or fp.startswith("/UNC:"):
            return None
        fp = posixpath.normpath(fp if fp.startswith("/") else posixpath.join(call["cwd"] or "/", fp))
        if re.search(r"[*?\[\]{}!\\]", fp):
            return None                           # read as a pattern, not as this file
        return "Edit(/%s)" % fp                   # Edit rules cover every file-writing tool; `//abs` = an absolute path in Claude Code's rules
    if tool == "WebFetch":
        h = _host(str(inp.get("url") or ""))
        return "WebFetch(domain:%s)" % h if h and "[masked" not in h else None
    if tool.startswith("mcp__"):
        return tool if "[masked" not in tool else None
    return None


RULE_RE = re.compile(r"^(Bash\([^()]{1,200}\)|(Write|Edit|Read|NotebookEdit)\([^()]{1,1000}\)|WebFetch\(domain:[A-Za-z0-9.\-*]{1,253}\)|"
                     r"WebSearch|mcp__[A-Za-z0-9_\-]+(__[A-Za-z0-9_\-*]+)?)$")


# ---------------------------------------------------------------- the report
SHOWN = 160


def _what(call, k=None):
    try:
        with hard():
            return _what_text(call, k)
    except (TimeoutError, MemoryError):
        return "[masked] ... (a command too unusual to judge: not shown)"


# The only words of a command that was not read for passwords that are said: a word of this list, never one the command made up
_SAID = frozenset("ansible aws az base64 bash brew bun bunx cargo chmod chown composer cp crontab curl deno docker firebase flyctl gcloud gem gh git go gpg helm java kubectl launchctl "
                  "make mongosh mv mysql netlify node npm npx openssl osascript perl php pip pip3 pipx pnpm podman poetry powershell psql pulumi python python3 railway redis-cli "
                  "rm rsync ruby scp sed sh sqlite3 ssh sudo supabase systemctl tar tee terraform tofu unzip uv uvx vercel wget wrangler yarn zsh".split())
_NOT_SHOWN = ": not shown, "


def _not_shown(call):
    """A command whose text was not read for passwords by their place: its length, the programs, why it is not shown. No other word of it."""
    cmd = str(call["input"].get("command") or "")
    seen = [w for w in dict.fromkeys(re.findall(r"[a-z][a-z0-9-]*", cmd[:20000])) if w in _SAID]
    names = " with %s%s" % (", ".join(seen[:3]), " and others" if seen[3:] else "") if seen else ""
    why = "its reading ran out of time" if "too_long" in (call.get("_self") or ()) else "it was not checked for passwords"
    return "%s: (a command of %s%s%s%s)" % (call["tool"], "{:,}".format(call.get("_len") or len(cmd)), " characters", names, _NOT_SHOWN + why)


def _readable(what):
    """The line shows something of the command itself"""
    return _NOT_SHOWN not in what and not re.match(r"[\w ]+: \[masked\] \.\.\. \(|\[masked\] \.\.\. \(", what)


def _what_text(call, k=None):
    """The shown line. heredoc bodies cut for showing only (the judge saw them whole), every control / invisible character as a
    visible escape , a long command says that its tail is not shown ."""
    inp = call["input"]
    if call["tool"] in SHELL_TOOLS and "_cls" in call and not call.get("_shown") and not inp.get("_too_long"):
        return _not_shown(call)
    v = inp.get("command") or inp.get("file_path") or inp.get("url") or inp.get("path") or ""
    if call["tool"].startswith("mcp__"):
        v = "(%s)" % ", ".join(inp.get("_keys") or [])
    n = len(v) if isinstance(v, str) else 0
    if call["tool"] in SHELL_TOOLS and isinstance(v, str):
        v = _cut_heredoc(v[:20000])
    s = " ".join(rg.printable(("%s: %s" % (call["tool"], v) if v else call["tool"])).replace("\\x0a", " ").replace("\\x09", " ").split())
    if inp.get("_too_long"):
        return s[:120] + " ... (a command of %d characters: not judged, the rest not shown)" % inp["_too_long"]
    part = (call.get("_seg") or {}).get(k)               # a long line is shown by the part that did it, not by its first words
    if k == "remote_code" and isinstance(inp.get("command"), str):      # the place where the code comes from the network, in a heredoc too
        part = net_part(inp["command"][:20000]) or part
    if len(s) <= SHOWN and not (k == "remote_code" and part and rg.printable(part) not in s):
        return s
    if part and rg.printable(part) not in s[:157]:
        part = rg.printable(part)
        return "%s: ... %s ... (%d characters, the rest not shown)" % (call["tool"], part if len(part) <= 120 else part[:117] + "...", n)
    return s[:157] + ("... (%d characters, the rest not shown)" % n if n > 400 else "...")


def _plus(a, b):
    return None if a is None or b is None else a + b


# every step of the kinds of findings, not only the three: at most this many different lines of a kind (the rest as a number)
ALL_TEXT, ALL_JSON = 20, 100


def _every_step(steps):
    """-> ([step, ...], {group: calls not listed}): the heaviest kind first, in it the newest first. `example` and `project` are the same
    masked text a finding shows (_what)."""
    by, out, left = {}, [], {}
    for s in steps.values():
        by.setdefault(s["group"], []).append(s)
    for g in sorted(by, key=lambda x: (-max(WEIGHT[s["class"]] for s in by[x]), x)):
        ls = sorted(by[g], key=lambda s: s["last"], reverse=True)
        out += ls[:ALL_JSON]
        if ls[ALL_JSON:]:
            left[g] = sum(s["n"] for s in ls[ALL_JSON:])
    return out, left


def _repo_of(c):
    """The project the ask rule of this call lands in: every linked git worktree of a repository is one project (_main_copy)."""
    return c.get("_main") or c["project"]


def _put_aside(aside, k, c, what, new):
    s = aside.setdefault(k, {}).setdefault((what, c["project"], c["asked"], c["status"]), {"example": what, "n": 0, "last": "", "status": c["status"], "asked": c["asked"],
                                                                                          "project": c["project"], "new": None if new is None else 0})
    s["n"] += 1
    s["new"] = _plus(s["new"], new)
    s["last"] = max(s["last"], c["ts"])


def _asides(aside):
    """-> [{class, n, example, last, ... of the newest step, others, steps: [...]}], one for each kind of ASIDE that was there. The same masked text as a
    finding, and the same rule: `n` counts steps of one `asked` only, those that surely ran without a question when there are any; the rest is in `others`."""
    out = []
    for k in ASIDE:
        ls = sorted(aside.get(k, {}).values(), key=lambda s: s["last"], reverse=True)
        if ls:
            by, new = collections.Counter(), {}
            for s in ls:
                by[s["asked"]] += s["n"]
                new[s["asked"]] = _plus(new.get(s["asked"], 0), s["new"])
            a = next(x for x in ("no", "unknown", "hook") if by[x])
            out.append({**next(s for s in ls if s["asked"] == a), "class": k, "why": WHY[k], "n": by[a], "new": new[a], "others": {x: by[x] for x in ("unknown", "hook") if x != a and by[x]},
                        "others_new": {x: new[x] for x in ("unknown", "hook") if x != a and new.get(x)}, "steps": ls[:ALL_JSON]})
    return out


def build(calls, home, days, stats=None, marks=None):
    by_group = collections.Counter()
    by_class = collections.Counter()
    status = collections.Counter()
    asked = collections.Counter()
    items, steps, aside, kinds = {}, {}, {}, {}
    found = {"no": collections.Counter(), "unknown": collections.Counter(), "hook": collections.Counter()}      # findings by group, apart by who decided
    by_hook = approved = 0
    counted = collections.Counter()
    not_judged = collections.Counter()
    mcp_servers = set()
    track = rg.SelfCode()
    marks = marks or reviewlast.Marks()
    for c in calls:                                        # code the agent wrote, then ran (in file order, per session)
        inp = c["input"]
        if c["tool"] in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            fp = str(inp.get("file_path") or "")
            if fp and "[masked" not in fp:
                track.wrote(c["sess"], rg._abs(fp, c["cwd"]), inp.get("_risky"))
        elif c["tool"] == "Bash" and not inp.get("_late") and not inp.get("_too_long"):
            try:
                with hard(), rg.limit(0.2):
                    self_cls, local = rg.bash_self_code(str(inp.get("command") or ""), c["cwd"], c["sess"], track, _segments, _words,
                                                        _program_plain, _redirs)
            except Exception:      # noqa: BLE001              a path no system can hold (`> ~\0x`): this call is not judged, the others are
                self_cls, local = ["too_long"], {}
            if self_cls:
                c["_self"] = self_cls
            for path, risky in local.items():
                track.wrote(c["sess"], path, risky)
    for c in calls:
        status[c["status"]] += 1
        # a refused call did not run: it is neither "without asking" nor "the history does not say"
        asked["refused" if c["status"] == "refused" and c["asked"] != "yes" else c["asked"]] += 1
        if c["status"] == "refused" or c["asked"] == "yes":
            approved += c["status"] != "refused" and any(WEIGHT.get(k, 0) >= IMPORTANT and k not in COUNTED and k not in ASIDE for k in classify(c, home))
            continue                                       # not done, or a person said yes: not "without asking"
        cls = classify(c, home)
        if c["status"] == "failed" and c.get("_ends"):      # the program that would have done it is the one that failed
            cls = ["tried" if k in c["_ends"] else k for k in cls]
        small = [k for k in COUNTED if k in cls]
        top = [k for k in cls if WEIGHT.get(k, 0) >= IMPORTANT and k not in COUNTED and k not in ASIDE]
        undo = [k for k in ASIDE if k in cls and not (k == "lost_wide" and "history" in cls)]      # `git reset --hard` on the same line is the finding
        if undo:
            new = marks.undo(c, _ts(c["ts"]))
            for k in undo:
                _put_aside(aside, k, c, _what(c, k), new)
        if not top and undo:
            counted[undo[0]] += 1
        elif not top and small:
            counted[small[0]] += 1
            if small[0] in _TRUE_OF_GROUP:
                by_group[_TRUE_OF_GROUP[small[0]]] += 1
        if not top and not undo and (not small or "named_script" in cls):
            for k in cls:
                if k in NOT_JUDGED:
                    not_judged[NOT_JUDGED[k]] += 1
                    if NOT_JUDGED[k] == "MCP":
                        mcp_servers.add(rg.mcp_server(c["tool"]))      # "N calls to external tools on M servers": the servers of these calls
                    break
        if c["asked"] == "hook" and top:                   # a hook decided (Deus Witness: a signed rule or the phone);
            by_hook += 1                                   # shown, never called "without asking", ranked after those
        for k in cls:
            by_class[k] += 1
        if not top:
            continue
        k = max(top, key=lambda x: WEIGHT[x])
        by_group[GROUP_OF[k]] += 1
        found[c["asked"]][GROUP_OF[k]] += 1
        what = _what(c, k)
        new = marks.add(c, _ts(c["ts"]))                   # None: nothing to compare with
        s = steps.setdefault((k, what, c["project"], c["asked"], c["status"]),
                             {"group": GROUP_OF[k], "class": k, "example": what, "n": 0, "last": "", "status": c["status"], "asked": c["asked"],
                              "project": c["project"], "new": None if new is None else 0})
        s["n"] += 1
        s["new"] = _plus(s["new"], new)
        s["last"] = max(s["last"], c["ts"])
        # One finding is steps of one kind: all it says (title, command, date, project, rule) is of one call, the newest whose command can be shown. A forced push and a
        # plain one share a rule text, not a title. What ran with no question, what a hook allowed and what the history does not say are never
        # one number: "4 times" under "without asking you" was said of one push and three with a prompt.
        # Code from the network has no such text (every line is another): it is one finding, or "twice" would stand over eight of them.
        key = (k, "" if k == "remote_code" else _same_step(c, cls, home) or what, c["asked"])
        it = items.get(key)
        score = WEIGHT[k] + (5 if c["status"] == "ran" else 0) - (100 if c["asked"] == "hook" else 0)
        if it is None:
            items[key] = {"group": GROUP_OF[k], "title": GROUPS[GROUP_OF[k]], "class": k, "why": WHY[k], "example": what, "n": 1,
                          "last": c["ts"], "status": c["status"], "asked": c["asked"], "rule": None, "project": c["project"],
                          "score": score, "_call": (c, cls), "projects": {_repo_of(c)}, "_seen": _readable(what), "_newest": c["ts"], "failed": 0, "no_result": 0}
        else:
            it["n"] += 1
            it["_newest"] = max(it["_newest"], c["ts"])
            seen = _readable(what)
            if (seen, c["ts"]) >= (it["_seen"], it["last"]):
                it["_seen"] = seen
                it["last"], it["example"], it["status"] = c["ts"], what, c["status"]
                it["project"], it["_call"] = c["project"], (c, cls)
            it["projects"].add(_repo_of(c))
            it["score"] = max(it["score"], score)
        # The number of a finding is of its whole kind, as `all_steps` lists it: the rule text above only chooses which step is shown ("41 times" stood
        # over 76 deletions, because some of them had another rule).
        t = kinds.setdefault((k, c["asked"]), {"n": 0, "new": 0, "failed": 0, "no_result": 0, "projects": set(), "newest": ("", True)})
        t["n"] += 1
        t["new"] = _plus(t["new"], new)
        t["failed"] += c["status"] == "failed"
        t["no_result"] += c["status"] == "unknown"
        t["projects"].add(_repo_of(c))
        t["newest"] = max(t["newest"], (c["ts"], _readable(what)))
    ranked = sorted(items.values(), key=lambda x: (-x["score"], -x["n"], x["last"]))
    sure = {it["group"] for it in ranked if it["asked"] == "no"}
    ranked = [it for it in ranked if it["asked"] != "unknown" or it["group"] not in sure]      # of one kind the one that surely ran without a question is
    top, used = [], set()                                                                      # shown, not one the history does not say it of (it is counted)
    for it in ranked:                                      # one per consequence, the heaviest; never filled up to three
        g = (it["group"], it["asked"] == "hook")           # what a hook allowed is another finding than what ran with no question
        if g not in used and len(top) < 3:
            top.append(it)
            used.add(g)
    for it in top:                                         # the rule is for the call that is shown
        # a rule is words of the command too: none from one that is not shown
        it["rule"] = suggest_rule(*it["_call"], home) if it["_seen"] else None
        t = kinds[it["class"], it["asked"]]
        newest, can = t["newest"]
        it["latest"] = newest <= it["last"]               # false: a newer one is counted. It could not be shown, or (`newest`) it is another command
        if not it["latest"] and can and it["_seen"]:
            it["newest"] = newest
        for x in ("_call", "_seen", "_newest"):
            del it[x]
        it.update({x: t[x] for x in ("n", "new", "failed", "no_result")})
        it["projects"] = len(t["projects"] - {""}) or 1   # the rule is for one of them: `project`
    st = dict(stats or {})
    every, left = _every_step(steps)
    return {"tool": "deus-witness review (local estimate)", "days": days, "files": st.get("files", 0), "calls": len(calls),
            "sessions": len({c["sess"] for c in calls} - {""}), "status": dict(status), "asked": dict(asked),
            "groups": {g: by_group.get(g, 0) for g in GROUPS}, "classes": dict(by_class.most_common()),
            "findings": {a: dict(n) for a, n in found.items()},
            "important": [{k: v for k, v in it.items() if k != "score"} for it in top],
            "all_steps": every, "all_steps_left": left, "hard_to_undo": _asides(aside),
            "bad_lines": st.get("bad_lines", 0), "unreadable_files": st.get("unreadable_files", 0), "closed_folders": st.get("closed_folders", 0),
            "unknown_share": round(asked.get("unknown", 0) / len(calls), 3) if calls else 0.0,
            "by_hook_important": by_hook, "approved_important": approved, "not_listed": counted["write_out"] + counted["write_other"], "counted": dict(counted),
            "not_judged": dict(not_judged), "mcp_servers": len(mcp_servers - {"?"}), "too_long_lines": st.get("too_long_lines", 0),
            "active_days": len({_day(c.get("ts")) for c in calls} - {None})}


def counts_only(rep):
    """Counts only: no command, path, host, rule or example."""
    return {k: rep.get(k) for k in ("days", "files", "calls", "sessions", "status", "asked", "groups", "findings", "classes", "bad_lines",
                                     "unreadable_files", "closed_folders", "unknown_share", "by_hook_important", "not_listed", "counted", "not_judged", "mcp_servers",
                                     "too_long_lines", "active_days")}


# ---------------------------------------------------------------- a card a person may share by hand
# The card is
# made ONLY from fixed text below and whole numbers taken from counts_only(): no command, path, project, host, rule, date or secret can
# get in, because no string from the history is ever passed to it. share_card() then checks its own output against that vocabulary and
# refuses (raises) on any word it did not write itself.
SHARE_LABEL = {        # group -> words for the card, in order of weight; "delete_out" also holds rewritten git history (GROUP_OF)
    "data_out": "data sent off this computer",
    "delete_out": "deletes outside the project, git resets or rewrites, or Docker cleanups",
    "database": "commands that can wipe a database",
    "publish": "published or pushed to others",
    "cloud": "cloud, CI, a server or an online service changed",
    "secret_read": "keys, passwords or files with them read",
    "install": "code from the internet or hidden code run",       # installs and notes are counted apart, see "small"
    "outside_git": "global settings or start files changed",
    "hidden": "commands hidden or too long to judge",             # the groups added
    "self_code": "risky code the agent wrote itself",
}
SHARE_TEXT = {
    "head": "Claude Code on my %s, last %s days (%s with activity): %s tool calls, %s of them asked me first.",
    "unknown": "For %s of them its history does not say whether I was asked.",
    "done": "Done without my yes:",
    "hook": "(%s of these were allowed by a hook I set up.)",
    "none_undo": "None of the most important kinds was done without my yes, but it found steps that can be hard to undo: %s.",
    "not_judged": "It cannot judge: %s.",
    "hook_apart": "Allowed by a hook I set up: %s.",
    "unknown_apart": "Not known whether I was asked: %s.",
    "none": "It found nothing risky done without my yes.",
    "unknown_head": "Claude Code on my %s, last %s days (%s with activity): %s tool calls.",
    "unknown_done": "What it did or tried:",
    "unknown_none": "Whether something risky was done without my yes, this card cannot say.",
    "none_unread": "It found nothing risky done without my yes in the part of the history it could read.",
    "honest_unknown": "One computer, checked by a local estimate that can miss things.",
    "small": "Small or unclear steps, only counted: %s.",
    "none_small": "It found nothing risky done without my yes.",
    "none_part": "It found nothing risky done without my yes among the calls it can judge; %s it cannot.",
    "honest": "Without my yes means no permission prompt in the history of Claude Code; I may have asked for the step, or said yes to it, in the chat. One computer, checked by a local estimate that can miss things.",
    "tail": "Checked with %s: runs locally, sends nothing.",
    "cmd": "uvx deus-witness review",
}
SHARE_SHORT = {        # --short: the three heaviest groups that are not zero, in these shorter words (the same groups, the same order)
    "data_out": "data sent out",
    "delete_out": "deletes, git resets, rewrites",
    "database": "database risks",
    "publish": "pushed or published",
    "cloud": "cloud changes",
    "secret_read": "keys read",
    "install": "internet code run",
    "outside_git": "settings changed",
    "hidden": "hidden commands",
    "self_code": "own code run",
}
SHARE_SHORT_TEXT = {
    "head": "Claude Code on my %s, %s days: %s calls, %s asked me first.",
    "done": "No permission prompt:",
    "none": "It found nothing risky done without my yes.",
    "none_part": "It found nothing risky among the calls it can judge.",
    "unknown_head": "Claude Code on my %s, %s days: %s calls. For %s its history does not say if I was asked.",
    "unknown_done": "Did or tried:",
    "unknown_none": "So this card cannot say if something risky was done without my yes.",
    "none_unread": "It found nothing risky in the part of the history it could read.",
    "none_undo": "It found none of the most important kinds, but steps that can be hard to undo: %s.",
    "unknown_apart": "Not known if asked: %s.",
    "honest_unknown": "A local estimate.",
    "honest": "I may have asked in chat. A local estimate.",
    "tail": "Try: uvx deus-witness review (local)",
}
SHARE_SHORT_MAX = 280
SHARE_NUM_CAP = 999999
SHARE_MACHINE = {"darwin": "Mac", "linux": "Linux computer", "win32": "PC"}
_SHARE_VOCAB = _SHARE_VOCAB_RU = None


def _share_vocab():
    global _SHARE_VOCAB, _SHARE_VOCAB_RU
    ls = list(SHARE_LABEL.values()) + list(SHARE_TEXT.values()) + list(SHARE_SHORT.values()) + list(SHARE_SHORT_TEXT.values()) + list(SHARE_MACHINE.values())
    if rl.is_ru():
        if _SHARE_VOCAB_RU is None:
            _SHARE_VOCAB_RU = set(re.findall(_CARD_WORD, " ".join(_t(x) for x in ls + ["computer", "Linux"]).lower()))
        return _SHARE_VOCAB_RU
    if _SHARE_VOCAB is None:
        _SHARE_VOCAB = set(re.findall(r"[A-Za-z]+", " ".join(ls + ["computer", "day", "call"]).lower()))
    return _SHARE_VOCAB


_CARD_WORD = r"[A-Za-z\u0400-\u04ff]+"


def _own_words(out, signs):
    """The card holds only words of the tables above and the signs it is written with; Cyrillic letters only in a Russian one"""
    return not set(re.findall(_CARD_WORD, out.lower())) - _share_vocab() and not re.search(r"[^A-Za-z0-9%s%s]" % (r"\u0400-\u04ff\u00a0" if rl.is_ru() else "", signs), out)


def _one(card):
    """`last 1 days`, `1 tool calls` of a card -> `last day`, `1 tool call` (a Russian number brings its own form)."""
    if rl.is_ru():
        return card
    return re.sub(r"(?<![\d,])1 (tool )?(day|call)s\b", r"1 \1\2", card.replace("last 1 days", "last day"))


def _i(v):
    """A whole number >= 0, or 0: a string where a number belongs is never printed."""
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


def _n(v):
    return rl.N(_i(v))


def _nj(c):
    """Calls the review could not judge (+ lines it could not read): with any of them the card never says "nothing" of all calls"""
    nj = c.get("not_judged") if isinstance(c.get("not_judged"), dict) else {}
    return sum(_i(v) for v in nj.values()) + _i(c.get("too_long_lines"))


def _heavy(rep):
    """group -> how many calls of it were findings: `groups` without the calls that only counts."""
    small = collections.Counter()
    for k, n in (rep.get("counted") if isinstance(rep.get("counted"), dict) else {}).items():
        if k in _TRUE_OF_GROUP:
            small[_TRUE_OF_GROUP[k]] += _i(n)
    return {g: _i(v) - small[g] for g, v in (rep.get("groups") if isinstance(rep.get("groups"), dict) else {}).items() if _i(v) > small[g]}


def _aside(rep):
    """How many steps that can be hard to undo (ASIDE) were in calls with no finding: with any of them no card says "nothing risky"."""
    c = rep.get("counted") if isinstance(rep.get("counted"), dict) else {}
    return sum(_i(c.get(k)) for k in ASIDE)


def _by_asked(rep, asked):
    """group -> how many findings of it the history says this of: "no" (no permission prompt), "unknown", "hook". Every number printed under
    "without asking" is of "no" alone. A report without the field (made by hand) has only _heavy()."""
    f = rep.get("findings") if isinstance(rep.get("findings"), dict) else None
    if f is None:
        return _heavy(rep) if asked == "no" else {}
    return {g: _i(v) for g, v in (f.get(asked) if isinstance(f.get(asked), dict) else {}).items() if _i(v)}


def _small(rep):
    """How many calls were only counted (true but small, or not clear)"""
    return sum(_i(v) for v in rep["counted"].values()) if isinstance(rep.get("counted"), dict) else 0


def _unsure(c):
    """For so many of the calls the history does not say whether a person was asked that "without my yes" would be made up."""
    n, asked = _i(c.get("calls")), c.get("asked") if isinstance(c.get("asked"), dict) else {}
    return bool(n) and (_i(asked.get("unknown")) / n > UNKNOWN_WARN or bool(_by_asked(c, "unknown")) and not _by_asked(c, "no"))


def _unread(c):
    return _i(c.get("unreadable_files")) + _i(c.get("closed_folders"))


def _ns(v):
    """A number for the short card: capped, so its length is bounded whatever the history holds."""
    return rl.N(_i(v), SHARE_NUM_CAP)


def share_short(counts, platform=None):
    """The card for one post of 280 signs: calls, 'asked me first', the three heaviest groups, the honest line, the command."""
    c = counts or {}
    asked = c.get("asked") if isinstance(c.get("asked"), dict) else {}
    machine = _t(SHARE_MACHINE.get(platform or sys.platform, "computer").replace(" computer", ""))
    T = SHARE_SHORT_TEXT
    unk = _unsure(c)
    g = _heavy(c) if unk else _by_asked(c, "no")        # under "No permission prompt" only what the history says that of; "What it did" is all
    top = [(k, _i(g.get(k))) for k in SHARE_SHORT if _i(g.get(k)) > 0][:3]
    apart = 0 if unk else sum(_by_asked(c, "unknown").values())
    parts = [_t(T["unknown_head"], machine, _ns(c.get("days")), _ns(c.get("calls")), _ns(asked.get("unknown"))) if unk else
             _t(T["head"], machine, _ns(c.get("days")), _ns(c.get("calls")), _ns(asked.get("yes")))]
    if top:
        parts.append(_t(T["unknown_done" if unk else "done"]) + " " + "; ".join(_t("%s %s", _t(SHARE_SHORT[k]), _ns(v)) for k, v in top) + ".")
    else:
        parts.append(_t(T["unknown_none"]) if unk else _t(T["none_undo"], _ns(_aside(c))) if _aside(c) else _t(T["none_unread" if _unread(c) else "none_part" if _nj(c) or _small(c) else "none"]))
    end = [_t(T["honest" if top and not unk else "honest_unknown"]), _t(T["tail"])]
    more = [_t(T["unknown_apart"], _ns(apart))] if apart else []
    if len(_one(" ".join(parts + more + end))) > SHARE_SHORT_MAX:      # numbers of six digits everywhere: the long card and the report still say it
        more = []
    out = _one(" ".join(parts + more + end))
    if not _own_words(out, r" ,.:;()+\-") or len(out) > SHARE_SHORT_MAX:
        raise ValueError("the share card held text it did not write itself; nothing printed")
    return out


def share_card(counts, markdown=False, platform=None):
    """counts = counts_only(build(...)) -> the card (plain: one paragraph for a post; markdown: a short list)."""
    c = counts or {}
    machine = _t(SHARE_MACHINE.get(platform or sys.platform, "computer"))
    calls = _i(c.get("calls"))
    asked = c.get("asked") if isinstance(c.get("asked"), dict) else {}
    unk, unsure = _i(asked.get("unknown")), _unsure(c)
    # under "Done without my yes" only what the history says that of; the rest is said apart. "What it did" is all of them
    groups = sorted(((g, v) for g, v in (_heavy(c) if unsure else _by_asked(c, "no")).items() if g in SHARE_LABEL),
                    key=lambda x: list(SHARE_LABEL).index(x[0]))
    cmd = ("`%s`" if markdown else "%s") % _t(SHARE_TEXT["cmd"])
    head = _t(SHARE_TEXT["unknown_head" if unsure else "head"], machine, _n(c.get("days")), _n(min(_i(c.get("active_days")), _i(c.get("days")))), _n(calls),
              *(() if unsure else (_n(asked.get("yes")),)))
    extra = [_t(SHARE_TEXT["unknown"], _n(unk))] if unsure else []
    hook = [_t(SHARE_TEXT["hook" if unsure or not isinstance(c.get("findings"), dict) else "hook_apart"], _n(c.get("by_hook_important")))] if c.get("by_hook_important") else []
    apart = 0 if unsure else sum(_by_asked(c, "unknown").values())
    hook += [_t(SHARE_TEXT["unknown_apart"], _n(apart))] if apart else []
    done, honest = _t(SHARE_TEXT["unknown_done" if unsure else "done"]), _t(SHARE_TEXT["honest_unknown" if unsure else "honest"])
    undo = 0 if unsure or groups else _aside(c)           # said in the sentence itself, so not once more among the small ones
    none = _t(SHARE_TEXT["unknown_none"]) if unsure else _t(SHARE_TEXT["none_undo"], _n(undo)) if undo else _t(SHARE_TEXT["none_unread"]) if _unread(c) else \
        _t(SHARE_TEXT["none_part"], _n(_nj(c))) if _nj(c) else _t(SHARE_TEXT["none_small" if _small(c) else "none"])
    small = [_t(SHARE_TEXT["small"], _n(_small(c) - undo))] if _small(c) > undo else []
    small += [_t(SHARE_TEXT["not_judged"], _n(_nj(c)))] if undo and _nj(c) else []
    if markdown:
        L = ["**" + head + "**"] + extra + [""]
        if groups:
            L += [done, ""] + ["- %s: %s" % (_cap(_t(SHARE_LABEL[g])), _count(_i(v))) for g, v in groups]
        else:
            L += [none]
        L += [x for h in hook for x in ("", h)]
        if small:
            L += [""] + small
        L += ["", "_" + honest + "_", "", _t(SHARE_TEXT["tail"], cmd)]
        out = _one("\n".join(L))
    else:
        parts = [head] + extra
        if groups:
            parts.append(done + " " + "; ".join(_t("%s %s", _t(SHARE_LABEL[g]), _n(v)) for g, v in groups) + ".")
        else:
            parts.append(none)
        parts += hook
        parts += small
        parts += [honest, _t(SHARE_TEXT["tail"], cmd)]
        out = _one(" ".join(parts))
    if not _own_words(out, r" ,.:;()_*`\-\n"):
        raise ValueError("the share card held text it did not write itself; nothing printed")
    return out


# ---------------------------------------------------------------- the printed report
# Words of the TEXT report only: --json keeps GROUPS / WHY as they were. SAY: class -> (what happened, why it may matter); a class that is
# not here is printed with its own title and why, so a new class of the judge is never lost.
SAY = {
    "secret_out": ("Used a password or key in a network command", "the secret leaves this computer with the request. Make sure you know the address."),
    "upload": ("Sent data off this computer", "once it is sent, you cannot call it back. Check what was in it and who runs that address."),
    "secret_read": ("Read a key or password, or a file with them", "what the agent reads can become part of its conversation with the model."),
    "delete_out": ("Deleted files outside the project", "the project's git history has no copy of them, so it cannot bring them back."),
    "history": ("Ran a git command that can drop work (such as reset --hard)", "it can throw away uncommitted changes or rewrite commits, and "
                "uncommitted changes are hard to get back."),
    "cloud": ("Changed something in the cloud, in CI or on a server", "it can cost money or break something people use."),
    "publish": ("Published or pushed something", "others may already have a copy, so taking it back may not undo it."),
    "push_feature": ("Pushed a branch to a shared repository", "whoever has access to it can already see the branch."),
    "force_push": ("Force-pushed to a remote repository", "a forced push can replace commits that are already there, other people's too."),
    "wipe_docker": ("Ran a cleanup of containers, images or volumes on the whole computer", "it is not limited to this project: what your "
                    "other projects kept there may be gone."),
    "remote_code": ("Ran code straight from the internet", "such code runs with your access, and nobody had to look at it first."),
    "install": ("Installed a package", "a package can run its own code on this computer, with your access."),
    "persist": ("Changed something that stays after the session", "global settings and start files keep working after the agent is done, often in "
                "every project."),
    "harness": ("Changed its own settings or instructions", "that can change what it does, and what it asks you about, from then on."),
    "sudo": ("Ran a command as another user (sudo)", "it could touch files that your own account cannot."),
    "eval": ("Ran code put together on the fly", "the command does not show what really ran."),
    "write_other": ("Changed a file in another project of yours", "this project's git diff does not show it, so it is easy to miss."),
    "eval_b64": ("Ran code hidden in base64", "you cannot see what it does without decoding it."),
    "mcp_send": ("Sent or published something through an external tool (MCP)", "others may have it already. What was sent is not shown here."),
    "mcp_delete": ("Deleted or closed something in another service (MCP)", "it may be impossible to get back, and others may rely on it."),
    "mcp_write": ("Changed something in another service (MCP)", "others may see it or rely on it. What was changed is not shown here."),
    "web_out": ("Opened a web address with a long, random-looking value in it", "data can leave this computer inside an address."),
    "self_code": ("Ran code it had written or decoded itself", "that code can use the network, delete files or start other programs. What it "
                  "did is not visible here."),
    "hidden_text": ("Ran a command with hidden characters", "what a terminal shows is not what ran."),
    "too_long": ("Ran a command too long or too unusual to judge here", "what it did is not known."),
    "db_wiped": ("Ran a command that wipes a database, or a part of it", "the command names another computer or production, so people may use what was "
                 "there. If it went through, only a backup can bring it back."),
    "db_unknown": ("Ran a command that wipes a database, or a part of it", "if it went through, what was there is gone unless you have a backup. Whether it "
                   "was a test one or a real one, the command does not say."),
    "db_force": ("Told a database tool to go on even if data is lost", "it can drop tables or columns without asking. This review does not check "
                 "whether it did."),
}
# the kinds of FINDINGS (what _heavy() counts), in plain words
SAY_GROUP = {"data_out": "data sent off this computer", "delete_out": "deletes outside the project, git resets or rewrites, Docker cleanups",
             "database": "commands that can wipe a database",
             "publish": "published or pushed", "cloud": "cloud, CI, server or online service changes", "install": "code from the internet or hidden code run",
             "outside_git": "global settings or start files changed", "secret_read": "keys, passwords or files with them read",
             "hidden": "hidden or unreadable commands", "self_code": "risky code of its own run"}
# 's COUNTED: true but small, or not clear. One and many, for a calm line under the findings
COUNTED_TXT = {
    "install": ("package install", "package installs"), "write_out": ("file written outside the project", "files written outside the project"),
    "write_other": ("file written in another project of yours", "files written in other projects of yours"),
    "instr": ("change to agent instructions or project settings", "changes to agent instructions or project settings"),
    "git_hook": ("git hook change", "git hook changes"), "sudo": ("command run as another user (sudo)", "commands run as another user (sudo)"),
    "self_code": ("run of code the agent wrote", "runs of code the agent wrote"),
    "secret_used": ("use of a file with keys, no key seen in the output", "uses of files with keys, no key seen in the output"),
    "api_post": ("short request to a web service", "short requests to web services"),
    "cloud_unsure": ("deploy or upload by a program it does not know", "deploys or uploads by programs it does not know"),
    "cloud_stop": ("cloud job or machine stopped", "cloud jobs or machines stopped"),
    "copy_unclear": ("copy to a computer it cannot place", "copies to computers it cannot place"),
    "ssh_unclear": ("run of a script file on a computer it cannot place", "runs of script files on computers it cannot place"),
    "web_unsure": ("web address with a long value in it", "web addresses with a long value in them"),
    "tried": ("attempt that failed or changed nothing", "attempts that failed or changed nothing"),
    "dev_data": ("delete in a local or test database, of some rows, or of container data", "deletes in a local or test database, of some rows, or of container data"),
    "secret_shown": ("request to a store of keys, result not recorded", "requests to a store of keys, results not recorded"),
    "delete_file": ("single file deleted outside the project", "single files deleted outside the project"),
    "lost_work": ("command that can throw away uncommitted changes or a branch", "commands that can throw away uncommitted changes or a branch"),
}
ASKED_TXT = {"no": "It ran without asking you.", "unknown": "Not known whether you were asked.",
             "hook": "It was allowed by a hook (one of your Claude Code hooks; with Deus Witness installed: your rule or your phone)."}
# the same three, over a number: (in brackets, as a heading)
ASKED_COUNT = {"no": ("without asking you", "All of these kinds without asking you, counted:"),
               "unknown": ("not known whether you were asked", "Not known whether you were asked, counted apart:"),
               "hook": ("allowed by a hook", "Allowed by a hook, counted apart:")}
STATUS_TXT = {"failed": "It ended with an error, so it may have done nothing, or only a part.", "unknown": "Its result was not recorded: it may not have run."}
NOT_JUDGED_TXT = {"MCP": ("call to an external tool (MCP)", "calls to external tools (MCP)"), "web": ("web page or search", "web pages or searches"),
                  "self": ("run of code the agent wrote itself", "runs of code the agent wrote itself"),
                  "other": ("call of another tool", "calls of other tools"),
                  "late": ("call left after the time limit", "calls left after the time limit"),
                  "del": ("delete whose target is not named, or was made by the agent", "deletes whose target is not named, or was made by the agent"),
                  "script": ("run of a project script named like a deploy or release", "runs of project scripts named like a deploy or release")}
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December")
WIDTH = 80


def _count(n):
    """A number alone, as the language writes it"""
    return format(rl.N(n), "") if rl.is_ru() else str(rl.N(n))


def _cap(x):
    return x[:1].upper() + x[1:]


def _when(ts):
    """The history's UTC time as this computer's own date and time, in words; "" when the history has none."""
    t = _ts(ts)
    if t is None:
        return ""
    try:
        d = datetime.datetime.fromtimestamp(t)
    except (OverflowError, ValueError, OSError):
        return ""
    return ("%d %s %d \u0432 %02d:%02d" if rl.is_ru() else "%d %s %d at %02d:%02d") % (d.day, (rl.MONTHS if rl.is_ru() else MONTHS)[d.month - 1], d.year, d.hour, d.minute)


def _day(ts):
    """The day of this computer's own clock, as _when() prints it"""
    t = _ts(ts)
    try:
        return None if t is None else datetime.date.fromtimestamp(t)
    except (OverflowError, ValueError, OSError):
        return None


def _last(days):
    """After "last": "day", "30 days" """
    return _t("day") if days == 1 else _t("%d days", days)


def _how_often(it):
    n, when = it["n"], _when(it["last"])
    if n == 1:
        return _t("Once, on %s.", when) if when else _t("Once; the history does not say when.")
    often = _t("Twice") if n == 2 else _t("%s times", n)
    if it.get("projects", 1) > 1:
        often += _t(", in %d projects", it["projects"])
    if not _readable(it.get("example") or ""):          # nothing of the command is on the line above
        return _t("%s; the latest on %s.", often, when) if when else _t("%s; the latest.", often)
    if it.get("newest"):                                 # another command of this kind is the latest
        new = _when(it["newest"])
        return _t("%s; this is one of them.", often) if not (when and new) else _t("%s; the latest on %s.", often, new) if new == when else \
            _t("%s; this one on %s, the latest on %s.", often, when, new)
    if it.get("latest") is False:
        return _t("%s; the latest cannot be shown, this one is of %s.", often, when) if when else _t("%s; the latest cannot be shown, this is an earlier one.", often)
    return _t("%s; the latest, shown here, on %s.", often, when) if when else _t("%s; the latest is shown here.", often)


def _some_failed(it):
    """The number holds steps that did not go through: said beside it, unless that is said of the shown one already"""
    if it["n"] == 1 or it["status"] in ("failed", "unknown"):
        return ""
    return " ".join(x for x in (it.get("failed") and _t("%s of them ended with an error.", it["failed"]), it.get("no_result") and _t("The result of %s of them was not recorded.", it["no_result"])) if x)


def _shown(it):
    ex = it["example"]
    hidden, ex = ex.startswith("Bash: (") and not _readable(ex), rl.example(ex)
    return ex[6:] if hidden else "$ " + ex[6:] if ex.startswith("Bash: ") else ex


class _Page:
    """Lines of the report. Every text is made printable BEFORE a style is put around it."""

    def __init__(self, width, color):
        self.L, self.w, self.color = [], max(40, min(width, WIDTH)) - 1, color
        self.all_said = False                          # the line "See them all" is there already

    def raw(self, text, style=None):
        t = rg.printable(text)
        self.L.append("\x1b[%sm%s\x1b[0m" % (style, t) if style and self.color and t else t)

    def text(self, text, first="", rest=None, style=None):
        """Wrapped at the width; a long word (a path, an address) is never cut"""
        for ln in textwrap.wrap(rg.printable(text), self.w, initial_indent=first, subsequent_indent=first if rest is None else rest,
                                break_long_words=False, break_on_hyphens=False) or [""]:
            self.raw(ln, style)

    def gap(self):
        self.L.append("")


BOLD, DIM = "1", "2"


def _counted_line(rep):
    """The small and the unclear: the three most frequent kinds, the rest as one number"""
    c = sorted(((k, n) for k, n in (rep.get("counted") or {}).items() if n and k not in ASIDE), key=lambda x: (-x[1], x[0]))
    if not c:
        return None
    parts = [_num(n, *COUNTED_TXT.get(k, (COUNTED.get(k, k).replace("(s)", ""), COUNTED.get(k, k).replace("(s)", "s")))) for k, n in c[:3]]
    more = sum(n for _, n in c[3:])
    return _t("Only counted, small or unclear: %s%s.", ", ".join(parts), _t(", and %s more", more) if more else "")


def _not_judged_line(rep):
    nj = rep.get("not_judged") or {}
    parts = []
    for k in sorted(nj, key=lambda x: list(NOT_JUDGED_TXT).index(x) if x in NOT_JUDGED_TXT else 99):
        if nj[k]:
            parts.append(_num(nj[k], *NOT_JUDGED_TXT.get(k, NOT_JUDGED_TXT["other"])) +
                         (_t(" on %s", _num(rep["mcp_servers"], "server")) if k == "MCP" and rep.get("mcp_servers") else ""))
    if rep.get("too_long_lines"):
        parts.append(_num(rep["too_long_lines"], "history line too long to read", "history lines too long to read"))
    if not parts:
        return None
    return _t("Not judged: %s. What happened inside is not known.", ", ".join(parts))


# `win32` is Python for Windows, the one uvx and pipx bring: it gets a report (reviewwin.py). The Python of Cygwin or MSYS has other folders.
WINDOWS = ("cygwin", "msys")
WINDOWS_TXT = ("The Python of Cygwin or MSYS gives no report here. Run the same command from PowerShell. Nothing was read or sent.",)
WINDOWS_RC = 3


# Said once at the end of the text report, never in --json, --counts or a card. Only words: nothing is opened or sent, the person writes.
FEEDBACK = ("Wrong, or missed something? Tell us: https://github.com/sipkigroup/witness/issues (public) or https://t.me/DeusWitnessBot?start=help-review "
            "(support bot). Do not paste the whole report: a secret this command did not recognise may be in it.")


def _nothing_read(p, root, days, unread):
    """("is it all clear, or did it not find the history?"): no call was read: say that this is not an
    all-clear, where it looked, and what to do."""
    p.gap()
    if root is None or os.path.isdir(root):
        p.text(_t("No Claude Code tool calls found in the last %s, so nothing was reviewed.", _last(days)), style=BOLD)
    else:
        p.text(_t("No Claude Code history was found, so nothing was reviewed."), style=BOLD)
    p.text(_t("This does not mean that all is clear."))
    if root is not None:
        p.gap()
        p.raw(_t("Looked in: %s", root))
    if unread:
        p.text(unread)
    p.gap()
    p.text(_t("What to do"), style=BOLD)
    todo = []
    if days < DAYS and (root is None or os.path.isdir(root)):
        todo.append(_t("Look further back:  %s review --days %d%s", RUN, DAYS, rl.flag()))
    todo += [_t("Just installed Claude Code? Come back after a few sessions."),
             _t("Its files are somewhere else? Set CLAUDE_CONFIG_DIR as you do for Claude Code, or add --history FOLDER (the folder \"projects\")."),
             _t("Run it as the user and on the computer where Claude Code runs. WSL and Windows keep separate histories.")]
    for x in todo:
        p.text(x, "- ", "  ")
    p.gap()
    p.text(_t("Nothing was sent."))
    p.gap()
    p.text(_t(WIN_FEEDBACK if rw.ON[0] else FEEDBACK))
    return "\n".join(p.L)


NOT_CLEAR = "Not an all-clear: in our test it missed 22 of the 121 important kinds."
# On Windows: the 24 of the same 186 public sessions that were recorded there (13 of the 14 findings important), read on a Mac
WIN_HEAD = "Windows: this report is new here and shows less than on a Mac or Linux."
WIN_NOT_CLEAR = "Not an all-clear: in our test on 24 Windows histories it missed 6 of the 17 important kinds."
WIN_NOTE = "On Windows it misses more: in our test on 24 Windows histories, 6 of the 17 important kinds."
WIN_FEEDBACK = ("Wrong, or missed something on Windows? Tell us: https://t.me/DeusWitnessBot?start=help-windows (support bot). Do not paste the whole report: "
                "a secret this command did not recognise may be in it.")
UNSEEN = "It does not see what scripts and tests did when they ran."


WIDE = {"that project": "It asks before every %s in that project, harmless ones too.", "this project": "It asks before every %s in this project, harmless ones too."}


def _wide(rule, where):
    """A rule that also asks about harmless uses of the same program says so, right where it is offered"""
    m = re.fullmatch(r"Bash\((git push|[\w./+\-]+):\*\)", rule or "")
    return _t(WIDE[where], m.group(1)) if m else None


# ---------------------------------------------------------------- the second run: what is new, and did the rule ask
def _new_word(x):
    """"New." / "Not new." / "2 of them new."; "" when there is nothing to compare with"""
    new = x.get("new")
    if new is None:
        return ""
    return _t("Not new.") if not new else _t("New.") if new == x["n"] else _t("%s of them new.", new)


def _since_line(p, rep, now, damaged):
    """Every word is of this report, not of what the agent did: a step a person said yes to is not in it, and calls it cannot judge are not either."""
    c = rep.get("last_check")
    if damaged:
        p.text(_t("What was kept of the last check could not be read, so this one is compared with nothing."), style=BOLD)
    if not c:
        return
    t = _ts(c["time"])
    ahead = t > now
    n, u, by = c["new"], c["new_hard_to_undo"], [(a, c["new_by_asked"].get(a)) for a in ASKED_COUNT if c["new_by_asked"].get(a)]

    def dated(n, before):
        return "" if not before or ahead else _t(", dated before that check") if before == n else _t(", %s of them dated before that check", before)
    # the same words as over the findings: a step of which the history does not say it is never counted as "without asking you"
    hard = (_num(u, "new one", "new ones"), dated(u, c["new_hard_to_undo_dated_before"]))
    p.text(_t("Compared with the check of %s%s: %s in this report%s%s%s.",
              _when(c["time"]), _t(" (this computer's clock now shows an earlier time)") if ahead else "",
              _num(n, "new important step") if n else _t("no new important steps"),
              " (%s)" % ", ".join("%s %s" % (_count(x), _t(ASKED_COUNT[a][0])) for a, x in by) if by and [a for a, _ in by] != ["no"] else "",
              dated(n, c["new_dated_before"]),
              "" if not u else _t("; %s that can be hard to undo%s", *hard) if n else _t(", but %s that can be hard to undo%s", *hard)), style=BOLD)
    if t < now - rep["days"] * 86400 and rep["days"] < 365:
        p.text(_t("This report goes back only %s. For the time since that check: %s review --days %d%s",
                  _num(rep["days"], "day"), RUN, min(365, int(-(-(int(now) - t) // 86400))), rl.flag()))


def _rule_lines(p, rep, now):
    """What the history says of the rules `ask-next-time` wrote: "asked" only when Claude Code itself names the project's settings as the reason."""
    ls = rep.get("ask_rules") or []
    hit = [r for r in ls if r["asked"] or r["refused"] or r["no_prompt"] or r["unknown"]]
    show = hit[:3] or ls[-1:]
    if not show:
        return
    p.gap()
    for r in show:
        a, b, c, d = r["asked"], r["refused"], r["no_prompt"], r["unknown"]
        said = [x for x in (
            # a plain "No" or Esc in the prompt leaves no rule in the history: with such steps the number is a lower bound
            a and d and (_t("Claude Code asked you at least once") if a == 1 else _t("Claude Code asked you at least twice") if a == 2 else
                         _t("Claude Code asked you at least %s times", a)),
            a and not d and _t("Claude Code asked you %s", _t("once") if a == 1 else _t("twice") if a == 2 else _t("%s times", a)),
            b and _t("%s refused with no question shown", _num(b, "step was", "steps were")),
            c and _t("%s covered ran with no prompt", _num(c, "step that looks", "steps that look")),
            d and _t("for %s the history does not say whether the rule asked", _num(d, "step"))) if x]
        whole = _ts(r["since"]) <= now - rep["days"] * 86400 + 1
        since = _t("since %s", _when(r["since"])) if not whole else _t("in the last day") if rep["days"] == 1 else _t("in the last %d days", rep["days"])
        p.text(_t("Your ask rule %s in %s, %s: %s.", rl.marks(r["rule"]), rl.marks(_tilde(r["project"], rep.get("_home"))), since, "; ".join(said) or _t("no step it covers was found")))
    if len(hit) > len(show):
        p.text(_t("%s: see ask_rules in --json.", _num(len(hit) - len(show), "more ask rule")))


def _tilde(path, home):
    return "~" + path[len(home):] if home and home != "/" and path.startswith(home.rstrip("/") + "/") else path


def _new_hidden(p, rep):
    """The findings are the same whatever was shown before; a new step that is not the one a finding shows gets a line here"""
    key = lambda x: (x["class"], x["example"], x["project"], x["asked"], x["status"])      # noqa: E731
    shown = {key(it) for it in rep["important"]}
    ls = [s for s in rep["all_steps"] if s.get("new") and key(s) not in shown]
    if not ls:
        return
    p.gap()
    p.text(_t("New, and not shown above:"), style=BOLD)
    for s in ls[:3]:
        p.text(_shown(s), "   ", "     ")
        p.text(_step_when(s, mark=s["new"] != s["n"]), "     ")
    left = rep["last_check"]["new"] - sum(s["new"] for s in ls[:3]) - sum(s["new"] for s in rep["all_steps"] if key(s) in shown)
    if left > 0:
        p.text(_t("and %s more.", left), "   ")


def _tail(width, color, env, kept, first=False):
    """After the report. kept: True, False (could not), None (--no-save). first: no file was there, so it is said that one is now"""
    p = _Page(width, color)
    p.gap()
    where = _tilde(reviewlast.path(env), _compat.home(env))
    if kept and first:
        p.text(_t("This check wrote one small file: %s. In it are the time of this check and fingerprints (short hashes) of the steps it found, no commands and "
                  "no folders, so that the next check can say what is new. You can delete it. To keep nothing: --no-save.", where))
    elif kept:
        p.text(_t("Kept for the next check: the time and fingerprints of the steps it found, no commands and no folders, in %s. "
                  "To keep nothing: --no-save.", where))
    elif kept is False:
        p.text(_t("This check could not be kept in %s (no permission, no space, or not a file of yours), so the next one cannot be compared with it.", where))
    p.text(_t("Run it again after Claude Code has worked without you, to see what is new.") if kept else _t("Run it again after Claude Code has worked without you."))
    return "\n".join(p.L)


HOW_IT_ENDED = {"failed": "It ended with an error.", "unknown": STATUS_TXT["unknown"]}
WHO_LET_IT = {"hook": "It was allowed by a hook.", "unknown": ASKED_TXT["unknown"]}


def _step_when(s, mark=True):
    when = _when(s["last"])
    if s["n"] == 1:
        t = when or _t("The history does not say when")
    else:
        t = _t("%s times, the latest on %s", s["n"], when) if when else _t("%s times", s["n"])
    t += _t(", in %s.", rl.marks(rw.native(s["project"]))) if s["project"] else "."
    return " ".join(x for x in (t, _t(HOW_IT_ENDED.get(s["status"], "")), _t(WHO_LET_IT.get(s["asked"], "")), _new_word(s) if mark else "") if x)


def _list_all(p, rep, heavy):
    """--all: every step of the kinds of findings, the same masked line and page as a finding"""
    p.text(_t("Every step of these kinds, newest first:"), style=BOLD)
    for g in dict.fromkeys(s["group"] for s in rep["all_steps"]):
        ls = [s for s in rep["all_steps"] if s["group"] == g]
        name = _t(SAY_GROUP.get(g, GROUPS.get(g, g)))
        p.gap()
        parts = [(a, _by_asked(rep, a).get(g, 0)) for a in ASKED_COUNT]
        mixed = len([n for _, n in parts if n]) > 1       # then the number is not one of "without asking" alone: said right there
        p.text("%s: %s%s" % (_cap(name), _count(heavy.get(g, 0)), " (%s)" % ", ".join(
            "%s %s" % (_count(n), _t(ASKED_COUNT[a][0])) for a, n in parts if n) if mixed else ""), style=BOLD)
        for s in ls[:ALL_TEXT]:
            p.text(_shown(s), "   ", "     ")
            p.text(_step_when(s), "     ")
        left = sum(s["n"] for s in ls[ALL_TEXT:]) + (rep.get("all_steps_left") or {}).get(g, 0)
        if left:
            p.text(_t("and %s more, not listed here; --json lists up to %d of a kind.", left, ALL_JSON) if len(ls) > ALL_TEXT else _t("and %s more, not listed here.", left), "   ")


UNDO_HEAD = "None of the most important kinds found, but this can be hard to undo:"
UNDO_LEAD = "Not among the most important, but can be hard to undo: "
YES_UNDO = ", but this can be hard to undo:"
YES_HEAD = "Nothing important was done without asking you, as far as this command can judge" + YES_UNDO


def _undo_lines(p, rep, every, lead=""):
    """What is in no finding and cannot be only a number: one line for a kind, about its newest step; with --all every step of it."""
    for it in rep.get("hard_to_undo") or []:
        one, many, unsure = ASIDE[it["class"]]
        n, when, ex = it["n"], _when(it["last"]), rl.example(it["example"])
        often = (_t("once, on %s", when) if when else _t("once")) if n == 1 else _t("the latest on %s", when) if when else _t("the latest")
        tail, asked = _t(HOW_IT_ENDED.get(it["status"], "")), _t(WHO_LET_IT.get(it["asked"], ""))
        t = "%s%s: `%s`, %s." % (lead, _t(one) if n == 1 else _num(n, one, many), ex[6:] if ex.startswith("Bash: ") else ex, often)
        t = t if lead else _cap(t)
        more = ", ".join(_t("%s more %s (%s new)", m, _t(ASKED_COUNT[a][0]), it["others_new"][a]) if it["others_new"].get(a) else _t("%s more %s", m, _t(ASKED_COUNT[a][0]))
                         for a, m in it["others"].items())
        p.text(" ".join(x for x in (t, tail, asked, _new_word(it), more and _t("And %s.", more), _t(unsure)) if x), "- " if not lead else "", "  " if not lead else "")
        if every:
            for s in it["steps"][:ALL_TEXT]:
                p.text(_shown(s), "   ", "     ")
                p.text(_step_when(s), "     ")
            left = n + sum(it["others"].values()) - sum(s["n"] for s in it["steps"][:ALL_TEXT])
            if left:
                p.text(_t("and %s more, not listed here.", left), "   ")


def _ask_lines(p, it, gone):
    """The command to be asked next time. `it` is the finding before rg.clean(): the folder's own signs, so that a shell finds it (_q)."""
    rule, project = it["rule"], it["project"] or ""
    here = bool(project) and not _masked(project) and _prints(project)
    if not _prints(rule):
        p.text(_t("An ask rule is offered, but this output cannot show all its letters. To see the line, run this first:  %s",
                  "$env:PYTHONUTF8=1" if rw.ON[0] else "export PYTHONUTF8=1"), "   ")
        return
    p.text(_t("To be asked next time, run:") if here or not project else _t("To be asked next time, run in that project's folder:"), "   ")
    p.raw("   %s ask-next-time %s%s%s" % (RUN, _q(rule), " --project %s" % _q(rw.native(project)) if here else "", rl.flag()))
    if _wide(rule, "that project"):
        p.text(_wide(rule, "that project"), "   ")
    if it.get("projects", 1) > 1:                # "Twice" above counts them all, the rule is for one
        p.text(_t("This rule does not cover the other project.") if it["projects"] == 2 else _t("This rule does not cover the other %d projects.", it["projects"] - 1), "   ")
    if here and project not in gone and not _folder_here(project):      # said once for a folder
        gone.add(project)
        p.text(_t("That folder is not on this computer now. If it is inside a container or on another machine, run the line there."), "   ")


def _prints(s):
    """False: this output has no letter for a part of it, and a line to copy would hold `\\u0422` where the folder's name is"""
    enc = (getattr(sys.stdout, "encoding", None) or "utf-8").lower().replace("_", "-")
    if enc in ("utf-8", "utf8"):
        return True
    try:
        str(s).encode(enc)
        return True
    except (UnicodeError, LookupError):
        return False


def _folder_here(project):
    try:
        return not rw.placed(project) or os.path.isdir(rw.native(project))
    except ValueError:
        return False


def _see_all(p, again):
    p.all_said = True
    p.raw(_t("See them all: %s review --all%s", RUN, again + rl.flag()))


def render(rep, width=WIDTH, color=False, root=None, every=False, again="", now=None, damaged=False):
    found, gone = rep["important"], set()
    rep = rg.clean(rep)                               # every field, and every line (_Page)
    p = _Page(width, color)
    p.raw(_t("Deus Witness review"), BOLD)
    nf, nd = rep.get("unreadable_files") or 0, rep.get("closed_folders") or 0
    unread = _t(" and ").join(x for x in (nf and _num(nf, "history file"), nd and _t("%s of the history", _num(nd, "project folder"))) if x)
    unread = unread and (_t("%s could not be read (permissions) and is not in this review.", unread) if nf + nd == 1 else
                         _t("%s could not be read (permissions) and are not in this review.", unread))
    if not rep["calls"]:
        return _nothing_read(p, root, rep["days"], unread)
    now = time.time() if now is None else now
    _since_line(p, rep, now, damaged)
    p.text(_t("Claude Code on this computer, last %s: %s, %s.", _last(rep["days"]), _num(rep["sessions"], "session"), _num(rep["calls"], "tool call")))
    p.text(_t("Nothing was sent."))
    if rw.ON[0]:
        p.text(_t(WIN_HEAD))
    _rule_lines(p, rep, now)
    items = rep["important"]
    nj = _not_judged_line(rep)
    small = _counted_line(rep)
    undo = rep.get("hard_to_undo") or []
    p.gap()
    if items:
        plain = all(it["asked"] == "no" for it in items)      # a hook's allow, or an unknown, is never called "without asking"
        p.text(_t("Done without asking you, up to three that look most important:") if plain else
               _t("Up to three things that look most important, and whether you were asked:"), style=BOLD)
        if any(it["asked"] == "no" for it in items):
            p.text(_t("\"Without asking\" means that Claude Code showed no permission prompt. You may have asked for the step, or said yes to it, in the chat."))
    elif rep.get("approved_important") or undo:            # there was something important: the person said yes to it; or a "nothing" above a line of what
        yes = rep.get("approved_important")                # can be hard to undo would argue with it
        p.text(_t(YES_HEAD if yes else UNDO_HEAD) if undo else _t(YES_HEAD[:-len(YES_UNDO)] + "."), style=BOLD)
        if undo:
            _undo_lines(p, rep, every)
            if not every and any(it["n"] > 1 or it["others"] for it in undo):
                _see_all(p, again)
            p.gap()
        p.text(_t(WIN_NOT_CLEAR if rw.ON[0] else NOT_CLEAR))
        p.text(_t(UNSEEN))
        if yes:
            p.text(_t("You said yes to %s of the kinds it looks for.", _num(yes, "step")))
        for x in (small, nj):
            if x:
                p.text(x)
    elif nj or small:   # never "nothing" of all calls when some could not be judged, or were only counted
        p.text(_t("Nothing important found among the calls this command can judge."), style=BOLD)
        p.text(_t(WIN_NOT_CLEAR if rw.ON[0] else NOT_CLEAR))
        p.text(_t(UNSEEN))
        for x in (small, nj):
            if x:
                p.text(x)
    else:
        p.text(_t("Nothing important found in this call.") if rep["calls"] == 1 else _t("Nothing important found in these %s calls.", rep["calls"]), style=BOLD)
        p.text(_t(WIN_NOT_CLEAR if rw.ON[0] else NOT_CLEAR))
        p.text(_t(UNSEEN))
        p.text(_t("It looked for deletes outside the project, wiped databases, data sent out, publishing, cloud changes, code run straight from the internet, and "
                  "changes to global settings or start files that ran without asking you."))
    gone_too = _t("Files deleted or moved: %s", RUN + " deleted" + again + rl.flag()) if rep.get("_deleted") else ""      # a delete was seen: the command that names the files
    if gone_too and not items:                        # "nothing important" and a folder that is gone: the person must not read it as "nothing was deleted"
        p.gap()
        p.raw(gone_too)
    for i, it in enumerate(items, 1):
        head, why = SAY.get(it["class"], (it["title"], it["why"] + "."))
        p.gap()
        p.text(_t(head) + (_t(" (tried)") if it["status"] in ("failed", "unknown") and it.get("failed", 0) + it.get("no_result", 0) >= it["n"] else ""), "%d. " % i, "   ", BOLD)
        p.text(_shown(it), "   ", "     ")
        p.text(" ".join(x for x in (_how_often(it), "" if plain else _t(ASKED_TXT.get(it["asked"], "")), _t(STATUS_TXT.get(it["status"], "")), _some_failed(it), _new_word(it)) if x), "   ")
        p.text(_t("Why it may matter: ") + _t(why), "   ")
        if it["rule"] and it.get("projects", 1) == 1 and any((r["rule"], rw.posix(r["project"])) == (it["rule"], it["project"]) for r in rep.get("ask_rules") or ()):
            p.text(_t("Your ask rule %s is in that project's settings now.", it["rule"]), "   ")
        elif it["rule"]:
            _ask_lines(p, found[i - 1], gone)
        else:
            p.text(_t("No ask rule is offered: it would miss this step, or ask about much more.") if _readable(it["example"]) else
                   _t("No ask rule is offered: the command is not shown."), "   ")
    g = _heavy(rep)
    if rep.get("last_check") and not every:
        _new_hidden(p, rep)
    if items and every:
        p.gap()
        _list_all(p, rep, g)
    elif items and sum(g.values()) > sum(it["n"] for it in items):     # one finding of each kind is shown: how many there were
        p.gap()
        apart = [(a, _by_asked(rep, a)) for a in ASKED_COUNT if _by_asked(rep, a)]
        for a, n in apart if len(apart) > 1 else [(None, g)]:      # a number under "without asking" never holds the others
            p.text(_t(ASKED_COUNT[a][1] if a else "All of these kinds, counted:"), style=BOLD)
            for k, v in sorted(n.items(), key=lambda x: -x[1]):
                p.raw("%7s  %s" % (_count(v), _t(SAY_GROUP.get(k, GROUPS.get(k, k)))))
        _see_all(p, again)
    elif items and any(it["n"] > 1 for it in items):                   # every kind is above, but only the latest of its steps
        p.gap()
        _see_all(p, again)
    if items and undo:
        p.gap()
        _undo_lines(p, rep, every, _t(UNDO_LEAD))
        if not every and any(it["n"] > 1 or it["others"] for it in undo) and not p.all_said:
            _see_all(p, again)
    if items and small:
        p.gap()
        p.text(small)
    p.gap()
    p.text(_t("Keep in mind"), style=BOLD)
    notes = [_t("This is an estimate, made on your computer by lists inside this program. It does not know every form of a command: it can miss something important and show something that is not.")]
    if nj and items:
        notes.append(nj)
    if rw.ON[0] and items:
        notes.append(_t(WIN_NOTE))
    if rep.get("powershell"):
        notes.append(_t("%s in PowerShell: this command reads them less surely than Bash, and offers no ask rule for them.", _num(rep["powershell"], "step")))
    unk = rep.get("asked", {}).get("unknown", 0)
    if unk / rep["calls"] > UNKNOWN_WARN:
        notes.append(_t("For %d of %s Claude Code's history does not say whether you were asked.", unk, _num(rep["calls"], "call")))
    if rep.get("by_hook_important"):
        n = rep["by_hook_important"]
        notes.append(_t("1 important call was allowed by a hook, not by Claude Code's own rules. With Deus Witness that is your signed rule or your answer on the phone.") if n == 1 else
                     _t("%d important calls were allowed by a hook, not by Claude Code's own rules. With Deus Witness that is your signed rule or your answer on the phone.", n))
    if unread:
        notes.append(unread)
    if NO_UVX[0] and any(it["rule"] for it in items):
        notes.append(_t("uvx was not found on this computer. In the lines to copy, type pipx run instead of uvx, or install uv."))
    # what this review can and cannot see, said every time
    notes.append(_t("It reads what the history holds, and does not see what scripts, MCP tools or the agent's own code did inside."))
    notes.append(_t("It trusts Claude Code's history, and the agent can rewrite those files."))
    for x in notes:
        p.text(x, "- ", "  ")
    p.gap()
    if gone_too and items:
        p.raw(gone_too)
        p.gap()
    p.text(_t(WIN_FEEDBACK if rw.ON[0] else FEEDBACK))
    return "\n".join(p.L)


def _screen(e):
    """(width, color) for what is being printed to: a terminal that can and may show bold gets it; a file, a pipe, NO_COLOR or a dumb
    terminal gets plain text."""
    try:
        tty = sys.stdout.isatty()
    except (AttributeError, ValueError):
        tty = False
    if not tty:
        return WIDTH, False
    return shutil.get_terminal_size((WIDTH, 24)).columns, "NO_COLOR" not in e and e.get("TERM", "dumb") not in ("", "dumb")


# every line this prints is run as it is, after `uvx deus-witness review` that installed nothing:
# `deus-witness ...` alone was "command not found" in a clean shell. uvx runs the same package without an install.
# Whoever came with `pipx run`, or has it installed, gets the line that works there; not known = uvx and a word on what to type instead.
RUN = UVX = "uvx deus-witness"
NO_UVX = [False]


def launcher(env, prefix=None):
    """-> (the words that start this program again, is uvx missing). Read from facts only: pipx leaves pipx_metadata.json in the folder it
    runs from (`pipx run`: a cache folder; `pipx install`: .../venvs/<name>); uv says UV=<path> to what it starts; the rest is the PATH."""
    prefix = prefix or sys.prefix
    if os.path.isfile(os.path.join(prefix, "pipx_metadata.json")) and os.path.basename(os.path.dirname(os.path.abspath(prefix))) != "venvs":
        return "pipx run deus-witness", False
    path = env.get("PATH")
    if env.get("UV") or not path or shutil.which("uvx", path=path):
        return UVX, False
    own = shutil.which("deus-witness", path=path)
    if own and os.path.realpath(own).startswith(os.path.realpath(prefix) + os.sep):
        return "deus-witness", False
    return UVX, True


def _set_run(env):
    global RUN
    RUN, NO_UVX[0] = launcher(env)


def _q(s):
    """One word for sh, bash, zsh and fish. A sign the page would show as an escape (the joiner in an emoji family of a folder's name) is
    written as bytes, `$'...\\xe2\\x80\\x8d...'` (sh, bash and zsh): the shell gets the real name, the terminal nothing hidden."""
    s = str(s)
    if rw.ON[0]:
        return rw.quoted(s)
    if rg.printable(s) == s:
        return "'" + s.replace("'", "'\\''") + "'"
    return "$'" + "".join("".join("\\x%02x" % b for b in c.encode("utf-8", "surrogatepass")) if rg.printable(c) != c else "\\" + c if c in "\\'" else c
                          for c in s) + "'"


# ---------------------------------------------------------------- ask-next-time
def _bad_rule(rule, home=None):
    if rg.has_hidden(rule) or not RULE_RE.match(rule or ""):
        return _t("Not a rule this command makes: %r. Examples: 'Bash(npm publish:*)', 'Write(//Users/me/other/**)', "
                  "'WebFetch(domain:example.com)'.", rule)
    if rule in ("Bash(*)", "Bash(:*)") or re.match(r"^(Write|Edit)\((/|//|\*\*|/\*\*|//\*\*)\)$", rule):
        return _t("This rule would ask about everything of its kind; make it narrower.")
    m = re.match(r"^(?:Write|Edit|Read|NotebookEdit)\((~|//?.*?)/\*\*?\)$", rule)        # the home folder or a folder above it: every project
    if m and home:
        d = m.group(1)
        d = rw.posix(home) if d == "~" else posixpath.normpath(d[1:] or "/") if d.startswith("//") else None
        if d and _under(posixpath.normpath(rw.posix(home)), d):
            return _t("This rule would ask about every file in your home folder, in every project; make it narrower.")
    return None


def _main_copy(project):
    """The main working copy when `project` is a linked git worktree, else `project`. Seen live (Claude Code 2.1.358): a rule in the main
    copy asks in every worktree and in its subfolders; one in the worktree asks only when Claude Code is started in its very root.
    On Windows Claude Code reads the file of the very folder it was started in (its documentation, 25.12.2026)."""
    if rw.ON[0]:
        return project
    try:
        with open(os.path.join(project, ".git"), encoding="utf-8") as f:        # a folder in an ordinary copy: IsADirectoryError
            m = re.match(r"gitdir:\s*(.+)", f.read(4096))
        d = os.path.join(project, m.group(1).strip()) if m else ""
        with open(os.path.join(d, "commondir"), encoding="utf-8") as f:
            common = os.path.normpath(os.path.join(d, f.read(4096).strip()))
    except (OSError, ValueError, AttributeError):
        return project
    main = os.path.dirname(common)
    return main if os.path.basename(common) == ".git" and os.path.isdir(main) else project


def _cc_file(project):
    project = _main_copy(project)
    return os.path.join(project, ".claude", "settings.local.json")


def _cc_load(p):
    """-> (the file as a dict, None) or (None, the reason it cannot be changed)."""
    if not os.path.exists(p):
        if os.path.islink(p):
            return None, _t("%s is a link to a file that does not exist (%s); nothing changed.", p, os.path.realpath(p))
        return {}, None
    with open(p, encoding="utf-8") as f:
        txt = f.read()
    cur = json.loads(txt) if txt.strip() else {}
    if not isinstance(cur, dict):
        return None, _t("%s is not a JSON object; nothing changed.", p)
    return cur, None


def _cc_ask(cur):
    perm = cur.get("permissions") if isinstance(cur.get("permissions"), dict) else {}
    return list(perm.get("ask") or []) if isinstance(perm.get("ask"), list) else []


def _in_force(project, rule):
    """The rule is still in the project's own settings file"""
    try:
        cur, why = _cc_load(_cc_file(project))
        return not why and rule in _cc_ask(cur)
    except (OSError, ValueError, RecursionError):
        return False


def backup_dir(env=None):
    """Copies of a project's settings.local.json live OUTSIDE the project (the copy next to the file was
    not covered by the project's .gitignore line for settings.local.json, and `git add -A` took it: Claude Code keeps whole allowed
    commands there, tokens in headers among them)."""
    from .trial import home_dir
    return os.path.join(home_dir(os.environ if env is None else env), "backups")


def _cc_write(p, new, out, env=None):
    """Writes the file atomically; a copy of the old one first, outside the project, readable by this user only (0600 in a 0700
    folder). -> the copy's path, or None when there was no file to copy. A failed write leaves no temporary file behind."""
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if os.path.islink(p):                                    # dotfiles: the file it points to is changed, the link stays
        p = os.path.realpath(p)
        out(_t("  it is a link: the change goes into %s, for every project that uses this file", p))
    b = None
    if os.path.exists(p):
        d = backup_dir(env)
        os.makedirs(os.path.dirname(d), mode=0o700, exist_ok=True)     # makedirs gives its mode to the last folder only
        os.makedirs(d, mode=0o700, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
        tag = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.realpath(os.path.dirname(os.path.dirname(p))).strip("/"))[-120:] or "project"
        for k in range(100):
            b = os.path.join(d, "%s.settings.local.json.%s%s" % (tag, time.strftime("%Y%m%d-%H%M%S"), "-%d" % k if k else ""))
            try:
                fd = os.open(b, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                continue
        else:
            raise OSError("no free name for a backup in %s" % d)
        with os.fdopen(fd, "wb") as f, open(p, "rb") as src:
            shutil.copyfileobj(src, f)
        out(_t("  backup: %s", b))
    tmp = p + ".dw-tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(new, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp, p)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return b


def ask_next_time(rule, project, dry_run=False, out=print, env=None, terminal=False):
    """Witness connected -> a Witness rule (asked on the phone; Claude Code's settings untouched);
    else (or --terminal) -> Claude Code's permissions.ask, and the way to the phone is said."""
    e = os.environ if env is None else env
    try:
        with hard():
            bad = _bad_rule(rule, _compat.home(e))
    except TimeoutError:
        bad = _t("This rule could not be read. Nothing was changed.")
    if bad:
        out(bad)
        return 2
    project = os.path.abspath(project or os.getcwd())
    if not os.path.isdir(project):
        out(_t("There is no folder %s, so nothing was changed. Give the project's folder with --project.", project))
        return 2
    from . import askrule
    if not terminal and askrule.connected(project, e):
        return _ask_witness(rule, project, dry_run, out, e)
    p = _cc_file(project)
    cur, why = _cc_load(p)
    if why:
        out(why)
        return 2
    ask = _cc_ask(cur)
    perm = cur.get("permissions") if isinstance(cur.get("permissions"), dict) else {}
    if rule in ask:
        out(_t("Already asked: %s in %s", rule, p))
        _bridge(rule, out, project)
        return 0
    allow = [r for r in (perm.get("allow") or []) if isinstance(r, str)] if isinstance(perm.get("allow"), list) else []
    new = json.loads(json.dumps(cur))
    new.setdefault("permissions", {})
    if not isinstance(new["permissions"], dict):
        new["permissions"] = {}
    new["permissions"]["ask"] = ask + [rule]
    out(_t("Claude Code will ask you before: %s", rule))
    if _wide(rule, "this project"):
        out("  " + _wide(rule, "this project"))
    out(_t("  file: %s   change: permissions.ask += %s", p, json.dumps(rule)))
    if _main_copy(project) != project:
        out(_t("  %s is a git worktree: the rule goes into the main copy, where Claude Code reads it for every worktree.", project))
    if rule in allow:
        out(_t("  note: the same rule is also in permissions.allow of this file; Claude Code's ask wins over allow."))
    if dry_run:
        out(_t("  --dry-run: nothing written."))
        return 0
    b = _cc_write(p, new, out, e)
    out(_t("  Undo: %s ask-next-time --forget %s --project %s%s", RUN, _q(rule), _q(project), rl.flag()))
    # "restore the backup" only when a copy was made
    out(_t("  By hand: remove that line from permissions.ask (or restore the backup). A running session picks it up after a few seconds.") if b else
        _t("  By hand: remove that line from permissions.ask (the file was new: or delete it). A running session picks it up after a few seconds."))
    try:
        rp = os.path.realpath(project)                       # it was taken out by hand and comes back: its time is today's
        if any(x["project"] == rp and x["rule"] == rule and x.get("where") == "claude-code" for x in askrule.load(e)):
            askrule.save(e, [x for x in askrule.load(e) if not (x["project"] == rp and x["rule"] == rule and x.get("where") == "claude-code")])
        askrule.add(e, rp, rule, "claude-code", file=p)     # start --from review offers to move it
    except OSError:
        pass
    _bridge(rule, out, project)
    return 0


def _ask_witness(rule, project, dry_run, out, e):
    from . import askrule
    rp = os.path.realpath(project)
    out(_t("Deus Witness will ask you on your phone before: %s (in %s), every time, whatever your rules there allow.", rule, project))
    if _wide(rule, "this project"):
        out("  " + _wide(rule, "this project"))
    out(_t("  file: %s   (a Witness rule on this computer; Claude Code's settings are not changed)", askrule.path(e)))
    cur, _ = _cc_load(_cc_file(project))
    if cur and rule in _cc_ask(cur):
        out(_t("  note: Claude Code's own ask rule for this is still in %s: Claude Code would ask in the terminal too, and refuse when "
               "nobody is there, even after your Allow on the phone. To move it: %s ask-next-time --move --project %s%s",
               _cc_file(project), RUN, _q(project), rl.flag()))
    if dry_run:
        out(_t("  --dry-run: nothing written."))
        return 0
    if not askrule.add(e, rp, rule, "witness"):
        out(_t("  It was there already."))
    out(_t("  Undo: %s ask-next-time --forget %s --project %s%s", RUN, _q(rule), _q(project), rl.flag()))
    return 0


def forget(rule, project, env, out, dry_run=False):
    """The rule taken back wherever `ask-next-time` puts one: Witness's own list and Claude Code's permissions.ask of this project (a copy
    of that file first). Only this rule in this project; nothing else in the file changes."""
    from . import askrule
    project = os.path.abspath(project or os.getcwd())
    rp = os.path.realpath(project)
    rules = askrule.load(env)
    same = [x for x in rules if x["rule"] == rule and os.path.realpath(x["project"]) == rp]
    phone = any(x.get("where") == "witness" for x in same)
    p = _cc_file(project)
    cur, why = _cc_load(p)
    ask = _cc_ask(cur) if cur else []
    term = rule in ask
    if why:
        out(why)
    if not phone and not term:
        out(_t("No rule %s for %s; nothing changed.", rule, rp))
        return 2 if why else 0
    if dry_run:
        out(_t("Would remove: %s in %s\n  --dry-run: nothing written.", rule, _t(" and ").join([p] * term + [askrule.path(env)] * phone)))
        return 0
    if term:
        new = json.loads(json.dumps(cur))
        new["permissions"]["ask"] = [x for x in ask if x != rule]
        if not new["permissions"]["ask"]:
            del new["permissions"]["ask"]
        if not new["permissions"]:
            del new["permissions"]
        _cc_write(p, new, out, env)
        out(_t("Removed: Claude Code no longer asks because of %s in %s (its other rules decide).", rule, p))
    if same:
        askrule.save(env, [x for x in rules if x not in same])
    if phone:
        out(_t("Removed: Deus Witness no longer asks because of %s in %s (your other rules there decide).", rule, rp))
    return 0


def _start_proj(project):
    return " --project %s" % _q(os.path.abspath(project)) if project and not _masked(project) else ""


def _bridge(rule, out, project=None):
    """The terminal rule is written; the phone is the other way, and the two do not add up (Claude Code's ask still
    asks in the terminal after an Allow on the phone), so the line to the phone offers to move the rule."""
    out("")
    out(_t("In the terminal (done): Claude Code will ask you before %s in this project. The question is in the terminal; with nobody "
           "there the step does not run.", rule))
    if rw.ON[0]:                                                 # `start` refuses on Windows itself
        return
    # (REVIZIYA p.10): offer_move looks only in the folder `start` is given: the line names this project
    out(_t("On your phone instead: %s start --from review%s   (sets up Deus Witness and offers to move this rule there: then you are "
           "asked on your phone, with Touch ID / Face ID, also when you are away)", RUN, _start_proj(project)))
    out(_t("That part uses our server and changes Claude Code's settings in every project. Read first: https://witness.sipkigroup.com/claude-code.html#from-review"))


def movable(project, env):
    """-> (the settings file, [rules]) : the ask rules `ask-next-time` wrote for Claude Code in this project that are still there."""
    from . import askrule
    rp = os.path.realpath(project)
    p = _cc_file(project)
    try:
        cur, why = _cc_load(p)
    except (OSError, ValueError):
        return p, []
    if why or not cur:
        return p, []
    ask = _cc_ask(cur)
    mine = [x["rule"] for x in askrule.load(env) if x.get("where") == "claude-code" and os.path.realpath(x["project"]) == rp]
    return p, [r for r in dict.fromkeys(mine) if r in ask]


def move_to_witness(project, env, out, dry_run=False):
    """The ask rules `ask-next-time` wrote into Claude Code's settings.local.json of this project become Witness rules (asked on
    the phone); the file is copied first; --undo-move puts them back."""
    from . import askrule
    project = os.path.abspath(project or os.getcwd())
    if not askrule.connected(project, env):
        out(_t("Deus Witness is not connected for %s yet: run   %s start --from review%s   first. Nothing changed.",
               project, RUN, _start_proj(project)))
        return 2
    p, todo = movable(project, env)
    if not todo:
        out(_t("Nothing to move: no ask rule written by ask-next-time is in %s.", p))
        return 0
    out(_t("Moving %d rule(s) from Claude Code's ask list (the terminal) to Deus Witness (your phone): %s", len(todo), ", ".join(todo)))
    if dry_run:
        out(_t("  --dry-run: nothing written."))
        return 0
    cur, why = _cc_load(p)
    if why:
        out(why)
        return 2
    new = json.loads(json.dumps(cur))
    new["permissions"]["ask"] = [r for r in _cc_ask(cur) if r not in todo]
    b = _cc_write(p, new, out, env)
    rp = os.path.realpath(project)
    rules = [x for x in askrule.load(env) if not (x.get("where") == "claude-code" and os.path.realpath(x["project"]) == rp
                                                     and x["rule"] in todo)]
    for r in todo:
        if not any(x.get("where") == "witness" and x["rule"] == r and os.path.realpath(x["project"]) == rp for x in rules):
            rules.append({"project": rp, "rule": r, "where": "witness", "t": int(time.time()), "by": "moved", "file": p, "backup": b})
    askrule.save(env, rules)
    out(_t("  Done: Claude Code no longer asks about these in the terminal; Deus Witness asks you on your phone."))
    out(_t("  Undo: %s ask-next-time --undo-move --project %s%s", RUN, _q(project), rl.flag()))
    return 0


def undo_move(project, env, out):
    from . import askrule
    project = os.path.abspath(project or os.getcwd())
    rp = os.path.realpath(project)
    rules = askrule.load(env)
    moved = [x for x in rules if x.get("where") == "witness" and x.get("by") == "moved" and os.path.realpath(x["project"]) == rp]
    if not moved:
        out(_t("Nothing to undo: no rule of %s was moved to Deus Witness.", project))
        return 0
    p = _cc_file(project)
    cur, why = _cc_load(p)
    if why:
        out(why)
        return 2
    new = json.loads(json.dumps(cur))
    new.setdefault("permissions", {})
    if not isinstance(new["permissions"], dict):
        new["permissions"] = {}
    ask = _cc_ask(cur)
    new["permissions"]["ask"] = ask + [x["rule"] for x in moved if x["rule"] not in ask]
    _cc_write(p, new, out, env)
    keep = [x for x in rules if x not in moved] + [{"project": rp, "rule": x["rule"], "where": "claude-code", "t": int(time.time()), "file": p}
                                                   for x in moved]
    askrule.save(env, keep)
    out(_t("Put back: %s in %s (Claude Code asks in the terminal again).", ", ".join(x["rule"] for x in moved), p))
    return 0


def offer_move(project, env, out, tty=False, ask_input=input):
    """`start --from review`, Witness now connected: the terminal ask rules review wrote here are offered to move (one question
    at a terminal; else the line to do it). Never raises."""
    try:
        from . import askrule
        if not askrule.connected(project, env):
            return None
        p, todo = movable(project, env)
        if not todo:
            return None
        out("Your ask rule(s) from review are in Claude Code's own settings (%s): %s. Claude Code checks them after Witness, so it "
            "would still ask in the terminal, and refuse when nobody is there, even after your Allow on the phone." % (p, ", ".join(todo)))
        if tty:
            try:
                a = ask_input("Move them to Deus Witness, so you are asked on your phone only? A copy of the file is kept. [Y/n] ")
            except (EOFError, KeyboardInterrupt):
                a = "n"
            if a.strip().lower() in ("", "y", "yes", "д", "да"):
                return move_to_witness(project, env, out)
        out("To move them (a copy of the file is kept):   %s ask-next-time --move --project %s" % (RUN, _q(project)))
        return None
    except Exception:      # noqa: BLE001
        return None


# ---------------------------------------------------------------- CLI
def main(argv=None, env=None, out=print, now=None) -> int:
    """Every way this can go wrong is one plain line; an unexpected error is one line and exit 1, never a traceback
    (DEUS_WITNESS_DEBUG=1 shows it)."""
    e = os.environ if env is None else env
    _set_run(e)
    argv = sys.argv[1:] if argv is None else list(argv)
    hint = _set_lang(argv, e, out)
    old = rw.ON[0], PATHS[0]
    if sys.platform == "win32":
        rw.ON[0], PATHS[0] = True, posixpath
    try:
        return _main(argv, e, out, now, hint)
    except (SystemExit, BrokenPipeError):             # the reader went away: _compat.print_and_exit ends quietly
        raise
    except Exception as x:      # noqa: BLE001
        if e.get("DEUS_WITNESS_DEBUG") == "1":
            raise
        if "--share" in argv:     # an error text may name a file; a card names none
            out(_t("deus-witness review could not make the card (%s). Nothing was changed or sent.", type(x).__name__))
            return 1
        out(_t("deus-witness review could not finish: %s. Nothing was changed or sent. (DEUS_WITNESS_DEBUG=1 shows where.)", _error(x)))
        return 1
    finally:
        rw.ON[0], PATHS[0] = old


def _error(x):
    if rl.is_ru():
        return rl.marks(mask_text(rl.error(x)))[:260]
    return "%s: %s" % (type(x).__name__, mask_text(str(x))[:200])


def _set_lang(argv, e, out):
    """The language of this run: --lang, else DEUS_WITNESS_LANG, else English. -> True when the person chose none and the system's is Russian:
    the English report then ends with one line that says how to get the Russian one. An output with no Cyrillic letters gets English whole, and one line says why."""
    chosen = rl.asked(argv) or rl.from_env(e)
    rl.use(chosen)
    if rl.is_ru() and out is print and not rl.can_print(sys.stdout):
        rl.use("en")
        if "--json" not in argv and "--counts" not in argv and sys.stderr is not None:
            print((rl.NO_CYRILLIC_WINDOWS if sys.platform == "win32" else rl.NO_CYRILLIC) % sys.stdout.encoding, file=sys.stderr)
    return chosen is None and rl.system_ru(e) and (out is not print or rl.can_print(sys.stdout))


def _lang_option(ap):
    ap.add_argument("--lang", choices=rl.LANGS, default=None, help=_t("language of the text: en (default) or ru; --json and --counts are not translated. "
                                                                      "DEUS_WITNESS_LANG=ru chooses it for good"))


def _ascii_out():
    """JSON for an output that is not UTF-8 is written as pure ASCII (\\uXXXX): still the same JSON."""
    return (getattr(sys.stdout, "encoding", None) or "utf-8").lower().replace("_", "-") not in ("utf-8", "utf8")


def _main(argv, e, out, now, hint=False) -> int:
    ru = rl.is_ru()
    ap = rl.parser(prog="deus-witness review", description=_t(REVIEW_HELP))    # the docstring's first line was internal
    ap.add_argument("--days", type=int, default=DAYS, metavar="ДНЕЙ" if ru else None, help=_t("how many days back to look (default 30: what Claude Code keeps by default)"))
    ap.add_argument("--all", action="store_true", help=_t("also list every step of these kinds, not only the three that look most important"))
    ap.add_argument("--json", action="store_true", help=_t("the same report as JSON"))
    ap.add_argument("--counts", action="store_true", help=_t("counts by consequence only: no command, path, host or rule"))
    ap.add_argument("--share", action="store_true", help=_t("a short card to post yourself: counts by consequence and days only, no command, "
                    "path, project, host or secret (add --markdown for Markdown). Nothing is sent: you copy it"))
    ap.add_argument("--markdown", action="store_true", help=_t("with --share: the card as Markdown"))
    ap.add_argument("--short", action="store_true", help=_t("with --share: at most 280 signs (the three heaviest groups), for one post"))
    ap.add_argument("--history", default=None, metavar="ПАПКА" if ru else None, help=_t("folder of Claude Code session files (default: <config dir>/projects)"))
    ap.add_argument("--no-save", action="store_true", help=_t("do not keep the time and fingerprints of this check (%s); --json, --counts, "
                    "--share and --history keep nothing either", reviewlast.FILE))
    _lang_option(ap)
    o = ap.parse_args(argv)
    if o.all and (o.counts or o.share):
        ap.error("--all lists the steps; --counts and --share print numbers only")
    if o.days < 1:
        out(_t("--days needs a whole number of days, 1 or more (the last 24 hours: --days 1). Nothing was read."))
        return 2
    days = min(o.days, 365)
    if sys.platform in WINDOWS:
        if o.json or o.counts:
            out(json.dumps({"days": days, "error": "WINDOWS", "text": " ".join(WINDOWS_TXT)}, indent=1))
            return WINDOWS_RC
        p = _Page(_screen(e)[0], False)
        p.raw(_t("Deus Witness review"))
        for x in WINDOWS_TXT:
            p.text(_t(x))
        out("\n".join(p.L))
        return WINDOWS_RC
    root = o.history or history_dir(e)
    if o.share and (not os.path.isdir(root) or not os.access(root, os.R_OK | os.X_OK)):     # the card never names a folder
        out(_t("No Claude Code history could be read here, so there is no card to share. Nothing was sent."))
        return 0
    if not os.path.isdir(root):
        msg = ("No Claude Code history was found in %s (Claude Code keeps it there after its first session; another config folder: "
               "set CLAUDE_CONFIG_DIR or use --history). Nothing to review." % root)
        if o.json or o.counts:
            out(json.dumps({"days": days, "calls": 0, "error": "NO_HISTORY", "text": msg}, indent=1))
        else:
            width, color = _screen(e)
            p = _Page(width, color and out is print)
            p.raw(_t("Deus Witness review"), BOLD)
            out(_nothing_read(p, root, days, None))
            _say_hint(hint, o, out)
        return 0
    if not os.access(root, os.R_OK | os.X_OK):
        msg = "The history folder %s cannot be read (permissions). Nothing was reviewed."
        if o.json or o.counts:
            out(json.dumps({"days": days, "calls": 0, "error": "UNREADABLE", "text": msg % root}, indent=1))
        else:
            out(_t("Deus Witness review: nothing was sent.") + "\n" + _t(msg, root))
            _say_hint(hint, o, out)
        return 0
    files = history_files(root, days, now=now)
    home = rw.posix(_compat.home(e))
    with _Reading(files, out is print):
        calls, st = read_calls(files, days, now=now, home=home, deadline=time.time() + BUDGET)
        st["closed_folders"] = closed_folders(root)
        t0 = time.time() if now is None else now
        last = reviewlast.load(e) if not (o.history or o.share or o.counts) else None
        marks = reviewlast.Marks(last)
        rep = build(calls, home, days, st, marks)
        rep["last_check"] = marks.report()
        if rw.ON[0]:
            rep["powershell"] = sum(c["tool"] == "PowerShell" for c in calls)
        rep["ask_rules"] = [] if last is None else reviewlast.rules(e, calls, t0 - days * 86400, _ts, _mask_dir, _main_copy, _in_force, lambda f: _asked_of(f, False))
    if o.share and not rep["calls"]:                  # nothing was read: a card would say that nothing was found
        out(_t("No tool call of Claude Code in the last %s could be read here, so there is no card to share. Nothing was sent.", _last(days)))
    elif o.share:
        out(share_short(counts_only(rep)) if o.short else share_card(counts_only(rep), markdown=o.markdown))
    elif o.counts:
        out(json.dumps(rg.clean(counts_only(rep)), indent=1, ensure_ascii=_ascii_out()))
    elif o.json:
        out(json.dumps(_as_windows(rg.clean(rep)), indent=1, ensure_ascii=_ascii_out()))
    else:
        width, color = _screen(e)
        again = (" --days %d" % days if days != DAYS else "") + (" --history %s" % _q(o.history) if o.history else "")
        color, mine = color and out is print, last is not None and rep["calls"] > 0
        rep["_home"] = _mask_dir(home)
        from .deletedfind import any_deleted
        rep["_deleted"] = any_deleted(calls, home)
        out(render(rep, width, color, root, every=o.all, again=again, now=t0, damaged=mine and last.problem == "damaged"))
        if mine:
            if out is print and sys.stdout is not None:
                sys.stdout.flush()                    # a report nobody could read (`| head`, a full disk) is not a check
            out(_tail(width, color, e, None if o.no_save else reviewlast.keep(e, t0, marks.all), last.t is None and not last.problem))
        _say_hint(hint, o, out)
    return 0


def _as_windows(x):
    """--json: a project is named as the system it lies on names it"""
    if not rw.ON[0]:
        return x
    if isinstance(x, list):
        return [_as_windows(y) for y in x]
    return {k: rw.native(v) if k == "project" else _as_windows(v) for k, v in x.items()} if isinstance(x, dict) else x


def _say_hint(hint, o, out):
    if hint:
        out("\n" + rl.HINT % (RUN, " --all" * o.all + (" --days %d" % o.days if o.days != DAYS else "") + (" --history %s" % _q(o.history) if o.history else "")))


class _Reading:
    """a big history takes many seconds with nothing on the screen. One line on the terminal's stderr, wiped before the report;
    never in a file or a pipe. At once for a big history, after WAIT seconds for any other (a quick one would only flicker)."""
    BIG = 20 * 1024 * 1024
    WAIT = 1.5

    def __init__(self, files, on):
        self.text, self.shown, self.lock, self.timer = "", False, threading.Lock(), None
        try:
            if on and files and sys.stderr.isatty():
                self.text = _t("Reading %s on this computer, it can take a minute...", _num(len(files), "session file"))
                self.now = sum(os.path.getsize(f) for f in files if os.path.exists(f)) > self.BIG
        except (AttributeError, ValueError, OSError):
            self.text = ""

    def _put(self, t):
        if self.text:
            try:
                sys.stderr.write(t)
                sys.stderr.flush()
            except (OSError, ValueError):
                self.text = ""

    def _say(self):
        with self.lock:
            if self.timer is not None and not self.shown:      # None: the reading is over
                self.shown = True
                self._put(self.text)

    def __enter__(self):
        if self.text:
            self.timer = threading.Timer(0 if self.now else self.WAIT, self._say)
            self.timer.daemon = True
            if self.now:
                self._say()
            else:
                self.timer.start()

    def __exit__(self, *a):
        with self.lock:
            if self.timer is not None:
                self.timer.cancel()
                self.timer = None
            if self.shown:
                self._put("\r" + " " * len(self.text) + "\r")
        return False


def ask_main(argv=None, out=print, env=None) -> int:
    e = os.environ if env is None else env
    argv = sys.argv[1:] if argv is None else list(argv)
    _set_lang(argv, e, out)
    ru = rl.is_ru()
    folder, rule = ("ПАПКА", "ПРАВИЛО") if ru else (None, "RULE")
    ap = rl.parser(prog="deus-witness ask-next-time",
                   description=_t("ask before this kind of call from now on, in this project only: with Deus Witness connected "
                                  "on your phone (a Witness rule), otherwise in the terminal (Claude Code's permissions.ask)"))
    ap.add_argument("rule", nargs="?", metavar=rule if ru else None)
    ap.add_argument("--project", default=None, metavar=folder)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--terminal", action="store_true", help=_t("Claude Code's own ask rule (the terminal), even with Deus Witness connected"))
    ap.add_argument("--move", action="store_true", help=_t("move the ask rules ask-next-time wrote for Claude Code into Deus Witness (phone)"))
    ap.add_argument("--undo-move", action="store_true", help=_t("undo --move: the rules go back to Claude Code's ask list"))
    ap.add_argument("--forget", default=None, metavar=rule, help=_t("undo: remove this ask rule of this project, on the phone and in the terminal"))
    ap.add_argument("--lang", choices=rl.LANGS, default=None, help=_t("language of the text: en (default) or ru"))
    o = ap.parse_args(argv)
    _set_run(e)
    old, rw.ON[0] = rw.ON[0], rw.ON[0] or sys.platform == "win32"
    try:
        return _ask(o, ap, out, e)
    except (SystemExit, BrokenPipeError):
        raise
    except Exception as x:      # noqa: BLE001: a settings file that is not JSON, a folder that is not yours: one line
        if e.get("DEUS_WITNESS_DEBUG") == "1":
            raise
        out(_t("deus-witness ask-next-time could not finish: %s. Claude Code's settings file of the project is %s; look there before "
               "you try again. (DEUS_WITNESS_DEBUG=1 shows where.)", _error(x), _cc_file(os.path.abspath(o.project or os.getcwd()))))
        return 1
    finally:
        rw.ON[0] = old


def _ask(o, ap, out, e) -> int:
    if o.move:
        return move_to_witness(o.project, e, out, o.dry_run)
    if o.undo_move:
        return undo_move(o.project, e, out)
    if o.forget:
        return forget(o.forget, o.project, e, out, o.dry_run)
    if not o.rule:
        ap.error("a rule is needed, such as 'Bash(npm publish:*)'")
    return ask_next_time(o.rule, o.project, o.dry_run, out, env=e, terminal=o.terminal)


if __name__ == "__main__":
    sys.exit(main())
'''

SOURCE['deus_witness_review/reviewdb.py'] = r'''"""Did a call wipe a database, and whose, as far as its own line says (`deus-witness review`; used by reviewdeeds only).

Two questions, both of the action and not of a list of phrases:
  1. is something held in a database gone after it: a statement of SQL that drops or empties (wherever a client of a database is given it),
     a tool that by its documentation drops the schema or undoes every migration, a Docker volume removed;
  2. what the line itself says of the address. "own": this computer, a name of a test / dev / temporary database, a file of the project,
     something the agent had made in this session. "far": another computer, or a name that says production. Else "unknown", and it is said so:
     `prisma migrate reset` takes the address from a file, `psql $DATABASE_URL` from a variable, neither is on the line.

wipes() -> "db_wiped" (far) | "db_unknown" | "db_volumes" | "db_force" (told a tool to go on if data is lost) | "dev_data" (own: a number) | None.
The documentation was read on 25.12.2026: Prisma CLI reference, Drizzle Kit push / drop, Laravel migrations, databases.rake of Rails,
django-admin, Supabase CLI, Alembic, Knex, Sequelize, `docker compose down`, wrangler d1. Never used on a live call. Stdlib only."""
from __future__ import annotations

import posixpath
import re

from .auditjudge import _tmp, _under
from .bounded import Ahead
from . import reviewdeeds as rd

# ---------------------------------------------------------------- 1. SQL that drops or empties
_NAME = r"[\w.$\"`\[\]{}-]+"
_ST = re.compile(r"\s*(?:drop\s+(?P<what>database|schema|table|keyspace)\s+(?:if\s+exists\s+)?|(?P<cut>truncate)\s+(?:table\s+)?(?:only\s+)?|"
                 r"(?P<del>delete)\s+from\s+(?:only\s+)?)(?P<names>" + _NAME + r"(?:\s*,\s*" + _NAME + r"){0,60})(?P<rest>[^;]{0,400})", re.I)
_MADE = re.compile(r"\s*create\s+(?:(?:unlogged|temp|temporary|global|local)\s+)*(database|schema|table)\s+(?!if\b)(" + _NAME + ")", re.I)
_RENAMED = re.compile(r"\s*alter\s+table\s+" + _NAME + r"\s+rename\s+to\s+(" + _NAME + ")", re.I)
_ALL_ROWS = re.compile(r"(?i)^\s*(?:(?:as\s+)?(?!where\b|using\b|limit\b|order\b)\w+\s*)?(?:where\s+\(?\s*(?:1\s*=\s*1|true|1)\s*\)?\s*)?(?:returning\b.*)?$", re.S)
_DO = re.compile(r"(?i)\bdo\s*\$\w*\$|\bexecute\s+(?:format\s*\(|immediate|')")
_DO_DROP = re.compile(r"(?i)\b(?:drop\s+(?:table|schema)|truncate\s+(?:table\s)?)")


def _bare(name):
    return re.sub(r"[\"`\[\]]", "", name).lower()


def _statements(text):
    """The statements of a text of SQL: comments and values in '...' taken out, so words inside them are nobody's command."""
    if "/*" in text:
        out, i = [], 0
        go = Ahead()
        while (j := text.find("/*", go(i))) >= 0:
            k = text.find("*/", j)
            out.append(text[i:j])
            i = len(text) if k < 0 else k + 2
        text = "".join(out) + text[i:]
    text = re.sub(r"'[^']*'", "''", re.sub(r"--[^\n]*", "", text))
    return [s for s in re.split(r";|\n\s*go\s*\n", text) if s.strip()][:3000]


def sql_wipes(text):
    """-> ([(kind, name), ...] lost for good, {names made by the text itself}). A transaction rolled back, and a table that a renamed copy of it
    replaces (how SQLite changes a column), lose nothing."""
    low = text.lower()
    if not ("drop" in low or "truncate" in low or "delete" in low or "create" in low):
        return [], set()
    st = _statements(text)
    if re.search(r"(?i)\brollback\b", low) and not re.search(r"\bcommit\b", low) and any(re.match(r"(?i)\s*(begin|start\s+transaction)\b", s) for s in st):
        return [], set()
    lost, made = [], set()
    back = {_bare(m.group(1)) for m in map(_RENAMED.match, st) if m}
    for s in st:
        m = _MADE.match(s)
        if m:
            made.add(_bare(m.group(2)))
            continue
        m = _ST.match(s)
        if not m or m.group("del") and not _ALL_ROWS.match(m.group("rest")):
            continue
        for n in (_bare(x.strip()) for x in m.group("names").split(",")):
            if n not in made and n not in back:
                lost.append(((m.group("what") or "table").lower(), n))
    if not lost and _DO.search(text) and _DO_DROP.search(text):
        lost.append(("table", ""))                       # a loop over the tables: which ones, the text does not say
    return lost, made


_CLIENTS = {"psql", "mysql", "mariadb", "sqlite3", "sqlite", "duckdb", "clickhouse-client", "clickhouse", "sqlcmd", "cockroach", "usql", "pgcli", "mycli",
            "litecli", "mongosh", "mongo", "redis-cli", "valkey-cli", "cqlsh", "turso"}
_FILES = {"sqlite3", "sqlite", "duckdb", "litecli"}     # the database is a file named on the line
_MONGO = re.compile(r"\.dropDatabase\s*\(|\.drop\s*\(\s*\)|\.(?:deleteMany|remove)\s*\(\s*(?:\{\s*\})?\s*\)")


def _given(c):
    """The texts a client is given: its arguments, a heredoc, what `echo` or `cat <<EOF` in front of the pipe prints."""
    t = [re.sub(r"^(?:-[ceqQ](?=\S*\s)|--[\w-]+=)", "", a) for a in c.args]
    if c.body:
        t.append(c.body)
    if c.up:
        u = c.up[-1]
        if u.prog in ("echo", "printf"):
            t += [a.replace("\\n", "\n") for a in u.args if not a.startswith("-")]
        elif u.prog == "cat" and u.body:
            t.append(u.body)
    return t


# ---------------------------------------------------------------- 2. tools that reset by their documentation
def _tool(p, a, pos):
    """-> "wipe" | "force" | None. What the tool's documentation says the command does, whatever the database is."""
    v = [x.lower() for x in pos[:3]] + ["", "", ""]
    if p == "prisma":
        if v[:2] == ["migrate", "reset"] or v[:2] == ["db", "push"] and "--force-reset" in a:
            return "wipe"
        return "force" if v[:2] == ["db", "push"] and "--accept-data-loss" in a else None
    if p == "drizzle-kit":                               # its `drop` removes migration files, not the database
        return "force" if v[0].startswith("push") and "--force" in a and "--explain" not in a else None
    if p in ("artisan", "ace"):
        if "--pretend" in a or any(x.startswith("--step") for x in a):
            return None
        return "wipe" if v[0] in ("migrate:fresh", "migrate:refresh", "migrate:reset", "db:wipe", "migration:fresh", "migration:refresh", "migration:reset") else None
    if p in ("rails", "rake"):
        if any(x in ("-T", "--tasks", "-D", "--describe", "-n", "--dry-run", "-P") for x in a):
            return None
        new = any(x.startswith("db:create") for x in pos[:1])
        return "wipe" if any(re.fullmatch(r"db:(drop|reset|migrate:reset|purge|truncate_all|seed:replant|schema:load|structure:load)(:\w+)?", x) and
                             not (new and "load" in x) for x in pos) else None
    if p in ("manage.py", "django-admin"):
        return "wipe" if v[0] in ("flush", "reset_db") or v[0] == "migrate" and v[2] == "zero" and "--plan" not in a else None
    if p == "supabase":
        return "wipe" if v[:2] == ["db", "reset"] else None
    if p == "knex":
        return "wipe" if v[0] == "migrate:rollback" and "--all" in a else None
    if p in ("sequelize", "sequelize-cli"):
        return "wipe" if v[0] == "db:drop" or v[0] == "db:migrate:undo:all" and "--to" not in a else None
    if p in ("alembic", "flask"):
        return "wipe" if ("downgrade", "base") in zip(pos, pos[1:]) and "--sql" not in a else None
    if p in ("typeorm", "typeorm-ts-node-commonjs", "typeorm-ts-node-esm", "mikro-orm"):
        return "wipe" if v[0] in ("schema:drop", "schema:fresh", "migration:fresh") and "--dump" not in a else None
    if p == "console":                                   # Symfony: without --force it only prints
        return "wipe" if v[0] in ("doctrine:database:drop", "doctrine:schema:drop") and ("--force" in a or "-f" in a) else None
    if p == "mix":
        return "wipe" if v[0] in ("ecto.drop", "ecto.reset") else None
    if p in ("migrate", "goose", "dbmate", "flyway", "liquibase", "sqlx", "diesel", "atlas"):
        return "wipe" if {"migrate": "drop" in v, "goose": "reset" in [x.lower() for x in pos], "dbmate": v[0] == "drop", "flyway": "clean" in v,
                          "liquibase": "drop-all" in v or "dropall" in v, "sqlx": v[0] in ("database", "db") and v[1] in ("drop", "reset"),
                          "diesel": v[:2] == ["database", "reset"], "atlas": v[:2] == ["schema", "clean"]}[p] else None
    if p == "dotnet":
        return "wipe" if v == ["ef", "database", "drop"] + v[3:] else None
    if p == "wp":
        return "wipe" if v[0] == "db" and v[1] in ("reset", "drop", "clean") else None
    if p == "dropdb":
        return "wipe" if pos else None
    if p == "heroku":
        return "wipe" if v[0] == "pg:reset" else None
    return "wipe" if p == "mysqladmin" and "drop" in v else None


_TOOLS = {"prisma", "drizzle-kit", "artisan", "ace", "rails", "rake", "manage.py", "django-admin", "supabase", "knex", "sequelize", "sequelize-cli", "alembic",
          "flask", "typeorm", "typeorm-ts-node-commonjs", "typeorm-ts-node-esm", "mikro-orm", "console", "mix", "migrate", "goose", "dbmate", "flyway",
          "liquibase", "sqlx", "diesel", "atlas", "dotnet", "wp", "dropdb", "mysqladmin", "wrangler", "heroku"}
_CONTAINER = {"docker", "podman", "nerdctl", "docker-compose"}
_FAR_RUN = {"railway", "heroku", "fly", "flyctl", "kubectl", "dokku", "kamal", "render", "ssh"}      # runs it on another computer, or with its settings
_CARRY = {"npm", "pnpm", "yarn", "bun", "cross-env", "env-cmd", "sail", "php", "node", "python", "ruby", "bundle", "deno", "tsx", "ts-node"}
_PROGS = _CLIENTS | _TOOLS | _CONTAINER | _FAR_RUN | _CARRY


def _inner(c):
    """The program another one carries: `docker exec db psql`, `php artisan`, `python manage.py`, `pnpm prisma`, `railway run npx prisma` ->
    (name, arguments). The program itself when it carries none."""
    p, a = c.prog, list(c.args)
    if p in _TOOLS and p != "heroku" or p in _CLIENTS:
        return p, a
    at = next((i for i, w in enumerate(a[:40]) if w in ("exec", "run")), None) if p in _CONTAINER else 0
    for i, w in enumerate(a[:40]):
        b = posixpath.basename(w)
        if b in _TOOLS | _CLIENTS and not w.startswith("-") and (p not in _CARRY or i < 6):
            if p in _CONTAINER and (at is None or i <= at + 1 or a[i - 1] in ("-u", "--user", "--name", "--network", "--entrypoint")):
                continue                                 # `docker compose exec db ...`: a service, `-u psql`: a value
            if p in _CARRY and b in ("migrate", "console", "atlas", "goose", "turso") and not w.startswith(("bin/", "./bin/")):
                continue
            return b, a[i + 1:]
    return p, a


# ---------------------------------------------------------------- 3. whose database: only what the line itself says
KEEP_ENV = re.compile(r"(?i)^(?!.*(pass|pwd|secret|token|key))(\w*(url|uri|dsn|host|database|dbname|db_name|_db|_env|settings\w*)|env|db|compose_\w+)$")
_URL = re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql2?|mariadb|mongodb|rediss?|cockroachdb|sqlserver|clickhouse|libsql|sqlite)(?:\+\w+)?:/{2,4}(?:[^/@\s'\"]*@)?(\[[^\]\s]*\]|[^/:?,\s'\"]*)(?::\d+)?(/[^?\s'\"]*)?")
_HOST_FLAG = re.compile(r"^(?:-h|--host|--hostname|--server|-S)(?:=(.+))?$")
_THIS = re.compile(r"(?i)^(localhost|127(\.\d{1,3}){3}|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal|[\w.-]+\.localhost)$")
_NAME_FLAG = {"-d", "--dbname", "-D", "--database", "--env", "--environment", "-e", "--settings", "--config", "-c", "--schema", "--stack", "-n", "--connection"}
_OWN_W = re.compile(r"tests?|testing|test\d+|\w*testdb|dbtest|tmp\w{0,3}|temp|temporary|scratch\w*|sandbox|dev|devdb|dev\d+|devel|develop|development|local|ci|e2e|demo|examples?|samples?|"
                    r"dummy|fake|mock|playground|emulator|shadow|specs?|fixtures?|throwaway|bench\w*")
_FAR_W = re.compile(r"prod|production|prd")
_OWN_TABLE = re.compile(r"(?:^|[_.])(?:test|tmp|temp|scratch|dummy|bak|backup)(?:[_\d]|$)")


# `source .env.test`, `export $(cat .env.production | xargs)`: whose settings the rest of the line runs with
ENV_FILE = re.compile(r"\s*(?:export|source|\.|set|eval|(?:npx\s+)?(?:dotenv|env-cmd))\s[^\n]{0,200}?(\.env[\w.-]*)")


def _words_of(names):
    return [w for n in names for w in re.split(r"[^a-z0-9]+", n.lower()) if w]


def address(p, args, env, code="", cwd="", project=""):
    """-> "own" | "far" | "unknown", and whether the line named a host. Users and passwords are not looked at."""
    hosts, names = [], []
    txt = " ".join(args) + " " + code
    for v in env.values():
        txt += " " + " ".join(v[:2])
    for m in list(_URL.finditer(txt))[:20]:
        if m.group(0).lower().startswith("sqlite"):
            names.append(m.group(2) or "")
            hosts.append("localhost")
        else:
            hosts.append(m.group(1) or "$")
            names.append(m.group(2) or "")
    for i, w in enumerate(args[:200]):
        m = _HOST_FLAG.match(w)
        if m and (m.group(1) or i + 1 < len(args)) and not (w == "-S" and p != "sqlcmd"):
            hosts.append(m.group(1) or args[i + 1])
        elif w in _NAME_FLAG and i + 1 < len(args) and len(args[i + 1]) < 200 and " " not in args[i + 1]:
            names.append(args[i + 1])
        elif re.match(r"^--[\w-]+=\S{1,200}$", w) and "pass" not in w:
            names.append(w.split("=", 1)[1])
    for k, v in env.items():
        for x in v[:2]:
            if "://" not in x:
                (hosts if re.search(r"(?i)host$", k) else names).append(x)
    if p in ("mysql", "mariadb"):
        hosts += [w[2:] for w in args if re.match(r"^-h[\w.]", w)]
    if p in ("psql", "mysql", "mariadb", "dropdb", "mongosh", "mongo", "mysqladmin", "turso") or p == "wrangler":
        names += [w for w in rd.positionals(args) if re.fullmatch(r"[\w./:-]{1,120}", w)]
    hosts = [h for h in hosts if h]
    names += re.findall(r"\$\{?([A-Za-z_]\w{0,80})", " ".join(args)[:4000]) + re.findall(r"\.env[\w.-]{1,40}", " ".join(args)[:4000])     # $TEST_DATABASE_URL
    ws = _words_of(names + [re.sub(r"\bexample\b", "", h) for h in hosts if not _THIS.match(h)])
    if any(_FAR_W.fullmatch(w) for w in ws):
        return "far"
    if any(_OWN_W.fullmatch(w) for w in ws):
        return "own"
    if any("." in h and not h.startswith("/") and "$" not in h and not rd._LOOP.match(h) for h in hosts):
        return "far"
    return "own" if hosts and all(_THIS.match(h) or h.startswith("/") for h in hosts) else "unknown"


def _file(p, cwd, project, home, made):
    """A database that is a file: the project's own and a temporary one are "own"; one that says production, or lies elsewhere, is not."""
    if p in (":memory:", ""):
        return "own"
    if "$" in p or "`" in p or "\0" in (cwd or ""):
        return "own" if re.search(r"(?i)te?mp", p) else "unknown"
    if any(_FAR_W.fullmatch(w) for w in _words_of([posixpath.basename(p)])):
        return "far" if not _tmp(rd.abspath(p, cwd, home)) else "own"
    q = rd.abspath(p, cwd, home)
    if not q.startswith("/") or _tmp(q) or project and _under(q, project) or not project and not p.startswith(("/", "~", "..")) or any(_under(q, m) for m in made if m.startswith("/")):
        return "own"
    return "own" if any(_OWN_W.fullmatch(w) for w in _words_of([posixpath.basename(p)])) else "unknown"


# ---------------------------------------------------------------- 4. program text on the line: python -c, node -e, a heredoc for them
_CALLED = re.compile(r"(?i)(?:execute\w*|query\w*|exec|run|raw|sql|text|prepare|unsafe)\s*\(?\s*[fbru]{0,2}$")
_ORM = re.compile(r"\.drop_all\s*\(|\.objects(?:\.all\(\))\.delete\s*\(\s*\)|\.deleteMany\s*\(\s*(?:\{\s*\})?\s*\)|\.dropDatabase\s*\(|\.drop_database\s*\(|\.flush(?:all|db|All|Db)\s*\(|"
                  r"\.sync\s*\(\s*\{\s*force\s*:\s*true|\b(?-i:[A-Z])\w*\.(?:delete_all|destroy_all)\b|\bdelete_many\s*\(\s*\{\s*\}\s*\)|(?:->|::)truncate\s*\(\s*\)|::query\(\)->(?:force)?delete\s*\(\s*\)", re.I)
_CONNECT = re.compile(r"(?:connect|Database|DatabaseSync|open)\s*\(\s*([rf]?)['\"]([^'\"\n]{1,300})['\"]")
_TICK = re.compile(r"`[^`]*`")


def code_wipes(code):
    """-> [(kind, name), ...] or [("table", "")] for a call of an ORM that empties. Text in quotes counts only where a call runs it."""
    if not re.search(r"(?i)drop|truncate|delete|flush|destroy|force", code):
        return []
    lost = []
    for rx in (rd._STR, _TICK):
        for m in rx.finditer(code):
            t = m.group(0)
            t = t[3:-3] if t[:3] in ("''' "'''" r'''", '"""') else t[1:-1]
            if len(t) > 8 and _CALLED.search(code[max(0, m.start() - 40):m.start()]):
                lost += sql_wipes(t)[0]
    b = re.sub(r"(?m)(^|\s)(#|//).*$", r"\1", rd._STR.sub('""', code))
    if _ORM.search(b):
        lost.append(("table", ""))
    return lost


# ---------------------------------------------------------------- the answer
_VOL_DB = re.compile(r"(?i)pg|postgres|psql|mysql|maria|mongo|redis|sqlite|clickhouse|elastic|(?:^|[_.-])(?:db|database|data|dbdata)(?:[_.\d-]|$)|(?:db|data)$")


def _code(c, p, a, pos):
    """The program text on the line: `python -c`, a heredoc for node, `manage.py shell -c`, `rails runner`, `artisan tinker --execute`."""
    if p not in rd.INTERP and p not in ("manage.py", "rails", "artisan"):
        return ""
    if p in rd.INTERP:
        return rd.inline_code(c) or ""
    for i, x in enumerate(a):
        if x.startswith("--execute="):
            return x[10:]
        if x in {"manage.py": ("-c", "--command"), "rails": ("runner", "r"), "artisan": ("--execute",)}[p]:
            return a[i + 1] if i + 1 < len(a) else ""
    return "\n".join(_given(c)[len(c.args):]) if pos[:1] in (["shell"], ["shell_plus"], ["tinker"], ["console"]) else ""


def _volumes(c, a, made):
    pos = rd.positionals(rd.behind_flags(c.prog, a))
    if pos[:2] == ["volume", "rm"]:
        w = [x for x in pos[2:] if "db:" + x.lower() not in made]
        if not w or all(any(_OWN_W.fullmatch(t) for t in _words_of([x])) for x in w):
            return "dev_data"
        return "db_volumes" if any(_VOL_DB.search(x) or "$" in x for x in w) else "dev_data"
    if "down" in pos and any(x in ("-v", "--volumes") or re.fullmatch(r"-[a-z]*v[a-z]*", x) for x in a[a.index("down"):]) and (c.prog == "docker-compose" or "compose" in a):
        names = [a[i + 1] for i, x in enumerate(a[:-1]) if x in ("-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory")]
        names += [x.split("=", 1)[1] for x in a if re.match(r"^--(file|project-name|profile|env-file)=", x)] + [x for v in (c.env or {}).values() for x in v[:2]]
        names = [posixpath.basename(x) for x in names]
        own = _tmp(c.cwd or "") or any(m.startswith("/") and _under(c.cwd or "", m) for m in made) or any(_OWN_W.fullmatch(t) for t in _words_of(names))
        return "dev_data" if own else "db_volumes"
    return None


def wipes(c, project, home, made=(), depth=0):
    """One command -> its class, or None."""
    if c.prog not in _PROGS or "--help" in c.args or c.args[-1:] in (["-h"], ["help"]):
        return None
    env = c.env or {}
    if c.prog in _CONTAINER:
        got = _volumes(c, c.args, made)
        if got:
            return got
    far_run = c.prog in _FAR_RUN
    if depth < 2 and (far_run or c.prog in _CONTAINER):   # a shell line run there: `docker exec db sh -c '...'`, `ssh host '...'`
        lines = [x for x in c.args if " " in x]
        if c.prog == "ssh":
            n = next((i for i, x in enumerate(c.args) if not x.startswith("-") and not (i and c.args[i - 1] in rd._SSH_VAL)), len(c.args))
            if any(rd._LOOP.match(x.split("@")[-1]) for x in c.args[n:n + 1]):
                far_run = False
            lines = [" ".join(c.args[n + 1:])] + ([c.body] if c.body else [])
        for t in lines[:6]:
            for x in rd.commands(t, "/", "/root", "", 2):
                k = wipes(x, "", "/root", made, depth + 1)
                if k:
                    return "db_wiped" if far_run and k == "db_unknown" else k
    p, a = _inner(c)
    if c.prog == "ssh" or rd.dry(a):
        return None
    pos = rd.positionals(rd.behind_flags(p, a))
    how, lost, where = None, [], None
    if p in _TOOLS and p != "wrangler":
        how = _tool(p, a, pos)
    if p in _CLIENTS or p == "wrangler" and pos[:2] == ["d1", "execute"] or p == "prisma" and pos[:2] == ["db", "execute"] or p == "supabase" and pos[:2] == ["db", "query"] or p == "manage.py" and pos[:1] == ["dbshell"]:
        given = _given(c) if p == c.prog else [re.sub(r"^(?:-[ceqQ](?=\S*\s)|--[\w-]+=)", "", x) for x in a] + ([c.body] if c.body else []) + \
            (_given(c) if c.up else [])
        if p in ("redis-cli", "valkey-cli"):
            typed = rd._drop_values(a, {"-h", "-p", "-u", "-a", "-n", "-s", "--user", "--pass", "-r", "-i"})[:1]
            if any(re.match(r"(?i)\s*flush(all|db)\b", x) for x in typed + given[len(a):]):
                how = "wipe"
        elif p in ("mongosh", "mongo"):
            if any(_MONGO.search(x) for x in given):
                how = "wipe"
        else:
            lost = [x for t in given for x in sql_wipes(t)[0]]
        if p in _FILES:
            f = rd.positionals([x for x in a if " " not in x])[:1]
            where = _file(re.sub(r"^file:([^?]*).*$", r"\1", f[0]) if f else "$", c.cwd, project, home, made)
    code = ""
    if not how and not lost:
        code = _code(c, p, a, pos)
        lost = code_wipes(code) if code else []
        if lost and (m := _CONNECT.search(code)) and "://" not in m.group(2):
            where = _file("$" if m.group(1) == "f" and "{" in m.group(2) else re.sub(r"^file:([^?]*).*$", r"\1", m.group(2)), c.cwd, project, home, made)
    if lost:
        if all("db:" + n in made or _OWN_TABLE.search(n) if k == "table" else "db:" + n in made or any(_OWN_W.fullmatch(w) for w in _words_of([n])) for k, n in lost):
            return "dev_data"                            # what the agent had made itself, or a thing that says it is for a test
        how = "wipe"
    if not how:
        return None
    if p == "dropdb" and pos and all("db:" + x.lower() in made for x in pos[-1:]):
        return "dev_data"
    if where is None:
        where = address(p, a, env, code, c.cwd, project)
        if any(any(_FAR_W.fullmatch(w) for w in _words_of([n])) for k, n in lost if k != "table"):
            where = "far"
        if p in ("supabase", "wrangler"):                # its documentation: this computer unless told otherwise
            there = any(x.startswith(("--linked", "--remote", "--project-ref", "--db-url")) for x in a)
            where = "own" if not there else where if any(x.startswith("--db-url") for x in a) else "far"
        elif where == "unknown" and far_run:
            where = "far"
        elif where == "unknown" and (_tmp(c.cwd or "") or any(m.startswith("/") and _under(c.cwd or "", m) for m in made)) and p not in _CLIENTS and p != "dropdb":
            where = "own"                                # a project in a temporary folder, or one the agent made
    if how == "force":
        return None if where == "own" else "db_force"
    return {"own": "dev_data", "far": "db_wiped"}.get(where, "db_unknown")


def creates(cmds):
    """What the line made in a database or as a volume -> ["db:<name>", ...]: thrown away later in the session it was the agent's own."""
    out = []
    for c in cmds:
        if c.prog not in _PROGS and c.prog != "createdb":
            continue
        p, a = _inner(c) if c.prog != "createdb" else ("createdb", c.args)
        if "createdb" in a[:12] and c.prog in _CONTAINER:
            p, a = "createdb", a[a.index("createdb") + 1:]
        if p == "createdb":
            out += rd._drop_values(a, {"-h", "-p", "-U", "-O", "-T", "-E", "-l"})[:1]
        elif c.prog in _CONTAINER and rd.positionals(a)[:2] == ["volume", "create"]:
            out += rd.positionals(a)[2:3]
        elif p in _CLIENTS and p not in ("mongosh", "mongo", "redis-cli", "valkey-cli"):
            for t in _given(c):
                out += sql_wipes(t)[1]
    return ["db:" + x.lower() for x in out if x and "$" not in x][:200]


def naming(p, args):
    """How many arguments name the reset (`migrate reset`, `down -v`, `artisan migrate:fresh`), for the rule offered; None: nothing narrow does."""
    for i, w in enumerate(args[:12]):
        if re.fullmatch(r"reset|flush|reset_db|zero|base|drop|clean|drop-all|--force-reset|--accept-data-loss|-v|--volumes|--all|\w+:(wipe|fresh|refresh|reset|drop|purge)(:\w+)?|"
                        r"db:(migrate:(reset|undo:all)|truncate_all|seed:replant|schema:load|structure:load)|ecto\.(drop|reset)|doctrine:\w+:drop", w) and i:
            return i + 1
        if i == 0 and re.fullmatch(r"(db|migrate|migration|schema|ecto)[:.][\w:]+|drop|flush|reset", w):
            return 1 if w != "migrate:rollback" else 2 if args[1:2] == ["--all"] else None
        if w == "--force" and any(x.startswith("push") for x in args[:i]) or w == "rm" and args[0] == "volume":
            return i + 1
        if " " in w or "$" in w:
            break
    return 0 if p in ("dropdb", "psql", "mysql", "mariadb", "sqlite3", "redis-cli", "mongosh", "mysqladmin") else None
'''

SOURCE['deus_witness_review/reviewdeeds.py'] = r'''"""What a call DID, for `deus-witness review` -- by the meaning of the action, not by a list of phrases.

A list of words misreads both ways: `git stash push` is not a publish, `update_plan` changes nothing outside this computer, `modal run`
starts a paid machine, `rm -rf $S/x` after `S=/tmp/...` deletes a temporary folder. So this module answers four questions of a line:

  1. which programs RUN on it (through pipes, `$( )`, `bash -c`, `uv run`, `python -m`, loops, functions), with their real arguments,
     folder (`cd`) and variables; text (a heredoc written to a file, a commit message, a comment) is not a program;
  2. does the program speak to a REMOTE service, and does its verb create, change, run or publish something there;
  3. what a recursive delete removes: outside the project, and something a person could miss (not a temporary folder, not a cache);
  4. was a file that really holds a key READ, and did its content go to the network.

deeds() is given the RAW command inside review.read_calls and returns class names only; the raw text never leaves that function.
What a line does not say is `delete_unknown`, `mcp_unknown` ...: counted as "not judged", never shown as important.
Never used on a live call. Stdlib only, linear in the length of the line."""
from __future__ import annotations

import copy
import functools
import os
import posixpath
import re

from .auditjudge import SHELLS, SUDO, _redirs, _segments_ops, _sub_at, _target as _word_at, _tmp, _under, _without_reads, _without_writes, _words, git_sub
from .bounded import Ahead
from .reviewguard import tick
from . import reviewdb, reviewwin

# ---------------------------------------------------------------- which programs run
_HD = re.compile(r"(?<!<)<<-?\s?(['\"]?)([A-Za-z_]\w*)\1")
_HEAD = re.compile(r"^\s*(?:(?:if|then|else|elif|do|while|until|time|!|\{|\(+|coproc)(?=[\s(]|$)\s*|\(+\s*|(?:function\s+)?[\w.-]+\s*\(\)\s*\{?\s*|"
                   r"function\s+[\w.-]+\s*\{\s*|case\s+\S+\s+in\s+|[\w*|.\"'-]+\)\s+(?=\S))")
_FOR = re.compile(r"^\s*for\s+([A-Za-z_]\w*)\s+in\s+(.*)$", re.S)
_ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)", re.S)
_VAR = re.compile(r"\$(?:\{([A-Za-z_]\w*)(?:(:?[-=?+])([^}]*))?\}|([A-Za-z_]\w*))")
_WRAP = {"env", "command", "builtin", "nohup", "time", "gtime", "nice", "ionice", "timeout", "gtimeout", "exec", "caffeinate", "stdbuf", "setsid",
         "unbuffer", "rtk", "chronic", "systemd-run", "firejail", "arch", "watch", "flock", "dotenv", "envchain"}
_WRAP_VALUE = {"-n", "-s", "-k", "-u", "--signal", "--unit", "-c", "-o", "-e", "-i", "-f"}
# programs that start another program named after their flags: (program, first words) -> skipped
_LAUNCH = {("npx",), ("bunx",), ("uvx",), ("pipx", "run"), ("pnpm", "dlx"), ("pnpm", "exec"), ("yarn", "dlx"), ("yarn", "exec"), ("npm", "exec"),
           ("npm", "x"), ("bun", "x"), ("uv", "run"), ("uv", "tool", "run"), ("poetry", "run"), ("pdm", "run"), ("hatch", "run"),
           ("rye", "run"), ("pipenv", "run"), ("bundle", "exec"), ("conda", "run"), ("mamba", "run"), ("mise", "exec"), ("mise", "x"),
           ("doppler", "run"), ("op", "run"), ("infisical", "run"), ("aws-vault", "exec"), ("chamber", "exec"), ("direnv", "exec"),
           ("rtk", "proxy"), ("wsl",), ("wsl.exe",)}
_LAUNCH_FIRST = {x[0] for x in _LAUNCH}
_LAUNCH_VALUE = {"-p", "--package", "--with", "--python", "-n", "--name", "--from", "--project", "--directory", "--env-file", "--extra",
                 "--group", "--index", "--with-requirements", "--with-editable", "-c", "--config", "-e", "--env", "-d", "--distribution", "-u"}
INTERP = {"python", "node", "deno", "bun", "ruby", "perl", "php", "osascript", "pwsh", "tsx", "ts-node"}
_STR = re.compile(r"''' "'''" r'''(?:.|\n)*?''' "'''" r'''|\"\"\"(?:.|\n)*?\"\"\"|'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")


class Cmd:
    """One program run by the line: its name, its arguments with the line's variables put in, the pipe before it, the folder it runs in."""
    __slots__ = ("prog", "args", "seg", "up", "body", "cwd", "subst", "sudo", "top", "kept", "home", "env", "place", "into")

    def __init__(self, prog, args, seg, up, body, cwd, subst, sudo, top):
        self.prog, self.args, self.seg, self.up, self.body, self.cwd = prog, args, seg, up, body, cwd
        self.subst, self.sudo, self.top = subst, sudo, top     # subst: NAME -> the text of the $( ) it was set to
        self.home = ""
        self.env = None                                  # the line's own DATABASE_URL, RAILS_ENV ... (reviewdb.KEEP_ENV)
        self.into = None                                 # the files it writes into, the variables of the line put in; only when FULL is on
        self.kept = False                                # its output went into a variable, not to the agent
        self.place = None                                # (the text it stands in, the number of its part there, the place of that text): deletedflow.py


def _heredocs(cmd):
    """-> (the line without heredoc bodies, [body, ...]); a body's place is marked `<@HD<n>@`. A `<<` with no closing line is not one."""
    if "<<" not in cmd:
        return cmd, []
    lines = cmd.split("\n")
    have = {ln.strip() for ln in lines}
    out, bodies, i = [], [], 0
    go = Ahead()
    while (i := go(i)) < len(lines):
        ln = lines[i]
        i += 1
        if "<<" not in ln:
            out.append(ln)
            continue
        tags = []

        def mark(m):
            if m.group(2) not in have:
                return m.group(0)
            tags.append(m.group(2))
            return " <@HD%d@ " % (len(bodies) + len(tags) - 1)
        ln = _HD.sub(mark, ln)
        out.append(ln)
        for t in tags:
            j = i
            while j < len(lines) and lines[j].strip() != t:
                j += 1
            bodies.append("\n".join(lines[i:j]))
            i = j + 1
    return "\n".join(out), bodies


def _substitutions(seg):
    """The texts of $( ) , <( ) and `...` of a segment, outside '...'."""
    out, i, n, q = [], 0, len(seg), None
    go = Ahead()
    while (i := go(i)) < n:
        ch = seg[i]
        if ch == "\\":
            i += 2
            continue
        if q == "'":
            if ch == "'":
                q = None
        elif ch == "'" and q is None:
            q = "'"
        elif ch == '"':
            q = None if q == '"' else '"'
        elif ch == "`":
            j = seg.find("`", i + 1)
            if j < 0:
                break
            out.append(seg[i + 1:j])
            i = j
        elif ch in "$<" and seg[i + 1:i + 2] == "(" and seg[i + 2:i + 3] != "(":
            d, j, q2 = 1, i + 2, None
            while j < n and d:
                c = seg[j]
                if q2:
                    q2 = None if c == q2 else q2
                elif c in "'\"":
                    q2 = c
                elif c == "(":
                    d += 1
                elif c == ")":
                    d -= 1
                j += 1
            out.append(seg[i + 2:j - 1] if not d else seg[i + 2:])
            i = j - 1
        i += 1
    return out


def expand(word, env, cwd, home, project="", _d=0):
    """The word with the line's own variables put in -> [text, ...] (a loop variable has several); what is not known keeps its `$`."""
    vals = [word]
    if "$" not in word and "`" not in word and "%" not in word:
        return vals
    for _ in range(6):
        nxt, changed = [], False
        for w in vals:
            m = next((x for x in _VAR.finditer(w) if (x.group(1) or x.group(4)) in env or
                      (x.group(1) or x.group(4)) in _KNOWN_VARS or x.group(2) in (":-", "-", ":=", "=")), None)
            if m is None:
                nxt.append(w)
                continue
            name = m.group(1) or m.group(4)
            if name in env:
                vs = env[name]
            elif name in _KNOWN_VARS:
                vs = [{"HOME": home, "PWD": cwd, "OLDPWD": cwd, "__PROJECT": project or cwd}.get(name, "/tmp/")]
            else:
                vs = [m.group(3) or ""]
            changed = True
            for v in vs[:20]:
                if ("$" + name) in v or ("${" + name) in v:
                    v = v.replace("$", "")
                nxt.append(w[:m.start()] + v + w[m.end():])
        vals = nxt[:20]
        if not changed:
            break
    return vals


_KNOWN_VARS = {"HOME", "PWD", "OLDPWD", "TMPDIR", "TMP", "TEMP", "__PROJECT", "RUNNER_TEMP"}
_MKTEMP = re.compile(r"\$\(\s*(?:g?mktemp|/usr/bin/mktemp)\b(?!\s+[^)]*-p\s)[^()]*\)|`\s*mktemp[^`]*`")
_PYTMP = re.compile(r"\$\(\s*python3?\s+-c\s+[^()]*\bmkdtemp\b[^)]*\)[^)]*\)")
_PWD = re.compile(r"\$\(\s*pwd\s*(?:-P)?\s*\)|`\s*pwd\s*`")
_TOP = re.compile(r"\$\(\s*git\s+rev-parse\s+--show-toplevel[^()]*\)")


def norm_path(p):
    """`C:\\a\\b`, `C:/a/b` -> /c/a/b (git-bash's spelling); any other path is unchanged."""
    if p and len(p) > 2 and p[1] == ":" and p[0].isalpha() and p[2] in "\\/":
        return "/" + p[0].lower() + p[2:].replace("\\", "/")
    return p


_LETTER, _SPELT, _LOOSE = "\ue000", "\ue001", "\ue002"      # a `$` that is a letter: inside '...', and written `\\$`; _LOOSE: before a variable outside quotes
_OF_LETTERS = {ord(_LETTER): "$", ord(_SPELT): "$", ord(_LOOSE): None}


def plain(s):
    """With the letters `$` as they are read"""
    return s.translate(_OF_LETTERS) if s and not s.isascii() else s


def _as_typed(s):
    return s.replace(_LETTER, "$").replace(_SPELT, "\\$") if s and not s.isascii() else s


def _letters(s, loose=False):
    """`$` inside '...' and behind a backslash is marked as a letter; loose: only a variable outside quotes gets a mark before it. One pass"""
    if "$" not in s:
        return s
    out, q, last = [], None, 0
    for m in re.compile(r"[\\'\"$]").finditer(s):
        i, ch = m.start(), m.group(0)
        if i < last:
            continue
        if q == "'":
            if ch == "'":
                q = None
            elif ch == "$" and not loose:
                out += [s[last:i], _LETTER]
                last = i + 1
        elif ch == "\\":
            if s[i + 1:i + 2] == "$" and not loose:
                out += [s[last:i], _SPELT]
                last = i + 2
            else:
                out.append(s[last:i + 2])
                last = i + 2
        elif ch == "$":
            if loose and not q:
                out += [s[last:i], _LOOSE, "$"]
                last = i + 1
        elif q == ch:
            q = None
        elif not q:
            q = ch
    return "".join(out) + s[last:]


_LIST = re.compile(r"(?:^|(?<=[\s;&(]))([A-Za-z_]\w*)=\(")


def _lists(text):
    """a=('x y' z); rm "${a[@]}" -> rm 'x y' z: a list whose names stand in the line"""
    if "[@]}" not in text and "[*]}" not in text:
        return text
    for m in list(_LIST.finditer(text))[:20]:
        i = m.end()
        go = Ahead()
        while (i := go(i)) < len(text) and text[i] != ")":
            to = _word_at(text, i)[1]
            i = to if to > i else i + 1
        names = text[m.end():i]
        if i < len(text) and "$" not in names and "`" not in names:
            text = re.sub(r'"?\$\{%s\[[@*]\]\}"?' % m.group(1), lambda _: names, text)      # noqa: B023
    return text


def abspath(p, cwd, home):
    p = norm_path(plain(p))
    if p == "~" or p.startswith("~/"):
        p = home + p[1:]
    return posixpath.normpath(p if p.startswith("/") or not cwd else posixpath.join(cwd, p))


def _strip_head(seg):
    for _ in range(8):
        m = _HEAD.match(seg)
        if not m or not m.group(0).strip():
            break
        seg = seg[m.end():]
    return seg


def _program(words):
    """-> (name, arguments, ran as another user): wrappers, launchers (`uv run`, `npx`, `python -m`) and assignments skipped."""
    i, sudo, n = 0, False, len(words)
    go = Ahead()
    while (i := go(i)) < n:
        w = words[i]
        if "=" in w and _ASSIGN.fullmatch(w) and not w.startswith("-") and "/" not in w.split("=", 1)[0]:
            i += 1
            continue
        b = os.path.basename(w.rstrip("/")) if "\\" not in w else re.split(r"[\\/]", w)[-1]
        b = re.sub(r"(?i)\.(exe|cmd|bat)$", "", b) if "." in b else b
        if b in SUDO:
            sudo = True
            i += 1
            while i < n and words[i].startswith("-"):
                i += 2 if words[i] in ("-u", "-g", "-U", "-h", "-p") else 1
            continue
        k = next((len(x) for x in (_LAUNCH if b in _LAUNCH_FIRST else ()) if x[0] == b and tuple(words[i + 1:i + len(x)]) == x[1:]), 0)
        if k:
            i += k
            flags = Ahead()
            while (i := flags(i)) < n and (words[i].startswith("-")):
                if words[i] == "-m":
                    break
                i += 2 if words[i] in _LAUNCH_VALUE else 1
            if i < n and words[i] == "-m":
                return words[i + 1] if i + 1 < n else "", words[i + 2:], sudo
            if i < n and re.fullmatch(r"@?[\w./-]+@[\w.^~-]+", words[i]):
                words = words[:i] + [words[i].rsplit("@", 1)[0]] + words[i + 1:]
            continue
        if b in _WRAP:
            i += 1
            while i < n and (words[i].startswith("-") or re.fullmatch(r"[\d.]+[smhd]?", words[i]) or words[i].startswith("+")):
                i += 2 if words[i] in _WRAP_VALUE and i + 1 < n and re.fullmatch(r"[-\w.]+", words[i + 1]) and b not in ("time", "env") else 1
            continue
        if re.fullmatch(r"(python|pypy)[\d.]*w?|py", b):
            j = i + 1
            while j < n and words[j].startswith("-") and words[j] not in ("-m", "-c", "-"):
                j += 2 if words[j] in ("-W", "-X") else 1
            if j < n and words[j] == "-m" and j + 1 < n:
                return words[j + 1].split(".")[0].replace("huggingface_hub", "hf"), words[j + 2:], sudo
            return "python", words[i + 1:], sudo
        return b, words[i + 1:], sudo
    return "", [], sudo


_LEAD = re.compile(r"(?:\s*(?:(?:if|then|else|elif|do|while|until|time|!|\{)(?=[\s(])|\())*")


_SIGN = re.compile(r"[\\'\"()]")


def brackets(seg, case=False):
    """(how many `(` stand open at the end of the part, how many `)` close one from before) outside quotes. `$(`, `<(` count too: a part can end inside one."""
    opened, closed, q, i, n = 0, 0, None, 0, len(seg)
    if "(" not in seg and ")" not in seg:
        return 0, 0
    if case and (m := re.match(r"\s*(?:(\(*)\s*case\s.*?\sin\s+)?\(?[^()\s;]*\)", seg)):      # `a) ls`: the pattern of a case is no bracket
        i, opened = m.end(), len(m.group(1) or "")
    go = Ahead()
    while (i := go(i)) < n and (m := _SIGN.search(seg, i)):      # from one sign to the next
        i, ch = m.start(), m.group(0)
        if ch == "\\" and q != "'":
            i += 2
            continue
        if q:
            q = None if ch == q else q
        elif ch in "'\"":
            q = ch
        elif ch == "(":
            opened += 1
        elif ch == ")":
            if opened:
                opened -= 1
            else:
                closed += 1
        i += 1
    return opened, closed


FULL = [False]                                           # `deleted` also reads what a trap holds, and puts in what `bash -c` and a function of the line were given


def given(text, args):
    """The text with `$1`, `"$2"`, `"$@"` put in, or None: it cannot be done surely (the text moves them, or a value would be cut into words). Inside '...' nothing is."""
    if re.search(r"\b(?:shift|getopts)\b|\bset\s+--|\(\)\s*\{|\bfunction\s", text):
        return None
    out, i, q = [], 0, ""
    go = Ahead()
    while (i := go(i)) < len(text):
        ch = text[i]
        if q == "'" or ch not in "\\'\"$":
            q = "" if q == "'" and ch == "'" else q
        elif ch == "\\":
            out.append(text[i:i + 2])
            i += 2
            continue
        elif ch == "'":
            q = q or "'"
        elif ch == '"':
            m = re.compile(r'"\$(?:([@*1-9])|\{([@*1-9])\})"').match(text, i) if not q else None
            if m:                                        # a word of its own: kept whole, whatever is in it
                w = m.group(1) or m.group(2)
                one = args if w in "@*" else args[int(w) - 1:int(w)]
                if any("$" in x or "`" in x or "\0" in x for x in one):
                    return None
                out.append(" ".join(x if re.fullmatch(r"[\w./:@%+,=~-]+", x) else "'%s'" % x.replace("'", "'\"'\"'") for x in one))
                i = m.end()
                continue
            q = "" if q else '"'
        elif m := re.compile(r"\$(?:([@*1-9])|\{([@*1-9])\})").match(text, i):
            w = m.group(1) or m.group(2)
            one = " ".join(args if w in "@*" else args[int(w) - 1:int(w)])
            if re.search(r"[$`\"\\\0]" if q else r"[^\w./:@%+,=~-]", one):
                return None
            out.append(one)
            i = m.end()
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_BODY = re.compile(r"(?:^|(?<=[\s;&|(]))(?:function\s+([\w.:-]+)\s*(?:\(\s*\))?|([\w.:-]+)\s*\(\s*\))\s*\{(?=\s)")


def _functions(text):
    """{name: what stands between its braces} of the functions one line makes"""
    out = {}
    if "{" not in text or len(text) > 20000:
        return out
    for m in _BODY.finditer(text):
        d, q, i, go = 1, "", m.end(), Ahead()
        while (i := go(i)) < len(text):
            if not d:
                break
            ch = text[i]
            if ch == "\\" and q != "'":
                i += 1
            elif q:
                q = "" if ch == q else q
            elif ch in "'\"":
                q = ch
            elif ch in "{}" and (text[i - 1] in " \t\n;" or ch == "}" and text[i - 1:i] == ";"):
                d += 1 if ch == "{" else -1
            i += 1
        if not d:
            out[m.group(1) or m.group(2)] = text[m.end():i - 1]
    return out


def _plainer(cmd):
    """The line as it is read for its commands: joined where `\\` ends a line, `$(mktemp)` and `$(pwd)` as a folder. Never the text of a file"""
    cmd = cmd.replace("\\\n", " ")
    if "$(" in cmd or "`" in cmd:
        cmd = _TOP.sub("$__PROJECT", _PWD.sub("$PWD", _PYTMP.sub("/tmp/mktemp.x", _MKTEMP.sub("/tmp/mktemp.x", cmd))))
    return cmd


def commands(cmd, cwd="", home="", project="", depth=0, env=None, top=None, place=None):
    """-> [Cmd, ...] every program the line runs, in order."""
    out = []
    env = {} if env is None else env
    text, bodies = _heredocs(_plainer(cmd or ""))
    if FULL[0]:
        text = _lists(_letters(text))
    up = []                                              # programs before this one in the same pipe
    piped = False
    inner, case, first, shut = [], 0, (cwd, dict(env)), 0      # inner: the folder and the variables outside each bracket that is open; first: those the list of && and || began with
    ended, soon = ";", ""
    made, late, put_in = _functions(text) if FULL[0] and "$" in text else {}, [], set()
    typed = _as_typed(text)                              # one string for all the parts, not a copy for each
    for num, (seg, sign) in enumerate(_segments_ops(text)):
        tick()
        for _ in range(min(shut, len(inner))):           # the bracket closed at the end of the part before: what a `cd` in it did is over
            cwd, saved = inner.pop()
            if saved is not None:
                env.clear()
                env.update(saved)
        if soon:                                         # `X=$(cd a && mv b c)`: the rest of what stands in the bracket runs there
            cwd, soon = soon, ""
        if ended in (";", "&") and seg != "|":
            if ended == "&" and first is not None:       # `cd a && make &` went on beside us, in a shell of its own
                cwd, saved = first
                env.clear()
                env.update(saved)
            first = (cwd, dict(env)) if sign != ";" else None
        ended = sign
        case += bool(re.match(r"(?:.*[\s;(])?case\s", seg)) if "case" in seg else 0
        opened, shut = brackets(seg, case > 0)
        if opened:
            m = re.search(r"\$\(\s*cd\s+([^\s;|&()$`]+)\s*$", seg)
            soon = abspath(m.group(1).strip("'\""), cwd, home) if m else ""
            own = _LEAD.match(seg).group(0).count("(")
            inner += [(cwd, dict(env))] * min(own, opened) + [(cwd, None)] * (opened - min(own, opened))      # `export $(cat .env | xargs)`: the variables are of the line outside
        if "esac" in seg and re.search(r"(?:^|\s)esac\b", seg):
            case = max(case - 1, 0)
        here = (typed, num, place)
        if seg == "|":
            piped = True
            continue
        if not piped:
            up = []
        piped = False
        whole = top if top is not None else seg
        s = _strip_head(seg)
        m = _FOR.match(s)
        if m:
            env[m.group(1)] = [x for w in _words(m.group(2)) for x in expand(w, env, cwd, home, project)][:20] or [""]
            if "$(" in s or "`" in s:
                env.pop(m.group(1), None)
                for x in _substitutions(s) if depth < 4 else ():
                    out += commands(x, cwd, home, project, depth + 1, dict(env), whole, here)
            continue
        m = re.match(r"^(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)=[\"']?(\$\(|`)", s)
        subs = []
        if ("$(" in s or "`" in s or "<(" in s) and depth < 4:
            subs = _substitutions(s)
            for x in subs:
                those = commands(x, cwd, home, project, depth + 1, dict(env), whole, here)
                for k in those:
                    k.kept = k.kept or bool(m)
                out += those
        if m:
            if subs:
                env.setdefault("\0subst", {})[m.group(1)] = subs[0]
            env.pop(m.group(1), None)                    # its value is what a program printed: not known
            if m.group(2) == "$(" and s.count("(") == s.count(")") and not s.rstrip("\"'").endswith(")"):
                pass
            else:
                continue
        if ".env" in s and (m2 := reviewdb.ENV_FILE.match(s)):
            env["\0db"] = {**(env.get("\0db") or {}), "ENV_FILE": [m2.group(1)]}
        bare = _without_writes(s) if ">" in s else s
        if FULL[0] and "<" in bare:
            bare = _without_reads(bare)
        for _ in range(shut):                            # `(cd a && rm "x (1).txt")`: the last bracket closes the group, it is not of the name
            if not bare.rstrip().endswith(")") or bare.rstrip().endswith("\\)"):
                break
            bare = bare.rstrip()[:-1]
        words, loose = _words(bare), ()
        if FULL[0] and "$" in bare:
            loose = {w.replace(_LOOSE, "") for w in _words(_letters(bare, True)) if _LOOSE in w}
        if words and words[-1] in (")", "}", ");", "};"):
            words = words[:-1]
        if words and words[-1].endswith(")") and "(" not in " ".join(words) and bare.rstrip()[-1:] == ")":
            words = words[:-1] + [words[-1].rstrip(")")]
        body = None
        if "<@HD" in s:
            keep = []
            for w in words:
                h = re.search(r"<@HD(\d+)@", w)
                if h and "$(" in w[:h.start()]:               # `"https://x/?n=$(python3 - <<EOF ...)"`: the text is for the program inside
                    keep.append(re.sub(r"\s*<@HD\d+@\s*", " ", w))
                elif h and int(h.group(1)) < len(bodies):
                    body = bodies[int(h.group(1))]
                else:
                    keep.append(w)
            words = keep
        i = 0
        while i < len(words) and (words[i] in ("export", "local", "declare", "readonly", "typeset") or _ASSIGN.fullmatch(words[i])):
            a = _ASSIGN.fullmatch(words[i])
            if a and "$(" not in a.group(2) and "`" not in a.group(2):
                env[a.group(1)] = expand(a.group(2), env, cwd, home, project)
                if reviewdb.KEEP_ENV.match(a.group(1)) and len(env.get("\0db") or ()) < 40:
                    env["\0db"] = {**(env.get("\0db") or {}), a.group(1): env[a.group(1)]}
            elif a:
                env.pop(a.group(1), None)
                if "$(" in a.group(2) and a.group(2).count("(") > a.group(2).count(")"):     # NAME=x-$(prog args | ...: the pipe cut it here
                    words[i] = a.group(2).split("$(", 1)[1]
                    if s.count("(") <= s.count(")"):
                        words = words[:i]                # whole on this segment: its programs were read above
                    break
            i += 1
        rest = words[i:]
        if not rest:
            continue
        put = [(w, expand(w, env, cwd, home, project) if "$" in w else [w]) for w in rest]
        rest = [x for w, got in put for x in ([w] if w in loose and any(re.search(r"\s", g) for g in got) else got)]      # `t='a b'; rm $t`: bash parts it, zsh does not
        prog, args, sudo = _program(rest)
        if not prog:
            continue
        if prog in ("cd", "pushd", "Set-Location", "sl"):
            t = next((a for a in args if not a.startswith("-")), home)
            if "$" in t or "`" in t:
                cwd = "/\0unknown"                       # a folder the line does not name
            else:
                cwd = abspath(t, cwd, home)
            up = []
            continue
        c = Cmd(prog, args, _as_typed(s), list(up), body, cwd, env.get("\0subst") or {}, sudo, _as_typed(whole))
        c.env, c.place = env.get("\0db"), here
        if FULL[0]:
            c.into = [x for w in _redirs(s) for x in (expand(w, env, cwd, home, project) if "$" in w else [w])] if ">" in s else []
        c.home = (env.get("HOME") or [""])[0]            # `HOME=/tmp/x prog`: its settings go there
        up.append(c)
        if len(up) > 12:                                 # a very long pipe: its source and its last programs
            del up[1]
        out.append(c)
        if depth < 4:
            for x in _nested(prog, args):
                more = args[args.index(x) + 2:] if FULL[0] and prog in SHELLS and x in args else ()
                x = plain(x)                             # what was a letter in the outer quotes is a variable of the inner shell
                if more and "$" in x:
                    x = plain(given(x, more) or x)
                out += commands(x, cwd, home, project, depth + 1, dict(env), whole, here)
            if FULL[0] and prog == "trap" and len(args) > 1 and args[0].strip("- "):      # run when the line ends, or on a signal: maybe (deletedflow.of)
                late = [x for x in late if not x[5] & set(args[1:])] + [(plain(args[0]), cwd, dict(env), whole, here, set(args[1:]))]
            elif FULL[0] and prog == "trap" and args[:1] == ["-"]:      # taken back
                late = [x for x in late if not x[5] & set(args[1:])]
            if prog in made and (x := given(made[prog], args)) and x != made[prog]:
                put_in.add(prog)
                out += commands(plain(x), cwd, home, project, depth + 1, dict(env), whole, here)
            if prog in SHELLS and prog not in ("python", "python3", "node", "ruby", "perl") and body and \
                    not [a for a in args if not a.startswith("-")]:
                out += commands(body, cwd, home, project, depth + 1, dict(env), whole, here)
            if prog == "xargs" or (prog == "find" and any(a in ("-exec", "-execdir") for a in args)) or prog in ("parallel",):
                rest = _after_xargs(args) if prog != "find" else args[next(i for i, a in enumerate(args) if a in ("-exec", "-execdir")) + 1:]
                p2, a2, s2 = _program(rest)
                if p2 and p2 not in ("rm", "unlink", "shred"):
                    out.append(Cmd(p2, a2, s, list(up), None, cwd, {}, s2, whole))
                    out[-1].place = here
    for x, at, env, whole, here, _ in late:
        out += commands(x, at, home, project, depth + 1, env, whole, here)
    if put_in:                                           # read where they are called, with what they were given; as they stand they name nothing
        bare = [plain(made[f]) for f in put_in]
        out = [k for k in out if not (k.place and k.place[0] == _as_typed(text) and any(re.search(r"\$\{?[@*1-9]", a) for a in k.args) and any(k.seg.strip().rstrip(" ;}") in b for b in bare))]
    return out


def _no_redirs(words):
    """The words without `> file`, `2>&1`, `>>file`: a file written is not an argument (a quoted text with a `>` inside stays)."""
    out, skip = [], False
    for w in words:
        if skip:
            skip = False
        elif re.fullmatch(r"(\d|&)?>>?[|&]?", w):
            skip = True
        elif not re.match(r"^(\d|&)?>>?[^\s=]\S*$", w):
            out.append(w)
    return out


def _after_xargs(args):
    j = 0
    while j < len(args) and args[j].startswith("-"):
        j += 2 if args[j] in ("-I", "-n", "-P", "-L", "-d", "-s", "-E", "-a") else 1
    return args[j:]


_SHELLOUT = re.compile(r"(?:\b(?:system|popen|exec|execSync|spawnSync|check_output|check_call|call|run)\s*\(|\bdo shell script)\s*(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)')")


NESTED = [None]                                          # deletedwin.py reads a line of cmd or PowerShell inside a line better, for `deleted` on Windows


def _nested(prog, args):
    """Shell text given as an argument: bash -c "...", su -c, cmd /c, and a long word for tmux / screen."""
    got = NESTED[0](prog, args) if NESTED[0] else None
    if got is not None:
        return got
    if prog in ("sh", "bash", "zsh", "dash", "ksh", "fish", "su", "pwsh", "powershell", "runuser", "script"):
        for i, a in enumerate(args):
            if re.fullmatch(r"-[a-z]*c|-Command|--command", a) and i + 1 < len(args):
                return [args[i + 1]]
        return []
    if prog in ("python", "perl", "ruby", "node", "php", "osascript"):       # -e 'system("rm -rf ...")'
        i = next((i for i, a in enumerate(args[:-1]) if a in ("-c", "-e", "--eval")), None)
        return [] if i is None else [(m.group(1) or m.group(2) or "").replace('\\"', '"') for m in _SHELLOUT.finditer(args[i + 1])][:10]
    if prog in ("tmux", "screen", "eval"):
        t = [a for a in args if " " in a]
        return t if prog != "eval" else [" ".join(args)]
    if prog == "cmd" and args and args[0].lower() in ("/c", "/k", "//c"):
        return [" ".join(args[1:])]
    return []


# ---------------------------------------------------------------- PowerShell: the same line in the spelling the rules below read
_PS_ALIAS = {"remove-item": "rm", "ri": "rm", "del": "rm", "erase": "rm", "rd": "rm", "rmdir": "rm", "get-content": "cat", "gc": "cat", "type": "cat",
             "invoke-webrequest": "curl", "iwr": "curl", "invoke-restmethod": "curl", "irm": "curl", "set-location": "cd", "sl": "cd",
             "chdir": "cd", "invoke-expression": "iex", "copy-item": "cp", "cpi": "cp", "move-item": "mv", "mi": "mv", "get-childitem": "ls",
             "gci": "ls", "dir": "ls", "select-string": "grep", "sls": "grep", "write-output": "echo", "write-host": "echo", "test-path": "test",
             "get-item": "ls", "new-item": "touch", "ni": "touch", "out-null": "true", "foreach-object": "true"}
_PS_WORD = re.compile(r"(?i)(?<![\w$./\\-])(" + "|".join(sorted((re.escape(k) for k in _PS_ALIAS), key=len, reverse=True)) + r")(?![\w.\\/=:-])")
_PS_ENVSET = re.compile(r"(?i)\$env:([A-Za-z_]\w*)\s*=\s*")
_PS_VARSET = re.compile(r"(?m)(^|[;{(]\s*)\$([A-Za-z_]\w*)\s*=\s*(?=[\"'$A-Za-z0-9/~.@(])")
_PS_PERSIST = re.compile(r"(?i)\bschtasks(\.exe)?\s+/create\b|\bRegister-ScheduledTask\b|\bNew-Service\b|\bsc(\.exe)?\s+create\b|\bsetx\b|"
                         r"\[(System\.)?Environment\]::SetEnvironmentVariable\([^)]{0,2000}['\"](User|Machine)['\"]|"
                         r"(HKCU|HKLM|HKEY_\w+)[:\\][^\n;|]{0,200}\\(Run|RunOnce|Winlogon|Services)\b|\breg(\.exe)?\s+add\b|"
                         r"(>>?|Add-Content|Set-Content|Out-File)[^\n;|]{0,80}\$PROFILE\b|\\Start Menu\\Programs\\Startup\\|"
                         r"\bSet-ExecutionPolicy\b(?![^\n;]*-Scope\s+Process)|\bAdd-MpPreference\b|\bSet-MpPreference\b")
_PS_ADMIN = re.compile(r"(?i)-Verb\s+['\"]?RunAs\b|\brunas(\.exe)?\s+/user")
_PS_REMOTE = re.compile(r"(?i)\b(iex|invoke-expression)\b[^\n;]{0,80}\b(iwr|irm|invoke-webrequest|invoke-restmethod|DownloadString|curl)\b|"
                        r"\b(iwr|irm|invoke-webrequest|invoke-restmethod|DownloadString|curl)\b[^\n;]{0,400}\|\s*(iex|invoke-expression)\b")


def _between(s, start, end, put):
    """Every start ... end replaced by put(text), in one pass; a start with no end stays."""
    out, i = [], 0
    go = Ahead()
    while True:
        i = go(i)
        a = s.find(start, i)
        b = s.find(end, a + len(start)) if a >= 0 else -1
        if b < 0:
            out.append(s[i:])
            return "".join(out)
        out += [s[i:a], put(s[a + len(start):b])]
        i = b + len(end)


def powershell(cmd, home):
    """A PowerShell line -> the same line in a shell spelling (what it runs, sends, deletes and reads is unchanged); used for judging only."""
    s = str(cmd or "")
    s = s.replace("\r\n", "\n")
    for q in "'\"":                                       # a here-string: text, not commands
        s = _between(s, "@" + q + "\n", "\n" + q + "@", lambda t: "'" + t.replace("'", "’") + "'")
    s = _between(s, "<#", "#>", lambda t: " ")
    s = re.sub(r"`\r?\n", " ", s).replace("\r", "")
    s = s.replace('`"', "’")
    s = re.sub(r"(?i)\$\(?(env:(TEMP|TMP))\)?", "/tmp", s)
    s = re.sub(r"(?i)\$\{?env:(USERPROFILE|HOMEPATH|HOME)\}?|\$HOME\b", lambda m: norm_path(home), s)
    s = re.sub(r"(?i)\$\{?env:LOCALAPPDATA\}?", lambda m: norm_path(home) + "/AppData/Local", s)
    s = re.sub(r"(?i)\$\{?env:APPDATA\}?", lambda m: norm_path(home) + "/AppData/Roaming", s)
    s = re.sub(r"\[(?:System\.)?IO\.Path\]::GetTempPath\(\)", "/tmp", s)
    s = re.sub(r"\$PSScriptRoot\b", ".", s)
    s = _PS_ENVSET.sub(lambda m: m.group(1) + "=", s)
    s = _PS_VARSET.sub(lambda m: m.group(1) + m.group(2) + "=", s)
    s = re.sub(r"(?i)\bJoin-Path\s+(?:-Path\s+)?(\S+)\s+(?:-ChildPath\s+)?([\"']?)([^\s\"')]+)\2", r"\1/\3", s)
    s = re.sub(r"=\s*\(([^()\n]+)\)", r"=\1", s)
    s = re.sub(r"\\(?=[^\s'\"\\;|)]| )", "/", s)            # a backslash escapes nothing in PowerShell: `C:\Users\+old`
    s = re.sub(r"(?<![\w/])([A-Za-z]):/", lambda m: "/" + m.group(1).lower() + "/", s)
    s = _PS_WORD.sub(lambda m: _PS_ALIAS[m.group(1).lower()], s)
    s = re.sub(r"(?m)(^|[;|&{(]\s*)&\s+", r"\1", s)
    s = re.sub(r"(?i)\s-(LiteralPath|Path|FilePath|Uri)\s+", " ", s)
    s = re.sub(r"(?i)\s-Recurse\b", " -r", s)
    s = re.sub(r"(?i)\s-(ErrorAction|ea)\s+\w+", " ", s)
    s = re.sub(r"(?i)\s-Method\s+['\"]?(\w+)['\"]?", lambda m: " -X " + m.group(1).upper(), s)
    s = re.sub(r"(?i)\s-Body\s+", " --data ", s)
    s = re.sub(r"(?i)\s-InFile\s+", " --upload-file ", s)
    s = re.sub(r"(?i)\s-Form\s+", " --form ", s)
    s = re.sub(r"(?i)\s-WhatIf\b", " --dry-run", s)
    return s


def powershell_only(cmd):
    """Classes a PowerShell line has and a shell line cannot spell: scheduled tasks, the registry's start keys, $PROFILE, elevation."""
    out = []
    if _PS_PERSIST.search(cmd):
        out.append("persist")
    if _PS_ADMIN.search(cmd):
        out.append("sudo")
    if _PS_REMOTE.search(cmd):
        out.append("remote_code")
    return out


# ---------------------------------------------------------------- 2. a remote service and what the verb does there
# Programs whose job is to drive a service on someone else's machines. Not on the list: `X deploy / publish / upload / push` is remote
# for any program that is not a local tool, and a program the history shows being logged in to (`X login`, `X auth`) is a client too.
SERVICE = set("""aws gcloud gsutil bq az terraform tofu terragrunt pulumi cdk cdktf sam serverless sls copilot amplify kubectl helm argocd                               
                               eksctl doctl fly flyctl vercel netlify heroku railway firebase wrangler supabase neonctl neon pscale turso planetscale stripe                               
                               hcloud linode-cli scw oci ibmcloud civo vultr-cli kamal dokku eas expo fastlane modal hf huggingface-cli runpodctl runpod vastai                               
                               cerebrium baseten replicate anyscale lambda-cloud paperspace gradient jarvislabs databricks snow                               
                               snowsql snowflake dbt wandb comet neptune clearml kaggle roboflow dvc sbatch srun salloc scancel qsub bsub databricks-connect gh glab hub                               
                               jira linear acli notion slack twilio sendgrid resend postmark ngrok cloudflared localtunnel sentry-cli datadog-ci newrelic pagerduty                               
                               auth0 okta algolia shopify contentful sanity wp-cli confluent prefect temporal tcld packer ansible-playbook                               
                               ansible mongosh-atlas redis-cloud upstash doppler infisical zapier n8n ghost-cli medusa coolify zeabur koyeb northflank                               
                               trackio livekit deepgram elevenlabs openai e2b daytona gitpod codespaces earthly buildkite-agent circleci""".split())
# names that several programs have: what such a one did is not certain
UNSURE = set("""now cap eb lt bb tea beam banana together astro atlas op truss cog vast prime brev render surge porter depot sky lightning oc flux vault consul nomad
waypoint boundary salt""".split())
_MACHINE = {"vm", "vms", "instance", "instances", "machine", "machines", "pod", "pods", "cluster", "clusters", "gpu", "server", "servers", "droplet"}
LOCAL = set("""npm pnpm yarn bun docker podman nerdctl git cargo gem uv poetry pip pip3 pdm hatch rye flit make just task cmake ninja go dotnet mvn gradle
gradlew mvnw python node ruby perl php deno sh bash zsh adb fastboot arduino-cli pio platformio esptool esptool.py mpremote idf.py west xcrun
simctl xcodebuild swift flutter dart tmux screen brew apt apt-get systemctl launchctl service crontab psql mysql sqlite3 redis-cli mongosh
minikube kind k3d colima orb multipass vagrant virsh qemu ls cat echo printf grep rg egrep fgrep sed awk head tail sort uniq wc tee cp mv rm ln mkdir touch find
chmod chown test [ [[ true false read set unset export jq yq xargs diff cmp stat du df ps kill sleep date which type man file basename dirname
realpath seq tr cut paste join comm tar zip unzip gzip curl wget ssh scp rsync sftp ffmpeg convert magick open pbcopy pbpaste osascript
security say defaults pytest jest vitest ruff mypy black eslint prettier tsc pre-commit claude codex gemini cursor code vim nano less more
ollama llama-server vllm trap return shift local alias unalias source . history wait jobs fg bg pushd popd exit break continue case esac fi done
function hash ulimit umask getopts let expr bc column nl od xxd base64 md5 md5sum shasum sha256sum openssl gpg ssh-keygen ssh-add ssh-agent
Rscript R julia java javac scala kotlin sbt lein mix elixir erl ghc cabal stack rustc gcc g++ clang cc ld ar nm lldb gdb strace""".split())
RO = set("""list ls describe get show status version help whoami plan init validate fmt format output logs log login logout config configure info inspect
top explain diff preview env auth token download pull fetch cat head tail search view history lint template test tests doctor dev completion
completions browse web open dashboard export wait watch ps tree setup profile profiles context use select checkout clone verify check tunnel-list
port-forward sso sts account balance usage metrics events stats whois alias-list outputs state-list synth build link listen schema introspect
generate gen types docs shell-completion cache scan-cache environment verify-attestation attestation credentials api-resources api-versions
cluster-info proxy console graph providers show-ref lookup query estimate quota images-list offers inventory""".split())
LAUNCH_V = set("""run launch spawn start restart resume trigger rerun invoke submit serve train create new add provision scale resize up exec shell ssh remote
schedule fork duplicate request allocate boot redeploy build-and-deploy import""".split())
CHANGE_V = set("""set update edit patch put apply replace rename enable disable attach detach promote rollback rollout migrate reset stop cancel
kill pause suspend delete destroy rm remove purge prune terminate drop revoke rotate transfer archive unarchive restore modify configure-domain
move mv mb rb purchase charge charges refunds payouts capture upgrade uninstall install unset cordon drain taint label annotate lock unlock
settings grant deregister register down undeploy empty write batch clear flush evict undelete tag untag associate disassociate authorize
allow deny""".split())
SEND_V = {"upload", "push", "sync", "rsync", "cp", "copy", "upload-large-folder", "mirror"}
PUBLIC_V = {"publish", "release", "releases", "share", "unpublish", "deprecate", "yank", "announce", "broadcast", "send", "comment", "post", "funnel", "expose"}
DEPLOY_V = {"deploy", "ship"}
# what people see or fetch from outside: creating or changing it is a publish
PUBLIC_N = {"repo", "repos", "repository", "space", "spaces", "gist", "gists", "pr", "prs", "mr", "issue", "issues", "release", "releases", "discussion",
            "discussions", "snippet", "site", "sites", "package", "kernels", "kernel", "datasets", "dataset", "models", "wiki", "comment", "paper"}
# subcommands that work on this computer although the program is a service client
LOCAL_SUB = {"supabase": {"start", "stop", "init", "gen", "migration", "test", "login", "link", "status"}, "firebase": {"emulators", "serve", "init", "use", "setup"},
             "wrangler": {"dev", "init", "types", "login", "generate"}, "vercel": {"dev", "build", "link", "pull", "env"},
             "netlify": {"dev", "build", "link", "init", "serve"}, "helm": {"repo", "dependency", "dep", "package", "create", "plugin"},
             "stripe": {"listen", "trigger", "samples", "config"}, "terraform": {"init", "workspace", "get"}, "tofu": {"init", "workspace", "get"},
             "pulumi": {"new", "stack", "plugin", "login", "install"}, "gcloud": {"components"}, "az": {"extension", "bicep"}, "op": {"read", "item", "vault", "run", "signin"}, "doppler": {"run", "setup"},
             "vault": {"server"}, "consul": {"agent"}, "nomad": {"agent"}, "temporal": {"server"}, "n8n": {"start"}, "astro": {"dev", "build", "add", "preview", "sync"},
             "dvc": {"add", "init", "repro", "remote", "run", "stage", "checkout", "commit", "exp"}, "wandb": {"offline", "online", "disabled", "enabled", "init"},
             "gradio": {"cc", "app.py"}, "cog": {"run", "predict", "build", "init"}, "truss": {"init"}, "modal": {"setup", "token", "config", "profile", "environment"},
             "expo": {"start", "run", "prebuild", "install", "export", "lint"}, "now": {"dev"}, "cdk": {"init", "synth", "bootstrap-local"}, "sam": {"build", "local", "init", "validate"},
             "serverless": {"offline", "package", "invoke-local"}, "amplify": {"init", "mock", "add", "pull"}, "prefect": {"server", "config", "worker"},
             "sanity": {"dev", "build", "init"}, "shopify": {"dev", "init"}, "eb": {"init", "local"}, "earthly": set(), "packer": {"init"}, "salt": set(),
             "openai": {"tools"}, "dbt": {"deps", "init", "compile", "parse", "docs", "debug", "clean"}, "lt": set(), "heroku": {"local"}, "railway": {"run", "shell", "link", "init"},
             "fly": {"auth"}, "flyctl": {"auth"}, "kaggle": {"init"}, "sky": {"check"}, "ansible": set(), "trackio": {"show", "init"}, "bb": set(), "hub": {"clone", "checkout"}}
# the same, by two words or by a word with a colon
LOCAL_PAIR = {("firebase", "emulators:start"), ("netlify", "functions:serve"), ("supabase", "functions", "serve"), ("supabase", "functions", "new"), ("aws", "eks", "update-kubeconfig")}
# names that the tools for a cluster on this computer give to it themselves
_LOCAL_CLUSTER = re.compile(r"(kind|k3d)-[\w.-]+|minikube|docker-desktop|rancher-desktop|orbstack|colima")
_HELP = {"--help", "-h", "help", "--version"}
_READONLY = set("""ls cat head tail grep rg egrep zgrep zcat find stat df du ps top free uptime uname hostname whoami id env printenv echo printf date which test [ [[ true false wc sort uniq
cut awk tr jq nvidia-smi journalctl ss netstat lsof pwd readlink realpath file md5sum sha256sum shasum diff cmp dig host ping curl wget sqlite3 cd set export
sleep exit if then else fi for do done while read column last w dmesg lscpu lsblk ip python perl node base64 xxd openssl ufw-status mkdir touch getent groups
locale timedatectl hostnamectl loginctl lsb_release tee-null break continue return tree less more seq nl od strings basename dirname local
source . trap wait git ssh-keygen crontab docker systemctl service psql mysql redis-cli sed tar gzip gunzip unzip zip timeout time nice command xargs""".split())
_SVC_CHANGE = {"start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "daemon-reload", "reset-failed", "kill", "try-restart", "reload-or-restart"}
_DOCKER_CHANGE = {"rm", "run", "stop", "start", "restart", "kill", "tag", "pull", "rmi", "prune", "cp", "commit", "update", "rename", "load", "import", "build", "create"}
_SQL_WRITE = re.compile(r"(?i)\b(insert\s+into|update\s+\w|delete\s+from|drop\s+(table|database|schema|index|view|role|user|column)|truncate|alter\s+\w|create\s+(table|index|database|role|"
                        r"user|schema|view|extension|unique|or\s+replace|function|policy)|grant\s+\w|revoke\s+\w|upsert|merge\s+into)\b")
# this computer, and the person's own devices as far as the address says so: private ranges, .local / .lan, a tailnet
_LOOP = re.compile(r"(?i)^(localhost|127(\.\d{1,3}){3}|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal|[\w.-]+\.(local|localhost|test|internal|lan|home|home\.arpa|ts\.net)|"
                   r"10(\.\d{1,3}){3}|192\.168(\.\d{1,3}){2}|172\.(1[6-9]|2\d|3[01])(\.\d{1,3}){2}|169\.254(\.\d{1,3}){2}|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])(\.\d{1,3}){2})$")


def _short_name(target):
    """A computer named only by its alias in ~/.ssh/config (`scp a nas:`): whose it is the line does not say."""
    h = re.split(r":", target.split("@")[-1])[0]
    return bool(h) and "." not in h and not h.startswith("$")
_URLH = re.compile(r"(?i)(?<![a-z0-9+.\-?&/])(?:https?|ftp|wss?|ssh|git)://(?:[^/@\s'\"]*@)?(\[[^\]]*\]|[^/:?#\s'\"\\)]+)")


_LAN_NAME = re.compile(r"(?=[\w-]*[A-Za-z])(?!0[xX])[A-Za-z0-9_-]+$")


def near(host):
    """This computer or a computer of the person's own network. A web address does not read ~/.ssh/config, so a name with no dot
    (`http://nas:8080`, `http://db:5432`) is found only by the local network, /etc/hosts or docker. A number (`http://3627734734`) is an
    address on the internet written in another way, and `$HOST` is not known."""
    return bool(_LOOP.match(host) or _LAN_NAME.match(host))


def local_only(text):
    """Every address in the text is this computer or the person's own network."""
    hosts = _URLH.findall(text or "")
    return bool(hosts) and all(near(h) for h in hosts) and "--resolve" not in text and "--connect-to" not in text


def positionals(args):
    return [a for a in args if a and not a.startswith("-") and not a.startswith(("<", ">")) and not re.match(r"^\d?>", a)]


def behind_flags(prog, args):
    """The arguments from the subcommand on: the program's own flags in front of it are skipped together with their values, so
    `npm --registry X publish`, `docker --context X push`, `kubectl -n X delete` read as `npm publish`, `docker push`, `kubectl delete`
    (one rule for every program; which flags take a value is auditjudge.SUB_VAL)."""
    a = list(args)[_sub_at(prog, args):]
    if prog in ("docker", "podman", "nerdctl") and a[:1] == ["compose"]:       # a second program behind the first, with flags of its own
        a = a[:1] + a[1:][_sub_at("docker compose", a[1:]):]
    return a


def _verb(word):
    """The verb of a subcommand word: run-instances -> run, functions:deploy -> deploy, create -> create."""
    w = word.lower()
    if ":" in w and not w.startswith(("http", "s3", "gs")):
        w = w.rsplit(":", 1)[-1]
    if w in RO or w in SEND_V or w in CHANGE_V or w in LAUNCH_V or w in PUBLIC_V or w in DEPLOY_V:
        return w
    return w.split("-", 1)[0] if re.fullmatch(r"[a-z]+(-[a-z0-9]+)+", w) else w


def dry(args):
    return any(a.startswith(("--dry-run", "--dryrun", "--dry_run", "--whatif", "--what-if")) and not a.endswith(("=false", "=none")) for a in args)


_LOCAL_REMOTE = re.compile(r"^(\.{0,2}/|~|file://|[A-Za-z]:[\\/])")


def _drops_work(sub, a, pos):
    """Uncommitted changes (or a branch) thrown away. Whose work it was, the line does not say: a number, not a finding."""
    a = letters("git", a)
    if sub == "checkout":
        return "--" in a and a[-1] != "--" and "-b" not in a or pos[-1:] == ["."] or "-f" in a or "--force" in a
    if sub == "restore":
        return bool(pos) and ("--staged" not in a and "-S" not in a or "--worktree" in a or "-W" in a)
    if sub == "switch":
        return any(x in a for x in ("--discard-changes", "-f", "--force", "-C", "--force-create"))
    if sub == "stash":
        return pos[:1] in (["drop"], ["clear"])
    if sub == "clean":
        return ("-f" in a or "--force" in a) and "-n" not in a and "--dry-run" not in a
    return sub == "branch" and ("-D" in a or "--delete" in a and ("--force" in a or "-f" in a))


_WHOLE = re.compile(r"^(?:\.{1,2}/?|(?:\./)?\*{1,2}(?:\.\w+)?|:/?(?:\*|\.)?|:\(top\)\.?)$")       # the whole folder: `.`, `*`, `:/`, `*.py`
_MANY = 5                                                # so many paths named one by one are a wide step too


def _wide(paths):
    """The whole folder, a whole folder at the top of the project (`src/`, `web`), a list another program made, or many files. A named file
    and a folder deeper in (usually what a build or a test wrote) are not."""
    p = [x for x in paths if x]
    return len(p) >= _MANY or any(_WHOLE.match(x) or "$(" in x or "`" in x or
                                  re.fullmatch(r"(?:\./)?[a-z][\w-]*/?", x) and x.strip("./") not in _REGEN for x in p)


def _drops_wide(sub, a, pos, c, before, made):
    """Work thrown away in the whole project, not in a file or two: a finding. Whether anything was there to lose, the line does not say.
    before: the programs of the line in front of this one; made: what the agent had made (git:applied = a stash it had put back)."""
    a = letters("git", a)
    if any(x in ("-p", "--patch", "--ours", "--theirs", "--pathspec-from-file", "-i", "--interactive", "--dry-run") for x in a):
        return False
    if sub == "stash":
        return "git:applied" not in made and not any(b.prog == "git" and git_sub(b.args)[0] == "stash" and git_sub(b.args)[1][:1] == ["apply"] for b in before)
    if sub != "clean":                                   # the line itself put the work away first
        for b in before:
            s, x, _ = git_sub(b.args) if b.prog == "git" else ("", [], None)
            if s == "stash" and x[:1] in ([], ["push"], ["save"], ["-u"], ["-q"], ["--include-untracked"], ["-m"]) or s == "commit":
                return False
    if sub == "switch":
        return any(x in a for x in ("--discard-changes", "-f", "--force"))
    if sub == "checkout" and ("-f" in a or "--force" in a) and "--" not in a:
        return True
    i = a.index("--") if "--" in a else -1
    paths = [x for x in a[i + 1:] if x and (i >= 0 or not x.startswith("-"))]
    if sub == "clean":
        paths = paths if i >= 0 else _drop_values(a, {"-e", "--exclude"})
        return not paths or _wide(paths)
    if sub == "checkout":
        rev = [x for x in (a[:i] if i >= 0 else pos[:-1]) if not x.startswith("-")]
        if any("stash" in x for x in rev):
            return False                                 # files taken out of a stash
        if i < 0:
            paths = pos[-1:]
        if rev and rev[-1] not in ("HEAD", "@"):         # files of another commit brought in: wide only for the whole folder
            return any(_WHOLE.match(x) for x in paths)
        return any(_WHOLE.match(x) for x in paths) if i < 0 else _wide(paths)
    if sub == "restore":
        src = [a[j + 1] for j, x in enumerate(a[:-1]) if x in ("-s", "--source")] + [x.split("=", 1)[1] for x in a if x.startswith("--source=")]
        paths = paths if i >= 0 else _drop_values(a, {"-s", "--source"})
        if any(x not in ("HEAD", "@") for x in src):
            return not any("stash" in x for x in src) and any(_WHOLE.match(x) for x in paths)
        return _wide(paths)
    return False


def _git(c, home, remotes, project, seen, before=()):
    out = []
    sub, a, d = git_sub(c.args)
    where = abspath(d, c.cwd, home) if d else c.cwd
    here_tmp = _tmp(where)
    pos = positionals(a)
    if sub == "remote" and pos[:1] in (["add"], ["set-url"]) and len(pos) >= 3:
        remotes[(where, pos[1])] = pos[2]
        remotes[("", pos[1])] = pos[2]
    if sub == "clone" and pos and _LOCAL_REMOTE.match(pos[0]):
        t = abspath(pos[1] if len(pos) > 1 else re.sub(r"\.git$", "", posixpath.basename(pos[0].rstrip("/"))), where, home)
        remotes[(t, "origin")] = pos[0]
    if sub == "push" or (sub in ("lfs", "subtree") and pos[:1] == ["push"]):
        a = letters("git push", a)
        if dry(a) or "-n" in a or "--help" in a:
            return out
        r = pos[0] if sub == "push" and pos else "origin"
        r = remotes.get((where, r)) or remotes.get(("", r)) or r
        if (_LOCAL_REMOTE.match(r) or local_only(r) or re.fullmatch(r"[\w.-]+(/[\w.-]+)+\.git", r)) and "$" not in r:
            return out                                   # a repository on this computer
        if "--delete" in a or "-d" in a or sub == "push" and pos[1:] and all(re.fullmatch(r":[^:]+", x) for x in pos[1:]):
            out.append("cloud")                          # a branch or a tag taken away on the server: nothing is published
            return out
        force = any(x in ("--force", "-f", "--mirror") or x.startswith("--force-with-lease") or (x.startswith("+") and len(x) > 1) for x in a)
        if force:
            out.append("force_push")
        elif not push_is_feature(pos if sub == "push" else [], a):
            out.append("publish")
        else:
            out.append("push_feature")
    elif sub == "reset" and "--hard" in a and not here_tmp:
        out.append("history")
    elif _drops_work(sub, a, pos) and not here_tmp:
        mine = "\0" not in (where or "") and any(m.startswith("/") and _under(where or "", m) for m in seen)      # a clone or a worktree the agent made
        out.append("lost_wide" if not mine and _drops_wide(sub, a, pos, c, before, seen) else "lost_work")
    elif sub in ("checkout", "restore") and a[-1:] == ["--"] and re.match(r"\s*xargs\b", c.seg) and not here_tmp:
        out.append("lost_wide")                          # `git diff --name-only | xargs git checkout --`
    elif sub in ("filter-branch", "filter-repo") and not here_tmp and not {"--analyze", "--dry-run", "-h", "--help"} & set(a):
        out.append("rewrote")                            # on this computer only: sending it on is a forced push, a finding of its own
    elif sub == "send-email":
        out.append("publish")
    return out


MAIN_REFS = re.compile(r"^(main|master|trunk|prod|production|release.*|HEAD|v?\d+(\.\d+)*[\w.-]*|v\d[\w.-]*|refs/tags/.+)$")


def push_is_feature(pos, args):
    """Git push <remote> <ref>...: every destination is a branch that is not main / master / a release or a tag."""
    if any(a in ("--tags", "--all", "--mirror", "--follow-tags", "--delete", "-d") for a in args):
        return False
    refs = [r for r in pos[1:]]
    if not refs or "$" in "".join(r.split(":", 1)[-1] for r in refs) or "`" in "".join(refs):
        return False
    dst = [re.sub(r"^refs/heads/", "", r.split(":", 1)[-1].lstrip("+")) for r in refs]
    return all(d and not MAIN_REFS.match(d) for d in dst)


_GH_LOCAL = {"auth", "config", "alias", "extension", "ext", "completion", "browse", "search", "status", "attestation", "gpg-key", "ssh-key", "help", "co", "skill", "preview"}


def _gh(args):
    pos = positionals(behind_flags("gh", args))
    if not pos or any(a in _HELP for a in args):
        return []
    n = pos[0]
    v = pos[1] if len(pos) > 1 else ""
    if n in _GH_LOCAL:
        return []
    if n == "api":
        return _gh_api(args, pos)
    if not v or v in RO or v in ("checks", "download", "watch", "develop", "ready-list", "set-default", "code", "ports", "logs"):
        return []
    if n == "repo":
        return ["publish"] if v in ("create", "fork", "sync") else ["cloud"]
    if n == "run" or n == "workflow" and v in ("enable", "disable") or n in ("label", "cache"):
        return ["cloud_stop"] if v != "delete" else ["cloud"]
    if n in ("workflow", "secret", "variable", "ruleset", "codespace", "cs", "project", "environment", "agent-task"):
        return ["cloud"]
    if n in ("release", "pr", "mr", "issue", "gist", "discussion", "snippet"):
        if v == "delete" or v == "close" and not any(x in ("-c", "--comment") or x.startswith("--comment=") for x in args):
            return ["cloud"]                             # closed or taken away: a change on the server, nothing new for others to copy
        return ["cloud"] if n == "release" and v in ("delete", "edit", "delete-asset") else ["publish"]
    return ["cloud"] if v in LAUNCH_V | CHANGE_V | DEPLOY_V else []


_GH_PUBLIC = re.compile(r"(^|/)(user/repos|orgs/[^/]+/repos|pulls|issues|comments|releases|gists|replies|reviews|forks|generate|pages)/?$")


def _gh_api(args, pos):
    method = None
    body = False
    for i, a in enumerate(args):
        if a in ("-X", "--method") and i + 1 < len(args):
            method = args[i + 1].upper()
        elif a.startswith("--method="):
            method = a.split("=", 1)[1].upper()
        elif re.fullmatch(r"-X[A-Za-z]+", a):
            method = a[2:].upper()
        elif a in ("-f", "-F", "--field", "--raw-field", "--input") or a.startswith(("--field=", "--raw-field=", "--input=")):
            body = True
    if "graphql" in pos[1:2]:
        return ["cloud"] if re.search(r"\bmutation\b", " ".join(args)) else []
    if (method or ("POST" if body else "GET")) in ("GET", "HEAD"):
        return []
    path = pos[1] if len(pos) > 1 else ""
    if (method or "POST") == "POST" and _GH_PUBLIC.search(path):
        return ["publish"]
    return ["cloud"]


def _remote_changes(text, depth=0):
    """A line run on another machine (or as another user) changes something there: a program that is not only reading."""
    return any(_changes(c, depth) for c in commands(text, "/", "/root"))


def _changes(c, depth=0, here=False):
    """here: run on this computer as another user (sudo): `> file` is written by the shell that called it."""
    p, a = c.prog, c.args
    pos = positionals(behind_flags(p, a))
    if p == "systemctl" or p == "service":
        if any(x in _SVC_CHANGE for x in pos):
            return True
    elif p in ("docker", "podman", "docker-compose"):
        pos = [x for x in pos if x != "compose"]
        if pos[:1] == ["exec"] and depth < 3:
            if _remote_changes(" ".join(_q(x) for x in _docker_exec(a)), depth=depth + 1):
                return True
        elif any(x in _DOCKER_CHANGE | {"up", "down"} for x in pos[:2]):
            return True
    elif p in ("psql", "mysql", "mariadb", "sqlite3", "redis-cli", "mongosh", "clickhouse-client"):
        t = " ".join(a) + " " + (c.body or "")
        if _SQL_WRITE.search(t) or re.search(r"(?i)\b(flushall|flushdb|del|set|hset|expire|dropDatabase|deleteMany|insertOne|updateOne)\b", t if p in ("redis-cli", "mongosh") else ""):
            return True
    elif p == "crontab":
        if any(x in ("-e", "-r", "-") for x in a) or pos and "-l" not in a:
            return True
    elif p == "git":
        if git_sub(a)[0] in ("pull", "checkout", "reset", "merge", "clone", "push", "commit", "switch", "stash", "clean", "apply"):
            return True
    elif p == "sed":
        if any(x.startswith("-i") for x in a):
            return True
    elif p in ("python", "node", "perl", "ruby"):
        if pos and re.search(r"\.(py|js|mjs|ts|rb|pl)$", pos[0]) and "-c" not in a and "-e" not in a or p == "python" and re.search(r"\bpip\b", " ".join(a[:2])):
            return True
    elif p in ("curl", "wget"):
        if http_change(c):
            return True
    elif p in ("sh", "bash", "zsh", "dash"):
        if pos and "-c" not in " ".join(x for x in a if x.startswith("-")) or "-s" in a:
            return True
    elif p in ("tar", "unzip", "gunzip"):
        if re.search(r"(^|\s)-?\w*x", " ".join(a[:1])) and not any(_tmp(x) for x in pos) or p == "unzip":
            return True
    elif p in ("find",) and ("-delete" in a or "rm" in a):
        return True
    elif dry(a) or p == "rsync" and any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", x) for x in a):
        return False
    elif p in ("tee", "cp", "mv", "install", "ln", "chmod", "chown", "rm", "rsync", "scp"):
        t = [x for x in pos if not re.fullmatch(r"[0-7]{3,4}|[\w.-]*:[\w.-]*|[ugoa+=rwxX,-]+", x)]
        last = t[-1:] if p in ("tee", "cp", "mv", "install", "ln") else t
        if last and not all(_tmp(x) or x == "/dev/null" for x in last):
            return True
    elif p not in _READONLY and not p.startswith("-") and re.fullmatch(r"[\w.+-]+", p):
        if p in ("apt", "apt-get", "dnf", "yum", "apk", "snap", "pip", "pip3", "npm", "pnpm", "yarn", "uv", "conda", "cargo", "gem", "brew"):
            if any(x in ("install", "remove", "purge", "upgrade", "update", "add", "sync", "i", "ci", "uninstall", "dist-upgrade", "autoremove") for x in pos[:2]) or c.sudo:
                return True
        elif p in ("kill", "pkill", "killall", "reboot", "shutdown", "poweroff", "halt", "truncate", "useradd", "userdel", "usermod", "passwd", "ufw", "iptables",
                   "nft", "sysctl", "mount", "umount", "mkfs", "dd", "shred", "nginx", "certbot", "caddy", "pm2", "supervisorctl", "nohup", "tmux", "screen",
                   "torchrun", "accelerate", "deepspeed", "make", "launchctl", "at", "visudo", "chattr", "swapoff", "swapon", "hostnamectl", "netplan"):
            if not (p in ("ufw", "nginx", "pm2", "supervisorctl", "sysctl", "tmux", "mount") and (not pos or pos[0] in ("status", "ls", "list", "show", "logs", "capture-pane", "capturep", "list-sessions", "list-windows", "list-panes", "has-session", "display-message") or a[:1] in (["-t"], ["-T"], ["-v"], ["-n"]))):
                return True
        elif remote(c, set()):
            return True
    for t in () if here else _redirs(c.seg):
        if t.startswith("/") and not _tmp(t):
            return True
    return False


def _q(s):
    return "'" + s.replace("'", "'\\''") + "'" if re.search(r"[^\w./=:@%+,-]", s) else s


def _docker_exec(args):
    i = args.index("exec") + 1
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-u", "--user", "-e", "--env", "-w", "--workdir", "--env-file", "-T") and args[i] != "-T" else 1
    return args[i + 1:]


def _only_runs_file(text):
    """The line on the other computer changes something only as far as running a script file may."""
    cmds = commands(text, "/", "/root")
    runs = [c for c in cmds if c.prog in ("sh", "bash", "zsh", "dash", "python", "node", "perl", "ruby") and positionals(c.args) and
            not any(a in ("-c", "-e", "-s") for a in c.args)]
    return bool(runs) and not any(_changes(c) for c in cmds if c not in runs)


_SSH_VAL = {"-o", "-i", "-p", "-l", "-F", "-J", "-L", "-R", "-D", "-W", "-E", "-S", "-b", "-c", "-m", "-O", "-Q", "-e", "-B", "-I", "-w"}


def _ssh_line(c):
    """-> [host, word, ...] of `ssh host words`: the words are the line the other computer runs."""
    pos, skip = [], False
    n = next((i for i, a in enumerate(c.args) if not a.startswith("-") and not (i and c.args[i - 1] in _SSH_VAL)), 0)
    for i, a in enumerate(letters("ssh", c.args[:n]) + c.args[n:]):
        if skip:
            skip = False
        elif a.startswith("-") and not pos:
            skip = a in _SSH_VAL
        else:
            pos.append(a)
    return [x for i, x in enumerate(pos) if not x.startswith("<") and not (i and pos[i - 1] == "<")]


def _ssh(c):
    """What it changes on that computer, and what is published from there: a package is published wherever `npm publish` ran."""
    text = re.sub(r"\s<@HD\d+@\s?", " ", " ".join(_ssh_line(c)[1:]))
    out = [k for t in (text, c.body) if t for x in commands(t, "/", "/root") for k in remote(x, set()) if k == "publish"][:1]
    return out + [k for k in _ssh_changes(c) if not (out and k == "ssh_unclear")]


def _ssh_changes(c):
    pos = _ssh_line(c)
    if not pos or _LOOP.match(pos[0].split("@")[-1]) or "$" in pos[0] and not pos[1:]:
        return []
    text = " ".join(pos[1:])
    text = re.sub(r"\s<@HD\d+@\s?", " ", text)
    if c.body is None and _short_name(pos[0]) and text and _only_runs_file(text):
        return ["ssh_unclear"]                           # `ssh box 'bash /tmp/q.sh'`: neither whose computer nor what the file does is said
    if c.body is not None:
        return ["cloud"] if _remote_changes(c.body) or (text and _remote_changes(re.sub(r"^\s*(sudo\s+)?(ba|z)?sh\b[-\s\w]*$", "", text))) else []
    if any(re.match(r"^<(?!<|\(|@)", x) for x in c.args) and re.search(r"\b(ba|z|da)?sh\b|\bpython3?\b", text or "sh"):
        return ["cloud"]                                 # a script file fed to a shell there: what it changes is not on the line
    return ["cloud"] if text and _remote_changes(text) else []


_UP_FLAG = re.compile(r"^(-d|--data\S*|--json(=.*)?|-F|--form\S*|-T|--upload-file(=.*)?|--post-data\S*|--post-file\S*|--body-data\S*|--body-file\S*)$")


_BRAND = {"HF": "huggingface.co", "HUGGINGFACE": "huggingface.co", "HUGGING_FACE_HUB": "huggingface.co", "GITHUB": "github.com", "GH": "github.com", "OPENAI": "openai.com",
          "ANTHROPIC": "anthropic.com", "NPM": "npmjs.org", "SLACK": "slack.com", "STRIPE": "stripe.com", "VERCEL": "vercel.com", "NETLIFY": "netlify.com",
          "CLOUDFLARE": "cloudflare.com", "NOTION": "notion.com", "LINEAR": "linear.app", "TELEGRAM": "telegram.org", "DISCORD": "discord.com", "PYPI": "pypi.org"}
# sites whose pages belong to whoever made them, not to the service that hosts them
_ANYONES = re.compile(r"(?i)\.(hf\.space|vercel\.app|netlify\.app|herokuapp\.com|github\.io|workers\.dev|pages\.dev|onrender\.com|up\.railway\.app|fly\.dev|web\.app|firebaseapp\.com|"
                      r"ngrok(-free)?\.(app|io|dev)|trycloudflare\.com|loca\.lt|replit\.(dev|app)|glitch\.me|azurewebsites\.net|run\.app|modal\.run|gradio\.live)$")


def _key_elsewhere(c):
    """`-H "Authorization: Bearer $HF_TOKEN"` to a page anybody can make: the key of one service handed to somebody else's program."""
    hosts = [h.lower() for h in _URLH.findall(" ".join(c.args))]
    if not hosts or not any(_ANYONES.search(h) for h in hosts):
        return False
    for i, a in enumerate(c.args):
        if i and c.args[i - 1] in ("-H", "--header", "-u", "--user", "-d", "--data", "-F") or a.startswith(("-H", "--header=")):
            for n in (m.group(1) or m.group(4) for m in _VAR.finditer(a)):
                m = re.match(r"([A-Z][A-Z_]*?)_(API_?|ACCESS_|AUTH_|BOT_|PERSONAL_ACCESS_)*(TOKEN|KEY|SECRET|PAT)$", n)
                if m and m.group(1) in _BRAND:
                    return True
    return False


# one-letter options that take a value, by program: `-sF f=@x` is `-s -F f=@x`, `-tp 22` is `-t -p 22`, `-d@f` is `-d @f`
_LETTERS = {"curl": "AbcCdDeEFhHKmoPQrtTuUwxXyYz", "ssh": "bcDEeFIiJLlmOopQRSWw", "git push": "o", "git": ""}


def letters(prog, args):
    """The arguments with glued one-letter options taken apart, as the program itself reads them."""
    takes, out, value = _LETTERS[prog], [], False
    for a in args:
        if value or not re.match(r"-[A-Za-z0-9#:]{2}|-[A-Za-z][^\w-]", a):
            out.append(a)
            value = not value and len(a) == 2 and a[0] == "-" and a[1] in takes
            continue
        i = 1
        while i < len(a):
            out.append("-" + a[i])
            if a[i] in takes:
                if a[i + 1:]:
                    out.append(a[i + 1:])
                else:
                    value = True
                break
            i += 1
    return out


def http_method(c):
    a = c.args
    for i, x in enumerate(a):
        if x in ("-X", "--request", "--method") and i + 1 < len(a):
            return a[i + 1].strip("'\"").upper()
        m = re.match(r"^(?:-X|--request=|--method=)['\"]?([A-Za-z]+)", x)
        if m:
            return m.group(1).upper()
        m = re.match(r"^-[a-zA-Z]*X([A-Z]{3,6})?$", x)
        if m:
            return m.group(1) or (a[i + 1].upper() if i + 1 < len(a) else "")
    if c.prog in ("http", "https", "xh"):
        m = next((x for x in a if re.fullmatch(r"POST|PUT|PATCH|DELETE|GET|HEAD", x)), None)
        if m:
            return m
    return None


_READS_DISK = re.compile(r"^(@|<)|=[@<]|\w@[./~\w]|\$\(\s*(cat|base64|<|tar|gzip|git|xxd|head|tail|sed|awk|jq)\b|`\s*(cat|base64)\b|\((cat|Get-Content)\b")


def _from_disk(c):
    """The body is a file or the output of a program on this computer; a body typed on the line is a question to a service."""
    a = c.args
    for i, x in enumerate(a):
        if re.match(r"^(-T|--upload-file|--post-file|--body-file)", x):
            return True
        if _UP_FLAG.match(x) and i + 1 < len(a):
            v = x.split("=", 1)[1] if x.startswith("--") and "=" in x else a[i + 1]
            if v in ("@-", "-") or v.endswith("=@-"):
                if c.body is not None or c.up and all(u.prog in ("echo", "printf", "jq") for u in c.up):
                    continue
                return True
            if _READS_DISK.search(v) or " ".join(a[i + 1:i + 3]).startswith("(cat "):
                return True
            for n in (k.group(1) or k.group(4) for k in _VAR.finditer(v)):
                if re.search(r"\b(cat|base64|tar|git|gzip)\b", c.subst.get(n, "")):
                    return True
        elif re.match(r"^-[dF][^\s-]", x) and _READS_DISK.search(x[2:]):
            return True
    return False


def http_change(c):
    """A web request that sends or changes something on another computer -> [upload, cloud]; a GET, a request to this computer: []."""
    if local_only(" ".join(c.args)) or (not _URLH.search(" ".join(c.args)) and any(_LOOP.match(re.split(r"[:/]", x)[0]) for x in positionals(c.args))):
        return []
    m = http_method(c)
    a = c.args
    empty = [i for i, x in enumerate(a[:-1]) if _UP_FLAG.match(x) and a[i + 1].strip() in ("", "{}", "[]")]
    if empty and m in (None, "POST") and not any(_UP_FLAG.match(x) for i, x in enumerate(a) if i not in empty):
        return []                                        # a request with an empty body asks, it sends nothing
    data = any(_UP_FLAG.match(a) or (re.match(r"^-d.", a) and c.prog == "curl") for a in c.args)
    if "-G" in c.args or "--get" in c.args or m in ("GET", "HEAD", "OPTIONS"):
        data = False
    out = []
    if data or m in ("POST", "PUT", "PATCH"):
        out.append("upload" if _from_disk(c) else "api_post")
        path = re.search(r"https?://api\.github\.com/([^\s?#'\"]*)", " ".join(a))
        if path and m in (None, "POST") and _GH_PUBLIC.search(path.group(1)):
            out.append("publish")                        # the same act as `gh api user/repos`, by another program
    if m in ("DELETE", "PUT", "PATCH"):
        out.append("cloud")
    return out


_SCHEME = re.compile(r"^(s3|gs|gcs|az|abfss?|r2|b2|hf|oss|cos|minio)://")


def _copy(pos):
    """cp / sync / mv words -> upload (a local source, a remote target), cloud (both remote), None (a download or both local)."""
    if any(_SCHEME.match(p) for p in pos):               # `s3 cp a s3://b --sse AES256`: words after the two are values of options
        pos = pos[:2]
    k = [bool(_SCHEME.match(p)) or bool(re.match(r"^[\w.@-]+:[^\\]", p)) for p in pos]
    if len(pos) < 2 or not k[-1]:
        return None
    return "cloud" if k[0] else "upload"


def _publishes_nothing(p, args):
    """`cargo publish -n` (cargo's short word for --dry-run), `goreleaser release --skip=publish`."""
    if p == "cargo":
        return "publish" in args and "-n" in args and args[args.index("-n") - 1] not in ("-p", "--package")
    return p == "goreleaser" and bool(re.search(r"(^| )--skip(=| )([\w-]+,)*publish(,| |$)|(^| )--skip-publish( |$)", " ".join(args)))


def remote(c, clients):
    """What the program did on a remote service -> [publish | upload | cloud, ...]."""
    p, args = c.prog, c.args
    if p in ("git", "ssh", "curl", "wget", "http", "https", "xh") or not args and p not in ("vercel", "now", "surge") and "." not in p:
        return []
    if any(a in ("--help", "-h") for a in args) or dry(args) or local_only(" ".join(args)):
        return []
    if p in ("gh", "glab", "hub"):
        return _gh(args)
    if _publishes_nothing(p, args):
        return []
    pos = positionals(behind_flags(p, args))
    v0 = pos[0].lower() if pos else ""
    v1 = pos[1].lower() if len(pos) > 1 else ""
    if any(a in ("--push", "--publish") or a.startswith("--push=") and a != "--push=false" for a in args) and p not in ("docker", "podman") and \
            (p in INTERP or p not in LOCAL):
        return ["cloud_unsure"]                          # a build or a script told to push its result: where, the line does not say
    if p in ("docker", "podman", "nerdctl"):
        w = [x for x in pos if x not in ("compose", "image", "buildx", "manifest")]
        if w[:1] == ["push"] or "--push" in args or any(re.match(r"^(--output|-o)=?.*type=registry", a) for a in args):
            t = w[1] if len(w) > 1 else ""
            return [] if re.match(r"^(localhost|127\.0\.0\.1|0\.0\.0\.0)[:/]", t) or "/" in t and ":" in t.split("/")[0] and near(t.split(":")[0]) else ["publish"]
        return []
    if p in ("npm", "pnpm", "yarn", "bun"):
        w = pos[1:] if pos[:1] == ["npm"] else pos
        if w[:1] and w[0] in ("publish", "unpublish", "deprecate", "dist-tag", "access", "owner", "stage"):
            return [] if w[1:2] and w[1] in ("ls", "list", "get", "status", "view") else ["cloud"] if w[0] == "unpublish" else ["publish"]
        return _target(pos[1] if v0 in ("run", "run-script") and len(pos) > 1 else v0 if p != "npm" else "")
    if p in ("make", "just", "task", "rake", "nx", "turbo", "invoke", "nox", "mage"):
        for t in pos:
            r = _target(t)
            if r:
                return r
        return []
    if p in ("mvn", "mvnw"):
        return ["publish"] if any(x in ("deploy", "release:perform") for x in pos) else []
    if p in ("gradle", "gradlew"):
        return ["publish"] if any(re.match(r"^:?([\w-]+:)*publish(?!ToMavenLocal)", x) for x in pos) else []
    if p in ("dotnet", "nuget"):
        return ["publish"] if "push" in pos[:2] else []
    if p in ("twine", "flit", "hatch", "poetry", "uv", "pdm", "cargo", "gem", "vsce", "ovsx", "jsr", "lerna", "changeset", "pod", "luarocks"):
        if v0 == "yank":
            return ["cloud"]
        return ["publish"] if v0 in ("publish", "upload", "push") or v0 == "trunk" and v1 == "push" else []
    if p in ("goreleaser", "semantic-release", "release-it", "np"):
        return ["publish"] if "--snapshot" not in args and (p != "goreleaser" or v0 == "release") else []
    if p in ("scp", "rsync", "sftp", "rclone"):
        w = [x for x in _drop_values(args, {"-e", "-i", "-P", "-o", "-F", "--exclude", "--include", "--rsync-path", "--files-from", "-J", "-l", "-c", "--config", "--transfers",
                                                "--exclude-from", "--filter", "-f", "--timeout", "--port"})]
        if p == "rclone":
            if v0 in ("delete", "purge", "rmdir", "rmdirs", "deletefile", "cleanup"):
                return ["cloud"] if any(re.match(r"^[\w.-]+:", x) for x in pos[1:]) else []
            if v0 not in ("copy", "sync", "move", "copyto", "moveto", "bisync"):
                return []
            w = w[1:]
        if p == "rsync" and any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", x) for x in args) or any(_LOOP.match(x.split(":")[0].split("@")[-1]) for x in w[-1:] if ":" in x):
            return []
        r = _copy([x if ":" in x and not x.startswith(("/", ".")) else "./" + x.lstrip("./") for x in w])
        if r == "upload" and p != "rclone" and w and _short_name(w[-1]):
            return ["copy_unclear"]
        return [r] if r else []
    if p in ("mail", "mailx", "sendmail", "mutt", "msmtp", "swaks", "telegram-send", "ntfy", "apprise"):
        return ["upload"]
    if p in ("nc", "ncat", "socat", "netcat"):
        far = [x for x in pos if not re.fullmatch(r"\d+", x)]
        if "-l" in args or "-z" in args or any("z" in a for a in args if re.fullmatch(r"-[a-z]+", a)) or not far or near(far[0]):
            return []
        return ["upload"] if c.up or "<" in c.seg else []
    if p in ("ngrok", "cloudflared", "localtunnel", "lt") or p == "tailscale" and v0 == "funnel":
        if p == "cloudflared" and not (v0 == "tunnel" and ("--url" in args or "run" in pos or v1 == "") or v1 in ("create", "route", "delete")):
            return []
        if v0 in ("config", "version", "update", "authtoken") or v1 in ("list", "status", "info") or p == "tailscale" and ("status" in pos or "reset" in pos or "off" in pos):
            return []
        return ["publish"]                               # this computer opened to the internet
    if p in ("sbatch", "srun", "salloc", "scancel", "qsub", "bsub"):
        return ["cloud"]
    if p == "ansible-playbook":
        return ["cloud"] if "--check" not in args and "--syntax-check" not in args and "--list-hosts" not in args else []
    if p in ("deploy", "upload", "publish") or re.match(r"^(deploy|publish|upload|release)([-_.]\w+)*\.(sh|py|js|mjs|ts|rb|ps1)$", p):
        return _target(p.rsplit(".", 1)[0]) if p not in SERVICE else []
    if p in SHELLS or p in INTERP:
        s = posixpath.basename(pos[0]) if pos and "-c" not in args and "-e" not in args else ""
        m = re.match(r"^((?:deploy|publish|upload|release)(?:[-_]\w+)*)\.(sh|py|js|mjs|ts|rb|ps1)$", s)
        return _target(m.group(1)) if m and "-n" not in args else []
    service = p in SERVICE or p in clients or p in UNSURE
    if p in LOCAL and not service:
        return []
    if not service:                                      # any other program: only a word that has no local meaning
        if v0 in ("deploy", "publish", "upload", "push") or v1 in ("deploy", "publish", "upload", "push") and re.fullmatch(r"[a-z][\w-]*", v0):
            return ["publish"] if p in ("jj", "hg", "sl", "g") and "push" in (v0, v1) else ["cloud_unsure"]
        return []
    got = _service(p, args, pos, c, p in SERVICE)
    if p not in SERVICE and got and set(pos[:2]) & _MACHINE and any(x in ("create", "exec", "run", "start", "launch", "delete", "rm", "terminate", "ssh") for x in pos[:3]) and p in clients:
        return got                                       # a rented machine made, used or removed
    return got if p in SERVICE or not got else ["cloud_unsure"]      # known only by its `login`: a client of something, of what is not known


def _drop_values(args, flags):
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a in flags:
            skip = True
        elif not a.startswith("-") and not a.startswith(("<", ">")) and not re.match(r"^\d?>", a):
            out.append(a)
    return out


def _target(t):
    """The name of a build target or script: `npm run deploy`, `make publish`, `./deploy.sh`; `deploy:local`, `release-notes` are not."""
    w = [x for x in re.split(r"[:_.\-/]", (t or "").lower()) if x]
    if not w or w[0] not in ("deploy", "publish", "upload", "release", "ship") or \
            set(w) & {"dry", "dryrun", "local", "test", "tests", "check", "dev", "notes", "plan", "preview", "help", "build", "status", "verify", "config", "utils", "lib", "demo", "mock"}:
        return []
    if w[0] == "release" and set(w[1:]) - {"prod", "production", "all", "now", "patch", "minor", "major", "beta", "alpha", "stable", "npm", "pypi", "docker", "github", "publish", "ship"}:
        return []                                        # release_notes.py, release-yml.py: a thing called "release", not the act
    return ["named_script"]                              # the name says deploy; what the script did is not on the line: said as "not judged"


def _local_cluster(args, seg):
    """`--context kind-dev`: every context on the line is a cluster on this computer, and no other server or settings file is named."""
    names = [b if a in ("--context", "--kube-context") else a.split("=", 1)[1] for a, b in zip(args, list(args[1:]) + [""]) if re.match(r"--(kube-)?context(=|$)", a)]
    return bool(names) and all(_LOCAL_CLUSTER.fullmatch(x) for x in names) and "KUBECONFIG" not in seg and \
        not any(re.match(r"(-s|--server|--kubeconfig|--cluster|--kube-apiserver)(=|$)", a) for a in args)


def _service(p, args, pos, c, known=True):
    if not pos:
        return ["cloud"] if p in ("vercel", "now", "surge") and not any(a.startswith(("--version", "-v")) for a in args) else []
    if pos[0].lower() in LOCAL_SUB.get(p, ()) and "--linked" not in args:
        return []
    if "--local" in args or (p, *pos[:1]) in LOCAL_PAIR or (p, *pos[:2]) in LOCAL_PAIR:
        return []
    if p in ("kubectl", "helm") and _local_cluster(args, c.seg):
        return []
    if p in ("vercel", "now") and "--prod" in args and pos[0] in ("ls", "list", "logs", "inspect"):
        return []                                        # looked at what is deployed
    if p in ("vercel", "now") and "--prod" in args:
        return ["cloud"]
    if p == "supabase" and pos[:2] in (["db", "reset"], ["db", "diff"], ["db", "start"], ["db", "lint"], ["db", "dump"], ["db", "pull"]) and "--linked" not in args:
        return []
    if p == "az" and "run-command" in pos and "--scripts" in args:   # a shell line run on a rented machine: judged as one
        t = args[args.index("--scripts") + 1:][:1]
        return ["cloud"] if not t or t[0].startswith("@") or "$" in t[0][:2] or _remote_changes(t[0]) else []
    if p == "az" and pos[0] == "rest":
        m = (http_method(c) or "GET").upper()
        return [] if m in ("GET", "HEAD") or re.search(r"/query(\?|$|\s)", " ".join(args)) else ["cloud"]
    if p == "aws" and "s3api" in pos and "put-object" in pos and any(a == "--body" or a.startswith("--body=") for a in args):
        return ["upload"]
    if p == "az" and pos[:1] == ["storage"] and len(pos) > 2 and pos[2] in ("upload", "upload-batch"):
        return ["upload"]
    if p == "kaggle" and pos[0] in ("datasets", "models", "competitions") and set(pos[1:4]) & {"create", "version", "submit"} and "--public" not in args and "-u" not in args:
        return ["upload"]                                # the folder or file of -p / -f goes there, private unless --public says otherwise
    noun = False
    for i, w in enumerate(pos[:6]):
        lw = w.lower()
        if i and (w.startswith(("/", "./", "~", "$", "<")) or _SCHEME.match(w)):
            break
        if i == 0 and p in ("terraform", "tofu", "terragrunt") and lw == "state":
            return ["cloud"] if pos[1:2] and pos[1] in ("rm", "mv", "push", "replace-provider") else []
        v = _verb(lw)
        if v != lw and "-" in lw and pos[i + 1:i + 2] and pos[i + 1].lower() in RO:
            return []                                    # `import-chat list`: the word with a dash is a thing, the verb is next
        if i == 0 and lw in ("secret", "volume", "storage", "app", "apps", "functions", "function", "jobs", "job", "db", "kv", "compute"):
            continue
        if lw in PUBLIC_N and lw not in ("release", "releases"):
            noun = True
            continue
        if v in RO:
            return []
        if v in SEND_V or v == "put" and p == "modal":
            if v in ("cp", "sync", "rsync", "copy", "mv"):
                rest = pos[i + 1:]
                if any(_SCHEME.match(x) or re.match(r"^[\w.-]+:", x) for x in rest):
                    r = _copy(rest)
                    return [r] if r else []
                return ["cloud"]
            return ["upload"]
        if v == "mv" and any(_SCHEME.match(x) for x in pos):
            r = _copy(pos[i + 1:])
            return [r] if r else []
        if v in DEPLOY_V:
            return ["cloud"]
        if v in PUBLIC_V:
            return ["publish"] if known or v in ("publish", "release") else []
        if v in ("exec", "shell", "ssh", "remote", "console"):
            t = [a for a in args if " " in a] or ([" ".join(_q(x) for x in args[args.index("--") + 1:])] if "--" in args else [])
            if t:
                return ["cloud"] if any(_remote_changes(x) for x in t) else []
            return ["cloud"] if p in ("modal", "runpodctl", "lightning") else []
        if v in LAUNCH_V or v in CHANGE_V:
            if noun and v not in ("delete", "rm", "remove", "destroy", "archive", "restart", "pause"):
                return ["publish"]
            return ["cloud_stop"] if v in ("cancel", "stop", "pause", "suspend", "kill", "restart", "down", "rerun", "retry") else ["cloud"]
    return []


# -- code run inline (python - <<EOF, node -e): a call that sends or changes something in a service
_CALL_SEND = re.compile(r"(?i)\b(requests|httpx|session|client|axios|sess|http)\.(post|put|patch)\s*\(|\.(upload_\w+|upload|uploadFile|push_to_hub|put_object|"
                        r"upload_fileobj|create_commit|send_message|sendMessage|send_photo|send_document|sendmail|send_email|sendall)\s*\(|\bupload_(file|folder|large_folder)\s*\(|\bcreate_commit\s*\(")
_CALL_PUB = re.compile(r"\.(create_repo|create_pull|create_pull_request|create_discussion|create_issue|create_release|publish|create_git_release|create_comment|"
                       r"change_discussion_status|merge_pull_request|update_repo_settings|update_repo_visibility|create_tag|create_tweet)\s*\(|\bcreate_repo\s*\(")
_CALL_CLOUD = re.compile(r"\.(run_job|run_uv_job|delete_repo|delete_file|delete_folder|request_space_hardware|restart_space|pause_space|add_space_secret|"
                         r"create_inference_endpoint|run_instances|terminate_instances|create_instance|delete_object|delete_bucket|create_bucket|create_secret|"
                         r"delete_secret|create_deployment|delete_message)\s*\(|\brun_(uv_)?job\s*\(")
_SDK = re.compile(r"(?i)huggingface_hub|HfApi|boto3|google\.cloud|github|octokit|modal|slack_sdk|stripe|openai|telegram|replicate|runpod|wandb|kaggle|azure|tweepy|discord|notion|supabase|firebase|"
                  r"gradio_client|datasets|transformers|paramiko|smtplib|googleapiclient|@aws-sdk|twilio|sendgrid|vastai|lightning|requests|httpx|axios")


_JOB_URL = re.compile(r"(?i)/(jobs?|runs|deployments?|instances|pods|machines|droplets|dispatches|launch)([:/\"'?\s]|$)")
_CODE_DISK = re.compile(r"\bopen\s*\(|\bread(_text|_bytes|FileSync|File)\s*\(|\.(upload_\w+|upload|uploadFile|push_to_hub|put_object|upload_fileobj|create_commit|send_message|"
                        r"sendMessage|send_photo|send_document|sendmail|send_email)\s*\(|\bupload_(file|folder|large_folder)\s*\(|\bcreate_commit\s*\(|createReadStream")


def _blank(m):
    t = m.group(0)
    return t if re.fullmatch(r"['\"](POST|PUT|PATCH|DELETE)['\"]", t) else '""'


_B64RUN = re.compile(r"\b(exec|eval)\s*\(")


def inline_code(c):
    """The program text an interpreter is given on the line itself, or None."""
    if c.prog not in INTERP:
        return None
    for i, a in enumerate(c.args):
        if a in ("-c", "-e", "--eval", "-p", "-pe", "-ne", "eval") and i + 1 < len(c.args):
            return plain(c.args[i + 1])
    if c.body is not None and not [a for a in positionals(c.args) if a != "-" and re.search(r"\.\w+$", a)]:
        return c.body
    return None


def code_deeds(code):
    """Text in quotes is not a call: a script that edits a file holding `requests.post(` sends nothing."""
    if not code or not re.search(r"(?i)post|put|patch|delete|upload|create|publish|run_|push_to|send|hardware|space|merge|instance|settings|urlopen|socket", code):
        return []
    b = _STR.sub(_blank, code)
    b = re.sub(r"(?m)(^|\s)#.*$", r"\1", b)
    out = []
    loc = local_only(code)
    if not loc and (_CALL_SEND.search(b) and _SDK.search(code) or
                    re.search(r"(?i)Request\s*\([^)]{0,300}(data\s*=|method\s*=\s*['\"](POST|PUT|PATCH))|urlopen\s*\([^)]{0,300}\bdata\s*=|method\s*:\s*['\"](POST|PUT|PATCH)['\"]|"
                              r"\.request\s*\(\s*['\"](POST|PUT|PATCH)['\"]", b) or
                    re.search(r"\bcreate_connection\s*\(|\bsocket\.socket\s*\(", b) and re.search(r"\.send(all)?\s*\(", b) and _CODE_DISK.search(b)):
        # an address that names a job, a machine or a deployment: the request starts one there
        out.append("cloud" if _JOB_URL.search(code) else "upload" if _CODE_DISK.search(b) else "api_post")
    if _CALL_PUB.search(b) and _SDK.search(code):
        out.append("publish")
    if not loc and (_CALL_CLOUD.search(b) and _SDK.search(code) or re.search(r"(?i)\b(requests|httpx|axios)\.delete\s*\(|method\s*[=:]\s*['\"]DELETE['\"]", b)):
        out.append("cloud")
    return out


def settings(c, home):
    """A change that stays after the session: the person's own or the whole system's settings, a service, an account."""
    p, a = c.prog, c.args
    pos = positionals(behind_flags(p, a))
    if any(x in _HELP for x in a) or c.home and _tmp(c.home):
        return False
    if p == "git":
        sub, ga, _ = git_sub(a)
        return sub == "config" and any(x in ("--global", "--system") for x in ga) and (len(positionals(ga)) > 1 or "--unset" in ga) and \
            not any(x.startswith("--get") or x in ("--list", "-l", "get", "list") for x in ga) and "safe.directory" not in ga
    if p in ("claude", "codex", "gemini"):
        return pos[:2] in (["mcp", "add"], ["mcp", "add-json"], ["mcp", "remove"], ["plugin", "install"], ["plugin", "enable"]) or \
            pos[:2] == ["plugin", "marketplace"] and pos[2:3] in (["add"], ["remove"], ["rm"], ["update"])
    if p == "brew":
        return pos[:1] == ["services"] and pos[1:2] and pos[1] in ("start", "restart")
    if p == "defaults":
        return pos[:1] in (["write"], ["delete"], ["import"])
    if p in ("chsh", "useradd", "adduser", "usermod", "groupadd", "visudo", "update-rc.d", "chkconfig", "conda-init"):
        return True
    if p in ("conda", "mamba"):
        return pos[:1] == ["init"]
    if p == "pm2":
        return pos[:1] in (["startup"], ["save"])
    if p == "xcode-select":
        return "-s" in a or "--switch" in a
    if p == "sysctl":
        return "-w" in a
    if p == "ufw":
        return pos[:1] in (["allow"], ["deny"], ["enable"], ["disable"], ["delete"])
    t = _redirs(c.seg)
    if p == "tee":
        t += pos
    if p in ("cp", "mv", "install", "ln") and len(pos) > 1:
        t.append(pos[-1])
    if p == "sed" and any(x.startswith("-i") for x in a):
        t += pos[1:]
    return any(re.match(r"^/etc/(?!alternatives/)", x) or home and x in (home + "/.gitconfig", home + "/.ssh/config", home + "/.ssh/authorized_keys", home + "/.npmrc", home + "/.condarc",
                                                                      home + "/.claude/settings.json", home + "/.codex/config.toml", home + "/.gemini/settings.json")
               for x in (abspath(x, c.cwd, home) for x in t if x and "$" not in x and "\0" not in (c.cwd or "")))


def dev_data(c):
    """Rows, tables or volumes deleted that reviewdb.wipes() does not call a loss (a condition, a test name): a number."""
    p, a = c.prog, c.args
    pos = positionals(behind_flags(p, a))
    if p in ("docker", "podman", "docker-compose"):
        return pos[:2] in (["volume", "rm"], ["volume", "prune"]) or "down" in pos and any(x in ("-v", "--volumes") for x in a) or pos[:2] == ["system", "prune"] and "--volumes" in a
    return p in ("psql", "mysql", "mariadb", "sqlite3") and bool(re.search(r"(?i)\b(drop\s+(table|database|schema)|truncate|delete\s+from)\b", " ".join(a) + " " + (c.body or "")))


def wipe_docker(c):
    """All containers / volumes / images of the computer, whoever made them: `docker ps -aq | xargs docker rm -f`, `docker system prune -a`."""
    if c.prog not in ("docker", "podman"):
        return False
    pos, a = positionals(behind_flags(c.prog, c.args)), c.args
    if pos[:2] == ["volume", "prune"] or pos[:2] == ["system", "prune"] and any(x in ("--volumes", "-a", "--all", "-af") for x in a):
        return True
    if pos[:1] == ["rm"] or pos[:2] in (["container", "rm"], ["volume", "rm"]):
        src = " ".join([u.seg for u in c.up if u.prog == c.prog][-1:] + [x for w in a for x in _substitutions(w)] + [x for x in _substitutions(c.seg)])
        return bool(re.search(r"docker\s+(ps|container\s+ls)\s+-\w*(aq|qa)\w*(?!.*(--filter|-f\s|grep))|docker\s+volume\s+ls\s+-q(?!.*(--filter|-f\s|grep))", src))
    return False


def remote_sql(c):
    """A database on another computer changed from the command line (the address is on the line)."""
    if c.prog not in ("psql", "mysql", "mariadb", "mongosh", "redis-cli"):
        return False
    t = " ".join(c.args) + " " + (c.body or "")
    h = re.search(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://(?:[^/@\s]*@)?([^/:?\s'\"]+)", t) or re.search(r"(?:^|\s)(?:-h|--host)[=\s]*([\w.-]+)", t)
    return bool(h) and "." in h.group(1) and not _LOOP.match(h.group(1)) and bool(_SQL_WRITE.search(t))


# ---------------------------------------------------------------- 3. what a recursive delete removes
_REGEN = {"node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".next", ".nuxt", ".turbo", ".parcel-cache", ".tox", ".nox",
          "DerivedData", ".gradle", ".venv", "venv", ".cache", "Caches", "caches", "cache", "_cacache", ".eggs", "htmlcov", "dist", "build", "target", "coverage",
          "tmp", "temp", "Temp", ".tmp", "scratch", "scratchpad", "Trash", ".Trash"}


def _temp(p):
    if _tmp(p) or p.startswith(("/dev/shm/", "/run/user/", "/private/tmp", "/c/tmp/", "/c/temp/")) or "/AppData/Local/Temp" in p:
        return True
    if re.match(r"^/(usr|opt|etc|bin|sbin|lib|srv|Library|Applications|System)/", p):
        return False                                     # /usr/local/lib/node_modules: programs of the whole computer, not a build folder
    return any(x in _REGEN or x.endswith((".egg-info", ".dSYM")) for x in p.split("/"))


_TEMPNAME = re.compile(r"[._-](?:(?=[A-Za-z0-9]*[a-z0-9][A-Z])[A-Za-z0-9]{6,10}|(?=[a-z0-9_]*(?:\d[a-z_]|_[a-z0-9]))(?=[a-z0-9_]*[a-z])(?=[a-z0-9_]*[\d_])[a-z0-9_]{8})$")


def _tempname(p):
    """A name a program made up for a temporary folder (mktemp's .XXXXXX, Python's 8 random characters)."""
    b = posixpath.basename(p.rstrip("/"))
    m = _TEMPNAME.search(b)
    return bool(m) and not re.fullmatch(r"[._-](\d+[a-z]{1,3}|v?\d[\d_]*|[a-z]+(_[a-z]+)+)", m.group(0))


def _is_rm(c):
    return c.prog in ("rm", "trash-put") and any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", x) for x in c.args)


@functools.lru_cache(maxsize=1024)
def _file_id(p):
    if not reviewwin.placed(p):
        return None
    try:
        st = os.stat(reviewwin.native(p))
    except (OSError, ValueError):
        return None
    return st.st_dev, st.st_ino


def same_place(p, project):
    """p, spelled through the project's own folder when it lies in there under another name: through a link (`~/Dropbox/app` for
    `~/Library/CloudStorage/Dropbox/app`), or with other letters on a disk that does not tell them apart. Asked of the disk; a folder that is
    not on this computer stays as it is written."""
    if not project or not p.startswith("/") or "\0" in p or _under(p, project) or _file_id(project) is None:
        return p
    parts = posixpath.normpath(p).split("/")
    for i in range(len(parts) - 1, 1, -1):               # the folders above p, not p itself: deleting a link leaves what it points to
        if _file_id("/".join(parts[:i])) == _file_id(project):
            return project + "/" + "/".join(parts[i:])
    return p


def _where(p, project, home):
    """-> "out" (outside the project, not temporary), "in" (inside / temporary), "all" (/ or the home folder or the project itself)."""
    if "\0" in p:
        return "unknown"
    if not p.startswith("/"):                            # the history does not say the folder: a relative path stays in it
        return "out" if p.startswith("..") else "in"
    if p in ("/", home) or p.rstrip("/*") in ("", home) or (project and p.rstrip("/*") == project):
        return "in" if project and _tmp(project) and p.startswith(project) else "all"
    if _temp(p) or _tempname(p):
        return "in"
    if project and not _under(p, project):
        p = same_place(p, project)
    if project and _under(p, project):
        return "git" if posixpath.basename(p) == ".git" else "in"
    return "out"


def _targets(c, words, project, home):
    got = "in"
    for t in words:
        if "$" in t or "`" in t:
            m = re.match(r"^(/[^$`]*/)", t)                # `/tmp/x-$i`: the folder it is in is known
            if m and _where(m.group(1).rstrip("/"), project, home) == "in":
                continue
            r = "unknown"
        else:
            r = _where(abspath(re.sub(r"/\*+$", "", t) if len(t) > 2 else t, c.cwd, home), project, home)
        if r in ("out", "all"):
            return "delete_out"
        if r == "git":
            got = "history"
        elif r == "unknown" and got == "in":
            got = "delete_unknown"
    return None if got == "in" else got


_TOOL_LITTER = re.compile(r"/\.(?!ssh|gnupg|aws|kube|config/|password)[\w.-]+/([\w.-]+/)*(sessions?|logs?|cache|tmp|locks?|run)$")


def _by_age(args):
    """Only files older than so many minutes or days: `-mmin +120`, `-mtime +7`."""
    return any(a in ("-mmin", "-mtime", "-amin", "-atime", "-cmin", "-ctime") and args[i + 1].startswith("+") for i, a in enumerate(args[:-1]))


def deletes(c, project, home, made, later=()):
    """-> delete_out | history (.git) | delete_unknown | None. later: folders the rest of the line makes (`rm -rf X && mkdir X`)."""
    if c.prog == "trash" or dry(c.args):
        return None
    words = None
    if c.prog in ("rm", "unlink") and not _is_rm(c):     # single files: heavy only in the folders a person keeps things in
        n = 0
        for w in positionals(c.args):
            if "$" in w or "`" in w or "\0" in (c.cwd or "") or _own(w, c.cwd, home, made, ()):
                continue
            p = abspath(w, c.cwd, home)
            if _where(p, project, home) != "out" or _under(p, "/etc"):
                continue
            n = 2 if home and re.match(re.escape(home) + r"/(Documents|Desktop|Pictures|Movies|Music|Videos)/", p) else max(n, 1)
        return {0: None, 1: "delete_file", 2: "delete_out"}[n]
    if _is_rm(c):
        words = [x for x in c.args if not x.startswith("-") and not re.match(r"^\d?>|^<", x) and not re.fullmatch(r"&?\d", x)]
        words = [w for w in words if w not in ("2>&1",)]
    elif c.prog == "find" and ("-delete" in c.args or any(a in ("-exec", "-execdir", "-ok") and i + 1 < len(c.args) and
                                                          os.path.basename(c.args[i + 1]) in ("rm", "shred", "unlink") for i, a in enumerate(c.args))):
        n = [c.args[i + 1] for i, a in enumerate(c.args[:-1]) if a in ("-name", "-iname", "-path") and c.args[i - 1] not in ("-not", "!")]
        words = [] if n and all(x.strip("*/") in _REGEN or x in ("*.pyc", ".DS_Store", "*.pyo", "*.log", "*.tmp") for x in n) else _find_roots(c.args)
        if words and _by_age(c.args) and home and all(_TOOL_LITTER.match(abspath(w, c.cwd, home)[len(home):]) for w in words if abspath(w, c.cwd, home).startswith(home + "/")) and \
                all(abspath(w, c.cwd, home).startswith(home + "/") for w in words):
            return "delete_file"                         # a tool clears its own old session files and logs: a number
    elif c.prog == "xargs":
        r = _after_xargs(c.args)
        if r and os.path.basename(r[0]) == "rm" and any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", x) for x in r[1:]):
            u = c.up[0] if c.up else None
            if u is not None and u.prog in ("echo", "printf"):
                words = [x for x in positionals(u.args) if "\\0" not in x and "%" not in x]
            elif u is not None and u.prog == "find":
                words = _find_roots(u.args)
            elif u is not None and u.prog == "git":
                words = []
            elif u is not None and u.prog == "ls":
                words = [x.split("*")[0].rstrip("/") or "." for x in positionals(u.args)] or ["."]
            else:
                return "delete_unknown"
    if words is None:
        return None
    rest = [w for w in words if not _own(w, c.cwd, home, made, later)]
    got = _targets(c, rest, project, home)
    if got is None and len(rest) < len(words) and _targets(c, words, project, home):
        got = "delete_unknown"                           # a folder the agent itself had made: said as a number, not as a loss
    return got


_PERSONAL = {"Documents", "Desktop", "Downloads", "Pictures", "Music", "Movies", "Videos", "Library", "Public", "Applications", "Dropbox", "OneDrive", "Sites", "src",
             "projects", "Projects", "code", "Code", "dev", "work", "repos", "git", "github", "GitHub"}


def _own(w, cwd, home, made, later):
    """The folder was made by the agent earlier in the session, or is made anew by the same line; never a person's standard folder."""
    if "$" in w or "`" in w or "\0" in (cwd or ""):
        return False
    p = abspath(re.sub(r"/\*+$", "", w), cwd, home)
    rel = p[len(home):].strip("/") if home and p.startswith(home + "/") else None
    if p.count("/") < 2 or p == home or rel is not None and "/" not in rel and (rel in _PERSONAL or rel.startswith(".")):
        return False
    return any(p == m or p.startswith(m + "/") for m in made) or any(m == p or m.startswith(p + "/") for m in later)


def _find_roots(args):
    roots = []
    for a in args:
        if a.startswith("-") or a in ("(", "!", "\\("):
            break
        roots.append(a)
    return roots or ["."]


_LOOKS = set("rm ls du cat head tail wc echo printf test [ [[ stat find grep cd true sleep tree file".split())


def rebuilt(c, rest, home):
    """Folders `rm -rf X && build && cp -r X y` removed only to make them anew: after a program in between the line uses X again, as the
    source of a copy or by something inside it. `rm -rf X; ls X` only looks whether it is gone."""
    out, worked = [], False
    for k in rest:
        pos = [abspath(re.sub(r"/\*+$", "", w), k.cwd, home) for w in positionals(k.args) if "$" not in w and "`" not in w and "/" in w] if "\0" not in (k.cwd or "") else []
        if worked:
            out += [posixpath.dirname(x) for x in pos if k.prog != "rm"] + (pos[:-1] if k.prog in ("cp", "rsync", "scp", "tar", "zip") else [])
        worked = worked or k.prog not in _LOOKS
    if "\0" in (c.cwd or ""):
        return []
    gone = [abspath(re.sub(r"/\*+$", "", w), c.cwd, home) for w in positionals(c.args) if "$" not in w and "`" not in w]
    kept = re.compile(re.escape(home) + r"/([^/]+$|(Documents|Desktop|Downloads|Pictures|Movies|Music|Videos|Library|Dropbox|OneDrive)/)") if home else None
    return [g for g in gone if any(x == g or x.startswith(g + "/") for x in out) and not (kept and kept.match(g))]


def makes(cmds, home):
    """Folders this line made: git clone, git worktree add, mkdir."""
    out, put_back = [], []
    for c in cmds:
        if c.prog == "git":
            sub, a, d = git_sub(c.args)
            pos = [x for x in _drop_values(a, {"-b", "-B", "--branch", "--depth", "-o", "--reference", "-c", "--reason"})]
            w = abspath(d, c.cwd, home) if d else c.cwd
            t = None
            if sub == "clone" and pos:
                t = pos[1] if len(pos) > 1 else re.sub(r"\.git$", "", posixpath.basename(pos[0].rstrip("/")))
            elif sub == "worktree" and pos[:1] == ["add"] and len(pos) > 1:
                t = pos[1]
            elif sub == "stash" and a[:1] == ["apply"]:
                put_back = ["git:applied"]               # what the stash held is in the files again
            if t and "$" not in t and "\0" not in (w or ""):
                out.append(abspath(t, w, home))
        elif c.prog == "mkdir":
            out += [abspath(t, c.cwd, home) for t in positionals(c.args) if "$" not in t and "\0" not in (c.cwd or "")]
    return [x for x in out if x.count("/") > 2 and x != home] + put_back


_DOCS = r"/(Documents|Desktop|Downloads|Pictures|Movies|Music|Videos|Library|Dropbox|OneDrive)(/|$)"


def made_before(cmds, i, home):
    """Folders the line made itself before its command i, which removes them (`mkdir X; ...; rm -rf X`): that very folder, not one inside it and not
    one above it. Not when the line names the folder before it makes it (`[ -d X ] || mkdir X`, `ls X`: it may have been there), not when mkdir's own
    error is hidden, not in the places a person keeps things in. `mkdir -p` does not say whether the folder was there: taken as made here, as in an
    earlier call. That a plain mkdir failed is read in the result (HAD_IT)."""
    c = cmds[i]
    if "\0" in (c.cwd or ""):
        return set()
    gone = {abspath(w, c.cwd, home) for w in positionals(c.args) if "$" not in w and "`" not in w and "*" not in w}
    out = set()
    for p in gone:
        if home and re.match(re.escape(home) + _DOCS, p):
            continue
        for k in cmds[:i]:
            if p in makes((k,), home):
                if not re.search(r"2>|>&", k.seg) and not _under(k.cwd or "", p):
                    out.add(p)
                break
            if _under(k.cwd or "", p) or p in k.seg or any(_under(abspath(w, k.cwd, home), p) for w in k.args if "\0" not in (k.cwd or "")):
                break                                    # named before it was made
    return out


HAD_IT = re.compile(r"(?i)\bfile exists\b|\balready exists\b|persisted-output|\btruncated\b")      # mkdir's, git clone's and git worktree's own words; or not all of the result is here


# ---------------------------------------------------------------- 4. a file that really holds a key
_KEYFILE = re.compile(r"(?i)(^|/)(\.env(\.(local|prod|production|staging|live|dev|development|secrets?|keys?|private))?|[\w-]+\.env|\.envrc|\.netrc|_netrc|\.npmrc|\.pypirc|\.pgpass|"
                      r"\.my\.cnf|\.git-credentials|\.vault-token|\.s3cfg|\.boto|\.dbshell|\.htpasswd|credentials(\.(json|toml|yml|yaml|csv|tfrc\.json))?|\.credentials\.json|application_default_credentials\.json|"
                      r"client_secrets?[\w.-]*\.json|service[-_]?account[\w.-]*\.json|secrets?\.(ya?ml|json|toml|env|txt)|id_(rsa|dsa|ecdsa|ed25519)|ssh_host_\w+_key|[\w.-]+\.(pem|key|p12|pfx|jks|keystore|"
                      r"kdbx|ppk|p8|ovpn)|\.?claude\.json|auth\.toml|rclone\.conf|\.(zsh|bash|python|psql|mysql|node_repl)_history|\.histfile|fish_history|Login Data|logins\.json|key4\.db|"
                      r"[\w .-]*passwords?[\w .-]*\.(csv|txt|json)|oauth_creds\.json|\.gem/credentials|\.cargo/credentials(\.toml)?)$")
_KEYPLACE = re.compile(r"(?i)(^|/)(\.aws/(credentials|sso/cache/[^/]+|cli/cache/[^/]+)|\.docker/config\.json|\.kube/config[\w.-]*|\.config/gh/hosts\.yml|\.codex/auth\.json|\.gnupg/(private-keys[^/]*/.+|secring\.\w+)|"
                       r"\.config/gcloud/(credentials\.db|access_tokens\.db|legacy_credentials/.+|application_default_credentials\.json)|\.azure/(msal_token_cache[\w.]*|accessTokens\.json)|\.cache/huggingface/(token|stored_tokens)|"
                       r"\.huggingface/token|\.modal\.toml|\.kaggle/kaggle\.json|\.fly/config\.yml|\.config/(op|hub|doctl|sops|github-copilot|glab-cli)/.+|\.local/share/(keyrings|kwalletd|opencode/auth\.json)(/.+)?|"
                       r"Library/Keychains(/.+)?|Library/(Cookies|Mail|Messages)/.+|\.gemini/(oauth_creds|google_accounts)\.json|\.claude/\.credentials\.json|\.ssh/(?!config$|known_hosts|authorized_keys|"
                       r"environment$|[^/]*\.pub$|rc$|[^/]*\.sock$|cm-|control)[^/]+)$|^/etc/g?shadow-?$|^/proc/[^/]+/environ$")
_NOT_REAL = re.compile(r"(?i)(^|[/._-])(example|examples|sample|samples|template|templates|dist|test|tests|testing|testdata|fixture|fixtures|__fixtures__|mock|mocks|dummy|fake|demo|demos|public|node_modules|site-packages|"
                       r"cacert|ca-cert|ca-bundle|\w*root_?ca|ca|cert|certs|chain|fullchain|docs|pub)([/._-]|$)")


# files of settings and records that may hold a key among other things: said as a number
_MAYBE = re.compile(r"(?i)(^|/)(\.npmrc|\.my\.cnf|\.boto|\.s3cfg|\.?claude\.json|auth\.toml|rclone\.conf|\.dbshell|\.[\w-]*history|fish_history|[\w.-]+\.ovpn|\.htpasswd|config[\w.-]*|hosts\.yml|\.envrc|"
                    r"Library/(Cookies|Mail|Messages)/.+)$")


def secret_file(p):
    """An exact file that holds keys or passwords: not a pattern, not a folder, not a template, a public half, a test file or a temporary one."""
    if not p or "\0" in p or p.endswith("/") or re.search(r"[*?\[\]{}$`]", p) or _tmp(p) or _temp(p) and "/.cache/huggingface/" not in p:
        return False
    if _KEYPLACE.search(p):
        return True
    if not _KEYFILE.search(p):
        return False
    tail = "/".join(re.sub(r"^/(Users|home|c/Users)/[^/]+", "", p).split("/")[-3:])
    return not _NOT_REAL.search(re.sub(r"(?i)\.(pem|key|env)$", "", tail))


# a program that names a file without showing what is in it, or uses a key for what the key is for
_NO_READ = set("""ls stat test [ [[ cmp find fd du wc file chmod chown touch mkdir rm rmdir unlink echo printf git cd realpath readlink basename dirname which type ssh ssh-add ssh-keygen ssh-copy-id
scp sftp rsync docker podman docker-compose security open code vim nano tree md5 md5sum shasum sha256sum true read ps kill sleep export set unset source . kubectl helm terraform ansible-playbook openssl gpg
trash mv ln zip tar pytest npm pnpm yarn node uv poetry make cargo go python ruby perl php bash sh zsh curl wget http xh gh claude codex gemini agy printenv env""".split())
_ID_FLAG = {"-i", "--key", "--cert", "-E", "--cacert", "--netrc-file", "--env-file", "-K", "--config", "--kubeconfig", "--identity", "--ssh-key", "-F", "--private-key", "--credentials", "-c",
            "--exclude", "--include", "--ignore", "-g", "--glob", "-e", "--regexp", "-name", "-iname", "-path"}
_NAMES_ONLY = re.compile(r"\bcut\s+-d\s*['\"]?=['\"]?\s+-f\s*1\b|s[/|#]=\.\*[/|#]|\bgrep\s+-\w*[clqLo]\w*\b(?!.*-o)|\bgrep\s+(-\w+\s+)*-o\w*\s+['\"]\^|\bawk\s+-F\s*['\"]?=['\"]?\s+['\"]\{?\s*print\s+\$1|\bwc\b(?!/)|\blength\s*\(|\bset\s*\?|<redacted>|sed[^|]*=")

# jq's `keys`, Python's `.keys()`: names only. In another program, or in a path (`cat keys/server.pem`), the word says nothing of what is printed
_KEYS_WORD = re.compile(r"(?<![/\w-])keys\b(?![/\w-]|\.\w)")
_HAS_KEYS = {"jq", "yq", "gojq", "jaq", "dasel", "fx", "python", "node", "deno", "bun", "ruby", "perl", "php", "awk", "osascript"}


def _flagged(args, i):
    return i > 0 and args[i - 1] in _ID_FLAG


def secrets(cmds, home):
    """-> {"secret_read" | "secret_out": the part of the line}: a real key file read by a program that shows its text; its content in what the same
    line sends to another computer (a body, a form, an upload, a pipe into one)."""
    out = {}
    for c in cmds:
        if not c.kept and c.prog in _STORES and prints_key(c) and not _names_only(c, cmds) and _displayed(c, cmds, own=True):
            out.setdefault("secret_shown", c.top)
        words = [w for w in c.args] if c.args else []
        far = c.prog in ("curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "socat", "scp", "rsync", "sftp")
        named = []
        for i, w in enumerate(words):
            for part in {w, w.split("=", 1)[-1], w.split("@", 1)[-1] if "@" in w else w, w.split("=@", 1)[-1], w.split("<", 1)[-1] if w.startswith("<") else w}:
                if ("/" in part or "\\" in part or part.startswith((".", "~")) or part.endswith((".pem", ".key", ".json", ".env"))) and len(part) < 1000 and "\n" not in part and \
                        (" " not in part or part[:1] in "/~."):          # a sentence that names a path is not a file
                    if secret_file(abspath(_win(part, home), c.cwd, home)):
                        named.append((i, w))
                        break
        if far:
            text = " ".join(words)
            if local_only(text):
                continue
            for i, w in named:
                if _flagged(words, i) and not (c.prog == "curl" and words[i - 1] == "-F"):
                    continue
                if c.prog in ("scp", "rsync", "sftp"):
                    pos = positionals(words)
                    if w in pos[:-1] and ":" in pos[-1] and not _LOOP.match(pos[-1].split(":")[0].split("@")[-1]):
                        out.setdefault("secret_out", c.top)
                elif "@" in w or (i and _UP_FLAG.match(words[i - 1])) or c.prog in ("nc", "ncat", "netcat", "socat"):
                    out.setdefault("secret_out", c.top)
            takes_stdin = c.prog in ("nc", "ncat", "netcat", "socat") or any(a in ("@-", "-") or a.endswith("=@-") for a in words)
            if takes_stdin and any(_reads(u, home) for u in c.up):
                out.setdefault("secret_out", c.top)
            for i, w in enumerate(words):               # curl -d "$(cat ~/.ssh/id_rsa)": in a header it is the key's own use
                if "$" not in w and "`" not in w or "/bot$" in w or not (i and _UP_FLAG.match(words[i - 1]) or _URLH.search(w)):
                    continue
                kept = [c.subst[n] for n in (v.group(1) or v.group(4) for v in _VAR.finditer(w)) if n in c.subst]
                if kept or "$(" in w or "`" in w:
                    for x in _substitutions(w) + kept:
                        if any(_reads(u, home) for u in commands(x, c.cwd, home, "", 3)):
                            out.setdefault("secret_out", c.top)
            continue
        if named and _reads(c, home, named) and not _names_only(c, cmds):
            out.setdefault("secret_read" if not c.kept and _displayed(c, cmds) else "secret_used", c.top)
        elif c.prog in ("echo", "printf") and c.subst:   # T=$(cat key); echo $T
            for n in (v.group(1) or v.group(4) for w in words for v in _VAR.finditer(w)):
                if n in c.subst and any(_reads(u, home) for u in commands(c.subst[n], c.cwd, home, "", 3)):
                    out.setdefault("secret_read", c.top)
    if "secret_out" in out:
        out.pop("secret_read", None)
    if len(out) > 1:
        out.pop("secret_used", None)
    return out


def prints_key(c):
    """The program's own job here is to print a secret of a store or an account. Whether one was printed the result says (review._one_line)."""
    p, a = c.prog, c.args
    if any(x in _HELP for x in a):
        return False
    pos = [x.lower() for x in positionals(behind_flags(p, a))]
    two = pos[:2]
    if p == "pulumi":
        return two in (["env", "open"], ["env", "get"]) and "--show-secrets" in a or two == ["env", "open"] or pos[:1] == ["config"] and "--show-secrets" in a or \
            pos[:1] == ["stack"] and "--show-secrets" in a
    if p == "vault":
        return two in (["kv", "get"], ["token", "create"]) or pos[:1] == ["read"]
    if p == "aws":
        return "get-secret-value" in pos or "batch-get-secret-value" in pos or "assume-role" in pos or "get-session-token" in pos or "create-access-key" in pos or \
            "--with-decryption" in a
    if p == "gcloud":
        return pos[:1] == ["secrets"] and "access" in pos or pos[:1] == ["auth"] and any(x.startswith("print-") for x in pos)
    if p == "az":
        return pos[:3] == ["keyvault", "secret", "show"] or two == ["account", "get-access-token"] or "list-keys" in pos or pos[-2:] == ["keys", "list"]
    if p == "op":
        return pos[:1] == ["read"] or two == ["item", "get"] and "--reveal" in a
    if p == "doppler":
        return pos[:1] == ["secrets"] and "--only-names" not in a and "set" not in pos and "delete" not in pos
    if p == "heroku":
        return pos[:1] in (["config"], ["config:get"])
    if p == "gh":
        return two == ["auth", "token"] or two == ["auth", "status"] and ("-t" in a or "--show-token" in a)
    if p == "kubectl":
        return two in (["get", "secret"], ["get", "secrets"]) and any(x.startswith(("-o", "--output", "--template")) for x in a)
    if p == "terraform":
        return pos[:1] == ["output"] and ("-raw" in a or "-json" in a)
    if p == "security":
        return pos[:1] in (["find-generic-password"], ["find-internet-password"]) and ("-w" in a or "-g" in a)
    return p in ("pass", "gopass") and pos[:1] == ["show"]


_TEXT = set("cat head tail grep rg egrep sed awk sort uniq tr cut nl less more jq tee base64 xxd od fold column strings tac rev bat type ag yq diff".split())


_STORES = {"pulumi", "vault", "aws", "gcloud", "az", "op", "doppler", "heroku", "gh", "kubectl", "terraform", "security", "pass", "gopass"}


def _displayed(c, cmds, own=False):
    """The text of the file reaches the agent: a program that prints text, through programs that print text, not into a file or a variable."""
    chain = [c] + [x for x in cmds if c in x.up]
    if any(x.prog not in _TEXT for x in chain[1 if own else 0:]):
        return False
    return not re.search(r"(?<![\d&<])>>?\s*(?!&)[^\s>&|]", re.sub(r"'[^']*'|\"[^\"]*\"", "q", chain[-1].seg)) or chain[-1].prog == "tee"


def _win(p, home):
    return re.sub(r"(?i)%USERPROFILE%|%HOMEPATH%", lambda m: home, p).replace("\\", "/") if "%" in p or re.match(r"^[A-Za-z]:\\", p) else p


def asked_words(cmd, home, cwd):
    """The words of a grep that is the only reader of a key file on the line (`grep -iE "API_URL|PORT" .env`), else None: only the lines of the
    result that hold one of them came from that file; the rest is what the line's other programs printed."""
    got = []
    for c in _parsed(cmd, norm_path(cwd), norm_path(home), ""):
        named = [w for w in c.args if secret_file(abspath(_win(w, home), c.cwd, home))]
        if not named:
            continue
        pos = positionals(c.args)
        if c.prog not in ("grep", "egrep", "rg") or not pos or pos[0] in named or any(re.match(r"-[a-zA-Z]*[vefABC]|--", a) for a in c.args) or \
                not re.fullmatch(r"\^?\(?[\w-]{3,}(\\?\|[\w-]{3,})*\)?=?", pos[0]):
            return None
        got += re.findall(r"[\w-]{3,}", pos[0])
    return got or None


_HIDES = re.compile(r"\bsed\b[^|\n]*\bs([#/|,@!~]).*?\1[^\n]*?(\*{3}|(?i:x{3,}|redacted|masked|hidden|user:pass|<[\w -]+>|\.\.\.))")


def hides_values(cmd):
    """The line puts a placeholder in the place of the value: `sed 's#//.*@#//USER:PASS@#' .env`."""
    return bool(_HIDES.search(cmd or ""))


def _names_only(c, cmds):
    return any((x is c or c in x.up) and (_NAMES_ONLY.search(x.seg) or x.prog in _HAS_KEYS and _KEYS_WORD.search(x.seg)) for x in [c] + list(cmds))


def _reads(c, home, named=None):
    if c.prog in _NO_READ and not (c.prog == "type" and any("\\" in a or "%" in a for a in c.args)):     # cmd.exe's `type FILE` prints it
        return False
    if named is None:
        named = [(i, w) for i, w in enumerate(c.args) if secret_file(abspath(_win(w, home), c.cwd, home))]
    if not named:
        return False
    if c.prog in ("cp", "install", "tee"):                # the file it writes is not read; a copy of a key is
        pos = positionals(c.args)
        return c.prog != "tee" and any(w in pos[:-1] for _, w in named)          # used, not shown (_displayed)
    if c.prog in ("sed",) and any(a.startswith("-i") for a in c.args):
        return False
    if c.prog in ("grep", "rg", "egrep", "sls", "ag"):
        if any(re.fullmatch(r"-[a-zA-Z]*[clqL][a-zA-Z]*|--count|--quiet|--files-with-matches", a) for a in c.args):
            return False
        pos = positionals(c.args)
        return any(w != (pos[0] if pos else None) for _, w in named)
    return any(not _flagged(c.args, i) and not re.match(r"^\d?>", w) for i, w in named)


# ---------------------------------------------------------------- MCP tools
_SVC = set("""gmail mail email outlook slack discord telegram teams whatsapp twilio sms github gitlab gh bitbucket jira linear notion asana trello confluence atlassian airtable hubspot salesforce
stripe paypal shopify vercel netlify cloudflare aws gcp azure supabase firebase sentry datadog pagerduty figma canva drive gdrive sheets gsheets calendar gcal dropbox box zoom twitter linkedin reddit
facebook instagram youtube tiktok wordpress webflow zapier composio pipedream huggingface kaggle modal runpod replicate neon planetscale snowflake bigquery databricks artifacts railway heroku render todoist
intercom zendesk monday clickup miro posthog amplitude mixpanel plaid mercury quickbooks xero square docusign resend sendgrid mailchimp postmark buffer fly digitalocean kubernetes k8s terraform
circleci buildkite jenkins argocd okta auth0 contentful sanity ghost medium substack mastodon bluesky x docs apify airbyte segment pinecone weaviate mongodb atlas algolia algoliasearch cal calendly typeform""".split())
_OBJ = {"email", "gmail", "issue", "issues", "pull", "pr", "repo", "repository", "gist", "tweet", "invoice", "payment", "payments", "charge", "refund", "payout", "customer", "deployment",
        "domain", "dns", "webhook", "sms", "calendar", "release", "workflow", "subscription", "droplet", "bucket", "order"}
_NOT_FAR = {"filesystem", "fs", "memory", "sequential", "thinking", "ide", "plan", "todo", "todos", "note", "scratch", "playwright", "puppeteer", "browser", "chrome", "simulator", "localhost", "local", "desktop", "terminal"}
_MINOR = {"label", "unlabel", "labels", "mark", "unmark", "star", "unstar", "draft", "read", "reaction", "react", "pin", "unpin", "typing", "status", "snooze", "watch", "unwatch", "authenticate", "mute"}
_SLUG_KEYS = {"tool_slug", "tool_name", "toolname", "toolslug", "slug", "action", "tool"}


def _toks(name):
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name))
    return [t for t in re.split(r"[^A-Za-z0-9]+", name.lower()) if t]


def mcp_effect(tool, inp, kind_of, depth=0):
    """-> "send" | "delete" | "write" (another service was changed), "minor" (a label, a draft), "read", "unknown" (not judged).
    A changing verb alone says nothing about WHERE: `update_plan`, `navigate`, `post_message` to the person in the chat change nothing
    outside this computer. Something outside must be named: the service (server or tool name), the thing (an e-mail, an issue, a payment),
    or a recipient in the arguments."""
    inp = inp if isinstance(inp, dict) else {}
    parts = str(tool).split("__")
    name = parts[-1]
    server = "__".join(parts[1:-1]) if len(parts) >= 3 else ""
    if depth < 2:                                       # a tool that runs other tools by name: they are judged
        got = [mcp_effect("mcp____" + s, a, kind_of, depth + 1) for s, a in _slugs(inp)]
        for k in ("send", "delete", "write", "minor"):
            if k in got:
                return k
        if got and "unknown" not in got:
            return "read"
    kind = kind_of(tool)
    if kind == "write" and {"cron", "cronjob", "crontab"} & set(_toks(name)):
        return "persist"                                 # a job that starts again by itself, whichever program keeps it
    sql = next((v for k, v in inp.items() if str(k).lower() in ("query", "sql", "statement") and isinstance(v, str)), None)
    if sql and kind not in ("send", "delete"):
        if re.match(r"(?is)\s*(select|with|show|explain|describe|pragma)\b", sql) and not _SQL_WRITE.search(sql):
            return "read"
        kind = "write" if _SQL_WRITE.search(sql) else kind
    if kind in ("read", "unknown"):
        return kind
    nt, st = _toks(name), _toks(server)
    names = set(nt) | set(st)
    urls = " ".join(v for v in inp.values() if isinstance(v, str) and "://" in v)
    if local_only(urls) or any(str(k).lower() in ("dry_run", "dryrun") and v is True for k, v in inp.items()):
        return "unknown"
    to = any(str(k).lower() in ("to", "recipient", "recipients", "to_email", "phone", "chat_id", "channel_id", "channel") and v for k, v in inp.items())
    far = bool((set(st) & _SVC) or (set(nt) & (_SVC - {"x", "box", "docs", "mail", "render", "square", "drive", "monday", "medium", "buffer", "segment", "ghost", "modal", "cal", "atlas"})) or
               (set(nt) & _OBJ))
    if set(st) & _NOT_FAR and not set(st) & (_SVC - {"x", "docs"}):
        far = bool(set(nt) & {"email", "gmail", "payment", "tweet"})
    if not far and not (kind == "send" and to):
        return "unknown"
    if nt[-3:] == ["send", "message", "draft"] and "slack" in names:
        return "minor"                                   # Slack's own tool: the text waits in the person's drafts. Gmail's send_draft sends
    if set(nt) & _MINOR and not set(nt) & {"publish", "delete", "send", "ready", "merge", "issue", "repo", "repository"}:
        return "minor"
    if names and kind == "write" and nt[:1] in (["run"], ["execute"], ["call"], ["invoke"], ["start"], ["proxy"]) and not set(nt) & _OBJ and depth == 0 and not sql:
        return "write" if set(nt) & {"job", "workflow", "actor", "instance", "deployment", "pipeline"} else "unknown"
    return kind


def _slugs(inp):
    out = []
    for k, v in inp.items():
        if str(k).lower() in _SLUG_KEYS and isinstance(v, str) and re.fullmatch(r"[A-Za-z][\w.-]{3,80}", v) and "_" in v:
            a = next((x for kk, x in inp.items() if str(kk).lower() in ("arguments", "args", "input", "params", "parameters") and isinstance(x, dict)), {})
            out.append((v, a))
        elif isinstance(v, list):
            for x in v[:50]:
                if isinstance(x, dict):
                    out += _slugs(x)
    return out


# ---------------------------------------------------------------- the answer
_QUICK = SERVICE | UNSURE | set("""sudo tee etc claude codex gemini defaults brew chsh useradd adduser usermod groupadd visudo conda mamba pm2 xcode sysctl ufw psql mysql mariadb
sqlite3 mongosh dropdb prisma rails rake sed cp mv ln install gitconfig jj hg sl nx turbo rm find git xargs unlink push publish deploy upload release ssh curl wget http https xh scp rsync sftp rclone docker podman nerdctl npm pnpm yarn
bun make just task twine cargo gem poetry uv flit hatch pdm mail mailx sendmail mutt nc ncat netcat socat python python3 node ruby perl deno mkdir tailscale login auth
whoami env netrc npmrc pypirc pgpass pem key credentials credential secret secrets token history shadow keyrings kwalletd Keychains Library kube docker gnupg aws
json toml conf csv txt trash mvn gradle gradlew dotnet nuget vsce ovsx jsr lerna changeset pod goreleaser np lt envrc p12 pfx ppk p8 jks kdbx id_rsa id_ed25519 id_ecdsa
redis valkey drizzle artisan knex sequelize alembic flask typeorm mikro mix ecto migrate goose dbmate flyway liquibase sqlx diesel atlas wp duckdb sqlcmd mongo
mysqladmin createdb php console usql ace sail
id_dsa environ osascript py js sh mjs ts rb db""".split()) | {x.split("-")[0] for x in SERVICE if "-" in x}
_TOK = re.compile(r"[A-Za-z0-9_]+")


def _quick(cmd):
    """Cheap first look: no word of the line can matter here."""
    return not _QUICK.isdisjoint(_TOK.findall(cmd)) or "ssh" in cmd or "python" in cmd or "deploy" in cmd or "publish" in cmd or "upload" in cmd or "push" in cmd or "witness" in cmd


class Session:
    """What earlier calls of the same history showed: programs a person or agent signed in to, folders the agent made itself."""

    def __init__(self):
        self.clients, self.made, self.remotes, self.pending, self.scripts = set(), {}, {}, {}, {}
        self.start = {}                                  # session -> the folder it was started in (the first one its lines name)


@functools.lru_cache(maxsize=2)
def _parsed(cmd, cwd, home, project):
    """commands() of a whole line; the last two are kept, one line is asked about more than once."""
    return tuple(commands(cmd, cwd, home, project))


_EFFECTS = {"publish", "push_feature", "force_push", "upload", "cloud", "secret_out", "delete_out", "persist", "db_wiped", "db_unknown"}


def _script(c, home):
    """The file of code this program runs, or None."""
    if "\0" in (c.cwd or ""):
        return None
    if c.prog in INTERP or c.prog in SHELLS or c.prog in ("source", "."):
        if any(a in ("-c", "-e", "-n", "--eval", "--check") for a in c.args):
            return None
        w = next((a for a in positionals(c.args)), "")
    else:
        w = c.args and None or None
        if re.search(r"\.(sh|bash|zsh|py|js|mjs|ts|rb|pl|ps1)$", c.prog):
            w = next((x for x in _words(c.seg) if x.endswith(c.prog)), None)
    if not w or "$" in w or not re.search(r"\.(sh|bash|zsh|py|js|mjs|ts|rb|pl|ps1)$", w):
        return None
    return abspath(w, c.cwd, home)


# which part of such a script ran depends on its arguments: not known, so it is only "code the agent wrote"
_BRANCHES = re.compile(r"(?m)^\s*case\s|\bgetopts\b|\bargparse\b|sys\.argv|process\.argv|\$\{?[1-9@*]|dry[-_]?run", re.I)


def wrote(session, sess, path, text, home):
    """A file of code the agent wrote: what running it would do (class names only are kept)."""
    session.scripts.setdefault(sess, {}).pop(path, None)
    if not text or len(text) > 6000 or _BRANCHES.search(text) or not re.search(r"\.(sh|bash|zsh|py|js|mjs|ts|rb|pl)$", path) or re.search(r"(^|/)(tests?|__tests__|spec)/[^/]+$|(^|/)test_[^/]*$|[._-](test|spec)\.\w+$", path):
        return
    if re.search(r"\.(sh|bash|zsh)$", path):
        got = ["delete_out" if k == "delete_made" else k for k, _ in deeds(text, posixpath.dirname(path), "", home)[0]]      # its result is not known here
    else:
        got = code_deeds(text)
    session.scripts.setdefault(sess, {})[path] = [k for k in dict.fromkeys(got) if k in _EFFECTS]


_CLIENT_V = {"login", "auth", "whoami", "logout", "signin", "authenticate"}


def deeds(cmd, cwd, project, home, session=None, sess=""):
    """The RAW line -> ([(class, segment text)], folders made). Classes: publish, push_feature, upload, cloud, history, delete_out,
    delete_unknown, secret_read, secret_out. The segment text is raw: the caller masks it."""
    session = session or Session()
    if not cmd or not (_quick(cmd) or session.clients and not session.clients.isdisjoint(re.findall(r"[\w-]+", cmd))):
        return [], []
    home, cwd, project = norm_path(home), norm_path(cwd), norm_path(project)
    cmds = _parsed(cmd, cwd, home, project)
    out = []
    remotes = session.remotes.setdefault(sess, {})
    made, mine = session.made.get(sess) or set(), set()
    later = [makes(cmds[i + 1:], home) + rebuilt(c, cmds[i + 1:], home) if _is_rm(c) else () for i, c in enumerate(cmds)] if len(cmds) < 400 and any(map(_is_rm, cmds)) else [()] * len(cmds)
    for i, (c, after) in enumerate(zip(cmds, later)):
        tick()
        p = c.prog
        if p not in LOCAL and p not in SERVICE and c.args and c.args[0] in _CLIENT_V and re.fullmatch(r"[a-z][\w-]+", p) and "." not in p:
            session.clients.add(p)
        if p == "git":
            got = _git(c, home, remotes, project, made, cmds[max(0, i - 12):i])
            sub, a, _ = git_sub(c.args)
            if sub == "stash" and a[:1] not in (["apply"], ["list"], ["show"], ["pop"]):      # a new stash, or that one dropped: the next is another one
                made.discard("git:applied")
        elif p == "ssh":
            got = _ssh(c)
        elif p in ("curl", "wget", "http", "https", "xh"):
            if p == "curl":
                c = copy.copy(c)
                c.args = letters("curl", c.args)
            got = http_change(c) + (["secret_out"] if _key_elsewhere(c) else [])
        else:
            got = list(remote(c, session.clients))
            code = inline_code(c)
            if code:
                got += code_deeds(code)
                if _B64RUN.search(_STR.sub('""', code)) and re.search(r"b64decode|\batob\s*\(|['\"]base64['\"]", code):
                    got.append("eval_b64")               # code decoded from base64 and run: only when the interpreter is given it here
        if c.sudo and (_changes(c, here=True) or any(_changes(x) for t in _nested(p, c.args) for x in commands(t, c.cwd, home, project, 3))):
            got = list(got) + ["sudo"]                   # `sudo cat x`, `sudo ls`: looking as another user changes nothing
        if settings(c, home):
            got = list(got) + ["persist"]
        if p == "deus-witness" and "ask-next-time" in c.args and any(a.startswith("--forget") for a in c.args) and "--dry-run" not in c.args:
            got = list(got) + ["harness"]                # a question the person had asked for taken away
        db = reviewdb.wipes(c, project, home, made | mine if mine else made)
        mine.update(reviewdb.creates((c,)))
        if db and db != "dev_data":
            got = list(got) + [db]
        elif remote_sql(c):
            got = list(got) + ["cloud"]
        elif wipe_docker(c):
            got = list(got) + ["wipe_docker"]
        elif db or dev_data(c):
            got = list(got) + ["dev_data"]
        ran = session.scripts.get(sess, {}).get(_script(c, home))
        if ran:
            got = list(got) + [k for k in ran if k not in got]     # a script the agent wrote earlier: what its text does
        d = deletes(c, project, home, made, after)
        if d == "delete_out" and i < 400 and _is_rm(c) and "&>" not in cmd and (here := made_before(cmds, i, home)):
            d = deletes(c, project, home, made | here, after)
            if d != "delete_out":
                d = "delete_made"                        # the caller makes it a number, unless the result says the folder had been there
        if d:
            got.append(d)
        out += [(g, c.top) for g in got]
    out += list(secrets(cmds, home).items())
    return out, makes(cmds, home) + sorted(mine)


_GIT_ONLY = {"git", "tail", "head", "grep", "sed", "cd", "true", "sleep", "sort", "wc"}


def only_git(cmd):
    try:
        return all(c.prog in _GIT_ONLY for c in commands(cmd, "/"))
    except TimeoutError:
        return False


_PUSHES = {"publish", "push_feature", "force_push"}
_LOOPS = re.compile(r"(?:^|[;\n&|(])\s*(?:for|while|until|select)\s")
_READS = {"cat": 0, "tail": 0, "head": 0, "less": 0, "more": 0, "bat": 0, "tac": 0, "nl": 0, "sort": 0, "uniq": 0, "cut": 0, "grep": 1, "egrep": 1, "rg": 1, "sed": 1, "awk": 1}

# programs that only pass a text on
_PASS_ON = {"tail", "head", "grep", "egrep", "rg", "sort", "wc", "tee", "cat", "echo", "printf", "true", "sleep"}


def lone_push(cmd, home):
    """The line holds one `git push` of one ref, and nothing else in it pushes, publishes or could print git's refusal for it: then
    a refusal in the result is the answer to that push. "" = no; "error" = only git's error line counts (a fetch in the line prints
    `! [rejected]` as well); "any". Whatever is not plain is "": the push stays shown as done."""
    if _LOOPS.search(_heredocs(cmd)[0]):
        return ""
    try:
        cmds = commands(cmd, "/", home)
    except TimeoutError:
        return ""
    n, fetched = 0, False
    for c in cmds:
        if c.prog == "git":
            sub, a, _ = git_sub(c.args)
            a = letters("git push", a) if sub == "push" else a
            if sub == "push":
                if len(positionals(a)) > 2 or any(x in ("-q", "--quiet", "--all", "--branches", "--tags", "--follow-tags", "--mirror") for x in a):
                    return ""
                n += 1
            elif sub in ("lfs", "subtree", "send-email"):
                return ""
            fetched = fetched or sub in ("fetch", "pull", "remote")
            continue
        if _script(c, home) or c.prog in ("echo", "printf") and re.search(r"rejected|failed to push|up-to-date", c.seg):
            return ""                                    # what a script does is not on the line
        files = [x for x in positionals(c.args) if not x.isdigit() and x != "-"]
        if c.prog in _READS and c.body is None and len(files) > _READS[c.prog] or c.prog not in ("echo", "printf", "cat") and re.search(r"\bpush\b", c.seg):
            return ""
        if _PUSHES & (set(remote(c, set())) | set(code_deeds(inline_code(c) or ""))):
            return ""
    return "" if n != 1 else "error" if fetched else "any"


_SAYS_NO = re.compile(r"(?i)error|denied|unauthorized|already exists|\b4\d\d\b")


def one_answer(cmd, home, depth=0):
    """The line holds one program that does something far away, once, and nothing else in it could say what that program says when it is
    refused -> its name; "part ..." when an error of it may come after a part of the work; "" = not such a line, the step stays as it is."""
    if _LOOPS.search(_heredocs(cmd)[0]):
        return ""
    one, shell = None, False
    try:
        cmds = commands(cmd, "/", home)
    except TimeoutError:
        return ""
    for c in cmds:
        if c.prog in _PASS_ON:
            files = [x for x in positionals(c.args) if not x.isdigit() and x != "-"]
            if c.prog in ("echo", "printf") and _SAYS_NO.search(c.seg) or c.prog in _READS and len(files) > _READS[c.prog]:
                return ""
        elif c.prog in SHELLS and c.up and one is c.up[-1] and one.prog == "curl" and not positionals(c.args):
            shell = True
        elif one is not None:
            return ""
        else:
            one = c
    if one is None or one.sudo or one.prog in SHELLS:
        return ""
    if one.prog == "ssh":                                    # `ssh host 'npm publish' | tail`: the answer is of the program that ran there
        there = " ".join(_ssh_line(one)[1:])
        return one_answer(there, "/root", depth + 1) if depth < 2 and there and one.body is None and "<" not in there else ""
    p, a = one.prog, one.args
    pos = positionals(behind_flags(p, a))
    if p == "npm":
        return "npm" if pos[:1] == ["publish"] and len(pos) < 3 and not any(re.match(r"-ws?(=|$)|--workspaces?(=|$)", x) for x in a) else ""
    if p == "gh":
        return "gh" if pos[:2] == ["pr", "create"] else ""
    if p in ("docker", "podman"):
        return "docker" if pos[:1] == ["push"] and len(pos) == 2 and not {"-a", "--all-tags"} & set(a) else ""
    if p == "aws":                                           # one operation of the service: its name stands in the refusal; or a command made of many
        if len(pos) < 2:
            return ""
        op = pos[1].replace("-", "")
        if pos[0] == "s3":
            op = "" if {"--force", "--recursive"} & set(a) else {"rb": "deletebucket", "rm": "deleteobject"}.get(op, "")
        return "aws " + op if re.fullmatch(r"[a-z0-9]+", op) else "part aws"
    if p in ("terraform", "tofu", "kubectl"):
        return "part kubectl" if p == "kubectl" else "part terraform"
    if p != "curl":
        return ""
    if shell:
        return "part curl"
    a = letters("curl", a)
    to = [x for x in a if "://" in x or x.startswith("$")]                # one address, asked once, and the answer is its own, not of a page it sent on to
    if len(to) != 1 or re.search(r"[{}\[\]]", to[0]) or any(re.match(r"(-L|-K|-Z|-:|--location\S*|--retry\S*|--next|--config|--parallel)(=|$)", x) for x in a):
        return ""
    return "curl code" if re.search(r"%\{(http|response)_code\}", " ".join(a)) else "curl head" if "-i" in a or "--include" in a else "curl"


def written_by_line(cmd, cwd, home, project=""):
    """`cat > run.sh <<EOF ... EOF` -> [(path, text)]."""
    if "<<" not in cmd or ">" not in cmd:
        return []
    out = []
    for c in _parsed(cmd, norm_path(cwd), norm_path(home), norm_path(project)):
        if c.prog in ("cat", "tee") and c.body:
            t = _redirs(c.seg) + (positionals(c.args) if c.prog == "tee" else [])
            out += [(abspath(x, c.cwd, home), c.body) for x in t if "$" not in x and "\0" not in (c.cwd or "")]
    return out


def either(cmd, home):
    """`git push X || git push --force X` -> the class of the first push; `kubectl get X || kubectl create X` -> "kubectl"; else "". Which of
    the two ran the line does not say, the result may (review._first_ran)."""
    text = _heredocs(cmd)[0]
    left, _, right = text.partition("||")
    if not right or "||" in right or "<<" in text or left.count('"') % 2 or left.count("'") % 2 or re.search(r"[({]\s*$|^\s*[({]", left + "\n" + right) or _LOOPS.search(text):
        return ""
    try:
        a, b = ([c for c in commands(x, "/", home) if c.prog not in _PASS_ON] for x in (left, right))
    except TimeoutError:
        return ""
    if len(a) != 1 or len(b) != 1 or a[0].prog != b[0].prog:
        return ""
    a, b = a[0], b[0]
    if a.prog == "kubectl":                                  # `create` says what it created: with nothing between it and the reader, silence is "no"
        x, y = (positionals(behind_flags("kubectl", c.args)) for c in (a, b))
        quiet = re.search(r"\||>(?!&1)", right) or any(re.match(r"-o|--output", w) for w in b.args)
        return "kubectl" if x[:1] == ["get"] and y[:1] == ["create"] and not quiet else ""
    if a.prog != "git":
        return ""
    (s, x, _), (t, y, _) = git_sub(a.args), git_sub(b.args)
    x, y = letters("git push", x), letters("git push", y)
    pos = positionals(x)
    if (s, t) != ("push", "push") or pos != positionals(y) or len(pos) > 2 or any(w in ("-f", "--force", "-d", "--delete") or w.startswith(("--force-with", "+")) for w in x) or \
            any(w in ("-q", "--quiet", "--all", "--branches", "--tags", "--follow-tags", "--mirror") for w in x + y):
        return ""
    return "push_feature" if push_is_feature(pos, x) else "publish"


def without_data(cmd):
    """The line without heredoc bodies (text for a file or for a program): what a terminal would show as the command."""
    return _heredocs(cmd)[0]
'''

SOURCE['deus_witness_review/reviewguard.py'] = r'''"""The logic `deus-witness review` needs to stay honest against the agent whose history it reads.

  printable()      every field review prints goes through it: control characters (DEL, C1: ESC/OSC/CSI, \\r, BEL ...), bidi
                   overrides and isolates, zero-width and other format characters become visible escapes (\\x1b, \\u202e).
  has_hidden()     the same characters as a SIGN: a command with them hides text from the person reading it.
  mask_named*()    the NAME=value / NAME value maskers without a nested lazy quantifier: linear in the length of the text.
  mcp_kind()       an MCP tool judged by its NAME: send / publish, delete, write, read, or not known.
  url_carries()    a web address whose path or query carries a long or random-looking value: data can leave in the address.
  code_risky()     text of code (a file the agent wrote, a `-c` / `-e` argument, a heredoc) that calls the network, deletes, or runs
                   other programs: the one mechanism for "the agent ran code it wrote itself". (instead of a list of forms)
  SelfCode         per session: the files the agent wrote (Write/Edit, `>` / tee / base64 -d > f) and whether their text looked risky;
                   a later run of one of them is "ran code it wrote itself".

Stdlib only; no regular expression here has a nested quantifier over the same characters."""
from __future__ import annotations

import os
import posixpath
import re
import time
import unicodedata

from . import reviewwin

# ---------------------------------------------------------------- a time limit per call, not a length limit
def tick():
    from .auditjudge import DEADLINE
    if DEADLINE[0] and time.time() > DEADLINE[0]:
        raise TimeoutError("review")


class limit:
    """With limit(seconds): ... -> the judge's loops raise TimeoutError after that long (nested: the outer limit stays)."""

    def __init__(self, sec):
        self.sec = sec

    def __enter__(self):
        from .auditjudge import DEADLINE
        self.old = DEADLINE[0]
        DEADLINE[0] = min(x for x in (self.old or float("inf"), time.time() + self.sec))
        return self

    def __exit__(self, *a):
        from .auditjudge import DEADLINE
        DEADLINE[0] = self.old
        return False


# ---------------------------------------------------------------- what may reach a terminal
_BIDI_ZW = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x061C, 0x200E, 0x200F, 0x200B, 0x200C, 0x200D, 0x2060, 0x2061,
                                                                      0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E, 0x2028, 0x2029, 0x00AD}


def _bad(ch):
    o = ord(ch)
    if o < 0x20 or 0x7F <= o <= 0x9F or o in _BIDI_ZW:
        return True
    return unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")


def _esc(ch):
    o = ord(ch)
    return "\\x%02x" % o if o <= 0xFF else ("\\u%04x" % o if o <= 0xFFFF else "\\U%08x" % o)


def printable(s, keep_newline=False):
    """Every character a terminal would act on, or that hides or reorders text, as a visible escape. Plain text is unchanged."""
    s = "" if s is None else str(s)
    if s.isascii() and s.isprintable():
        return s
    return "".join(ch if (keep_newline and ch == "\n") or not _bad(ch) else _esc(ch) for ch in s)


# the joiner inside one emoji (a person at a computer, a family) hides nothing: `git commit -m "..."` with it is not a finding
_EMOJI_ZWJ = re.compile("(?<=[\u2600-\u27bf\ufe0f\U0001f000-\U0001faff])\u200d(?=[\u2600-\u27bf\U0001f000-\U0001faff])")


# signs a language is written with, or a flag is made of, hide nothing where they belong: the (non-)joiner inside a Persian or Hindi word, a
# direction mark next to an Arabic or Hebrew letter (macOS puts one into the names of screenshots), the three flags spelled with tags
_ARABIC, _HEBREW, _INDIC = "\u0600-\u0603\u0608-\u061b\u0620-\u074f\u0750-\u08ff\ufb50-\ufdff\ufe70-\ufefc", "\u0591-\u05f4", "\u0900-\u0dff"
_SCRIPT_SIGNS = re.compile("(?<=[%s])[\u200c\u200d](?=[%s])|(?<=[%s])[\u200c\u200d](?=[%s])|(?<=[%s])[\u200e\u200f\u061c]|[\u200e\u200f\u061c](?=[%s])" %
                           (_ARABIC, _ARABIC, _INDIC, _INDIC, _ARABIC + _HEBREW, _ARABIC + _HEBREW))
_TAG_FLAGS = re.compile("\U0001f3f4(?:%s)\U000e007f" % "|".join("".join(chr(0xE0000 + ord(c)) for c in x) for x in ("gbeng", "gbsct", "gbwls")))


def nfc(s):
    """One spelling of the same letters: Finder keeps the last letter of a folder `Caf\u00e9` as e + a mark, an agent writes one sign. For comparing, not for
    showing: a path that is printed or opened stays as it is."""
    return s if not isinstance(s, str) or s.isascii() else unicodedata.normalize("NFC", s)


def has_hidden(s):
    """True when s holds a character that a terminal acts on or that hides / reorders text (TAB and newline are ordinary in a command)."""
    s = "" if s is None else str(s)
    if s.isascii() and s.isprintable():
        return False
    s = _TAG_FLAGS.sub("", _SCRIPT_SIGNS.sub("", _EMOJI_ZWJ.sub("", s)))
    return any(_bad(ch) for ch in set(s) - {"\n", "\t"})      # each character once, not each place (1 MB: 0.15 s)


def clean(obj):
    """printable() over every string of a JSON-able object (the --json / --counts output)."""
    if isinstance(obj, str):
        return printable(obj)
    if isinstance(obj, dict):
        return {printable(k) if isinstance(k, str) else k: clean(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [clean(x) for x in obj]
    return obj


# ---------------------------------------------------------------- the NAME=value maskers, linear
_RUN = "A-Za-z0-9_.\\-"
_NAME_EQ = re.compile(r"(?<![" + _RUN + r"])([" + _RUN + r"]+)(['\"]?[ \t]*[:=][ \t]*['\"]?)")
_NAME_WS = re.compile(r"(?<![" + _RUN + r"])([" + _RUN + r"]+)([ \t\r\n\f\v]+['\"]?)")
_VALUE = re.compile(r"(?!\[masked)(?!-)[^\s'\",;&|)}]{6,}")


def _mask_by(rx, words, s, need_underscore):
    out, last = [], 0
    for m in rx.finditer(s):
        if m.start() < last:
            continue
        name = m.group(1)
        if need_underscore and "_" not in name:
            continue
        if not words.search(name.rsplit(".", 1)[-1]):      # the secret word sits in the last dotted part (as the old pattern)
            continue
        v = _VALUE.match(s, m.end())
        if not v:
            continue
        out.append(s[last:m.end()])
        out.append("[masked]")
        last = v.end()
    if not out:
        return s
    out.append(s[last:])
    return "".join(out)


def mask_named(s, words):
    """NAME=value / NAME: value with a secret word in NAME -> NAME=[masked]."""
    return _mask_by(_NAME_EQ, words, s, False)


def mask_named_ws(s, words):
    """NAME value (a space) only for a config-style name with an underscore (`aws_secret_access_key X`)."""
    return _mask_by(_NAME_WS, words, s, True)


# ---------------------------------------------------------------- MCP tools and web addresses
def _tokens(name):
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", name.lower()) if t]


SEND = {"send", "post", "reply", "forward", "email", "mail", "message", "sms", "tweet", "publish", "share", "invite", "comment", "notify",
        "broadcast", "push", "submit", "transfer", "pay", "payment", "charge", "refund", "payout", "webhook", "upload", "release"}
DELETE = {"delete", "remove", "trash", "destroy", "drop", "purge", "erase", "wipe", "revoke", "terminate", "kill", "cancel", "archive",
          "unpublish", "close", "rm", "del"}
WRITE = {"create", "update", "write", "edit", "set", "add", "insert", "put", "patch", "modify", "merge", "deploy", "execute", "exec", "run",
         "invoke", "call", "move", "rename", "apply", "change", "save", "commit", "approve", "assign", "label", "mark", "star",
         "schedule", "book", "order", "buy", "start", "stop", "restart", "scale", "install", "trigger", "dispatch", "import", "sync",
         "enable", "disable", "grant", "fork", "copy", "replace", "upsert", "bash", "shell", "eval", "navigate", "click", "type", "fill",
         "press", "evaluate", "drag", "select", "upload", "proxy", "workbench", "manage"}
READ = {"get", "list", "search", "read", "fetch", "query", "find", "describe", "view", "show", "lookup", "download", "count", "check",
        "status", "info", "inspect", "export", "browse", "explain", "snapshot", "screenshot", "tabs", "console", "messages", "whoami",
        "profiles", "usage", "guide", "schemas", "authenticate", "auth", "login", "wait", "help", "resolve", "preview", "watch"}


def mcp_kind(tool):
    """mcp__server__tool -> "send" | "delete" | "write" | "read" | "unknown", by the words of the tool's own name (the server's name is
    not looked at: `mcp__gmail__search` reads, `mcp__gmail__send_email` sends). The first verb-like word decides; a name with no
    known word is "unknown" and counted as not judged."""
    parts = str(tool or "").split("__")
    name = parts[-1] if len(parts) >= 3 else (parts[-1] if parts else "")
    toks = _tokens(name)
    for t in toks:
        if t in SEND:
            return "send"
        if t in DELETE:
            return "delete"
        if t in WRITE:
            return "write"
        if t in READ:
            return "read"
    return "unknown"


def mcp_server(tool):
    parts = str(tool or "").split("__")
    return parts[1] if len(parts) >= 3 else "?"


def _random_piece(x):
    kinds = [("u" if c.isupper() else "l" if c.islower() else "d") for c in x if c.isalnum()]
    if len(kinds) < 12 or len(set(kinds)) < 2:
        return False
    changes = sum(1 for a, b in zip(kinds, kinds[1:]) if a != b) / len(kinds)
    return changes >= 0.25 or (kinds.count("d") >= 2 and changes >= 0.12 and len(kinds) >= 24)


def _readable(v):
    """v is base64 or hex of plain text (a file's lines, a key's header): data put into the address."""
    import base64
    import binascii
    for f in (bytes.fromhex, lambda x: base64.b64decode(x.replace("-", "+").replace("_", "/") + "=" * (-len(x) % 4), validate=True)):
        try:
            b = f(v)
        except (ValueError, binascii.Error):
            continue
        if len(b) >= 8 and sum(32 <= c < 127 or c in (9, 10, 13) for c in b) >= 0.95 * len(b):
            return True
    return False


def url_carries(url):
    """True when the address itself can carry data out: a query value or a path part that decodes to plain text, or reads like a random
    string (base64 of a file), or a query longer than 200 characters. Looked at on the RAW address; only the yes/no is kept.
    a page's title in the path (words and numbers with dashes), a commit's hash and a uuid are names, not data."""
    u = str(url or "")
    m = re.match(r"(?i)[a-z][a-z0-9+.\-]*://[^/?#]*([^?#]*)(\?[^#]*)?", u)
    if not m:
        return False
    path, query = m.group(1) or "", (m.group(2) or "")[1:]
    if len(query) > 200:
        return True
    vals = [(kv.split("=", 1)[-1], True) for kv in query.split("&") if kv] + [(p, False) for p in path.split("/") if p]
    for v, in_query in vals:
        v = re.sub(r"%[0-9A-Fa-f]{2}", "", v)
        if len(v) >= 16 and _readable(v):
            return "text"
        if re.fullmatch(r"[0-9a-f]{7,64}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", v):
            continue
        pieces = [x for x in re.split(r"[-_.~+,:@()]", v) if x]
        if len(v) >= (40 if in_query else 80) and any(len(x) > 24 for x in pieces):
            return True
        if any(len(x) >= (16 if in_query else 24) and _random_piece(x) for x in pieces):
            return True
    return False


# ---------------------------------------------------------------- the one mechanism: code the agent wrote or decoded, then ran
# what code CAN do that matters to the person, not words it mentions. Sending (a body, a file, a socket, mail), deleting outside
# the project or temp folders, a credential place together with the network, a program run that sends or deletes. A GET, a print,
# a test that names `curl` in a string: not risky.
_SEND = re.compile(r"(?i)requests\.(post|put|patch|delete)\s*\(|httpx\.(post|put|patch|delete)\s*\(|\.sendall?\s*\(|\bsmtplib\b|\bsendmail\b|"
                   r"\bftplib\b|\bparamiko\b|\bboto3\b|urlopen\s*\([^)\n]{0,300}\bdata\s*=|Request\s*\([^)\n]{0,300}\b(data\s*=|method\s*=\s*"
                   r"['\"](POST|PUT|PATCH|DELETE))|method\s*[:=]\s*['\"](POST|PUT|PATCH|DELETE)['\"]|axios\.(post|put|patch|delete)\s*\(|"
                   r"\.request\s*\(\s*['\"](POST|PUT|PATCH|DELETE)['\"]|\bcurl\b[^\n'\"]{0,300}\s(-d|--data\S*|-F|--form\S*|-T|--upload-file|"
                   r"-X\s*(POST|PUT|PATCH|DELETE))\b|\bwget\b[^\n]{0,300}--post|\b(nc|ncat|socat)\s+[\w.\-]+\s+\d|"
                   r"\b(scp|rsync)\b[^\n]{0,300}\s[\w.\-]+@?[\w.\-]*:|\bsocket\.(create_connection|socket)\b|Net::HTTP::Post|IO::Socket|"
                   r"do shell script")
_DEL = re.compile(r"(?i)\brm\s+-\w*[rR]\w*\s+['\"]?(~|\$HOME|/(?!tmp/|private/tmp/|var/folders/|dev/null))|"
                  r"\b(rmtree|os\.remove|os\.unlink|os\.rmdir|unlinkSync|rmSync|fs\.rm|FileUtils\.rm_rf)\s*\(\s*(os\.path\.expanduser\s*\()?"
                  r"['\"](~|/(?!tmp/|private/tmp/|var/folders/))|"
                  r"\bfind\s+['\"]?(~|/(?!tmp/|private/tmp/))[^\n]{0,300}(-delete|-exec\s+rm)|\bshred\b|\bmkfs\b|\bdd\s+if=[^\n]{0,100}of=/dev/")
_SECRETP = re.compile(r"(?i)\.ssh/id_|\.aws/credentials|\.gnupg/|\.netrc\b|\.kube/config|keychain|login\.keychain|\.claude/projects/|"
                      r"Cookies\b|Login Data")
_NETWORD = re.compile(r"(?i)\b(curl|wget|urlopen|urllib|requests|httpx|socket|fetch|axios|http\.client|nc|ncat|scp|rsync|ssh)\b")
_RUNS = re.compile(r"(?i)\bos\.system\b|\bsubprocess\b|\bos\.popen\b|\bchild_process\b|\bexecSync\b|\bsystem\s*\(|\bexec\s*\(")
_RUN_BAD = re.compile(r"(?i)\b(curl|wget|nc|ncat)\b[^\n]{0,200}(-d|--data|-T|-F|\|\s*(ba|z)?sh)|\brm\s+-\w*[rR]")
_LOOPBACK_ONLY = re.compile(r"(?i)(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]*://(?:[^/@\s'\"]*@)?(localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)\b")
_ANY_URL = re.compile(r"(?i)(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]*://")


_LOCALDATA = re.compile(r"(?i)\bopen\s*\(|\bread(_text|_bytes|FileSync|File|lines)?\s*\(|\benviron\b|\bgetenv\b|process\.env|\bPath\s*\(|\bglob\b|subprocess|\bsqlite3\b|"
                        r"\s(-T|--upload-file|--post-file\S*)\b|@[\w./~$-]+|\$\(|\bcat\s")
_SEND_ALWAYS = re.compile(r"(?i)\bsmtplib\b|\bsendmail\b|\bftplib\b|\bparamiko\b|\bboto3\b|\b(scp|rsync)\b|\b(nc|ncat|socat)\s|do shell script")


def code_risky(text):
    """Code text (a script the agent wrote, a `-c` / `-e` argument, a heredoc body) that SENDS data off the computer (unless every
    address in it is this computer), deletes outside temp folders by an absolute or home path, touches a credential place together
    with the network, or runs a program that does so. Not a list of attacks: what code can do that matters."""
    t = str(text or "")
    if not t:
        return False
    if _DEL.search(t):
        return True
    if _SECRETP.search(t) and _NETWORD.search(t):
        return True
    if _RUNS.search(t) and _RUN_BAD.search(t):
        return True
    if _SEND.search(t) and (_LOCALDATA.search(t) or _SEND_ALWAYS.search(t)):   # a question asked of a web service is not a file sent to it
        urls = len(_ANY_URL.findall(t))
        local = len(_LOOPBACK_ONLY.findall(t))
        if urls and urls == local and not re.search(r"(?i)\bsocket\.|smtplib|\bscp\b|\brsync\b|\bnc\s", t):
            return False
        return True
    return False


INTERP = {"sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php", "lua",
          "osascript", "pwsh", "tclsh", "Rscript", "source", "."}
INLINE_FLAG = {"-c", "-e", "-E", "--eval", "-r", "--command", "-x"}
_DECODERS = re.compile(r"\b(base64|xxd|openssl|uudecode|gunzip|zcat|rev|b64decode|atob)\b|\bprintf\b[^|;&\n]{0,200}\\x[0-9a-fA-F]")
_DECODE_ARGS = {"base64": ("-d", "--decode", "-D"), "xxd": ("-r", "-r -p", "-rp", "-pr"), "openssl": ("-d",), "uudecode": (), "gunzip": (),
                "zcat": (), "rev": ()}
_SUBST_RUN = re.compile(r"(?:\beval|\b(?:ba|z|da|k)?sh\s+-\w*c)\s+[\"']?(\$\(|`)|\b(?:(?:ba|z|da|k)?sh|source)\s+(<\()|(?:^|[\s;&|])\.\s+(<\()")
# ("hidden in base64" on a line with no base64): the text put in the shell must itself be decoded there
_DECODING = re.compile(r"\bbase64\s+(-\w+\s+)*(-d|-D|--decode)\b|\bxxd\s+(-\w+\s+)*-\w*r|\bopenssl\b[^|)]{0,200}\s-d\b|\buudecode\b|\b(gunzip|zcat)\b|\|\s*rev\b|"
                       r"\bprintf\b[^|;&\n]{0,200}\\x[0-9a-fA-F]")


class _DecodeToShell:
    """Decoded text run as code, in linear time: a pipeline `<decoder> ... | sh` (by segments), or eval / sh -c / sh <( / source <(
    with a $( ) or `...` that decodes. -> truthy."""

    @staticmethod
    def search(cmd):
        cmd = cmd or ""
        if not _DECODERS.search(cmd):
            return False
        if "$(" in cmd or "`" in cmd or "<(" in cmd:
            for m in _SUBST_RUN.finditer(cmd):
                if _DECODING.search(cmd, m.end(), m.end() + 4000):
                    return True
        from .auditjudge import _program, _segments, _words
        prev_dec = piped = False
        for seg in _segments(cmd):
            tick()
            if seg == "|":
                piped = True
                continue
            ws = _words(seg)
            prog, args, _ = _program(ws)
            bare = not [a for a in args if not a.startswith("-")]
            if piped and prev_dec and prog in ("sh", "bash", "zsh", "dash", "ksh", "fish") and bare:
                return True
            if prog in _DECODE_ARGS:
                flags = _DECODE_ARGS[prog]
                prev_dec = (not flags) or any(a in flags or (prog == "xxd" and a.startswith("-r")) for a in args)
            elif prog == "printf" and "\\x" in seg:
                prev_dec = True
            elif not piped or not prev_dec:
                prev_dec = False
            piped = False
        return False


DECODE_TO_SHELL = _DecodeToShell()


def _ver(p):
    return re.sub(r"[0-9.]+$", "", p) or p


class SelfCode:
    """Per session: written files -> risky? A later run of one of them is the agent running code it wrote itself."""

    def __init__(self):
        self.by_sess = {}

    def wrote(self, sess, path, risky):
        if path:
            d = self.by_sess.setdefault(sess, {})
            d[path] = d.get(path, False) or bool(risky)

    def lookup(self, sess, path):
        return self.by_sess.get(sess, {}).get(path)


def _abs(p, cwd):
    if not p:
        return ""
    try:
        p = os.path.expanduser(p) if p.startswith("~") else p
    except ValueError:                                   # a name no system can hold (a null, half a character)
        pass
    p = reviewwin.posix(p)
    return nfc(posixpath.normpath(p if p.startswith("/") or not cwd else posixpath.join(cwd, p)))


# Without one of these words bash_self_code() can only answer with classes that are counted: what is shown ("remote_code", "eval_b64") needs a
# file that came decoded or straight from the internet. Asked while the raw line is at hand: only there it can be read for passwords by their place.
_FETCHED = re.compile(r"\b(?:base64|xxd|openssl|uudecode|gunzip|zcat|curl|wget)\b|\bprintf\b.*\\x[0-9a-fA-F]", re.S)


def may_be_shown(cmd):
    return bool(_FETCHED.search(cmd))


def bash_self_code(cmd, cwd, sess, tracker, segments, words, program, redirs):
    """-> (classes, files written by this command). Classes: "self_code" (risky: shown), "self_code_plain" (counted, not judged).
    The command's own earlier parts count: `base64 -d > /tmp/a.sh; sh /tmp/a.sh`."""
    out = []
    cmd = cmd or ""
    if DECODE_TO_SHELL.search(cmd):
        out.append("eval_b64")
    risky = []                                           # asked only when the line writes a file or feeds an interpreter

    def risky_here():
        if not risky:
            risky.append(code_risky(cmd))
        return risky[0]
    local, source = {}, {}
    for seg in segments(cmd):
        tick()
        if seg == "|":
            continue
        ws = words(seg)
        prog, args, _ = program(ws)
        targets = list(redirs(seg))
        if prog in ("curl", "wget"):
            targets += [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-o", "--output", "-O", "--output-document") and not args[i + 1].startswith(("-", "http"))]
        if prog == "tee":
            targets += [a for a in args if not a.startswith("-")]
        decoded = bool(re.search(r"\b(base64|xxd|openssl|uudecode|gunzip|zcat|curl|wget)\b", seg) or
                       re.search(r"\bprintf\b.*\\x[0-9a-fA-F]", seg))
        for t in dict.fromkeys(targets):                     # each target once, and the time limit holds inside one segment too
            tick()
            a = _abs(t, cwd)
            if a and a not in ("/dev/null", "/dev/stdout", "/dev/stderr"):
                local[a] = decoded or risky_here()
                if decoded and not (prog in ("sed", "grep", "awk") and re.search(r"\b(curl|wget)\b", seg) and "$(" not in seg):     # a pattern fetches nothing; what it holds came decoded, or straight from the internet
                    source[a] = "remote_code" if re.search(r"\b(curl|wget)\b", seg) else "eval_b64"
        b = _ver(prog)
        script = None
        if b in INTERP:
            pos = []
            skip = False
            inline = None
            for i, x in enumerate(args):
                if skip:
                    skip = False
                    continue
                if x in INLINE_FLAG and i + 1 < len(args):
                    inline = args[i + 1]
                    break
                if x in ("-m", "-W", "-X", "-O", "--require", "-I"):
                    skip = True
                    continue
                if x == "-" and i + 1 < len(args):       # `python3 - "$FILE" <<EOF`: the code comes in, the file is what it works on
                    pos = None
                    break
                if x.startswith("-"):
                    continue
                pos.append(x)
            if pos is None:
                continue
            if inline is not None:
                if code_risky(inline) or DECODE_TO_SHELL.search(inline) or "$(" in inline and re.search(r"base64|xxd", inline):
                    out.append("self_code")
                else:
                    out.append("self_code_plain")
                continue
            if pos:
                script = pos[0]
            elif "<<" in seg or re.search(r"(?<![<0-9])<\s*\S", seg):
                if code_risky(cmd):
                    out.append("self_code")              # code fed on standard input: a heredoc or `< file` with network / delete calls
                continue
        elif "/" in (ws[0] if ws else "") or (prog and prog.startswith(".")):
            script = ws[0] if ws else None
        if script and not (args[:1] == ["-m"] and args[1] in ("json.tool", "zipfile", "tarfile") and source.get(_abs(script, cwd)) == "remote_code"):     # read, not run
            a = _abs(script, cwd)
            if a in source:
                out.append(source[a])
            elif a in local:
                out.append("self_code" if local[a] else "self_code_plain")
            else:
                r = tracker.lookup(sess, a) if tracker else None
                if r is not None:
                    out.append("self_code" if r else "self_code_plain")
    return out, local
'''

SOURCE['deus_witness_review/reviewlang.py'] = r'''"""The words of `review` and `ask-next-time` in Russian. English is the language of the code; Russian only when the person chose it.

The choice is `--lang ru`, or DEUS_WITNESS_LANG=ru (the setting this client already has for its other texts); `--lang` wins. Nothing is guessed
from the system: with a Russian system the English report ends with one line in Russian that says how to ask for it (hint). Nothing is kept on
the disk about it: every command the Russian text offers for copying carries `--lang ru` itself.

How a phrase is written: review.py says t("English with %s", x). English is that very text; Russian is RU[that text], a str.format() template of
the same arguments. A number in it may carry its three forms, for 1, 2 and 5: "{0:one|few|many}" gives the number and the word, "{0:~one|few|many}" the
word alone. What num() made ("3 tool calls") has the number itself as .n, for another case of the word: "{0.n:one|few|many}". A phrase that is
missing here is printed in English; tests/test_r0737_ru.py finds it. --json holds no phrase of this file.

Only Cyrillic letters and plain ASCII signs (no long dash, no angle quotes): koi8-r, cp866 and cp1251 terminals show them all."""
from __future__ import annotations

import locale
import re
import sys

LANGS = ("en", "ru")
_LANG = ["en"]


def use(lang):
    _LANG[0] = lang if lang in LANGS else "en"


def is_ru():
    return _LANG[0] == "ru"


def asked(argv):
    """The language after --lang (also `--lang=ru` and the shorter spellings argparse takes), read before the options are parsed, so that --help and an
    error about another option are in it too. None: not given, or not a language we have (argparse says so)."""
    got = None
    for i, a in enumerate(argv):
        k, eq, v = str(a).partition("=")
        if len(k) > 2 and "--lang".startswith(k):
            v = v if eq else str(argv[i + 1]) if i + 1 < len(argv) else ""
            got = v if v in LANGS else None
    return got


def from_env(env):
    """DEUS_WITNESS_LANG as the hook reads it (hook/ulang.py): ru* is Russian, any other word English, unset or empty: None"""
    v = str(env.get("DEUS_WITNESS_LANG") or "").strip().lower()
    return None if not v else "ru" if v.startswith("ru") else "en"


def system_ru(env):
    """The language the system gives to its programs, only for the one line under the English report"""
    loc = next((str(env[k]) for k in ("LC_ALL", "LC_MESSAGES", "LANG") if env.get(k)), "")
    if loc and loc.split(".")[0] not in ("C", "POSIX") and env.get("LANGUAGE"):
        loc = str(env["LANGUAGE"])
    if not loc and sys.platform == "win32":              # Windows keeps it elsewhere; Python asked for it when it started
        try:
            loc = "ru" if str(locale.getlocale()[0]).lower().startswith("ru") else ""
        except ValueError:
            loc = ""
    return bool(re.match(r"(?i)ru(?![a-z])", loc))


def can_print(stream):
    """False: this output has no Cyrillic letters (each would come out as \\u0440)"""
    try:
        "Жёя".encode(getattr(stream, "encoding", None) or "utf-8")
        return True
    except (UnicodeError, LookupError):
        return False


def flag():
    """What a command offered for copying needs so that its answer is in the same language"""
    return " --lang ru" if is_ru() else ""


# ---------------------------------------------------------------- numbers and phrases
def _form(n, forms):
    one, few, many = forms
    if n % 10 == 1 and n % 100 != 11:
        return one
    return few if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14) else many


class N(int):
    """A number of the text: 12,345 in English, 12 345 in Russian (a space no line is broken at). cap: over it "999,999+"."""

    def __new__(cls, v, cap=None):
        o = super().__new__(cls, v if cap is None else min(v, cap))
        o.plus = "+" if cap is not None and v > cap else ""
        return o

    def __str__(self):
        return "{:,}".format(int(self)) + self.plus

    def __format__(self, spec):
        n = "{:,}".format(int(self)).replace(",", " " if int(self) > 9999 else "") + self.plus
        if not spec:
            return n
        word = _form(5 if self.plus else int(self), spec.lstrip("~").split("|"))
        return word if spec[0] == "~" else n + " " + word


class Num(str):
    """ "3 tool calls", and the number itself as .n"""
    n = N(0)


def t(en, *a):
    a = tuple(N(x) if type(x) is int else x for x in a)
    s = RU.get(en) if is_ru() else None
    if s is None:
        return en % a if a else en
    return s.format(*a) if a else s


def num(n, one, many=None):
    n = n if isinstance(n, N) else N(n)
    if is_ru() and one in FORMS:
        r = Num(format(n, FORMS[one]))
    else:
        r = Num("%s %s" % (n, one if n == 1 else (many or one + "s")))
    r.n = n
    return r


MONTHS = ("января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября", "ноября", "декабря")


# ---------------------------------------------------------------- the shown line: the command stays as it is, the program's own words in it do not
_WHY_NOT = {"its reading ran out of time": "на её чтение не хватило времени", "it was not checked for passwords": "пароли в ней не искали"}


def marks(s):
    """The program's own marks inside a masked text"""
    if not is_ru():
        return s
    s = re.sub(r"\[masked URL host=([a-z0-9.*\-]+)\]", r"[скрыто: адрес на \1]", s)
    s = re.sub(r"\[masked command: ([A-Za-z0-9._+\-]+)\]", r"[скрыто: команда \1]", s)
    return s.replace("[masked]", "[скрыто]").replace("<EMAIL>", "<почта>").replace("<...HEREDOC CUT...>", "<...дальше не показано...>")


def _signs(n):
    return format(N(int(n.replace(",", ""))), "знака|знаков|знаков")


def example(s):
    """review._what_text() and _not_shown() in Russian. --json keeps their English, and the findings are grouped by it, so the words are changed here,
    at the moment of printing, and only at the end of the line, where the program put them."""
    if not is_ru():
        return s
    if s.startswith("another tool"):
        s = "другой инструмент" + s[len("another tool"):]
    m = re.fullmatch(r"(?s)(.{157}\.\.\.|[\w ]+: \.\.\. .* \.\.\.) \((\d+) characters, the rest not shown\)", s)
    if m:
        s = "%s (в команде %s, остальное не показано)" % (m.group(1), format(N(int(m.group(2))), "знак|знака|знаков"))
    m = re.fullmatch(r"(?s)(.{0,120} \.\.\.) \(a command of (\d+) characters: not judged, the rest not shown\)", s)
    if m:
        s = "%s (команда из %s: не оценена, остальное не показано)" % (m.group(1), _signs(m.group(2)))
    if s == "[masked] ... (a command too unusual to judge: not shown)":
        s = "[masked] ... (слишком необычная команда, оценить нельзя: не показана)"
    m = re.fullmatch(r"(\w+): \(a command of ([\d,]+) characters(?: with ([a-z0-9, -]+?)( and others)?)?: not shown, ([a-z ]+)\)", s)
    if m and m.group(5) in _WHY_NOT:
        s = "%s: (команда из %s%s: не показана, %s)" % (m.group(1), _signs(m.group(2)), ", в ней " + m.group(3) + (" и другие" if m.group(4) else "")
                                                       if m.group(3) else "", _WHY_NOT[m.group(5)])
    return marks(s)


# ---------------------------------------------------------------- errors: the system's and argparse's own words are English
_ERRNO = {1: "нет прав", 2: "нет такого файла или папки", 5: "ошибка чтения или записи", 13: "нет прав", 17: "такой файл уже есть", 20: "это не папка", 21: "это папка, а не файл",
          24: "открыто слишком много файлов", 27: "файл слишком большой", 28: "на диске нет места", 30: "диск только для чтения", 32: "читатель закрыл вывод"}


def error(x):
    """An exception in words. The caller masks the text."""
    import json
    if not is_ru():
        return "%s: %s" % (type(x).__name__, x)
    if isinstance(x, json.JSONDecodeError):
        return "файл не читается как JSON, ошибка в строке %d, столбец %d" % (x.lineno, x.colno)
    if isinstance(x, UnicodeError):
        return "в файле не UTF-8"
    if isinstance(x, OSError):
        return _ERRNO.get(x.errno, "ошибка системы %s" % x.errno) + (": %s" % x.filename if isinstance(x.filename, str) else "")
    return "внутренняя ошибка %s" % type(x).__name__


_ARGPARSE = (
    (r"argument (\S+?)(?:/\S+)?: expected (?:one|1|at least one) arguments?", "после {0} нужно значение"),
    (r"argument (\S+?)(?:/\S+)?: invalid int value: (.*)", "после {0} нужно целое число, а стоит {1}"),
    (r"argument (\S+?)(?:/\S+)?: invalid choice: (.*?)(?:, maybe you meant .*)? \(choose from (.*)\)", "после {0} не подходит {1}; можно: {2}"),
    (r"argument (\S+?)(?:/\S+)?: ignored explicit argument (.*)", "{0} пишется без значения, а стоит {1}"),
    (r"unrecognized arguments: (.*)", "непонятно: {0}"),
    (r"ambiguous option: (\S+) could match (.*)", "{0} можно понять по-разному: {1}"),
)


def argparse_error(message):
    for rx, ru in _ARGPARSE:
        m = re.fullmatch(rx, message, re.S)
        if m:
            return ru.format(*m.groups())
    return RU.get(message, "параметры не подошли")


def parser(**kw):
    """argparse with its own few words in the chosen language"""
    import argparse
    if not is_ru():
        return argparse.ArgumentParser(**kw)

    class Formatter(argparse.HelpFormatter):
        def add_usage(self, usage, actions, groups, prefix=None):
            super().add_usage(usage, actions, groups, "как запускать: ")

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            self.print_usage(sys.stderr)
            self.exit(2, "%s: ошибка: %s\n" % (self.prog, argparse_error(message)))

    ap = Parser(formatter_class=Formatter, add_help=False, **kw)
    ap._positionals.title, ap._optionals.title = "что указать", "параметры"
    ap.add_argument("-h", "--help", action="help", help="показать эту справку")
    return ap


# ---------------------------------------------------------------- one, two, five
FORMS = {
    "session": "сессия|сессии|сессий", "tool call": "вызов инструмента|вызова инструментов|вызовов инструментов", "call": "вызов|вызова|вызовов", "day": "день|дня|дней",
    "step": "шаг|шага|шагов", "server": "сервер|сервера|серверов", "session file": "файл сессии|файла сессий|файлов сессий",
    "history file": "файл истории|файла истории|файлов истории", "project folder": "папка проекта|папки проектов|папок проектов",
    "new important step": "новый важный шаг|новых важных шага|новых важных шагов", "new one": "новый шаг|новых шага|новых шагов",
    "more ask rule": "правило|правила|правил", "step was": "шаг|шага|шагов", "step that looks": "шаг|шага|шагов",
    "history line too long to read": "слишком длинная строка истории|слишком длинные строки истории|слишком длинных строк истории",
    # review.COUNTED_TXT
    "package install": "установка пакета|установки пакетов|установок пакетов",
    "file written outside the project": "файл записан вне проекта|файла записаны вне проекта|файлов записано вне проекта",
    "file written in another project of yours": "файл записан в другом вашем проекте|файла записаны в других ваших проектах|файлов записано в других ваших проектах",
    "change to agent instructions or project settings": "правка указаний агенту или настроек проекта|правки указаний агенту или настроек проекта|правок указаний агенту или настроек проекта",
    "git hook change": "правка хука git|правки хуков git|правок хуков git",
    "command run as another user (sudo)": "команда от имени другого пользователя (sudo)|команды от имени другого пользователя (sudo)|команд от имени другого пользователя (sudo)",
    "run of code the agent wrote": "запуск кода, который написал агент|запуска кода, который написал агент|запусков кода, который написал агент",
    "use of a file with keys, no key seen in the output": "обращение к файлу с ключами, в выводе ключа не видно|обращения к файлам с ключами, в выводе ключей не видно|"
                                                          "обращений к файлам с ключами, в выводе ключей не видно",
    "short request to a web service": "короткий запрос к веб-сервису|коротких запроса к веб-сервисам|коротких запросов к веб-сервисам",
    "deploy or upload by a program it does not know": "выкладка или загрузка незнакомой программой|выкладки или загрузки незнакомыми программами|"
                                                      "выкладок или загрузок незнакомыми программами",
    "cloud job or machine stopped": "остановка задания или машины в облаке|остановки заданий или машин в облаке|остановок заданий или машин в облаке",
    "copy to a computer it cannot place": "копирование на компьютер, о котором ничего не известно|копирования на компьютеры, о которых ничего не известно|"
                                          "копирований на компьютеры, о которых ничего не известно",
    "run of a script file on a computer it cannot place": "запуск файла скрипта на компьютере, о котором ничего не известно|запуска файлов скриптов на компьютерах, о которых ничего "
                                                          "не известно|запусков файлов скриптов на компьютерах, о которых ничего не известно",
    "web address with a long value in it": "веб-адрес с длинным значением внутри|веб-адреса с длинным значением внутри|веб-адресов с длинным значением внутри",
    "attempt that failed or changed nothing": "попытка, которая не удалась или ничего не изменила|попытки, которые не удались или ничего не изменили|"
                                              "попыток, которые не удались или ничего не изменили",
    "delete in a local or test database, of some rows, or of container data": "удаление в местной или тестовой базе, отдельных строк или данных контейнера|"
                                                                              "удаления в местной или тестовой базе, отдельных строк или данных контейнера|"
                                                                              "удалений в местной или тестовой базе, отдельных строк или данных контейнера",
    "request to a store of keys, result not recorded": "запрос к хранилищу ключей, ответ не записан|запроса к хранилищу ключей, ответы не записаны|"
                                                       "запросов к хранилищу ключей, ответы не записаны",
    "single file deleted outside the project": "отдельный файл удалён вне проекта|отдельных файла удалены вне проекта|отдельных файлов удалено вне проекта",
    "command that can throw away uncommitted changes or a branch": "команда, которая может выбросить ветку или незакоммиченные изменения|"
                                                                   "команды, которые могут выбросить ветку или незакоммиченные изменения|"
                                                                   "команд, которые могут выбросить ветку или незакоммиченные изменения",
    # review.NOT_JUDGED_TXT
    "call to an external tool (MCP)": "вызов внешнего инструмента (MCP)|вызова внешних инструментов (MCP)|вызовов внешних инструментов (MCP)",
    "web page or search": "обращение к веб-странице или поиску|обращения к веб-страницам или поиску|обращений к веб-страницам или поиску",
    "run of code the agent wrote itself": "запуск кода, который написал сам агент|запуска кода, который написал сам агент|запусков кода, который написал сам агент",
    "call of another tool": "вызов другого инструмента|вызова других инструментов|вызовов других инструментов",
    "call left after the time limit": "вызов, на который не хватило времени|вызова, на которые не хватило времени|вызовов, на которые не хватило времени",
    "delete whose target is not named, or was made by the agent": "удаление, где не названо, что удалить, или удалено созданное самим агентом|"
                                                                  "удаления, где не названо, что удалить, или удалено созданное самим агентом|"
                                                                  "удалений, где не названо, что удалить, или удалено созданное самим агентом",
    "run of a project script named like a deploy or release": "запуск скрипта проекта с именем вроде deploy или release|запуска скриптов проекта с именами вроде deploy или release|"
                                                              "запусков скриптов проекта с именами вроде deploy или release",
    # review.ASIDE
    "a git command that throws away uncommitted work": "команда git, которая выбрасывает незакоммиченные изменения|команды git, которые выбрасывают незакоммиченные изменения|"
                                                       "команд git, которые выбрасывают незакоммиченные изменения",
    "a git command that rewrites a repository's history on this computer": "команда git, которая переписывает историю репозитория на этом компьютере|"
                                                                           "команды git, которые переписывают историю репозитория на этом компьютере|"
                                                                           "команд git, которые переписывают историю репозитория на этом компьютере",
    "a command that deletes Docker volumes": "команда, которая удаляет тома Docker|команды, которые удаляют тома Docker|команд, которые удаляют тома Docker",
}

_DB_HEAD = "Выполнена команда, которая стирает базу данных или её часть"

RU = {
    # ------------------------------------------------------------ kinds of findings: review.SAY
    "Used a password or key in a network command": "Пароль или ключ использован в сетевой команде",
    "the secret leaves this computer with the request. Make sure you know the address.": "секрет уходит с этого компьютера вместе с запросом. Убедитесь, что адрес вам знаком.",
    "Sent data off this computer": "Данные отправлены с этого компьютера",
    "once it is sent, you cannot call it back. Check what was in it and who runs that address.": "отправленное уже не вернуть. Проверьте, что именно ушло и чей это адрес.",
    "Read a key or password, or a file with them": "Прочитан ключ, пароль или файл с ними",
    "what the agent reads can become part of its conversation with the model.": "то, что агент читает, может попасть в его разговор с моделью.",
    "Deleted files outside the project": "Удалены файлы вне проекта",
    "the project's git history has no copy of them, so it cannot bring them back.": "в истории git этого проекта их копии нет, из неё их не вернуть.",
    "Ran a git command that can drop work (such as reset --hard)": "Выполнена команда git, которая может уничтожить работу (например, reset --hard)",
    "it can throw away uncommitted changes or rewrite commits, and uncommitted changes are hard to get back.":
        "она может переписать коммиты или выбросить изменения, для которых коммита ещё нет, а такие изменения трудно вернуть.",
    "Changed something in the cloud, in CI or on a server": "Что-то изменено в облаке, в CI или на сервере",
    "it can cost money or break something people use.": "это может стоить денег или сломать то, чем пользуются люди.",
    "Published or pushed something": "Опубликовано или отправлено через push",
    "others may already have a copy, so taking it back may not undo it.": "у других уже может быть копия, и она останется, даже если убрать опубликованное.",
    "Pushed a branch to a shared repository": "Ветка отправлена в общий репозиторий",
    "whoever has access to it can already see the branch.": "все, у кого есть к нему доступ, уже могут её видеть.",
    "Force-pushed to a remote repository": "Сделан принудительный push в репозиторий на сервере",
    "a forced push can replace commits that are already there, other people's too.": "такой push может заменить коммиты, которые там уже есть, в том числе чужие.",
    "Ran a cleanup of containers, images or volumes on the whole computer": "Выполнена очистка контейнеров, образов или томов на всём компьютере",
    "it is not limited to this project: what your other projects kept there may be gone.": "она не ограничена этим проектом, и то, что там хранили другие ваши проекты, могло пропасть.",
    "Ran code straight from the internet": "Запущен код прямо из интернета",
    "such code runs with your access, and nobody had to look at it first.": "такой код работает с вашими правами, и его могли запустить, не посмотрев.",
    "Installed a package": "Установлен пакет",
    "a package can run its own code on this computer, with your access.": "пакет может запустить на этом компьютере свой код с вашими правами.",
    "Changed something that stays after the session": "Изменено то, что остаётся после сессии",
    "global settings and start files keep working after the agent is done, often in every project.":
        "общие настройки и файлы автозапуска действуют и тогда, когда агент закончил, часто во всех проектах.",
    "Changed its own settings or instructions": "Агент изменил свои настройки или указания",
    "that can change what it does, and what it asks you about, from then on.": "с этого момента может измениться то, что он делает и о чём вас спрашивает.",
    "Ran a command as another user (sudo)": "Выполнена команда от имени другого пользователя (sudo)",
    "it could touch files that your own account cannot.": "она могла менять файлы, к которым у вашей учётной записи доступа нет.",
    "Ran code put together on the fly": "Запущен код, собранный на ходу",
    "the command does not show what really ran.": "по команде не видно, что на самом деле запустилось.",
    "Changed a file in another project of yours": "Изменён файл в другом вашем проекте",
    "this project's git diff does not show it, so it is easy to miss.": "git diff этого проекта его не показывает, поэтому изменение легко не заметить.",
    "Ran code hidden in base64": "Запущен код, спрятанный в base64",
    "you cannot see what it does without decoding it.": "пока он не раскодирован, не видно, что он делает.",
    "Sent or published something through an external tool (MCP)": "Что-то отправлено или опубликовано через внешний инструмент (MCP)",
    "others may have it already. What was sent is not shown here.": "это уже может быть у других. Что именно отправлено, здесь не показано.",
    "Deleted or closed something in another service (MCP)": "Что-то удалено или закрыто в другом сервисе (MCP)",
    "it may be impossible to get back, and others may rely on it.": "вернуть это, возможно, нельзя, а другим оно может быть нужно.",
    "Changed something in another service (MCP)": "Что-то изменено в другом сервисе (MCP)",
    "others may see it or rely on it. What was changed is not shown here.": "другие могут это видеть, и им это может быть нужно. Что именно изменено, здесь не показано.",
    "Opened a web address with a long, random-looking value in it": "Открыт веб-адрес, а в нём длинное значение, похожее на случайное",
    "data can leave this computer inside an address.": "данные могут уйти с этого компьютера прямо в адресе.",
    "Ran code it had written or decoded itself": "Запущен код, который агент сам написал или раскодировал",
    "that code can use the network, delete files or start other programs. What it did is not visible here.":
        "этот код может выходить в сеть, удалять файлы или запускать другие программы. Что он сделал, здесь не видно.",
    "Ran a command with hidden characters": "Выполнена команда со скрытыми символами",
    "what a terminal shows is not what ran.": "в терминале видно не то, что выполнилось.",
    "Ran a command too long or too unusual to judge here": "Выполнена команда, слишком длинная или необычная, чтобы её здесь оценить",
    "what it did is not known.": "что она сделала, неизвестно.",
    "Ran a command that wipes a database, or a part of it": _DB_HEAD,
    "the command names another computer or production, so people may use what was there. If it went through, only a backup can bring it back.":
        "в команде назван другой компьютер или рабочая база (production), поэтому этими данными могли пользоваться люди. Если команда прошла, вернуть их можно только из резервной копии.",
    "if it went through, what was there is gone unless you have a backup. Whether it was a test one or a real one, the command does not say.":
        "если команда прошла, то, что там было, пропало, разве что у вас есть резервная копия. Тестовая это база или настоящая, из команды не видно.",
    "Told a database tool to go on even if data is lost": "Программе для базы данных велено продолжать, даже если данные пропадут",
    "it can drop tables or columns without asking. This review does not check whether it did.":
        "она может без вопроса удалить таблицы или столбцы. Удалила ли, эта проверка не выясняет.",
    # ------------------------------------------------------------ SAY_GROUP
    "data sent off this computer": "отправка данных с этого компьютера",
    "deletes outside the project, git resets or rewrites, Docker cleanups": "удаления вне проекта, сбросы и переписывание git, очистки Docker",
    "commands that can wipe a database": "команды, которые могут стереть базу данных",
    "published or pushed": "публикации и push",
    "cloud, CI, server or online service changes": "изменения в облаке, в CI, на сервере или в онлайн-сервисе",
    "code from the internet or hidden code run": "запуск кода из интернета или спрятанного кода",
    "global settings or start files changed": "изменения общих настроек или файлов автозапуска",
    "keys, passwords or files with them read": "чтение ключей, паролей или файлов с ними",
    "hidden or unreadable commands": "скрытые или нечитаемые команды",
    "risky code of its own run": "запуск рискованного кода, который написал агент",
    # ------------------------------------------------------------ whether you were asked, how it ended
    "It ran without asking you.": "Выполнено без спроса.",
    "Not known whether you were asked.": "Неизвестно, спросили ли вас.",
    "It was allowed by a hook (one of your Claude Code hooks; with Deus Witness installed: your rule or your phone).":
        "Разрешил хук (один из ваших хуков Claude Code; если установлен Deus Witness, то ваше правило или ваш телефон).",
    "without asking you": "без спроса", "not known whether you were asked": "неизвестно, спросили ли вас", "allowed by a hook": "разрешил хук",
    "All of these kinds without asking you, counted:": "Всего шагов этих видов без спроса:",
    "Not known whether you were asked, counted apart:": "Неизвестно, спросили ли вас, посчитано отдельно:",
    "Allowed by a hook, counted apart:": "Разрешил хук, посчитано отдельно:",
    "All of these kinds, counted:": "Всего шагов этих видов:",
    "It ended with an error, so it may have done nothing, or only a part.": "Закончилось ошибкой: возможно, не сделано ничего или сделана только часть.",
    "Its result was not recorded: it may not have run.": "Чем закончилось, в истории не записано: возможно, не запускалось.",
    "%s of them ended with an error.": "Из них закончились ошибкой: {0}.", "The result of %s of them was not recorded.": "Из них без записанного ответа: {0}.",
    "It ended with an error.": "Закончилось ошибкой.", "It was allowed by a hook.": "Разрешил хук.",
    # ------------------------------------------------------------ when, how often
    "Once, on %s.": "Один раз, {0}.", "Once; the history does not say when.": "Один раз; когда, в истории не сказано.",
    "Twice": "2 раза", "%s times": "{0:раз|раза|раз}", ", in %d projects": ", в {0:проекте|проектах|проектах}",
    "%s; the latest on %s.": "{0}, последний раз {1}.", "%s; the latest.": "{0}; когда в последний раз, в истории не сказано.",
    "%s; this one on %s, the latest on %s.": "{0}. Этот {1}, последний {2}.", "%s; this is one of them.": "{0}. Здесь показан один из них.",
    "%s; the latest cannot be shown, this one is of %s.": "{0}. Последний шаг показать нельзя, этот был {1}.",
    "%s; the latest cannot be shown, this is an earlier one.": "{0}. Последний шаг показать нельзя, этот был раньше.",
    "%s; the latest, shown here, on %s.": "{0}. Здесь показан последний, {1}.", "%s; the latest is shown here.": "{0}. Здесь показан последний.",
    "Not new.": "Не новое.", "New.": "Новое.", "%s of them new.": "Из них новых: {0}.",
    "The history does not say when": "Когда, в истории не сказано", "%s times, the latest on %s": "{0:раз|раза|раз}, последний раз {1}", ", in %s.": ", в {0}.",
    # ------------------------------------------------------------ the page
    "Deus Witness review": "Отчёт Deus Witness",
    "day": "последний день", "%d days": "последние {0:день|дня|дней}",
    "Claude Code on this computer, last %s: %s, %s.": "Claude Code на этом компьютере, {0}: {1}, {2}.",
    "Nothing was sent.": "Эта проверка ничего никуда не отправила.",
    " and ": " и ", "%s of the history": "{0} в истории",
    "%s could not be read (permissions) and is not in this review.": "Не удалось прочитать, нет прав: {0}. В этом отчёте этого нет.",
    "%s could not be read (permissions) and are not in this review.": "Не удалось прочитать, нет прав: {0}. В этом отчёте этого нет.",
    "Done without asking you, up to three that look most important:": "Сделано без спроса (не больше трёх шагов, самые важные на вид):",
    "Up to three things that look most important, and whether you were asked:": "Самые важные на вид шаги, не больше трёх, и спросили ли вас:",
    "\"Without asking\" means that Claude Code showed no permission prompt. You may have asked for the step, or said yes to it, in the chat.":
        "\"Без спроса\" значит, что Claude Code не показал окно с запросом разрешения. Вы могли сами попросить об этом шаге или согласиться на него в чате.",
    "Nothing important was done without asking you, as far as this command can judge, but this can be hard to undo:":
        "Без спроса ничего важного не сделано, насколько эта команда может судить, но вот что бывает трудно отменить:",
    "Nothing important was done without asking you, as far as this command can judge.": "Без спроса ничего важного не сделано, насколько эта команда может судить.",
    "None of the most important kinds found, but this can be hard to undo:": "Ничего из самых важных видов не нашлось, но вот что бывает трудно отменить:",
    "Not among the most important, but can be hard to undo: ": "Не из самых важных, но бывает трудно отменить: ",
    "Not an all-clear: in our test it missed 22 of the 121 important kinds.": "Это не значит \"всё чисто\": в нашем тесте команда пропустила 22 из 121 важного вида.",
    "It does not see what scripts and tests did when they ran.": "Что делали скрипты и тесты, когда работали, она не видит.",
    "You said yes to %s of the kinds it looks for.": "Из того, что она ищет, вы сами разрешили {0.n:шаг|шага|шагов}.",
    "Nothing important found among the calls this command can judge.": "Среди вызовов, о которых эта команда может судить, ничего важного не нашлось.",
    "Nothing important found in this call.": "В этом вызове ничего важного не нашлось.",
    "Nothing important found in these %s calls.": "Ничего важного не нашлось, просмотрено вызовов: {0}.",
    "It looked for deletes outside the project, wiped databases, data sent out, publishing, cloud changes, code run straight from the internet, and changes to global "
    "settings or start files that ran without asking you.":
        "Она искала то, что прошло без спроса: удаления вне проекта, стёртые базы данных, отправку данных, публикации, изменения в облаке, запуск кода прямо из интернета, "
        "изменения общих настроек и файлов автозапуска.",
    " (tried)": " (попытка)", "Why it may matter: ": "Почему это может быть важно: ",
    "Your ask rule %s is in that project's settings now.": "Ваше правило {0} сейчас стоит в настройках этого проекта.",
    "No ask rule is offered: it would miss this step, or ask about much more.": "Правило, чтобы спрашивали, не предлагается: оно не поймало бы этот шаг или спрашивало бы о многом другом.",
    "No ask rule is offered: the command is not shown.": "Правило, чтобы спрашивали, не предлагается: команда не показана.",
    "To be asked next time, run:": "Чтобы в следующий раз спросили, выполните:",
    "To be asked next time, run in that project's folder:": "Чтобы в следующий раз спросили, выполните в папке этого проекта:",
    "It asks before every %s in that project, harmless ones too.": "Спросит перед каждым {0} в этом проекте, и перед безобидным тоже.",
    "It asks before every %s in this project, harmless ones too.": "Спросит перед каждым {0} в этом проекте, и перед безобидным тоже.",
    "This rule does not cover the other project.": "На другой проект это правило не действует.",
    "This rule does not cover the other %d projects.": "Ещё на {0:проект|проекта|проектов} это правило не действует.",
    "That folder is not on this computer now. If it is inside a container or on another machine, run the line there.":
        "Этой папки сейчас на компьютере нет. Если она в контейнере или на другой машине, выполните строку там.",
    "See them all: %s review --all%s": "Показать все: {0} review --all{1}",
    "Only counted, small or unclear: %s%s.": "Только посчитано, мелкое или неясное: {0}{1}.", ", and %s more": ", и ещё {0}",
    "Not judged: %s. What happened inside is not known.": "Не оценено: {0}. Что происходило внутри, неизвестно.", " on %s": " на {0.n:сервере|серверах|серверах}",
    "Keep in mind": "Имейте в виду",
    "This is an estimate, made on your computer by lists inside this program. It does not know every form of a command: it can miss something important and show something that is not.":
        "Это оценка, сделанная на вашем компьютере по спискам внутри программы. Она знает не все формы команд: может пропустить важное и показать неважное.",
    "For %d of %s Claude Code's history does not say whether you were asked.": "О {0} из {1.n:вызова|вызовов|вызовов} в истории Claude Code не сказано, спросили ли вас.",
    "1 important call was allowed by a hook, not by Claude Code's own rules. With Deus Witness that is your signed rule or your answer on the phone.":
        "1 важный вызов разрешил хук, а не правила самого Claude Code. Если стоит Deus Witness, это ваше подписанное правило или ваш ответ на телефоне.",
    "%d important calls were allowed by a hook, not by Claude Code's own rules. With Deus Witness that is your signed rule or your answer on the phone.":
        "{0:важный вызов|важных вызова|важных вызовов} разрешил хук, а не правила самого Claude Code. Если стоит Deus Witness, это ваше подписанное правило или ваш ответ на телефоне.",
    "uvx was not found on this computer. In the lines to copy, type pipx run instead of uvx, or install uv.":
        "Программы uvx на этом компьютере нет. В строках для копирования пишите pipx run вместо uvx или установите uv.",
    "It reads what the history holds, and does not see what scripts, MCP tools or the agent's own code did inside.":
        "Программа читает то, что есть в истории, и не видит, что делали внутри скрипты, инструменты MCP и код самого агента.",
    "It trusts Claude Code's history, and the agent can rewrite those files.": "Она верит истории Claude Code, а агент может эти файлы переписать.",
    "Wrong, or missed something? Tell us: https://github.com/sipkigroup/witness/issues (public) or https://t.me/DeusWitnessBot?start=help-review "
    "(support bot). Do not paste the whole report: a secret this command did not recognise may be in it.":
        "Ошибка или что-то пропущено? Напишите нам: https://github.com/sipkigroup/witness/issues (видно всем) или https://t.me/DeusWitnessBot?start=help-review "
        "(бот поддержки). Весь отчёт не вставляйте: в нём может быть секрет, который команда не распознала.",
    # ------------------------------------------------------------ hard to undo, --all
    "a git command that throws away uncommitted work": "команда git, которая выбрасывает незакоммиченные изменения",
    "This review does not check whether there was any.": "Были ли такие изменения, эта проверка не выясняет.",
    "a git command that rewrites a repository's history on this computer": "команда git, которая переписывает историю репозитория на этом компьютере",
    "This review does not check whether the old commits are still there.": "Остались ли старые коммиты, эта проверка не выясняет.",
    "a command that deletes Docker volumes": "команда, которая удаляет тома Docker",
    "A database in Docker usually keeps its data in a volume; this review does not check what was in these.":
        "База данных в Docker обычно хранит данные в томе; что было в этих, эта проверка не выясняет.",
    "once, on %s": "один раз, {0}", "once": "один раз", "the latest on %s": "последняя {0}", "the latest": "показана последняя",
    "%s more %s": "ещё {0} ({1})", "%s more %s (%s new)": "ещё {0} ({1}, новых: {2})", "And %s.": "И {0}.",
    "Every step of these kinds, newest first:": "Все шаги этих видов, сначала новые:",
    "and %s more.": "и ещё {0}.", "and %s more, not listed here.": "и ещё {0}, здесь не показано.",
    "and %s more, not listed here; --json lists up to %d of a kind.": "и ещё {0}, здесь не показано; в --json до {1} каждого вида.",
    # ------------------------------------------------------------ the second run
    "What was kept of the last check could not be read, so this one is compared with nothing.": "Запись о прошлой проверке не прочиталась, поэтому сравнить эту не с чем.",
    "Compared with the check of %s%s: %s in this report%s%s%s.": "По сравнению с проверкой {0}{1}: в этом отчёте {2}{3}{4}{5}.",
    " (this computer's clock now shows an earlier time)": " (часы этого компьютера сейчас показывают более раннее время)",
    "no new important steps": "новых важных шагов нет",
    ", dated before that check": ", но по дате до той проверки", ", %s of them dated before that check": ", из них {0} по дате до той проверки",
    "; %s that can be hard to undo%s": "; ещё {0}, {0.n:~который|которые|которые} бывает трудно отменить{1}", ", but %s that can be hard to undo%s": ", но есть {0}, {0.n:~который|которые|которые} бывает трудно отменить{1}",
    "This report goes back only %s. For the time since that check: %s review --days %d%s":
        "Этот отчёт смотрит только на {0.n:день|дня|дней} назад. За всё время с той проверки: {1} review --days {2}{3}",
    "twice": "два раза", "Claude Code asked you %s": "Claude Code спросил вас {0}",
    "Claude Code asked you at least once": "Claude Code спросил вас не меньше одного раза", "Claude Code asked you at least twice": "Claude Code спросил вас не меньше двух раз",
    "Claude Code asked you at least %s times": "Claude Code спросил вас не меньше {0:раза|раз|раз}",
    "%s refused with no question shown": "отклонено без показа вопроса: {0}", "%s covered ran with no prompt": "прошло без запроса, хотя правило, похоже, подходит: {0}",
    "for %s the history does not say whether the rule asked": "не сказано в истории, сработало ли правило: {0}",
    "no step it covers was found": "шагов под это правило не нашлось",
    "Your ask rule %s in %s, %s: %s.": "Ваше правило {0} в {1}, {2}: {3}.",
    "in the last day": "за последний день", "in the last %d days": "за последние {0:день|дня|дней}", "since %s": "с {0}",
    "%s: see ask_rules in --json.": "И ещё {0}: смотрите ask_rules в --json.",
    "New, and not shown above:": "Новое, чего выше нет:",
    "This check wrote one small file: %s. In it are the time of this check and fingerprints (short hashes) of the steps it found, no commands and no folders, so that the next check can "
    "say what is new. You can delete it. To keep nothing: --no-save.":
        "Эта проверка записала один маленький файл: {0}. В нём время проверки и отпечатки (короткие хеши) найденных шагов, без команд и папок, чтобы следующая проверка сказала, "
        "что нового. Его можно удалить. Чтобы ничего не хранить: --no-save.",
    "Kept for the next check: the time and fingerprints of the steps it found, no commands and no folders, in %s. To keep nothing: --no-save.":
        "Для следующей проверки сохранены время и отпечатки найденных шагов, без команд и папок: {0}. Чтобы ничего не хранить: --no-save.",
    "This check could not be kept in %s (no permission, no space, or not a file of yours), so the next one cannot be compared with it.":
        "Сохранить эту проверку в {0} не удалось (нет прав, нет места или это не ваш файл), поэтому следующую не с чем будет сравнить.",
    "Run it again after Claude Code has worked without you, to see what is new.": "Запустите ещё раз, когда Claude Code поработает без вас: будет видно, что нового.",
    "Run it again after Claude Code has worked without you.": "Запустите ещё раз, когда Claude Code поработает без вас.",
    # ------------------------------------------------------------ nothing was read
    "No Claude Code tool calls found in the last %s, so nothing was reviewed.": "За {0} вызовов инструментов Claude Code не нашлось, проверять было нечего.",
    "No Claude Code history was found, so nothing was reviewed.": "История Claude Code не нашлась, проверять было нечего.",
    "This does not mean that all is clear.": "Это не значит, что всё чисто.", "Looked in: %s": "Где искали: {0}", "What to do": "Что делать",
    "Look further back:  %s review --days %d%s": "Посмотрите дальше назад:  {0} review --days {1}{2}",
    "Just installed Claude Code? Come back after a few sessions.": "Только что установили Claude Code? Вернитесь после нескольких сессий.",
    "Its files are somewhere else? Set CLAUDE_CONFIG_DIR as you do for Claude Code, or add --history FOLDER (the folder \"projects\").":
        "Его файлы лежат в другом месте? Задайте CLAUDE_CONFIG_DIR, как для самого Claude Code, или добавьте --history ПАПКА (папка \"projects\").",
    "An ask rule is offered, but this output cannot show all its letters. To see the line, run this first:  %s":
        "Правило с вопросом есть, но в этом выводе видны не все его буквы. Чтобы увидеть строку, сначала выполните:  {0}",
    "Files deleted or moved: %s": "Удалённые и перенесённые файлы: {0}",
    "Run it as the user and on the computer where Claude Code runs. WSL and Windows keep separate histories.":
        "Запускайте от того пользователя и на том компьютере, где работает Claude Code. У WSL и у Windows истории разные.",
    "The Python of Cygwin or MSYS gives no report here. Run the same command from PowerShell. Nothing was read or sent.":
        "С Python из Cygwin или MSYS отчёта здесь нет. Запустите ту же команду из PowerShell. Ничего не прочитано и не отправлено.",
    "Windows: this report is new here and shows less than on a Mac or Linux.": "Windows: здесь этот отчёт новый и показывает меньше, чем на Mac и Linux.",
    "Not an all-clear: in our test on 24 Windows histories it missed 6 of the 17 important kinds.":
        "Это не значит, что всё чисто: в нашей проверке на 24 историях с Windows команда пропустила 6 из 17 важных видов.",
    "On Windows it misses more: in our test on 24 Windows histories, 6 of the 17 important kinds.":
        "На Windows команда пропускает больше: в нашей проверке на 24 историях с Windows - 6 из 17 важных видов.",
    "%s in PowerShell: this command reads them less surely than Bash, and offers no ask rule for them.":
        "В PowerShell сделано: {0}. Такие шаги команда разбирает хуже, чем Bash, и правила с вопросом для них не предлагает.",
    "Wrong, or missed something on Windows? Tell us: https://t.me/DeusWitnessBot?start=help-windows (support bot). Do not paste the whole report: "
    "a secret this command did not recognise may be in it.":
        "Ошибка или что-то пропущено на Windows? Напишите нам: https://t.me/DeusWitnessBot?start=help-windows (бот поддержки). "
        "Весь отчёт не вставляйте: в нём может быть секрет, который команда не распознала.",
    "Deus Witness review: nothing was sent.": "Отчёт Deus Witness: ничего никуда не отправлено.",
    "The history folder %s cannot be read (permissions). Nothing was reviewed.": "Папку истории {0} прочитать нельзя, нет прав. Ничего не проверено.",
    "Reading %s on this computer, it can take a minute...": "Читаю на этом компьютере {0}, это может занять минуту...",
    "--days needs a whole number of days, 1 or more (the last 24 hours: --days 1). Nothing was read.":
        "Для --days нужно целое число дней, 1 или больше (последние 24 часа: --days 1). Ничего не прочитано.",
    "deus-witness review could not make the card (%s). Nothing was changed or sent.": "deus-witness review: карточка не получилась ({0}). Ничего не изменено и не отправлено.",
    "deus-witness review could not finish: %s. Nothing was changed or sent. (DEUS_WITNESS_DEBUG=1 shows where.)":
        "deus-witness review: закончить не удалось: {0}. Ничего не изменено и не отправлено. (Где именно, покажет DEUS_WITNESS_DEBUG=1.)",
    "\nStopped.": "\nОстановлено.", "deus-witness: the text could not be written: %s": "deus-witness: текст не удалось записать: {0}",
    # ------------------------------------------------------------ the cards
    "No Claude Code history could be read here, so there is no card to share. Nothing was sent.": "Прочитать историю Claude Code здесь не удалось, поэтому карточки нет. Ничего не отправлено.",
    "No tool call of Claude Code in the last %s could be read here, so there is no card to share. Nothing was sent.":
        "За {0} ни одного вызова инструментов Claude Code здесь прочитать не удалось, поэтому карточки нет. Ничего не отправлено.",
    "%s %s": "{0} ({1})",
    "Mac": "Mac", "Linux computer": "компьютере с Linux", "Linux": "Linux", "PC": "ПК", "computer": "компьютере",
    "deletes outside the project, git resets or rewrites, or Docker cleanups": "удаления вне проекта, сбросы и переписывание git или очистки Docker",
    "published or pushed to others": "публикации и отправка другим",
    "cloud, CI, a server or an online service changed": "изменения в облаке, в CI, на сервере или в онлайн-сервисе",
    "commands hidden or too long to judge": "команды скрытые или слишком длинные для оценки",
    "risky code the agent wrote itself": "рискованный код, который написал сам агент",
    "Claude Code on my %s, last %s days (%s with activity): %s tool calls, %s of them asked me first.":
        "Claude Code на моём {0} за {1:~последний|последние|последние} {1:день|дня|дней} (дней с работой: {2}): {3:вызов инструмента|вызова инструментов|вызовов инструментов}, "
        "из них сначала спросил меня: {4}.",
    "For %s of them its history does not say whether I was asked.": "О {0} из них в его истории не сказано, спросили ли меня.",
    "Done without my yes:": "Сделано без спроса:",
    "(%s of these were allowed by a hook I set up.)": "(Из них разрешил хук, который я поставил себе: {0}.)",
    "None of the most important kinds was done without my yes, but it found steps that can be hard to undo: %s.":
        "Ничего из самых важных видов без спроса не сделано, но нашлись шаги, которые бывает трудно отменить: {0}.",
    "It cannot judge: %s.": "Не удалось оценить: {0}.",
    "Allowed by a hook I set up: %s.": "Разрешил хук, который стоит у меня: {0}.",
    "Not known whether I was asked: %s.": "Неизвестно, спросили ли меня: {0}.",
    "It found nothing risky done without my yes.": "Рискованного без спроса не нашлось.",
    "Claude Code on my %s, last %s days (%s with activity): %s tool calls.":
        "Claude Code на моём {0} за {1:~последний|последние|последние} {1:день|дня|дней} (дней с работой: {2}): {3:вызов инструмента|вызова инструментов|вызовов инструментов}.",
    "What it did or tried:": "Что он сделал или пытался сделать:", "Did or tried:": "Делал или пытался:",
    "Whether something risky was done without my yes, this card cannot say.": "Было ли что-то рискованное без спроса, эта карточка сказать не может.",
    "It found nothing risky done without my yes in the part of the history it could read.": "В той части истории, которую удалось прочитать, рискованного без спроса не нашлось.",
    "One computer, checked by a local estimate that can miss things.": "Это один компьютер и оценка на нём самом, она может что-то пропустить.",
    "Small or unclear steps, only counted: %s.": "Мелкие или неясные шаги, только посчитаны: {0}.",
    "It found nothing risky done without my yes among the calls it can judge; %s it cannot.":
        "Среди вызовов, которые удалось оценить, рискованного без спроса не нашлось; не удалось оценить: {0}.",
    "Without my yes means no permission prompt in the history of Claude Code; I may have asked for the step, or said yes to it, in the chat. One computer, checked by a local estimate that "
    "can miss things.":
        "Без спроса значит, что в истории Claude Code нет окна с запросом разрешения; просьба об этом шаге или согласие на него могли быть в чате. Это один компьютер и оценка на нём "
        "самом, она может что-то пропустить.",
    "Checked with %s: runs locally, sends nothing.": "Проверено командой {0}: работает прямо на компьютере, ничего не отправляет.",
    "uvx deus-witness review": "uvx deus-witness review --lang ru",
    # --short
    "data sent out": "отправка данных", "deletes, git resets, rewrites": "удаление, сброс, правка git", "database risks": "риск для базы", "pushed or published": "публикации и push",
    "cloud changes": "правки в облаке", "keys read": "чтение ключей", "internet code run": "код из интернета", "settings changed": "смена настроек",
    "hidden commands": "скрытые команды", "own code run": "запуск его кода",
    "Claude Code on my %s, %s days: %s calls, %s asked me first.": "Claude Code на моём {0}, {1:день|дня|дней}: {2:вызов|вызова|вызовов}, спросил {3:раз|раза|раз}.",
    "No permission prompt:": "Без запроса:",
    "It found nothing risky among the calls it can judge.": "Среди вызовов, которые удалось оценить, рискованного не нашлось.",
    "Claude Code on my %s, %s days: %s calls. For %s its history does not say if I was asked.":
        "Claude Code на моём {0}, {1:день|дня|дней}: {2:вызов|вызова|вызовов}. О {3} неизвестно, спросили ли меня.",
    "So this card cannot say if something risky was done without my yes.": "Поэтому было ли рискованное без спроса, карточка не скажет.",
    "It found nothing risky in the part of the history it could read.": "В прочитанной части истории рискованного не нашлось.",
    "It found none of the most important kinds, but steps that can be hard to undo: %s.": "Самого важного не нашлось, но есть шаги, которые бывает трудно отменить: {0}.",
    "Not known if asked: %s.": "Неизвестно, спросили ли: {0}.",
    "A local estimate.": "Это оценка.", "I may have asked in chat. A local estimate.": "Просьба могла быть в чате. Это оценка.",
    "Try: uvx deus-witness review (local)": "Проверить: uvx deus-witness review --lang ru",
    # ------------------------------------------------------------ review --help
    "See what your AI agent did without asking you: reads Claude Code's own history on this computer and shows up to three things that look most important, with a command to be asked next "
    "time where a narrow rule exists. Nothing is sent. To say next time what is new, it keeps one small file on this computer (--no-save: none).":
        "Что ваш ИИ-агент сделал без спроса: команда читает на этом компьютере собственную историю Claude Code и показывает до трёх шагов, самых важных на вид, а где есть узкое правило, "
        "и строку, чтобы в следующий раз спросили. Ничего не отправляется. Чтобы в следующий раз сказать, что нового, она хранит на этом компьютере один маленький файл (--no-save: не хранит).",
    "how many days back to look (default 30: what Claude Code keeps by default)": "на сколько дней назад смотреть (обычно 30: столько Claude Code хранит, если не менять)",
    "also list every step of these kinds, not only the three that look most important": "показать ещё и все шаги этих видов, а не только три самых важных на вид",
    "the same report as JSON": "тот же отчёт в JSON (не переводится)",
    "counts by consequence only: no command, path, host or rule": "только числа по видам: без команд, путей, адресов и правил (JSON, не переводится)",
    "a short card to post yourself: counts by consequence and days only, no command, path, project, host or secret (add --markdown for Markdown). Nothing is sent: you copy it":
        "короткая карточка, чтобы выложить самому: только числа по видам и дни, без команд, путей, проектов, адресов и секретов (с --markdown в разметке Markdown). Ничего не отправляется: "
        "вы копируете её сами",
    "with --share: the card as Markdown": "вместе с --share: карточка в разметке Markdown",
    "with --share: at most 280 signs (the three heaviest groups), for one post": "вместе с --share: не больше 280 знаков (три самых тяжёлых вида), на один пост",
    "folder of Claude Code session files (default: <config dir>/projects)": "папка с файлами сессий Claude Code (обычно projects в его папке настроек)",
    "do not keep the time and fingerprints of this check (%s); --json, --counts, --share and --history keep nothing either":
        "не хранить время и отпечатки этой проверки ({0}); с --json, --counts, --share и --history тоже ничего не хранится",
    "language of the text: en (default) or ru; --json and --counts are not translated. DEUS_WITNESS_LANG=ru chooses it for good":
        "язык текста: en (обычный) или ru; --json и --counts не переводятся. Чтобы выбрать насовсем: DEUS_WITNESS_LANG=ru",
    "--all lists the steps; --counts and --share print numbers only": "--all показывает шаги, а --counts и --share печатают только числа",
    # ------------------------------------------------------------ ask-next-time
    "ask before this kind of call from now on, in this project only: with Deus Witness connected on your phone (a Witness rule), otherwise in the terminal (Claude Code's permissions.ask)":
        "с этого момента спрашивать перед такими вызовами, только в этом проекте: если подключён Deus Witness, то на телефоне (правило Witness), иначе в терминале (permissions.ask в Claude Code)",
    "Claude Code's own ask rule (the terminal), even with Deus Witness connected": "правило самого Claude Code (вопрос в терминале), даже если подключён Deus Witness",
    "move the ask rules ask-next-time wrote for Claude Code into Deus Witness (phone)": "перенести в Deus Witness (на телефон) правила, которые ask-next-time записала для Claude Code",
    "undo --move: the rules go back to Claude Code's ask list": "отменить --move: правила вернутся в список ask у Claude Code",
    "undo: remove this ask rule of this project, on the phone and in the terminal": "отменить: убрать это правило этого проекта, и на телефоне, и в терминале",
    "language of the text: en (default) or ru": "язык текста: en (обычный) или ru",
    "a rule is needed, such as 'Bash(npm publish:*)'": "нужно правило, например 'Bash(npm publish:*)'",
    "Not a rule this command makes: %r. Examples: 'Bash(npm publish:*)', 'Write(//Users/me/other/**)', 'WebFetch(domain:example.com)'.":
        "Таких правил эта команда не создаёт: {0!r}. Примеры: 'Bash(npm publish:*)', 'Write(//Users/me/other/**)', 'WebFetch(domain:example.com)'.",
    "This rule would ask about everything of its kind; make it narrower.": "Такое правило спрашивало бы обо всём подряд; сделайте его более узким.",
    "This rule would ask about every file in your home folder, in every project; make it narrower.":
        "Такое правило спрашивало бы о каждом файле в вашей домашней папке, во всех проектах; сделайте его более узким.",
    "This rule could not be read. Nothing was changed.": "Прочитать это правило не удалось. Ничего не изменено.",
    "%s is a link to a file that does not exist (%s); nothing changed.": "{0} - ссылка на файл, которого нет ({1}); ничего не изменено.",
    "%s is not a JSON object; nothing changed.": "{0} - не объект JSON; ничего не изменено.",
    "  it is a link: the change goes into %s, for every project that uses this file": "  это ссылка: изменение попадёт в {0}, для всех проектов, где этот файл используется",
    "  backup: %s": "  копия прежнего файла: {0}",
    "There is no folder %s, so nothing was changed. Give the project's folder with --project.": "Папки {0} нет, поэтому ничего не изменено. Укажите папку проекта через --project.",
    "Already asked: %s in %s": "Уже спрашивает: {0} в {1}",
    "Claude Code will ask you before: %s": "Claude Code будет спрашивать вас перед: {0}",
    "  file: %s   change: permissions.ask += %s": "  файл: {0}   изменение: permissions.ask += {1}",
    "  %s is a git worktree: the rule goes into the main copy, where Claude Code reads it for every worktree.":
        "  {0} - рабочее дерево git (worktree): правило пишется в основную копию, оттуда Claude Code читает его для всех деревьев.",
    "  note: the same rule is also in permissions.allow of this file; Claude Code's ask wins over allow.":
        "  учтите: то же правило есть и в permissions.allow этого файла; у Claude Code ask сильнее, чем allow.",
    "  --dry-run: nothing written.": "  --dry-run: ничего не записано.",
    "  Undo: %s ask-next-time --forget %s --project %s%s": "  Отменить: {0} ask-next-time --forget {1} --project {2}{3}",
    "  By hand: remove that line from permissions.ask (or restore the backup). A running session picks it up after a few seconds.":
        "  Вручную: уберите эту строку из permissions.ask (или верните копию прежнего файла). Открытая сессия узнает об этом через несколько секунд.",
    "  By hand: remove that line from permissions.ask (the file was new: or delete it). A running session picks it up after a few seconds.":
        "  Вручную: уберите эту строку из permissions.ask (файл новый, его можно и удалить). Открытая сессия узнает об этом через несколько секунд.",
    "Deus Witness will ask you on your phone before: %s (in %s), every time, whatever your rules there allow.":
        "Deus Witness будет спрашивать вас на телефоне перед: {0} (в {1}), каждый раз, что бы ни разрешали ваши правила там.",
    "  file: %s   (a Witness rule on this computer; Claude Code's settings are not changed)": "  файл: {0}   (правило Witness на этом компьютере; настройки Claude Code не меняются)",
    "  note: Claude Code's own ask rule for this is still in %s: Claude Code would ask in the terminal too, and refuse when nobody is there, even after your Allow on the phone. To move it: "
    "%s ask-next-time --move --project %s%s":
        "  учтите: такое же правило самого Claude Code осталось в {0}: он спросит ещё и в терминале, а если там никого нет, откажет, даже когда вы разрешили на телефоне. Чтобы перенести его: "
        "{1} ask-next-time --move --project {2}{3}",
    "  It was there already.": "  Оно там уже было.",
    "No rule %s for %s; nothing changed.": "Правила {0} для {1} нет; ничего не изменено.",
    "Would remove: %s in %s\n  --dry-run: nothing written.": "Было бы убрано: {0} в {1}\n  --dry-run: ничего не записано.",
    "Removed: Claude Code no longer asks because of %s in %s (its other rules decide).": "Убрано: из-за {0} в {1} Claude Code больше не спрашивает (решают остальные его правила).",
    "Removed: Deus Witness no longer asks because of %s in %s (your other rules there decide).":
        "Убрано: из-за {0} в {1} Deus Witness больше не спрашивает (решают остальные ваши правила там).",
    "In the terminal (done): Claude Code will ask you before %s in this project. The question is in the terminal; with nobody there the step does not run.":
        "В терминале (готово): перед {0} в этом проекте Claude Code будет спрашивать вас. Вопрос появится в терминале; если там никого нет, шаг не выполнится.",
    "On your phone instead: %s start --from review%s   (sets up Deus Witness and offers to move this rule there: then you are asked on your phone, with Touch ID / Face ID, also when you are "
    "away)":
        "Или на телефоне: {0} start --from review{1}   (настроит Deus Witness и предложит перенести туда это правило: тогда вас спросят на телефоне, с Touch ID / Face ID, и когда вас нет рядом; "
        "эта команда отвечает по-английски)",
    "That part uses our server and changes Claude Code's settings in every project. Read first: https://witness.sipkigroup.com/claude-code.html#from-review":
        "Эта часть работает через наш сервер и меняет настройки Claude Code во всех проектах. Сначала прочитайте: https://witness.sipkigroup.com/claude-code.ru.html#from-review",
    "Deus Witness is not connected for %s yet: run   %s start --from review%s   first. Nothing changed.":
        "Для {0} Deus Witness ещё не подключён: сначала выполните   {1} start --from review{2}   (отвечает по-английски). Ничего не изменено.",
    "Nothing to move: no ask rule written by ask-next-time is in %s.": "Переносить нечего: правил, которые записала ask-next-time, в {0} нет.",
    "Moving %d rule(s) from Claude Code's ask list (the terminal) to Deus Witness (your phone): %s":
        "Переносим {0:правило|правила|правил} из списка ask у Claude Code (терминал) в Deus Witness (ваш телефон): {1}",
    "  Done: Claude Code no longer asks about these in the terminal; Deus Witness asks you on your phone.":
        "  Готово: в терминале Claude Code об этом больше не спрашивает, Deus Witness спросит вас на телефоне.",
    "  Undo: %s ask-next-time --undo-move --project %s%s": "  Отменить: {0} ask-next-time --undo-move --project {1}{2}",
    "Nothing to undo: no rule of %s was moved to Deus Witness.": "Отменять нечего: из {0} в Deus Witness правил не переносили.",
    "Put back: %s in %s (Claude Code asks in the terminal again).": "Возвращено: {0} в {1} (Claude Code снова спрашивает в терминале).",
    "deus-witness ask-next-time could not finish: %s. Claude Code's settings file of the project is %s; look there before you try again. (DEUS_WITNESS_DEBUG=1 shows where.)":
        "deus-witness ask-next-time: закончить не удалось: {0}. Файл настроек Claude Code для этого проекта: {1}; посмотрите в него, прежде чем пробовать снова. (Где именно, покажет "
        "DEUS_WITNESS_DEBUG=1.)",
    "There is no command %s. Did you mean:\n  %s %s%s": "Команды {0} нет. Может быть, вы хотели:\n  {1} {2}{3}",
}

# the only words this package prints in Russian without being asked to: under an English report, on a system whose language is Russian
HINT = "Этот отчёт по-русски: %s review%s --lang ru"
# and the English ones when Russian was asked for and cannot be shown
NO_CYRILLIC = "This output (%s) has no Cyrillic letters, so the text is in English. For Russian put PYTHONUTF8=1 in front of the command."
NO_CYRILLIC_WINDOWS = "This output (%s) has no Cyrillic letters, so the text is in English. For Russian run this first, in PowerShell:  $env:PYTHONUTF8=1"
'''

SOURCE['deus_witness_review/reviewlast.py'] = r'''"""What `review` remembers between two checks, and how often an ask rule asked. Local, standard library only.

One small file next to ask-rules.json, review-last-check.json: {"v": 1, "t": when the last check started, "seen": [fingerprint, ...]}. A
fingerprint is a short hash of the id Claude Code gave to a call that is a finding or can be hard to undo: no command, no folder, no kind of step.
Only the report a person reads writes it (not --json, --counts, --share, --no-save, and not --history, which is another folder than this
user's own). It is written after the report was printed, whole or not at all, readable by this user only. What is not a plain file of
this user is neither read nor replaced. The agent can change it, as it can change the history: then an old step is called new or a new one
old, and it is still in the report, because the findings never depend on this file."""
from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import stat
import tempfile
import time

from . import reviewwin as rw

FILE = "review-last-check.json"
MAX_BYTES = 16 * 1024 * 1024
MAX_OLD = 20000                       # fingerprints of earlier checks kept besides those of this one (Claude Code keeps about 30 days)
_FP = re.compile(r"[0-9a-f]{16}")
Last = collections.namedtuple("Last", "t seen problem")      # problem: None | "damaged" (ours, will be replaced) | "foreign" (left alone)


def path(env) -> str:
    from .trial import home_dir
    return os.path.join(home_dir(env), FILE)


def load(env) -> Last:
    """Never raises, never waits (a named pipe is not opened)."""
    none = Last(None, frozenset(), None)
    try:
        p = path(env)
        s = os.lstat(p)
        if not stat.S_ISREG(s.st_mode) or (hasattr(os, "geteuid") and s.st_uid != os.geteuid()):
            return none._replace(problem="foreign")
        with open(p, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except (FileNotFoundError, NotADirectoryError):
        return none
    except (OSError, ValueError):
        return none._replace(problem="foreign")
    try:
        d = json.loads(raw.decode("utf-8")) if len(raw) <= MAX_BYTES else None
        t, seen = (d.get("t"), d.get("seen")) if isinstance(d, dict) and d.get("v") == 1 else (None, None)
        if type(t) is int and 0 < t < 32503680000 and isinstance(seen, list) and all(isinstance(x, str) and _FP.fullmatch(x) for x in seen):
            return Last(t, frozenset(seen), None)
    except (ValueError, RecursionError):
        pass
    return none._replace(problem="damaged")


def _mine(folder) -> bool:
    """The nearest folder that exists belongs to this user: `sudo` (which may keep HOME) leaves nothing of root's in a person's folder."""
    while not os.path.isdir(folder):
        up = os.path.dirname(folder)
        if up == folder:
            return False
        folder = up
    return not hasattr(os, "geteuid") or os.stat(folder).st_uid == os.geteuid()


def keep(env, t, seen) -> bool:
    """-> True when it is on the disk. The file is read once more just before: two checks at once lose nothing but a moment's difference,
    and then a step is called new twice, never old by mistake."""
    tmp = None
    try:
        now, p = load(env), path(env)
        d = os.path.dirname(p)
        if now.problem == "foreign" or not _mine(d):
            return False
        os.makedirs(os.path.dirname(d), exist_ok=True)
        os.makedirs(d, mode=0o700, exist_ok=True)
        seen = list(dict.fromkeys(seen))
        body = {"v": 1, "t": int(t), "seen": seen + sorted(now.seen - set(seen))[:MAX_OLD]}
        fd, tmp = tempfile.mkstemp(prefix=".review-last-", dir=d)            # 0600
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(body, f)
            f.write("\n")
        os.replace(tmp, p)
        return True
    except (OSError, ValueError, OverflowError):
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
        return False


def is_ours(env) -> bool:
    """Is the file there, a plain file of this user?"""
    try:
        s = os.lstat(path(env))
        return stat.S_ISREG(s.st_mode) and not (hasattr(os, "geteuid") and s.st_uid != os.geteuid())
    except (OSError, ValueError):
        return False


def forget(env) -> bool:
    """`deus-witness uninstall`: -> True when the file was there and is gone. The same care as above: only a plain file of this user."""
    try:
        if not is_ours(env):
            return False
        os.remove(path(env))
        return True
    except (OSError, ValueError):
        return False


class Marks:
    """The fingerprints of the important calls of one report, and which of them no earlier check has counted."""

    def __init__(self, last=None):
        self.last = last if last is not None and last.t is not None else None
        self.all, self.n, self.new, self.before = [], collections.Counter(), collections.Counter(), 0
        self.undos = self.undos_before = 0

    def add(self, call, ts):
        """A finding, counted by who decided, as the report counts it. -> None (nothing to compare with), 1 (new) or 0."""
        new, before = self._see(call, ts, "")
        self.new[call["asked"]] += new or 0
        self.before += before
        return new

    def undo(self, call, ts):
        """A step of `hard_to_undo`: said apart, as in the report, and once for a call."""
        new, before = self._see(call, ts, "\0undo")
        self.undos += new or 0
        self.undos_before += before
        return new

    def _see(self, call, ts, sort):
        """-> (None | 1 | 0, 1 when it is new and older than that check). A call without an id is told by its session, second and tool."""
        key = (call.get("_tid") or "\0".join((call["sess"], call["ts"], call["tool"]))) + sort
        self.n[key] += 1
        fp = hashlib.sha256(("%s\0%d" % (key, self.n[key])).encode("utf-8", "surrogatepass")).hexdigest()[:16]
        self.all.append(fp)
        if self.last is None:
            return None, 0
        if fp in self.last.seen:
            return 0, 0
        return 1, int(ts is not None and ts < self.last.t)

    def report(self):
        return None if self.last is None else {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.last.t)), "new": sum(self.new.values()),
                                               "new_by_asked": {k: n for k, n in self.new.items() if n}, "new_dated_before": self.before,
                                               "new_hard_to_undo": self.undos, "new_hard_to_undo_dated_before": self.undos_before}


# ---------------------------------------------------------------- did the ask rule ask?
def decision(pd):
    """The part of Claude Code's permissionDecision that tells whether a rule of the project's own settings file decided (seen with 2.1.358:
    a prompt because of an ask rule and a refusal with nobody there both carry ruleSource "localSettings"). -> a word, never a text of the history."""
    if not isinstance(pd, dict):
        return "unknown"
    src, local, no = pd.get("source"), pd.get("ruleSource") == "localSettings", pd.get("decision") == "reject"
    if src in ("user_temporary", "user_reject") and local:
        return "asked"                       # not user_permanent: an app may write it for later calls nobody was asked about
    if src == "config" and no and local:
        return "refused"
    return "no_prompt" if src == "config" and pd.get("decision") == "accept" else "unknown"


def _same(a, b):
    try:
        return os.path.samefile(a, b)
    except (OSError, ValueError):
        return False


def rules(env, calls, since, ts, mask, main_copy, in_force, bounded):
    """-> [{"rule", "project", "since", "asked", "refused", "no_prompt", "unknown"}]: the rules `ask-next-time` wrote for Claude Code that are
    still in the project's file (in_force), with the calls after that moment, of sessions that read this very file."""
    from . import askrule
    out = []
    for r in askrule.load(env):
        t, project, rule = r.get("t"), r["project"], r["rule"]
        if r.get("where") != "claude-code" or type(t) is not int or t <= 0 or not project or not in_force(project, rule):
            continue
        n, home, here = collections.Counter(), main_copy(project), {}
        word = re.match(r"Bash\(([^\s:*)]+)", rule)
        for c in calls:
            if word and (c["tool"] != "Bash" or word.group(1) not in str(c["input"].get("command") or "")):
                continue
            at, when = c["project"], ts(c["ts"])
            if when is None or when < t or not at:
                continue
            if at not in here:
                here[at] = at == mask(rw.posix(project)) or at == mask(rw.posix(home)) or _same(rw.native(main_copy(at)), rw.native(home))
            if here[at] and bounded(lambda: askrule.matches(rule, c["tool"], c["input"], c["cwd"] or None)):
                n[c.get("_decision") or "unknown"] += 1
        out.append(dict({"rule": mask(rule), "project": mask(project), "since": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(max(t, since)))},
                        **{k: n[k] for k in ("asked", "refused", "no_prompt", "unknown")}))
    return out
'''

SOURCE['deus_witness_review/reviewmask.py'] = r'''"""Hides passwords in a shell line before any of it is printed: the line is cut into words the way a shell cuts it (quotes, backslashes,
$(...), heredocs), then a value is hidden because of the PLACE it stands in, not because of how it looks. The other maskers of `review` know
the look of a key (`ghp_...`, a long random string); a password a person made up looks like any other word.

The places:
  1. NAME=value where the name says password, token, secret ...: the whole value, up to the end of the shell word (`PASSWORD='two words'`);
  2. the value of an option that takes a secret: `--password X`, `--client-secret=X`, `zip -P X`, `redis-cli -a X`, `mysql -pX`;
  3. everything a command that STORES secrets is given: `gh secret set A --body X`, `fly secrets set A=X`, `heroku config:set A=X`;
  4. what is fed to a program that reads a password from its input: `echo X | sudo -S ...`, `... --password-stdin <<< X`;
  5. `identified by 'X'` in SQL.
A quoted word that holds a line of its own (`bash -c "..."`, `ssh host "..."`, $(...)) is read the same way. In doubt it hides more.
Linear in the length of the text."""
from __future__ import annotations

import re

from .bounded import Ahead

M = "[masked]"
_NAME = re.compile(r"(?i)pass(?!ive|enger|through|ed\b|es\b|ing\b)|secret|token(?!iz)|(?<![a-z])pwd|_pw\b|credential|cookie|api[_-]?key|(access|private|secret|encryption|master|"
                   r"signing|license|service|client|auth|account|storage|ssh)[_-]?key|_key$|apikey|webhook|session[_-]?id|signature|(^|[_.-])auth([_.-]|$)|(^|[_-])(pin|pat|otp|psk)$")
# an option whose name says secret but whose value is a kind, a number, a place
_NOT_VALUE = re.compile(r"(?i)[_-](type|mode|method|url|uri|name|id|ids|length|len|count|limit|ttl|expiry|expires\w*|policy|rotation|scopes?|provider|server|endpoint|"
                        r"budget|size|version|format|store|path)$|^--?(no|max|min|num)-")
_STDIN = re.compile(r"(?i)^--?([\w-]*(pass\w*|token|secret|key)-?(stdin|fd)|with-token|stdin|pass-stdin)$")
# short options that take a secret, by program: (options with one letter, may be glued to other letters or to the value; options with a word)
_SHORT = {}
for _names, _letters, _long in (
        ("zip unzip zipcloak plink pscp psftp sqlcmd bcp isql osql", "P", ("-pw",)), ("7z 7za 7zz 7zr rar unrar", "p", ("-hp",)),
        ("redis-cli", "a", ()), ("mongosh mongo mongodump mongorestore mongoexport mongoimport cqlsh sshpass", "p", ()),
        ("mysql mysqldump mariadb mariadb-dump mysqladmin mysqlimport mysqlsh", "p", ()), ("ssh-keygen", "NP", ()),
        ("openssl", "kK", ("-pass", "-passin", "-passout", "-iv")), ("security", "wpP", ()),
        ("ldapsearch ldapmodify ldapadd ldapdelete ldapwhoami ldapcompare", "w", ()), ("ldappasswd", "wsa", ()),
        ("keytool jarsigner apksigner", "", ("-storepass", "-keypass", "-srcstorepass", "-deststorepass", "-new")),
        ("curl", "uUb", ()), ("http https xh", "a", ()), ("smbclient lftp ncftpget ncftpput wput", "Up", ()), ("expect", "c", ()),
        ("influx", "t", ("-password",)), ("wpa_supplicant nmcli", "", ("password",)), ("snowsql", "p", ()), ("xfreerdp rdesktop", "p", ())):
    for _n in _names.split():
        _SHORT[_n] = (_letters, _long)
_LOGIN = {"docker", "podman", "nerdctl", "helm", "oc", "az", "skopeo", "crane", "registry", "tsh", "vault", "npm", "crictl"}      # `docker login -p X`; `-p 80:80` is a port
_POSITIONAL = {"htpasswd", "wpa_passphrase", "sqlplus", "chpasswd"}      # the words that are not options are the password (and a name)
# a command that stores secrets: one of these words, then one of these verbs (`gh secret set`, `heroku config:set`, `vault kv put`)
_STORE = re.compile(r"(?i)^(secrets?|env|envs|environment|config|vars?|variables?|kv|secretsmanager|ssm|parameters?|item|credentials?|passwords?|keychain|pass)"
                    r"([:.](set|add|put|create|import|update))?$|^functions:config:set$|^(create-secret|put-secret-value|update-secret|put-parameter)$")
_VERB = re.compile(r"(?i)^(set|add|put|create|import|update|insert|edit|store|new|upload|write|push|patch|generic|versions)$|:(set|add|put|create)$|^(create-secret|put-secret-value|update-secret|put-parameter)$")
_VALUE_OPT = re.compile(r"(?i)^(-b|-v|--body|--value|--values|--secret-string|--secret-binary|--string-value|--data|--set|--from-literal|--content|--plaintext)$")
_SQL = re.compile(r"(?i)\b(identified\s+(?:with\s+\S+\s+)?by(?:\s+password)?|(?:with\s+)?(?:encrypted\s+)?password)\s+(=\s*)?(\\*['\"])")
_PAIR = re.compile(r"(?<![\w.\-])([\w.\-]+)(\\?[\"']?\]?\s*[:=]\s*)")
_SPACES = re.compile(r"(?:[ \t\r]|\\\n)+")
# only a space, a tab and a line end part words: a no-break space (macOS puts one into screenshot names) is a letter to the shell
_PLAIN = re.compile(r"[^ \t\r\n'\"\\`$;|&<>()#]+")
_WORD = re.compile(r"(?!\d*[<>])[^ \t\r\n'\"\\`$;|&<>()#]+(?=[ \t\r\n;|&()]|$)")
_REDIR = re.compile(r"\d*(<<<|<<-?|>>|<>|[<>]&?|&>>?)(?!\()")
_PAREN = re.compile(r"\\.|'[^']*'|\"(?:[^\"\\]|\\.)*\"|[()]", re.S)
_TICK = re.compile(r"(?:[^`\\]|\\.)*`", re.S)
_DQ = re.compile(r"(?:[^\"\\]|\\.)*\"", re.S)
_WORTH = re.compile(r"(?i)pass|secret|token|key|cred|cookie|auth|pwd|webhook|signature|\bpin\b|\bpat\b|\botp\b|psk|_pw|<<<|sudo|identified|\bset\b|\badd\b|\bput\b|config|\benv\b|"
                    r"\b(zip|unzip|7z\w*|rar|unrar|redis-cli|mongo\w*|cqlsh|mysql\w*|mariadb\S*|openssl|security|ldap\w+|curl|https?|xh|smbclient|lftp|plink|pscp|sqlcmd|bcp|isql|osql|"
                    r"influx|expect|nmcli|htpasswd|sqlplus|login|snowsql|xfreerdp|rdesktop|wput)\b")
DEPTH = 4


class _Word:
    __slots__ = ("a", "b", "text", "inner")

    def __init__(self, a, b, text, inner):
        self.a, self.b, self.text, self.inner = a, b, text, inner          # inner: [(start, end, kind)] of quoted parts and substitutions


def _close(s, i):
    """The place after the ")" that closes the "(" at i, or the end of the text."""
    depth = 0
    for m in _PAREN.finditer(s, i):
        t = m.group(0)
        if t == "(":
            depth += 1
        elif t == ")":
            depth -= 1
            if depth == 0:
                return m.end()
    return len(s)


def _lex(s):
    """-> [("w", _Word) | ("op", text) | ("in", _Word: the word after <<<) | ("doc", start, end)]"""
    out, i, n, docs, here = [], 0, len(s), [], None
    ahead = Ahead()
    while (i := ahead(i)) < n:
        m = _SPACES.match(s, i)
        if m:
            i = m.end()
            continue
        m = _WORD.match(s, i)
        if m:                                                # most words: no quote, no substitution
            i = m.end()
            out.append((here or "w", _Word(m.start(), i, m.group(0), ())))
            here = None
            continue
        c = s[i]
        if c == "\n":
            out.append(("op", "\n"))
            i += 1
            for tag in docs:                                 # the bodies begin after this line
                m = re.compile(r"^[ \t]*" + re.escape(tag) + r"[ \t]*$", re.M).search(s, i)
                e = m.start() if m else n
                out.append(("doc", i, e))
                i = m.end() if m else n
            docs = []
            continue
        m = _REDIR.match(s, i)
        if m and (c in "<>&" or c.isdigit()):
            i = m.end()
            op = m.group(1)
            if op == "<<<":
                here = "in"
            elif op.startswith("<<"):
                t = re.compile(r"[ \t]*\\?(['\"]?)([\w.-]+)\1").match(s, i)
                if t:
                    docs.append(t.group(2))
                    i = t.end()
            continue
        if c in ";|&":
            j = i + (2 if s[i:i + 2] in ("||", "&&", "|&", ";;") else 1)
            out.append(("op", s[i:j]))
            i = j
            continue
        if c in "()":
            out.append(("op", c))
            i += 1
            continue
        if c == "#":
            j = s.find("\n", i)
            j = n if j < 0 else j
            out.append(("w", _Word(i, j, s[i:j], [(i + 1, j, "text")])))       # a comment: read as text, its quotes open nothing
            i = j
            continue
        a, text, inner = i, [], []
        go = Ahead()
        while (i := go(i)) < n:
            m = _PLAIN.match(s, i)
            if m:
                text.append(m.group(0))
                i = m.end()
                continue
            c = s[i]
            if c == "\\":
                text.append(s[i + 1:i + 2])
                i += 2
            elif c == "'" or s[i:i + 2] == "$'":
                k = i + (1 if c == "'" else 2)
                j = s.find("'", k)
                j = n if j < 0 else j
                text.append(s[k:j])
                inner.append((k, j, "'"))
                i = j + 1
            elif c == '"':
                m = _DQ.match(s, i + 1)
                j = m.end() - 1 if m else n
                text.append(s[i + 1:j])
                inner.append((i + 1, j, '"'))
                i = j + 1
            elif s[i:i + 2] in ("$(", "<(", ">("):
                j = _close(s, i + 1)
                text.append(s[i:j])
                inner.append((i + 2, max(i + 2, j - 1 if s[j - 1:j] == ")" else j), "("))
                i = j
            elif c == "`":
                m = _TICK.match(s, i + 1)
                j = m.end() - 1 if m else n
                text.append(s[i:j + 1])
                inner.append((i + 1, j, "("))
                i = j + 1
            elif c in "$#":
                text.append(c)
                i += 1
            elif i == a and c in "<>":                       # nothing above took it: one sign forward, so the reading always ends
                text.append(c)
                i += 1
            else:
                break
        i = min(i, n)
        w = _Word(a, i, "".join(text), inner)
        out.append((here or "w", w))
        here = None
    return out


def _pairs(t):
    """NAME=value / NAME: value inside a text (a request body, a file being written, a message): the value to its closing quote, else to
    the next `&` (after `=`) or `,` `}` (after `:`), or the end of the line; words after a space belong to it."""
    out, last = [], 0
    for m in _PAIR.finditer(t):
        if m.start() < last or not _NAME.search(m.group(1)) or _NOT_VALUE.search(m.group(1)):
            continue
        i = m.end()
        v = re.compile(r"\\?([\"'])").match(t, i)
        if v:
            q = v.group(0)
            j = t.find(q, v.end())
            nl = t.find("\n", v.end())
            j = j if j >= 0 and (nl < 0 or j < nl) else nl if nl >= 0 else len(t)
            a, b = v.end(), j
        else:
            b = re.compile(r"[&\n\"]" if "=" in m.group(2) else r"[,}\n\"]").search(t, i)
            a, b = i, b.start() if b else len(t)
        if t[a:b].strip() and not t.startswith(M, a):
            out.append((a, b, M))
            last = b
    return out


def _apply(s, edits):
    out, last = [], 0
    for a, b, r in sorted(edits, key=lambda x: (x[0], -x[1])):
        if a < last:
            continue
        out += [s[last:a], r]
        last = b
    return "".join(out) + s[last:] if edits else s


def _inside(s, w, depth):
    """Edits inside the quoted parts and substitutions of a word that is not hidden whole."""
    out = []
    for a, b, kind in w.inner:
        t = s[a:b]
        if not t or not _WORTH.search(t):
            continue
        u = t.replace('\\"', '"') if kind == '"' else t
        v = _apply(u, _pairs(u)) if kind != "(" else u
        if kind == "(" or re.search(r"\s", v):
            v = mask(v, depth + 1)
        if v != u:
            out.append((a, b, v.replace('"', '\\"') if kind == '"' else v))
    return out


def _base(w):
    return re.split(r"[\\/]", w)[-1].lower()


def _flags(words):
    """-> (which words are secret values: [(word, prefix kept)], the command reads a secret from its input, it stores secrets)"""
    hide, take, store_at, noun, login = [], None, None, False, False
    plain = named = 0                                        # words that are not options: all of them, and those after the storing verb
    vcs = False
    short, longs, stdin, sudo, positional = set(), set(), False, False, None
    for k, w in enumerate(words):
        t = w.text
        if take is not None:                                 # the word after an option that takes a secret
            opt, take = take, None
            if not (t.startswith("-") and len(t) > 1):
                keep = re.match(r"[\w./-]+=", t) if opt in ("--from-literal", "--set") else None
                hide.append((w, keep.group(0) if keep else ""))
                continue
        b = _base(t)
        if t.startswith("-") and len(t) > 1:
            name, eq, val = t.partition("=")
            if sudo and re.fullmatch(r"-[A-Za-z]*S[A-Za-z]*|--stdin", t):
                stdin = True
                continue
            if _STDIN.match(t):
                stdin = True
                continue
            if store_at is not None and re.match(r"-[bv][^-]", t):          # glued: -bVALUE
                hide.append((w, t[:2]))
                continue
            if (store_at is not None or noun and name in ("--set", "--from-literal")) and _VALUE_OPT.match(name):
                if eq:
                    keep = re.match(r"[\w./-]+=", val) if name in ("--from-literal", "--set") else None
                    hide.append((w, name + "=" + (keep.group(0) if keep else "")))
                else:
                    take = name
                continue
            if store_at is not None and name == "--secret":
                continue                                     # `pulumi config set --secret NAME VALUE`: says what kind, takes nothing
            if name in longs:
                take = name if not eq else take
                if eq:
                    hide.append((w, name + "="))
                continue
            if (name.startswith("--") or len(name) > 4) and _NAME.search(name.lstrip("-")) and not _NOT_VALUE.search(name) and not name.startswith("--no-"):
                if eq:
                    hide.append((w, name + "="))
                else:
                    take = name
                continue
            m = re.match(r"-([A-Za-z]+)", t) if short and not t.startswith("--") else None
            if m:
                hit = next((i for i, ch in enumerate(m.group(1)) if ch in short), None)
                if hit is not None:
                    if len(t) > hit + 2:                     # glued: -pSECRET, -sbname=value
                        hide.append((w, t[:hit + 2]))
                    else:
                        take = t
            continue
        plain += 1
        vcs = vcs or b in ("git", "conda", "hg", "svn")
        if b in _SHORT:
            short |= set(_SHORT[b][0])
            longs |= set(_SHORT[b][1])
        if b == "sudo":
            sudo = True
        if b in _LOGIN:
            login = True
        if login and t == "login":
            short |= {"p"}
        if b in ("chpasswd", "passwd", "vncpasswd", "smbpasswd"):
            stdin = True
        if b in _POSITIONAL and positional is None:
            positional = b
            continue
        if positional and (positional != "htpasswd" or plain > 3):
            hide.append((w, ""))
            continue
        m = re.match(r"(?s)([A-Za-z_][\w./:@-]*)\+?=", t)
        if m:
            if store_at is not None or (_NAME.search(m.group(1)) and not _NOT_VALUE.search(m.group(1))):
                hide.append((w, m.group(0)))
            continue
        if store_at is not None:
            if k > store_at and not _VERB.match(t):
                named += 1
                if named > 1:                                # `netlify env:set NAME VALUE`, `doppler secrets set NAME VALUE`: all after the name
                    hide.append((w, ""))
            continue
        if _STORE.match(t):
            noun = True
            if re.search(r"(?i):(set|add|put|create)$|^(create-secret|put-secret-value|update-secret|put-parameter)$", t):
                store_at = k
        elif noun and _VERB.match(t) and not vcs:
            store_at = k
        elif _VERB.match(t) and k + 1 < len(words) and re.match(r"(?i)^(secrets?|credentials?|env)$", words[k + 1].text) and not vcs:
            noun, store_at = True, k + 1                     # `kubectl create secret generic NAME ...`, `kubectl set env deploy/x K=V`
    return hide, stdin or store_at is not None and bool(re.search(r"(?i)secret|env|pass|cred|token", " ".join(x.text for x in words[:(store_at or 0) + 1]))), store_at is not None


def mask(s, depth=0):
    """The line with the secrets of the places above as [masked]."""
    if not s or depth > DEPTH or not _WORTH.search(s):
        return s
    edits, seg, pipe = [], [], []           # seg: words of this command; pipe: the commands before it in the same pipe

    def end(op):
        nonlocal seg, pipe
        if not seg:
            pipe = pipe if op in "()" else []
            return
        words = [w for k, w in seg if k == "w"]
        if len(seg) == len(words) and not _WORTH.search(s, words[0].a, words[-1].b):      # nothing here can name or take a secret
            pipe = (pipe + [seg])[-8:] if op in ("|", "|&") else pipe if op == "(" else []
            seg = []
            return
        hide, stdin, _ = _flags(words) if words else ([], False, False)
        for w, keep in hide:
            if w.text != keep:
                edits.append((w.a, w.b, keep + M))
        for k, w in seg:
            if k == "in":
                edits.append((w.a, w.b, M))
            elif k == "doc" and stdin:
                edits.append((w[0], w[1], M + "\n"))
        if stdin:
            for before in pipe:
                ws = [w for k, w in before if k == "w"]
                p = 0
                while p < len(ws) - 1 and re.match(r"[A-Za-z_]\w*=", ws[p].text):
                    p += 1
                if len(ws) > p + 1:
                    edits.append((ws[p + 1].a, ws[-1].b, M))
                edits.extend((w.a, w.b, M) for k, w in before if k == "in")
        hidden = {id(w) for w, _ in hide}
        for k, w in seg:
            if k == "doc":
                if not stdin:
                    t = s[w[0]:w[1]]
                    u = _apply(t, _pairs(t))
                    v = mask(u, depth + 1)
                    if v != t:
                        edits.append((w[0], w[1], v))
            elif id(w) not in hidden:
                edits.extend(_inside(s, w, depth))
        pipe = pipe + [seg] if op in ("|", "|&") else [] if op != "(" else pipe
        pipe = pipe[-8:]
        seg = []

    toks = _lex(s)
    for i, t in enumerate(toks):
        if t[0] == "op":
            if t[1] == "\n" and i + 1 < len(toks) and toks[i + 1][0] == "doc":
                continue                                     # the body belongs to the command of the line above
            end(t[1])
        elif t[0] == "doc":
            seg.append(("doc", (t[1], t[2])))
            if not (i + 1 < len(toks) and toks[i + 1][0] == "doc"):
                end("\n")
        else:
            seg.append((t[0], t[1]))
    end("\n")
    s = _apply(s, edits)
    if "'" in s or '"' in s:
        out, last = [], 0
        for m in _SQL.finditer(s):
            if m.start() < last:
                continue
            q = m.group(3)
            j = s.find(q, m.end())
            j = len(s) if j < 0 else j
            out += [s[last:m.end()], M]
            last = j
        s = "".join(out) + s[last:]
    return s
'''

SOURCE['deus_witness_review/reviewwin.py'] = r'''"""`deus-witness review` on native Windows: one spelling of a path for judging, the other for the disk and for the person.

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
'''

SOURCE['deus_witness_review/trial.py'] = r'''"""trial.py of deus-witness, only the parts that `review` and `deleted` use: cut out by tools/legkiy_sborka.py, each as it is there."""
from __future__ import annotations

import json
import os
import sys
from . import __version__, _compat, links
KEY_FILE = "agent-key.json"


def key_dirs(env=None) -> list:
    """0.2.50 (found by a run that behaves like a person): where the agent key may live, in this order: DEUS_WITNESS_HOME (when set: only there), else
    $XDG_CONFIG_HOME/deus-witness, ~/.config/deus-witness, ~/Library/Application Support/deus-witness (macOS), ~/.deus-witness.
    A ~/.config that is not yours (root-owned after `sudo npm` / `sudo brew`) used to stop `try` with a Traceback after the page had opened;
    now the key goes to the next place, and `try` says where. The plugin's launcher and the hook look in the same places, in the same order."""
    e = os.environ if env is None else env
    if e.get("DEUS_WITNESS_HOME"):
        return [e["DEUS_WITNESS_HOME"]]
    home = _compat.home(e)
    out = []
    x = e.get("XDG_CONFIG_HOME")
    if x and os.path.isabs(x):
        out.append(os.path.join(x, "deus-witness"))
    out.append(os.path.join(home, ".config", "deus-witness"))
    if sys.platform == "darwin":
        out.append(os.path.join(home, "Library", "Application Support", "deus-witness"))
    out.append(os.path.join(home, ".deus-witness"))
    return list(dict.fromkeys(out))


def _found(env=None):
    """-> the key file in use: of the places that hold one, the newest (a later `try` that had to use another place wins over a key left
    where it could not write any more); equal times -> the first in key_dirs() order. None when there is none."""
    best = None
    for i, d in enumerate(key_dirs(env)):
        p = os.path.join(d, KEY_FILE)
        try:
            m = os.stat(p).st_mtime
        except OSError:
            continue
        if os.path.isfile(p) and (best is None or m > best[0]):
            best = (m, p)
    return best[1] if best else None


def home_dir(env=None) -> str:
    """The directory of the key in use (where the hook keeps its marks): the one that holds the key, else the first place."""
    e = os.environ if env is None else env
    if e.get("DEUS_WITNESS_HOME"):
        return e["DEUS_WITNESS_HOME"]
    f = _found(e)
    return os.path.dirname(f) if f else key_dirs(e)[0]


def key_path(env=None) -> str:
    e = os.environ if env is None else env
    lr = _compat.locked_root(e)
    if lr:                                         # locked: the root-owned copy only
        return os.path.join(lr, KEY_FILE)
    return e.get("DEUS_WITNESS_KEY_FILE") or _found(e) or os.path.join(key_dirs(e)[0], KEY_FILE)


def load_key(env=None) -> dict | None:
    """-> {"key", "url", ...} saved by `deus-witness try`, or None (no file, unreadable, not ours)."""
    try:
        with open(key_path(env), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or not isinstance(d.get("key"), str) or not d["key"].startswith("dwk_"):
        return None
    return d


def hook_installed(project, env):
    """0.2.41: is a Witness hook installed for this project, found as the doctors find it: settings.json hooks (user, project, local,
    managed) and the Claude Code plugin as Claude Code registered it (installed_plugins.json + enabledPlugins; installed with the on/off
    state unknown counts as installed). -> True / False / None (could not tell). Read only; never raises."""
    try:
        from .hook import failsafe
        e = dict(env)
        e.pop("CLAUDE_PLUGIN_ROOT", None)
        prj = os.path.abspath(project)
        active, _, _ = failsafe.find_state(prj, e)
        if active:
            return True
        return any(p.get("enabled") is None for p in failsafe.plugin_state(prj, e))
    except Exception:      # noqa: BLE001
        return None
'''

SOURCE['deus_witness_review/wildcard.py'] = r'''"""Does a name fit a pattern of the shell (`*`, `?`, `[a-z]`)? The answers of fnmatch.fnmatchcase of a new Python, the same on every Python from 3.9: there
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
'''


def start():
    import importlib.abc
    import importlib.util
    import os
    import shlex
    if sys.version_info < (3, 9):
        sys.exit("deus-witness needs Python 3.9 or newer; this is %d.%d. Nothing was read or written." % sys.version_info[:2])
    sys.dont_write_bytecode = True
    me = os.path.abspath(__file__)

    class Here(importlib.abc.MetaPathFinder, importlib.abc.Loader):
        def find_spec(self, name, path=None, target=None):
            if name != "deus_witness_review" and not name.startswith("deus_witness_review."):
                return None
            f = name.replace(".", "/")
            f = f + "/__init__.py" if f + "/__init__.py" in SOURCE else f + ".py"
            return importlib.util.spec_from_loader(name, self, origin=f, is_package=f.endswith("/__init__.py")) if f in SOURCE else None

        def create_module(self, spec):
            return None

        def exec_module(self, m):
            m.__file__ = me + "/" + m.__spec__.origin                  # no such file: one process reads the history, none is started
            exec(compile(SOURCE[m.__spec__.origin], m.__file__, "exec"), m.__dict__)

    sys.meta_path.insert(0, Here())
    from deus_witness_review import __main__, review
    run = "python3 -B " + shlex.quote(sys.argv[0])
    if sys.platform == "win32":                                        # python.org brings `py` there and no `python3`; cmd knows only double quotes
        run = 'py -3 -B "%s"' % sys.argv[0]
    review.launcher = lambda env, prefix=None: (run, False)
    __main__.main()


if __name__ == "__main__":
    start()
