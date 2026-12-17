"""0.2.48: what the hook lets run while the witness cannot be reached (cloud/OTCHET-DEGRADACIYA-STASH-0272.md).

Before 0.2.48 a witness that could not be reached (network, 5xx, timeout) meant a deny for EVERY call: one witness down and Claude Code could
not even read a file. Now, by default, a call that only READS a file of the project is not blocked (no decision: Claude Code's own
permission rules apply, as for a witness `pass`); it is written to the local journal (`offline.log` next to the key file) and the user is
told once. Everything else is refused as before: a write, a run, the network, MCP, WebFetch / WebSearch, a subagent, PowerShell.

The witness never judged such a call, so the hook decides alone and stricter than the witness would:
  - the tools: Read, NotebookRead, Grep, Glob, LS, and a Bash command that read_only_shell() takes as reading only AND whose every program is
    in OFFLINE_PROGRAMS (no git: .git/config can make `git status` / `git diff` run a program -- core.fsmonitor, filter.*.clean, gpg; no
    rg / jq: --hidden / --pre, `jq -n env`, --rawfile; no cd: it moves the base of the relative paths), with no option that reads a list of
    files or walks a tree into file contents (grep -r, diff -r, grep -f, file -f);
  - every path (each word of the command, the value of an `--opt=value`) lies, as written and as its realpath, inside the project root,
    which is never `/`, the home directory or a folder above it; no `~`, no glob `*`;
  - no secret: the server's own credential names and directories (.env, .netrc, id_rsa, *.pem, *.key, secrets.yaml, .ssh, .aws ...), and
    nothing of the agent's harness (.git, .claude, .mcp.json, the Deus Witness key files);
  - 0.2.73 (N13): no regular file with more than one name (a hard link may be a credential file under a plain name), and no Grep while a
    credential file of the project has more than one name;
  - only when the witness URL is one this machine has pinned (it worked here before), only when the witness gave no verdict on this call (an
    owner's pending question is not skipped by a dropped connection), and only when the journal line was written.
DEUS_WITNESS_HOOK_OFFLINE=strict (or any value but `read`) switches it off: a deny for every call, as before 0.2.48.

0.2.63 (ISPYTANIE-PERED-LYUDMI-1211, Н1 / Н2): a witness that HANGS (accepts and is silent, or answers after many seconds) stopped every call
for 55 s, a read too. Now (hook/main.py): a read this module lets through is decided within a short budget (READ_BUDGET_S) whatever the
witness does; a request that times out leaves a mark (DOWN, DOWN_S): while it lives the hook does not ask the witness again -- a read of the
project runs as above, everything else is refused at once (fail-closed, as before, only without the wait). Every message about a witness
that cannot be reached says how to work without it on purpose (way_out: disable the plugin in your own terminal, and how to turn it back on).
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shlex
import time

ENV = "DEUS_WITNESS_HOOK_OFFLINE"
JOURNAL = "offline.log"
NOTICE = "offline-notice"
NOTICE_EVERY_S = 600
DOWN = "witness-down"          # 0.2.63: "the witness just did not answer" (a timeout): {"t", "url", "code"}
DOWN_S = 60
PLUGIN_ID = "deus-witness@sipkigroup"     # the plugin as the marketplace installs it (.claude-plugin/marketplace.json "sipkigroup")
JOURNAL_MAX = 1 << 20
READ_TOOLS = {"Read": "file_path", "NotebookRead": "notebook_path"}
DIR_TOOLS = ("Grep", "Glob", "LS")
OFFLINE_PROGRAMS = {"ls", "cat", "head", "tail", "wc", "grep", "stat", "du", "file", "pwd", "echo", "which", "find", "readlink", "realpath",
                    "basename", "dirname", "diff", "cmp"}
NO_PATH_ARGS = {"echo", "pwd", "which", "basename", "dirname"}       # their words are text / program names, never opened
# options that read a list of files / patterns from a file or walk a tree into file contents (find only prints names)
BAD_SHORT = {"grep": set("rRdDf"), "diff": set("r"), "file": set("fm")}
BAD_LONG = {"grep": ("--recursive", "--dereference-recursive", "--directories", "--devices", "--file"),
            "diff": ("--recursive", "--new-file", "--unidirectional-new-file"), "file": ("--files-from", "--magic-file"),
            "wc": ("--files0-from",), "du": ("--files0-from",), "find": ("-files0-from",)}

# the server's credential names and directories (its classifier's two patterns and its list of sample names); a test keeps them equal
# 0.2.53: + ssh_host_*_key and ~/.config/deus-witness (server 0.2.82)
SECRET_NAME = re.compile('(^|/)(\\.env(\\.[\\w.-]+)?|\\w[\\w.-]*\\.env|\\.envrc|\\.netrc|\\.npmrc|\\.pypirc|\\.pgpass|\\.git-credentials|(\\.claude/)?\\.?credentials(\\.json)?|\\.vault-token|\\.terraformrc|(\\.terraform\\.d/)?credentials\\.tfrc\\.json|\\.s3cfg|\\.boto|\\.my\\.cnf|\\.authinfo(\\.gpg)?|rclone\\.conf|\\.(zsh|bash)_history|[\\w.-]+\\.ovpn|\\.[\\w.-]*_history|\\.[\\w.-]*-history|fish_history|ghci_history|cql_history|\\.Rhistory|\\.lesshst|\\.histfile|\\.zhistory|\\.dbshell|\\.ipython/profile_[^/]+/history\\.sqlite|\\.julia/logs/repl_history\\.jl|\\.claude\\.json(\\.backup(\\.\\d+)?)?|\\.gemini/(oauth_creds|google_accounts|settings|mcp-oauth-tokens)\\.json|\\.gemini/\\.env|\\.cursor/(mcp|cli-config)\\.json|\\.codeium/windsurf/mcp_config\\.json|\\.continue/config\\.(json|ya?ml)|\\.aws/amazonq/mcp\\.json|\\.claude/history\\.jsonl|\\.claude/projects/[^/]+/([^/]+/subagents/)?[^/]+\\.jsonl|\\.claude/shell-snapshots/[^/]+|\\.gemini/tmp/[^/]+/(chats/[^/]+|logs)\\.json|\\.cargo/credentials(\\.toml)?|\\.gem/credentials|pypoetry/auth\\.toml|[\\w.-]+\\.credential|(Code|Cursor)/User/globalStorage/state\\.vscdb(-wal|-shm)?|id_(rsa|dsa|ecdsa|ed25519)(\\.pub)?|ssh_host_[\\w-]+_key|[\\w.-]+\\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|p8)|secrets?\\.(ya?ml|json|toml|env)|Login Data|Cookies|Web Data|logins\\.json|key4\\.db|cookies\\.sqlite|Cookies\\.binarycookies|[\\w .-]*passwords[\\w .-]*\\.csv|[\\w.-]+\\.1pux|(bitwarden|lastpass|1password|keepass|dashlane|nordpass)[\\w .-]*\\.(csv|json|xml|txt))$', re.I)   # r0383: = server bashparse.SECRET_NAME (REPL histories, AI agents' files)
SECRET_DIR = re.compile('(^|/)(\\.ssh|\\.aws|\\.gnupg|\\.kube|\\.docker|\\.config/(gcloud|gh|op|hub|doctl|fly|rclone|containers|sops|deus-witness|github-copilot)|\\.codex|\\.local/share/opencode|\\.azure|Library/Keychains|Library/(Mail|Messages|Cookies)|\\.config/glab-cli|Library/Application Support/glab-cli|\\.gcm|\\.thunderbird|Library/Thunderbird|[\\w .-]+\\.mbox)(/|$)', re.I)
CREDENTIAL_NAMES = (".env", ".env.local", ".env.production", ".envrc", ".netrc", ".npmrc", ".pypirc", ".pgpass", ".git-credentials", "credentials",
                  "credentials.json", ".vault-token", "id_rsa", "id_ed25519", "id_ecdsa", "server.pem", "server.key", "cert.p12", "store.jks",
                  "db.kdbx", "secrets.yaml", "secrets.yml", "secret.json", "secrets.toml", "secrets.env", ".terraformrc")
HARNESS = (".git", ".claude", ".mcp.json", ".claude.json", ".deus-witness", "agent-key.json", ".gitconfig")


def enabled(env) -> bool:
    return (env or {}).get(ENV, "read") == "read"


# r0583 (R0581-ATAKA F1): = server bashparse.SAMPLE_NAME (r0335): a template of `.env` the witness lets a Read through when its text holds
# only names (samplefile.answer). Used by instrgraph for an @-include of an instruction file (server/tests/test_r0583_* compares them).
SAMPLE_NAME = re.compile(r"(^|/)\.env\.(example|sample|template)$", re.I)


def _secret(p):
    return bool(SECRET_NAME.search(p) or SECRET_DIR.search(p) or re.search(r"(^|/)config/deus-witness(/|$)", p, re.I))


def _harness(p):
    return any(c.rstrip(". ").lower() in HARNESS for c in re.split(r"[/\\]+", p) if c)


def _under(p, base):
    return p == base or p.startswith(base.rstrip("/") + "/")


def project_root(ev, env):
    """The project the hook may read without the witness: CLAUDE_PROJECT_DIR, else the call's cwd (realpath); None when it is '/', the home
    directory or a folder above it (form.refuse_reason: such a 'project' would be the whole machine)."""
    from .form import refuse_reason
    p = (env or {}).get("CLAUDE_PROJECT_DIR")
    cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) else None
    r = p if isinstance(p, str) and os.path.isabs(p) else cwd
    if not isinstance(r, str) or not os.path.isabs(r):
        return None
    try:
        rr = os.path.realpath(r)
        home = (env or {}).get("HOME") or os.path.expanduser("~")
        if refuse_reason(rr, home) or refuse_reason(rr):
            return None
    except (OSError, ValueError):
        return None
    return rr


def path_ok(p, cwd, root, keyhome):
    """-> None when `p` may be read without the witness, else why not (a short English phrase)."""
    if not isinstance(p, str) or not p or len(p) > 4096 or "\0" in p:
        return "a path the hook cannot check"
    if "~" in p or "*" in p or "$" in p:
        return "a path the shell would expand"
    a = p if os.path.isabs(p) else os.path.join(cwd, p)
    n = os.path.normpath(a)
    try:
        r = os.path.realpath(a)
    except (OSError, ValueError):
        return "a path the hook cannot resolve"
    if os.sep != "/":      # r0392w Windows: the prefix and the secret/harness rules below speak "/"; C:\\p\\x was always "outside the project"
        n, r, root = n.replace(os.sep, "/"), r.replace(os.sep, "/"), root.replace(os.sep, "/")
        if keyhome:
            keyhome = keyhome.replace(os.sep, "/")
    for q in (n, r):
        if not _under(q, root):
            return "outside the project"
        if _secret(q) or _secret(q[len(root):] or "/"):
            return "a credential file"
        if _harness(q[len(root):]):
            return "the agent's harness (.git, .claude, .mcp.json, key files)"
        if keyhome and _under(q, keyhome):
            return "the Deus Witness key files"
    from .samefile import links
    if links(r) is not None:
        # 0.2.73 (N13, polygon series 9): a hard link is the same file under another name (`hl.txt` = .env): realpath does not show it, and
        # without the witness the hook does not tell such a name of a credential file from any other (cloud/OTCHET-N13-N15-0273.md)
        return "a file with more than one name (a hard link: it may be a credential file under another name)"
    return None


_WHY_RU = {
    "a path the hook cannot check": "путь, который хук не может проверить",
    "a path the shell would expand": "путь, который оболочка раскроет",
    "a path the hook cannot resolve": "путь, который хук не может разрешить",
    "outside the project": "вне проекта",
    "a credential file": "файл с ключами или паролями",
    "the agent's harness (.git, .claude, .mcp.json, key files)": "служебные файлы агента (.git, .claude, .mcp.json, файлы ключей)",
    "the Deus Witness key files": "файлы ключей Deus Witness",
    "a file with more than one name (a hard link: it may be a credential file under another name)":
        "файл с несколькими именами (жёсткая ссылка: это может быть файл с ключами под другим именем)",
    "a pattern the hook cannot check": "шаблон, который хук не может проверить",
    "a pattern that leaves the project": "шаблон, который выходит за пределы проекта",
    "a pattern that picks a credential file": "шаблон, который выбирает файл с ключами",
    "not a command that only reads": "не команда, которая только читает",
    "a word the shell would expand": "слово, которое оболочка раскроет",
    "an option the hook cannot read": "параметр, который хук не может разобрать",
    "not a read": "не чтение",
    "no project directory (the home directory or / is not one)": "нет папки проекта (домашняя папка и / ей не считаются)",
    "a credential file of this project has another name (a hard link) that Grep could print": "у файла с ключами этого проекта есть другое имя (жёсткая ссылка), которое Grep мог бы вывести",
    "a credential file lies under this folder (Grep reads every file there)": "в этой папке лежит файл с ключами (Grep читает там каждый файл)",
}


def why_text(why, env=None):
    """r0546: a `why` of path_ok / _glob_ok / _shell_ok / local_read as the person reads it: Russian whole for a Russian account (ulang),
    else the English phrase as it was. The functions keep returning English (the journal, the tests); the person's line goes through here."""
    from . import ulang
    if not isinstance(why, str) or not ulang.ru(env if env is not None else os.environ):
        return why
    if why in _WHY_RU:
        return _WHY_RU[why]
    m = re.fullmatch(r"(.+) is not run without the witness", why)
    if m:
        return "%s не выполняется без Witness" % (m.group(1) if m.group(1) != "an empty command" else "пустая команда")
    m = re.fullmatch(r"(\S+) (\S+) reads more than the files it names", why)
    if m:
        return "%s %s читает больше, чем названные файлы" % (m.group(1), m.group(2))
    m = re.fullmatch(r"the hook could not check it \((.*)\)", why)
    if m:
        return "хук не смог это проверить (%s)" % m.group(1)
    return why


def _glob_ok(g):
    if not isinstance(g, str) or not g:
        return "a pattern the hook cannot check"
    if g.startswith(("/", "~")) or ".." in g or "\0" in g:
        return "a pattern that leaves the project"
    alts = [g]
    m = re.search(r"\{([^{}]*)\}", g)
    if m:
        alts = [g[:m.start()] + x + g[m.end():] for x in m.group(1).split(",")]
    for a in alts:
        last = a.rstrip("/").rsplit("/", 1)[-1]
        if _secret(a) or _harness(a) or any(fnmatch.fnmatchcase(s, last) for s in CREDENTIAL_NAMES) or \
                re.search(r"(^|/)(\.ssh|\.aws|\.gnupg|\.kube|\.docker)(/|$)", a):
            return "a pattern that picks a credential file"
    return None


def _segments(cmd):
    """The argv of every segment of a command read_only_shell() already accepted (its redirections to /dev/null dropped)."""
    from .main import drop_fd_numbers
    lx = shlex.shlex(drop_fd_numbers(cmd), posix=True, punctuation_chars=";&|<>")     # r0335: `2>/dev/null` as read_only_shell reads it
    lx.whitespace_split, lx.commenters = True, ""
    toks, segs, seg, i = list(lx), [], [], 0
    while i < len(toks):
        t = toks[i]
        if t in ("&&", "||", ";", "|"):
            segs.append(seg)
            seg = []
        elif t in (">", ">>", "&>", ">&"):
            i += 1                                        # its target: /dev/null or a descriptor (read_only_shell checked it)
        else:
            seg.append(t)
        i += 1
    segs.append(seg)
    return segs


def _shell_ok(cmd, cwd, root, keyhome):
    from .main import read_only_shell
    if not read_only_shell(cmd):
        return "not a command that only reads"
    if "~" in cmd or "*" in cmd:
        return "a word the shell would expand"
    for argv in _segments(cmd):
        if not argv or argv[0] not in OFFLINE_PROGRAMS:
            return "%s is not run without the witness" % (argv[0] if argv else "an empty command")
        prog = argv[0]
        for a in argv[1:]:
            if a.startswith("-") and a != "-":
                name, _, val = a.partition("=")
                if not re.fullmatch(r"--?[A-Za-z0-9][A-Za-z0-9-]*", name):
                    return "an option the hook cannot read"
                if name in BAD_LONG.get(prog, ()) or (not name.startswith("--") and set(name[1:]) & BAD_SHORT.get(prog, set())):
                    return "%s %s reads more than the files it names" % (prog, name)
                if val and prog not in NO_PATH_ARGS and not re.fullmatch(r"[\w,:+-]*", val):     # `--color=never` is no path
                    why = path_ok(val, cwd, root, keyhome)
                    if why:
                        return why
                continue
            if prog in NO_PATH_ARGS:
                continue
            why = path_ok(a, cwd, root, keyhome)
            if why:
                return why
    return None


def local_read(ev, env):
    """-> None when this event may run without the witness (a read of a project file), else why not."""
    tool = ev.get("tool_name")
    inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else None
    if not isinstance(tool, str) or inp is None:
        return "not a read"
    root = project_root(ev, env)
    if root is None:
        return "no project directory (the home directory or / is not one)"
    cwd = ev.get("cwd") if isinstance(ev.get("cwd"), str) and os.path.isabs(ev.get("cwd")) else root
    try:
        from ..trial import home_dir
        kh = os.path.realpath(home_dir(env))
    except Exception:      # noqa: BLE001
        kh = None
    if tool in READ_TOOLS:
        return path_ok(inp.get(READ_TOOLS[tool]), cwd, root, kh)
    if tool in DIR_TOOLS:
        p = inp.get("path")
        why = path_ok(p if isinstance(p, str) and p else cwd, cwd, root, kh)
        if why:
            return why
        if tool == "Grep":
            # 0.2.73 (N13): Grep prints the lines of the files it walks; a hard link of a project credential file under a plain name would
            # be one of them. Such a link exists somewhere when a credential file has more than one name: then no Grep without the witness
            from .samefile import Secrets
            try:
                linked = Secrets(root, None, _secret).any_linked()
            except Exception:      # noqa: BLE001
                linked = "?"
            if linked:
                return "a credential file of this project has another name (a hard link) that Grep could print"
            # r0366: Claude Code's Grep runs ripgrep with --hidden: it reads EVERY file under the folder, .env and keys included (and its
            # files_with_matches answer is an oracle of their content). A credential file under it (secretset.under) -> the witness decides
            from . import secretset
            try:
                a = p if isinstance(p, str) and p else cwd
                d = os.path.realpath(a if os.path.isabs(a) else os.path.join(cwd, a))
                st = secretset.under(d, _secret) if os.path.isdir(d) else {"n": []}
            except Exception:      # noqa: BLE001
                st = {"cut": True}
            if st.get("n") or st.get("cut") or st.get("more"):
                return "a credential file lies under this folder (Grep reads every file there)"
        for k in ("glob", "pattern") if tool != "Grep" else ("glob",):
            if inp.get(k) is not None:
                why = _glob_ok(inp.get(k))
                if why:
                    return why
        return None
    if tool == "Bash":
        cmd = inp.get("command")
        return _shell_ok(cmd, cwd, root, kh) if isinstance(cmd, str) else "not a read"
    return "not a read"


def _args_sha(ev):
    inp = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
    return hashlib.sha256(json.dumps([ev.get("tool_name"), inp], sort_keys=True, ensure_ascii=False).encode("utf-8", "replace")).hexdigest()


def _why_out(code) -> str:
    """r0285: why the call was decided outside the witness, in the journal's words."""
    c = str(code)
    return "witness busy" if c.startswith("WITNESS_BUSY") else "daily limit used up" if c.startswith("WITNESS_QUOTA") else "witness unreachable"


def journal(ev, env, code, allowed) -> str | None:
    """One line in <key dir>/offline.log: time, tool, the SHA-256 of [tool, tool_input] (never the arguments, as the stderr log), the
    witness error, the decision. -> the journal path, or None when it could not be written (then the call is refused)."""
    try:
        from ..trial import home_dir
        d = home_dir(env)
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = os.path.join(d, JOURNAL)
        try:
            if os.path.getsize(p) > JOURNAL_MAX:
                os.replace(p, p + ".1")
        except OSError:
            pass
        line = json.dumps({"t": int(time.time()), "tool": str(ev.get("tool_name"))[:200], "args_sha256": _args_sha(ev), "witness": code,
                           "decision": "%s, %s" % (_why_out(code), "local read allowed" if allowed else "refused")})
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return p
    except Exception:      # noqa: BLE001
        return None


def notice_due(env) -> bool:
    """True once per NOTICE_EVERY_S (a marker next to the journal): the user is told once, not on every read."""
    try:
        from ..trial import home_dir
        m = os.path.join(home_dir(env), NOTICE)
        try:
            if time.time() - os.path.getmtime(m) < NOTICE_EVERY_S:
                return False
        except OSError:
            pass
        with open(m, "w") as f:
            f.write(str(int(time.time())))
        return True
    except Exception:      # noqa: BLE001
        return True


def way_out(env=None) -> str:
    """0.2.63 (Н2): one sentence -- how the person works without Witness on purpose while it is down, and how to turn it back on. Said to
    the person (systemMessage) and to the model (the deny), which must not run it itself: the hook refuses that line like any other."""
    from . import ulang
    ru = ulang.lang(env if env is not None else os.environ) == "ru"      # r0543
    return _way_out(ru, env) + _help(ru)


def _help(ru) -> str:
    """r0665h (owner 17.12): one sentence naming the support bot (help-cli-error), in the account's language like the rest (r0545)."""
    from .. import links
    u = links.help_url("cli-error")
    return (". Застряли? Поддержка: %s - ответ приходит сразу" % u) if ru else (". Stuck? Support: %s - answers right away" % u)


def _way_out(ru, env) -> str:
    if ru and (env or {}).get("CLAUDE_PLUGIN_ROOT"):
        return ("Чтобы работать без Witness, пока он недоступен, пользователь сам в своём терминале выполняет `claude plugin disable %s` и "
                "перезапускает Claude Code; чтобы включить обратно: `claude plugin enable %s`" % (PLUGIN_ID, PLUGIN_ID))
    if ru:
        return ("Чтобы работать без Witness, пока он недоступен, пользователь убирает запись deus-witness-hook из \"hooks\" в своём settings.json "
                "Claude Code (или выполняет `claude plugin disable %s`, если он пришёл плагином); чтобы снова включить Witness, верните её" % PLUGIN_ID)
    if (env or {}).get("CLAUDE_PLUGIN_ROOT"):
        return ("To work without Witness until it is back, the user runs in their own terminal `claude plugin disable %s` and restarts "
                "Claude Code; to turn it back on: `claude plugin enable %s`" % (PLUGIN_ID, PLUGIN_ID))
    return ("To work without Witness until it is back, the user removes the deus-witness-hook entry from the \"hooks\" of their Claude Code "
            "settings.json (or runs `claude plugin disable %s` if it came as the plugin); put it back to turn Witness on again" % PLUGIN_ID)


def message(code, path, env=None) -> str:
    c = str(code)
    from . import ulang
    if ulang.ru(env if env is not None else os.environ):      # r0545: the account's language, whole
        return _message_ru(c, code, path, env)
    if c.startswith("WITNESS_BUSY"):           # r0285: the witness is up; nothing to switch off
        return ("Deus Witness: the witness is busy at this moment (%s), so a read of this project ran outside it; such reads are listed in "
                "%s. Everything else waits for the witness as usual; nothing to do." % (c, path))
    if c.startswith("WITNESS_QUOTA"):          # r0285: the daily limit, in the server's words
        return ("Deus Witness: %s Until then only reading files of this project runs, outside the witness (listed in %s); every other "
                "call is refused." % (c[len("WITNESS_QUOTA:"):].strip() or "the daily limit is used up.", path))
    slow = c.startswith("WITNESS_TIMEOUT")
    try:                                       # r0288: the status page of THIS witness (links.status), when one is known
        from .. import links
        st = links.status(links.configured_url(env), env if env is not None else os.environ)
    except Exception:  # noqa: BLE001 - a link never breaks the notice
        st = None
    return ("Deus Witness: the witness %s (%s). Until it answers, only reading files of this project runs, outside the witness "
            "(no credential files, nothing that writes, runs code or uses the network); every such read is listed in %s. %s.%s" % (
                "did not answer in time" if slow else "cannot be reached", code, path, way_out(env), (" Status: %s" % st) if st else ""))


def _message_ru(c, code, path, env) -> str:
    if c.startswith("WITNESS_BUSY"):
        return ("Deus Witness: сервер Witness сейчас занят (%s), поэтому чтение в этом проекте выполнено вне его; такие чтения записаны в "
                "%s. Всё остальное, как обычно, ждёт сервер; делать ничего не нужно." % (c, path))
    if c.startswith("WITNESS_QUOTA"):
        return ("Deus Witness: %s До этого времени выполняется только чтение файлов этого проекта, вне Witness (записано в %s); любое другое "
                "действие отклоняется." % (c[len("WITNESS_QUOTA:"):].strip() or "дневной лимит исчерпан.", path))
    slow = c.startswith("WITNESS_TIMEOUT")
    try:
        from .. import links
        st = links.status(links.configured_url(env), env if env is not None else os.environ)
    except Exception:  # noqa: BLE001
        st = None
    return ("Deus Witness: сервер Witness %s (%s). Пока он не ответит, выполняется только чтение файлов этого проекта, вне Witness "
            "(без файлов с ключами, без записи, запуска кода и сети); каждое такое чтение записано в %s. %s.%s" % (
                "не ответил вовремя" if slow else "недоступен", code, path, way_out(env), (" Статус: %s" % st) if st else ""))


def _down_path(env):
    from ..trial import home_dir
    return os.path.join(home_dir(env), DOWN)


def down_age(env, url, read=True):
    """-> seconds since the witness at `url` last timed out, while that is under DOWN_S; else None (no mark, an old one, another URL).
    r0285: a mark a READ left (reads=True: its short budget ran out) holds back only reads (read=True); a write still asks the witness."""
    try:
        p = _down_path(env)
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        age = time.time() - float(d.get("t"))
        if d.get("reads") is True and not read:
            return None
        if d.get("url") == url and -5.0 <= age < DOWN_S:
            return max(0.0, age)
    except Exception:      # noqa: BLE001  no mark, a broken one: ask the witness, as before
        pass
    return None


def mark_down(env, url, code, reads=False) -> None:
    """reads=True (r0285): left by a read whose budget ran out: it holds back only reads (down_age) and never replaces a fresh full mark."""
    try:
        from ..trial import home_dir
        os.makedirs(home_dir(env), mode=0o700, exist_ok=True)
        p = _down_path(env)
        if reads and down_age(env, url, read=False) is not None:
            return
        tmp = p + ".tmp%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(dict({"t": time.time(), "url": url, "code": str(code)[:80]}, **({"reads": True} if reads else {})), f)
        os.replace(tmp, p)
    except Exception:      # noqa: BLE001  no mark: the next call waits again (as before 0.2.63)
        pass


def clear_down(env) -> None:
    try:
        os.remove(_down_path(env))
    except OSError:
        pass


def is_timeout(detail) -> bool:
    """A WitnessError(0, "NETWORK", <httpx exception name>) that is a timeout (connect / read / write / pool), not a refused connection."""
    return isinstance(detail, str) and detail.endswith("Timeout")
