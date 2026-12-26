"""(client 0.2.89): a LOCAL, after-the-fact estimate for `deus-witness audit report`. Never used on a live call.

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
        given = re.sub(r"(\"\"\"|''').*?\1", "", given or "", flags=re.S) if "python" in sh[0] else given or ""     # a long string of a program: its data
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

