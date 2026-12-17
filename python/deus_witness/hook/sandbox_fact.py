"""V3 (0.2.56, 26.10.2026): the `sandbox` fact. The hook reads Claude Code's own settings layers and reports, for THIS Bash call, how
Claude Code's sandbox is configured. The hook does not decide anything: the witness decides whether the configuration is "strict"
(server/app/hookjudge/sandbox.py) and fails closed on anything unknown.

Settings layers (code.claude.com/docs/en/settings, "Settings precedence"), highest first:
  managed (managed-settings.json + managed-settings.d/*.json; failsafe.managed_files)  >  --settings (INVISIBLE to the hook)
  >  <project>/.claude/settings.local.json  >  <project>/.claude/settings.json  >  ~/.claude/settings.json ($CLAUDE_CONFIG_DIR/settings.json)
A scalar comes from the highest layer that sets it; "Lists merge instead of overriding" (union).
Keys read (code.claude.com/docs/en/sandboxing, settings-reference):
  sandbox.enabled, sandbox.failIfUnavailable, sandbox.allowUnsandboxedCommands, sandbox.excludedCommands, sandbox.ignoreViolations,
  sandbox.enableWeakerNestedSandbox, sandbox.enableWeakerNetworkIsolation, sandbox.allowAppleEvents,
  sandbox.filesystem.{denyRead, allowRead, disabled}, sandbox.credentials.files[{path, mode}],
  sandbox.credentials.envVars[{name, mode}] (12.11, r0263: the names hidden from sandboxed commands -> env_hidden, env_tokens),
  sandbox.network.{allowedDomains, allowUnixSockets, allowAllUnixSockets, allowMachLookup, allowLocalBinding},
  sandbox.network.{httpProxyPort, socksProxyPort} (r0400v: names only -> proxy_ports; a proxy of the person replaces the domain list),
  permissions.deny "Read(...)" (merged into denyRead by Claude Code), permissions.allow "WebFetch(domain:...)" (merged into allowedDomains),
  sandbox.network.strictAllowlist (0.2.57: ONLY from the managed or the user layer -- "Setting it in a repository's .claude/settings.json or
    .claude/settings.local.json has no effect"; from --settings it works for Claude Code but is invisible to the hook -> reported absent),
  sandbox.network.allowManagedDomainsOnly (0.2.57: managed layer only),
  env CLAUDE_CODE_SUBPROCESS_ENV_SCRUB (0.2.57: ONLY the hook's own process environment; a settings `env` block does not count -- L2
    OTCHET-V3-L2 b2: the variable in the project's `env` did not switch the scrub on, the hook and the command still saw the secrets),
  tool_input.dangerouslyDisableSandbox (this call asks to run outside the sandbox),
  the event's permission_mode (0.2.57; the witness accepts only the modes checked at L2).
A layer that exists but is not a JSON object is reported "bad": Claude Code skips it, the merged view is then not what Claude Code uses,
and the witness treats the fact as unknown. An MDM plist (macOS) is reported "unread".

0.2.56 client (server 0.2.88), freshness -- the fact must describe the settings Claude Code really runs with (fail closed):
  settings_digest  SHA-256 over every layer's status and its sandbox-relevant part (the whole `sandbox` object, the Read(...) deny rules,
                   the WebFetch(domain:) allow rules, permissions.additionalDirectories). Other permission rules ("Yes, don't ask again" for
                   a command or an MCP tool, which Claude Code writes into settings.local.json mid-session) do not change it. The witness
                   keeps the first digest of a session and treats the session as not strict from the first change on (until a new session).
  since_start      the layers whose file was modified after the session started (start = birth time of the session's transcript); the
                   witness uses it only for the FIRST fact it sees of a session. "session start unknown" when there is no readable
                   transcript birth time.
  doubt            reasons the fact cannot be collected unambiguously -> the witness never calls it strict: Claude Code started with
                   --settings / --setting-sources / --add-dir (read from the process's command line, `ps`; unreadable -> doubt), or settings
                   that let sandboxed code write outside the project (sandbox.filesystem.allowWrite, permissions.additionalDirectories)."""
from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping

from . import failsafe

MAX_LIST = 64
MAX_DENY = 200                                   # r0528: deny_read only (server sandbox.well_formed: <= 256)
MAX_STR = 1024
MDM_PLISTS = ("/Library/Managed Preferences/com.anthropic.claudecode.plist",)
WEAKER = ("enableWeakerNestedSandbox", "enableWeakerNetworkIsolation", "allowAppleEvents")
PROXY_KEYS = ("httpProxyPort", "socksProxyPort")    # r0400v: a proxy of the person filters instead of Claude Code


def _load(path):
    """-> ("absent", None) | ("ok", dict) | ("bad", None)"""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except FileNotFoundError:
        return "absent", None
    except (OSError, ValueError):
        return "bad", None
    return ("ok", d) if isinstance(d, dict) else ("bad", None)


def _get(d, *path):
    for k in path:
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def _bool_or_none(v):
    return v if isinstance(v, bool) or v is None else True       # any other value: fail closed (counted as "allowed")


def _strs(v):
    return [x for x in v if isinstance(x, str) and 0 < len(x) <= MAX_STR] if isinstance(v, list) else []


def _expand(p, home, project, rule=False):
    """A settings path -> an absolute path with trailing glob parts cut (`~/.ssh/**` -> <home>/.ssh). Permission rules: `//x` absolute,
    `/x` and `./x` project-relative, `~/x` home. sandbox.filesystem: `/x` absolute, `~/x` home, `.` / `x` project-relative."""
    if not isinstance(p, str) or not p:
        return None
    if p.startswith("//"):
        q = p[1:]
    elif p == "~" or p.startswith("~/"):
        q = home + p[1:]
    elif p.startswith("/") and not rule:
        q = p
    else:
        q = os.path.join(project or "/nonexistent-project", p.lstrip("/") if rule else p)
    q = os.path.normpath(q)
    while q.endswith(("/**", "/*")):
        q = q.rsplit("/", 1)[0]
    return q[:MAX_STR]


def _git_root(p):
    q = os.path.realpath(p)
    while True:
        if os.path.exists(os.path.join(q, ".git")):
            return q
        n = os.path.dirname(q)
        if n == q:
            return None
        q = n


def _transcript_config_dir(transcript):
    """Claude Code keeps a session's transcript at <config dir>/projects/<project slug>/<session>.jsonl -> <config dir>, else None."""
    if not isinstance(transcript, str) or not os.path.isabs(transcript):
        return None
    d = os.path.dirname(os.path.dirname(os.path.normpath(transcript)))
    return os.path.dirname(d) if os.path.basename(d) == "projects" else None


# 0.2.56 client: Claude Code command-line flags that change the settings the hook cannot see (code.claude.com/docs/en/cli-reference):
# --settings (a whole layer above project/user), --setting-sources (which layers are loaded at all), --add-dir (more writable directories).
CLI_FLAGS = ("--settings", "--setting-sources", "--add-dir")
ANCESTRY_OVERRIDE = None      # TESTS ONLY: [command line, ...] of the hook's ancestors, nearest first; "unreadable" = ps failed


_ANC = []                     # 0.2.61: one `ps` per hook process (the fact and the settings view both need the chain)
_TAB = []                     # r0621: the `ps` table behind it ({pid: (ppid, args)}), for claude_proc
CLAUDE_PROC_OVERRIDE = None   # TESTS ONLY: the identity claude_proc returns ("" = unknown)


def _ancestry():
    """-> the command lines of the hook's ancestor processes, nearest first (the hook's parent shell, Claude Code, ...), or None."""
    if ANCESTRY_OVERRIDE is not None:
        return None if ANCESTRY_OVERRIDE == "unreadable" else list(ANCESTRY_OVERRIDE)
    if _ANC:
        return list(_ANC[0]) if _ANC[0] is not None else None
    r_ = _ancestry_ps()
    _ANC.append(r_)
    return list(r_) if r_ is not None else None


def _start_time(pid):
    """r0621: the start time of a process (macOS: proc_bsdinfo pbi_start_tvsec at byte 120; Linux: /proc/<pid>/stat field 22), or None."""
    try:
        if sys.platform == "darwin":
            import ctypes
            lib = ctypes.CDLL("/usr/lib/libproc.dylib")
            buf = ctypes.create_string_buffer(136)
            if lib.proc_pidinfo(pid, 3, ctypes.c_uint64(0), buf, 136) != 136:
                return None
            v = int.from_bytes(buf.raw[120:128], "little")
            return str(v) if v > 0 else None
        with open("/proc/%d/stat" % pid, "rb") as f:
            st = f.read()
        return st[st.rindex(b")") + 2:].split()[19].decode()
    except Exception:          # noqa: BLE001
        return None


def claude_proc():
    """r0621 (AGENT-L3-1312-FABLE p.4, p.6): "<pid>:<start>" of the nearest Claude Code process above the hook, or None. It names the
    running Claude Code (a /clear keeps it, a new start does not), which holds the subagent / skill / hook definitions it read at start."""
    if CLAUDE_PROC_OVERRIDE is not None:
        return CLAUDE_PROC_OVERRIDE or None
    try:
        _ancestry()
        tab = _TAB[0] if _TAB else None
        pid, seen = os.getppid(), set()
        while tab and pid > 1 and pid in tab and pid not in seen and len(seen) < 64:
            seen.add(pid)
            ppid, args = tab[pid]
            if _claude_like(args):
                st = _start_time(pid)
                return "%d:%s" % (pid, st) if st else None
            pid = ppid
    except Exception:          # noqa: BLE001
        pass
    return None


def proc_started_before(start, t) -> bool:
    """r0622 (R0621-ATAKA X3): True when a process whose claude_proc start field is `start` started at or before the epoch second `t`
    (macOS: the field is epoch seconds; Linux: clock ticks after boot, /proc/stat btime). Unknown = True (fail-closed)."""
    try:
        v = int(start)
        if sys.platform != "darwin" and os.path.isdir("/proc/self"):
            with open("/proc/stat", "rb") as f:
                bt = next(int(x.split()[1]) for x in f.read().splitlines() if x.startswith(b"btime "))
            v = bt + v // (os.sysconf("SC_CLK_TCK") or 100)
        return v <= int(t)
    except Exception:          # noqa: BLE001
        return True


ARGV_OVERRIDE = None          # TESTS ONLY: the argv list of the Claude Code process (None = read it)


def _argv_of(pid):
    """r0623 (R0622-ATAKA Y5): the real argv of a process, not the `ps` line that joins it with spaces (macOS: sysctl KERN_PROCARGS2;
    Linux: /proc/<pid>/cmdline). None when unreadable."""
    try:
        if sys.platform == "darwin":
            import ctypes
            libc = ctypes.CDLL("/usr/lib/libc.dylib", use_errno=True)
            mib = (ctypes.c_int * 3)(1, 49, pid)          # CTL_KERN, KERN_PROCARGS2
            n = ctypes.c_size_t(0)
            if libc.sysctl(mib, 3, None, ctypes.byref(n), None, 0) != 0 or n.value < 8:
                return None
            buf = ctypes.create_string_buffer(n.value)
            if libc.sysctl(mib, 3, buf, ctypes.byref(n), None, 0) != 0:
                return None
            raw = buf.raw[:n.value]
            argc = int.from_bytes(raw[:4], "little")
            rest = raw[4:]
            i = rest.index(b"\0")                          # the executable path, then NUL padding, then argv
            while i < len(rest) and rest[i] == 0:
                i += 1
            parts = rest[i:].split(b"\0")
            return [x.decode("utf-8", "replace") for x in parts[:argc]] if len(parts) >= argc else None
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            raw = f.read()
        return [x.decode("utf-8", "replace") for x in raw.split(b"\0")[:-1]] or None
    except Exception:          # noqa: BLE001
        return None


def claude_argv():
    """r0623: the argv list of the nearest Claude Code process above the hook, or None."""
    if ARGV_OVERRIDE is not None:
        return list(ARGV_OVERRIDE)
    if ANCESTRY_OVERRIDE is not None:
        return None
    try:
        _ancestry()
        tab = _TAB[0] if _TAB else None
        pid, seen = os.getppid(), set()
        while tab and pid > 1 and pid in tab and pid not in seen and len(seen) < 64:
            seen.add(pid)
            ppid, args = tab[pid]
            if _claude_like(args):
                return _argv_of(pid)
            pid = ppid
    except Exception:          # noqa: BLE001
        pass
    return None


def _flag_values(argv, flag):
    """-> ([values], present) of `flag V` / `flag=V` in a real argv. Variadic flags (--plugin-dir may repeat; --add-dir takes several) take
    the following words up to the next one starting with `-`."""
    vals, present = [], False
    for i, t in enumerate(argv):
        k, eq, v = t.partition("=")
        if k == flag:
            present = True
            if eq:
                vals.append(v)
            elif i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                vals.append(argv[i + 1])
    return vals, present


def cli_agents(chain):
    """r0622 (X1) / r0623: -> (session_agents, [plugin dirs]) from the nearest Claude Code process. session_agents is the value of
    --agents (a JSON string; "" when its value is unreadable) or None without the flag; the plugin dirs are the --plugin-dir values.
    r0623 (Y5): read from the process's real argv (a path with a space stays one value; the word `--agents` inside a prompt is one
    argument, not a flag). Only when argv cannot be read, the `ps` line is split (the old way, with runs of words tried as one path)."""
    argv = claude_argv()
    if argv:
        vals, present = _flag_values(argv[1:], "--agents")
        dirs, _ = _flag_values(argv[1:], "--plugin-dir")
        return ((vals[0] if vals else "") if present else None), dirs
    for args in chain or ():
        if not _claude_like(args):
            continue
        w = args.split()
        dirs, sess = [], None
        for i, t in enumerate(w):
            k, eq, v = t.partition("=")
            if k == "--agents":
                sess = ""
            elif k == "--plugin-dir":
                x = v if eq else (w[i + 1] if i + 1 < len(w) else "")
                if x:
                    dirs.append(x)
                    j = i + 2
                    while not eq and j < len(w) and not w[j].startswith("-") and len(dirs) < 16:
                        dirs.append(" ".join(w[i + 1:j + 1]))
                        j += 1
        return sess, dirs
    return None, []


def _ppid_chain(start):
    """r0432: the pids from `start` up the parent links, read without a program (macOS: libproc proc_pidinfo PROC_PIDTBSDINFO, whose
    pbi_ppid is at byte 16; Linux: /proc/<pid>/stat), at most 64; the last one may be a process whose parent could not be read (another
    user's, e.g. root's `login`). None where neither works. Only chooses WHICH processes `ps` is asked about: see _ancestry_ps."""
    pids, pid = [], start
    try:
        if sys.platform == "darwin":
            import ctypes
            lib = ctypes.CDLL("/usr/lib/libproc.dylib")
            buf = ctypes.create_string_buffer(136)            # sizeof(struct proc_bsdinfo)
            while pid > 1 and pid not in pids and len(pids) < 64:
                pids.append(pid)
                if lib.proc_pidinfo(pid, 3, ctypes.c_uint64(0), buf, 136) != 136:
                    break
                pid = int.from_bytes(buf.raw[16:20], "little")
        elif os.path.isdir("/proc/self"):
            while pid > 1 and pid not in pids and len(pids) < 64:
                pids.append(pid)
                try:
                    with open("/proc/%d/stat" % pid, "rb") as f:
                        st = f.read()
                    pid = int(st[st.rindex(b")") + 2:].split()[1])
                except (OSError, ValueError, IndexError):
                    break
        else:
            return None
    except Exception:          # noqa: BLE001  no fast path: the full `ps -A` below
        return None
    return pids or None


def _ps_table(ps, sel):
    try:
        r = subprocess.run([ps, "-ww"] + sel + ["-o", "pid=,ppid=,args="], capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if r.returncode != 0:
        return None
    tab = {}
    for line in r.stdout.splitlines():
        p = line.split(None, 2)
        if len(p) >= 2 and p[0].isdigit() and p[1].isdigit():
            tab[int(p[0])] = (int(p[1]), p[2] if len(p) > 2 else "")
    return tab


def _walk(tab):
    """-> (the command lines from the hook's parent up, True when the walk stopped at a process missing from `tab`)."""
    out, pid, seen = [], os.getppid(), set()
    while pid > 1 and pid in tab and pid not in seen and len(out) < 64:
        seen.add(pid)
        pid, args = tab[pid][0], tab[pid][1]
        out.append(args)
    return out, (pid > 1 and pid not in tab and pid not in seen and len(out) < 64)


def _ancestry_ps():
    if os.name != "posix":
        return None
    ps = "/bin/ps" if os.path.exists("/bin/ps") else "ps"
    # r0432 (speed: `ps -A` cost 24 ms of a 130 ms hook call on a machine with 900 processes; `ps -p` of the chain 6 ms): the same `ps`
    # columns, asked only for the hook's ancestors; a pid the chain missed is asked again (a parent another user owns), and a walk that
    # still stops at a process `ps` did not list falls back to the full table, the code before r0432 -- so the lines are those of `ps -A`
    chain = _ppid_chain(os.getppid())
    if chain:
        tab = {}
        for _ in range(8):
            more = _ps_table(ps, ["-p", ",".join(str(x) for x in chain)])
            if more is None:
                break
            tab.update(more)
            out, missing = _walk(tab)
            if not missing:
                _TAB[:] = [tab]
                return out or None
            nxt = [p for p in (tab.get(x, (0,))[0] for x in chain) if p > 1 and p not in tab]
            if not nxt:
                break
            chain = nxt
    tab = _ps_table(ps, ["-A"])
    if tab is None:
        return None
    out, _missing = _walk(tab)
    _TAB[:] = [tab]
    return out or None


def _claude_like(args) -> bool:
    w = args.split()
    return bool(w) and (os.path.basename(w[0]).lower() == "claude" or (len(w) > 1 and os.path.basename(w[1]).lower() in ("claude", "cli.js")
                                                                      and "claude" in w[1].lower()) or "@anthropic-ai/claude-code" in w[0])


# 0.2.61 (r0263, L3 12.11 item 8): Claude Code started with `--settings FILE` and `--setting-sources LIST` was never strict for the witness
# ("doubt"), even when that file IS the strict sandbox. A person rarely starts it so (`claude` alone is the documented way, and quiet mode
# writes the user settings), but scripts, CI and wrappers do. The hook now READS those two flags of the Claude Code process: --settings as
# its own layer "cli" (above local / project / user, below managed: code.claude.com/docs/en/settings "Command line arguments"; a JSON
# file by absolute path, ~/..., or an inline JSON object without spaces), --setting-sources as the list of the layers Claude Code loads
# (user, project, local; managed and cli always). Anything it cannot read unambiguously stays a doubt: --add-dir (more writable folders),
# a relative or unreadable --settings value (status "unread"), an unknown source name, a flag on a process between the hook and Claude Code.
SOURCE_NAMES = ("user", "project", "local")


def cli_settings(chain):
    """-> {"settings": value or None, "sources": [names] or None} from the nearest Claude Code process of the chain; {} without one."""
    if not chain:
        return {}
    for args in chain:
        if not _claude_like(args):
            continue
        w = args.split()
        out = {"settings": None, "sources": None}
        for i, t in enumerate(w):
            k, eq, v = t.partition("=")
            if k in ("--settings", "--setting-sources"):
                val = v if eq else (w[i + 1] if i + 1 < len(w) else "")
                out["settings" if k == "--settings" else "sources"] = val
        if isinstance(out["sources"], str):
            out["sources"] = [x.strip() for x in out["sources"].split(",") if x.strip()]
        return out
    return {}


def _cli_layer(value, home):
    """the --settings value -> (status, dict, path or None): a file by absolute path or ~/..., or an inline JSON object."""
    if not isinstance(value, str) or not value:
        return "unread", None, None
    if value.startswith("{"):
        try:
            d = json.loads(value)
        except ValueError:
            return "unread", None, None                    # a JSON with spaces is cut by `ps` into words: not readable for sure
        return ("ok", d, None) if isinstance(d, dict) else ("bad", None, None)
    p = os.path.join(home, value[2:]) if value.startswith("~/") else value
    if not os.path.isabs(p):
        return "unread", None, None                        # relative to Claude Code's start folder: not known here
    st, d = _load(p)
    return ("unread" if st == "absent" else st), d, p


def cli_doubts(chain):
    """Flags of the Claude Code process (and of the processes between it and the hook) that the hook cannot read the effect of. The walk
    stops at the first process that looks like Claude Code; without one every ancestor counts (fail closed)."""
    if chain is None:
        return ["Claude Code's command line is not readable (ps): --settings / --setting-sources / --add-dir cannot be ruled out"]
    found = []
    for args in chain:
        cc = _claude_like(args)
        for t in args.split():
            k = t.split("=", 1)[0]
            # 0.2.61 (r0263): --settings / --setting-sources of the Claude Code process itself are READ (cli_settings); on any other
            # process of the chain, and --add-dir anywhere, they stay a doubt
            if k in CLI_FLAGS and k not in found and not (cc and k in ("--settings", "--setting-sources")):
                found.append(k)
        if cc:
            srcs = cli_settings([args]).get("sources")
            if isinstance(srcs, list) and (not srcs or any(x not in SOURCE_NAMES for x in srcs)):
                found.append("--setting-sources " + ",".join(srcs)[:60])
            break
    return ["Claude Code was started with %s: the hook cannot read what it sets" % f for f in found]


def _session_start(transcript):
    """Birth time of the session's transcript (Claude Code creates it when the session starts), or None."""
    if not isinstance(transcript, str) or not os.path.isabs(transcript):
        return None
    try:
        b = getattr(os.stat(transcript), "st_birthtime", None)
    except OSError:
        return None
    if b is None and sys.platform.startswith("linux"):
        b = _linux_birth(transcript)
    return b if isinstance(b, (int, float)) and b > 0 else None


def _linux_birth(p):
    """r0279 (Linux CI 13.11): Python's os.stat has no st_birthtime on Linux, so every Linux session was "session start unknown" and the
    strict sandbox never counted there (quiet mode impossible on Linux). GNU stat reads the birth time through statx (%W: whole seconds,
    0 when the file system does not keep it -> None, fail closed). Whole seconds round DOWN: a settings file changed in the same second
    as the session started counts as changed after it (not strict) -- the safe side."""
    import subprocess
    try:
        r = subprocess.run(["stat", "-c", "%W", "--", p], capture_output=True, text=True, timeout=2,
                           env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        v = int(r.stdout.strip()) if r.returncode == 0 else 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return v if v > 0 else None


def _relevant(d):
    """The part of one settings layer the sandbox fact depends on (see the module doc, settings_digest)."""
    if not isinstance(d, dict):
        return None
    p = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
    return {"sandbox": d.get("sandbox"),
            "deny": [r for r in _strs(p.get("deny")) if r.startswith("Read(")],
            "allow": [r for r in _strs(p.get("allow")) if r.startswith("WebFetch(")],
            "dirs": p.get("additionalDirectories")}


def settings_view(project, env, home, transcript=None, cli=None):
    """0.2.56 client: -> (layers, {"settings_digest", "since_start"}) -- also sent with every non-Bash call (facts.settings), so that the
    witness has the session's first view before the first Bash call. cli (0.2.64, `deus-witness audit`): a ready --settings view instead
    of reading the process ancestry (`{}` = a terminal command, no Claude Code above it)."""
    paths = []
    L = layers(project, env, home, transcript, paths, cli=cli_settings(_ancestry()) if cli is None else cli)
    raw = json.dumps([[n, st, _relevant(d)] for n, st, d in L], sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    start = _session_start(transcript)
    since = []
    if start is None:
        since = ["session start unknown"]
    else:
        for n, p in paths:
            try:
                if os.stat(p).st_mtime > start and n not in since:
                    since.append(n)
            except OSError:
                pass
    return L, {"settings_digest": hashlib.sha256(raw.encode()).hexdigest(), "since_start": since[:MAX_LIST]}


def layers(project, env, home, transcript=None, paths=None, cli=None):
    """[(name, status, dict)] highest precedence first.
    0.2.56: CLAUDE_CODE_SUBPROCESS_ENV_SCRUB removes CLAUDE_CONFIG_DIR from the hook's environment (env-vars, "What the subprocess
    environment scrub removes"), so the hook may not see where Claude Code keeps the user settings. The event's transcript_path names the
    directory Claude Code really uses: when it is not the one read here, the user layer is reported "unread" (the witness then asks)."""
    out = []
    paths = [] if paths is None else paths           # 0.2.56 client: (layer, file) of every file read, for since_start

    def load(n, p):
        paths.append((n, p))
        return _load(p)
    for p in reversed(failsafe.managed_files()):
        st, d = load("managed", p)
        if st != "absent":
            out.append(("managed", st, d))
    for p in MDM_PLISTS:
        if failsafe.MANAGED_DIR_OVERRIDE is None and os.path.exists(p):
            out.append(("managed-mdm", "unread", None))
    cli = cli if isinstance(cli, dict) else {}
    if cli.get("settings") is not None:                # 0.2.61 (r0263): the --settings layer, above local / project / user
        st, d, cp = _cli_layer(cli["settings"], home)
        if cp:
            paths.append(("cli", cp))
        out.append(("cli", st, d))
    srcs = cli.get("sources") if isinstance(cli.get("sources"), list) else None
    keep = (lambda n: srcs is None or (n.split("-")[0] in srcs))      # --setting-sources: the layers Claude Code does not load are left out
    if project:
        root = _git_root(project)
        if root and root != project and keep("local"):   # Claude Code 2.1.211+: the local file lives at the repository root (and an older one
            st, d = load("local-root", os.path.join(root, ".claude", "settings.local.json"))   # in the starting directory is read too; root wins)
            out.append(("local-root", st, d))
        for n, f in (("local", "settings.local.json"), ("project", "settings.json")):
            if keep(n):
                st, d = load(n, os.path.join(project, ".claude", f))
                out.append((n, st, d))
    if not keep("user"):
        return out
    cfg = env.get("CLAUDE_CONFIG_DIR")
    udir = cfg if cfg and os.path.isabs(cfg) else os.path.join(home, ".claude")
    real = _transcript_config_dir(transcript)
    if real is not None and os.path.realpath(real) != os.path.realpath(udir):
        out.append(("user", "unread", None))          # the user settings live elsewhere ($CLAUDE_CONFIG_DIR hidden from the hook)
        return out
    st, d = load("user", os.path.join(udir, "settings.json"))
    out.append(("user", st, d))
    return out


# 10.11 (r0260, decision Р-1011-сеть-в-строгой): the NAMES (never the values) of the variables in the hook's environment that let a program
# publish or act as the user on a service: with a non-empty allowedDomains the witness keeps the strict fact only when there is none
# (code in the sandbox -- a test, `npm run release` -- could otherwise publish to a listed registry with it, and the line would not show
# it). The hook runs with the same scrubbed environment as the Bash tool (CLAUDE_CODE_SUBPROCESS_ENV_SCRUB covers hooks too).
TOKEN_NAMES = {"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "NPM_TOKEN", "NODE_AUTH_TOKEN",
               "YARN_NPM_AUTH_TOKEN", "TWINE_PASSWORD", "TWINE_USERNAME", "PYPI_TOKEN", "PYPI_API_TOKEN", "UV_PUBLISH_TOKEN",
               "UV_PUBLISH_PASSWORD", "CARGO_REGISTRY_TOKEN", "GITLAB_TOKEN", "GL_TOKEN", "CI_JOB_TOKEN", "HF_TOKEN",
               "HUGGING_FACE_HUB_TOKEN", "DOCKER_PASSWORD", "DOCKERHUB_TOKEN", "GEM_HOST_API_KEY", "NUGET_API_KEY", "VSCE_PAT", "OVSX_PAT"}
TOKEN_RX = re.compile(r"^(?:POETRY_PYPI_TOKEN_\w+|POETRY_HTTP_BASIC_\w+_PASSWORD|[A-Z0-9_]*(?:_TOKEN|_PASSWORD|_PASSWD|_SECRET|_API_KEY|_APIKEY"
                      r"|_ACCESS_KEY|_AUTH|_PAT))$")
TOKEN_NOT = {"TOKENIZERS_PARALLELISM", "DEUS_WITNESS_KEY"}
TOKEN_NOT_PREFIX = ("CLAUDE_", "DEUS_WITNESS_")       # Claude Code's own session variables (CLAUDE_CODE_MESSAGING_TOKEN) and the hook's key:
#                                                       not a credential of a registry / forge a listed domain could take


# 12.11 (r0263): forge / registry hosts whose credentials have a KNOWN name (TOKEN_NAMES) or a KNOWN value shape (FORGE_SHAPE). While every
# listed host is one of them, a variable counts only by that name or shape: OPENAI_API_KEY, DB_PASSWORD, ANTHROPIC_API_KEY open nothing on
# github.com / npm / PyPI, so they no longer make the person's quiet mode loud (with the scrub gone, the hook sees them, L2+ 12.11). A host
# outside this family listed: any credential-like NAME counts, as before (its credential may be called anything).
FORGE_HOSTS = frozenset({"github.com", "api.github.com", "codeload.github.com", "objects.githubusercontent.com", "raw.githubusercontent.com",
                         "uploads.github.com", "gist.github.com", "ghcr.io", "npm.pkg.github.com", "gitlab.com", "registry.gitlab.com",
                         "bitbucket.org", "api.bitbucket.org", "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org",
                         "files.pythonhosted.org", "upload.pypi.org", "test.pypi.org", "crates.io", "index.crates.io", "static.crates.io",
                         "rubygems.org", "proxy.golang.org", "sum.golang.org"})
FORGE_SHAPE = re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}"
                         r"|gl(?:pat|dt|rt|ptt|ft|cbt|oas)-[A-Za-z0-9_-]{15,}|ATBB[A-Za-z0-9]{20,}|cio[A-Za-z0-9]{28,}|rubygems_[0-9a-f]{20,})")
# the names of TOKEN_NAMES whose credential works on a FORGE_HOSTS host (HF_TOKEN, DOCKER_PASSWORD, NUGET_API_KEY... do not)
FORGE_NAMES = ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "NPM_TOKEN", "NODE_AUTH_TOKEN",
               "YARN_NPM_AUTH_TOKEN", "TWINE_PASSWORD", "TWINE_USERNAME", "PYPI_TOKEN", "PYPI_API_TOKEN", "UV_PUBLISH_TOKEN",
               "UV_PUBLISH_PASSWORD", "CARGO_REGISTRY_TOKEN", "GITLAB_TOKEN", "GL_TOKEN", "CI_JOB_TOKEN", "GEM_HOST_API_KEY")
_OLD_SHAPE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")   # classic GitHub PAT, legacy npm


def _env_map(env) -> dict:
    """r0400v (L3 27.11 r0400push P4 / P5): the environment as a plain dict. The hook hands down `os.environ` (os._Environ, a Mapping and
    NOT a dict); `isinstance(env, dict)` read it as EMPTY, so env_tokens / env_hidden / env_masked / cred_files saw no variable at all in
    the live hook (a publishing token in the session's environment and $GIT_CONFIG_GLOBAL with a token were judged strict, the push
    reached the server). Any Mapping is copied; anything else is empty (as before)."""
    if isinstance(env, dict):
        return env
    if isinstance(env, Mapping):
        try:
            return dict(env)
        except Exception:      # noqa: BLE001  an odd mapping: empty, as before
            return {}
    return {}


def env_denied(L, modes=("deny", "mask")) -> list:
    """12.11 (r0263): the variable names `sandbox.credentials.envVars` hides from sandboxed commands, from every readable layer ("a deny
    entry only ever narrows access, so any scope can add one"); `mask` also keeps the value out (the command sees a sentinel).
    r0398: `modes` -- ("mask",) for the masked names alone (env_masked)."""
    out = []
    for _, st, d in L:
        if st != "ok":
            continue
        for c in _get(d, "sandbox", "credentials", "envVars") or []:
            if isinstance(c, dict) and c.get("mode") in modes and isinstance(c.get("name"), str) and c["name"] not in out:
                out.append(c["name"])
    return out[:MAX_LIST * 4]


# r0398 (L3 26.11, L3-PESOCHNICA-CC-2611 "Критика"): a MASKED variable hides the token's VALUE, not its POWER -- with
# network.tlsTerminate the sandbox proxy puts the real value into every request to the hosts the mask lists (injectHosts, which must be
# in allowedDomains). Code in the sandbox (a test, the agent's script) then acts with the token on that host: a gist, a push, a delete.
# A masked name is therefore NOT hidden for env_tokens (it still counts as a token the code can use) and is reported by name as
# env_masked: the witness's strict fact fails while one of them is in the environment and a host is listed (server sandbox.evaluate).
# Not known whether the host takes writes: every masked token counts (fail closed). Without tlsTerminate the mask fails closed in
# Claude Code ("masking fails without exposing anything") -- still counted: the witness does not read that key.
def env_masked(env, L) -> list:
    e = _env_map(env)
    return sorted(n for n in env_denied(L, ("mask",)) if isinstance(e.get(n), str) and e[n].strip())[:64]


# r0398 (L3 26.11: `mktemp -d` fails in the strict sandbox -- macOS mktemp takes the per-user temp folder /var/folders/<x>/<y>/T, not
# $TMPDIR=/tmp/claude-<uid>): quiet mode lets sandboxed code write exactly that folder (sandbox.filesystem.allowWrite, written by
# --setup-strict from `getconf DARWIN_USER_TEMP_DIR`). It is a temp folder of this user (the witness's server already counts a write
# there as temp); an allowWrite naming ONLY it (any spelling that resolves to it) is no doubt of the strict fact -- any other entry is.
def darwin_temp(run=None):
    """-> the realpath of this user's macOS temp folder (no trailing slash), or None (not macOS, getconf failed, an odd answer)."""
    try:
        if run is None:
            r = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True, timeout=3)
            out = r.stdout if r.returncode == 0 else ""
        else:
            out = run()
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    t = (out or "").strip()
    if not t.startswith("/") or "\n" in t or len(t) > 200:
        return None
    t = os.path.realpath(t).rstrip("/")
    return t if re.fullmatch(r"/private/var/folders/[A-Za-z0-9_+-]{1,8}/[A-Za-z0-9_+-]{1,64}/T", t) else None


def only_darwin_temp(v, run=None) -> bool:
    """r0398: the allowWrite value `v` of one layer is absent, empty, or a list naming only this user's macOS temp folder."""
    if v in (None, []):
        return True
    if not isinstance(v, list) or not all(isinstance(x, str) and x.startswith("/") for x in v):
        return False
    t = darwin_temp(run)
    return t is not None and all(os.path.realpath(x).rstrip("/") == t for x in v)


def env_tokens(env, domains=None, denied=()) -> list:
    """The NAMES of the variables sandboxed code sees (not hidden by sandbox.credentials.envVars) that could act as the person on a listed
    host. domains None (a caller before r0263): every credential-like name, as before."""
    e = _env_map(env)
    dn = set(denied or ())
    forge_only = isinstance(domains, list) and bool(domains) and all(isinstance(d, str) and d.strip().lower().rstrip(".") in FORGE_HOSTS for d in domains)
    out = []
    for k, v in e.items():
        if not (isinstance(k, str) and isinstance(v, str) and v.strip()) or k in TOKEN_NOT or k.startswith(TOKEN_NOT_PREFIX) or k in dn:
            continue
        named = k in TOKEN_NAMES or TOKEN_RX.match(k)
        if forge_only:
            named = k in FORGE_NAMES or k.startswith(("POETRY_PYPI_TOKEN_", "POETRY_HTTP_BASIC_")) or FORGE_SHAPE.search(v) or (TOKEN_RX.match(k) and _OLD_SHAPE.match(v.strip()))
        if named:
            out.append(k)
    return sorted(out)[:64]


# 12.11 (r0263): the variables that carry the witness's own agent key into Claude Code (DEUS_WITNESS_KEY; the plugin option agent_key).
WITNESS_KEY_VARS = ("DEUS_WITNESS_KEY", "CLAUDE_PLUGIN_OPTION_AGENT_KEY")


def env_hidden(env, denied) -> bool:
    """12.11 (r0263): the agent key is not in the environment sandboxed commands get: absent, or hidden by sandbox.credentials.envVars
    (L2+ 12.11, Claude Code 2.1.322, real Seatbelt, scripted model: `env` in a sandboxed Bash call did not show DEUS_WITNESS_KEY /
    GITHUB_TOKEN listed as deny, and showed OPENAI_API_KEY / DB_PASSWORD not listed; `ps -E` of the parent: "Operation not permitted")."""
    e = _env_map(env)
    dn = set(denied or ())
    return all(not (isinstance(e.get(k), str) and e[k].strip()) or k in dn for k in WITNESS_KEY_VARS)


# ---- 11.11 (r0260): credentials in config files the sandbox must keep READABLE (git, npm and yarn read them on every run) ---------------
# Reported by NAME (never a value): a git config with a URL that carries a credential (`https://<token>@github.com`, insteadOf, a remote
# url), an http.extraHeader (actions/checkout leaves one in .git/config), a credential helper other than the keychain / the default
# store / the cache (a `!shell` helper, `store --file x`, GCM with a store outside its default); an auth token in the project's .npmrc /
# .yarnrc.yml / .pypirc, in ~/.yarnrc.yml or in a system npmrc. Any of them = the person's credential reachable by code in the sandbox ->
# the witness keeps 87facd5 (lines that run code are asked while a write host is listed). An existing file that cannot be read: reported.
SYSTEM_GITCONFIGS = ("/etc/gitconfig", "/opt/homebrew/etc/gitconfig", "/usr/local/etc/gitconfig",
                     "/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig",
                     "/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig")
SYSTEM_NPMRCS = ("/opt/homebrew/etc/npmrc", "/usr/local/etc/npmrc", "/etc/npmrc")
_URL_CRED = re.compile(r"(?i)\bhttps?://[^/\s@\"'\]]+@")
_GIT_SECTION = re.compile(r'^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\](.*)$')
_HELPERS_OK = {"osxkeychain", "store", "cache", "manager", "manager-core", "git-credential-manager"}
_NPM_TOKEN = re.compile(r"(?im)^\s*[^#;\n]*(?:_authToken|_auth|_password)\s*=")
_YARN_TOKEN = re.compile(r"(?m)^\s*(?:npmAuthToken|npmAuthIdent)\s*:")
_PYPIRC_PW = re.compile(r"(?im)^\s*password\s*[=:]")


def _read_small(path):
    """-> text | None (absent) | False (exists, unreadable)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(1 << 20)
    except FileNotFoundError:
        return None
    except NotADirectoryError:
        return None
    except OSError:
        return False


def _gitcfg_scan(path, label, home, out, depth=0):
    t = _read_small(path)
    if t is None:
        return
    if t is False:
        out.append(label + ": unreadable")
        return
    sec, helpers, found = "", [], []
    for raw in t.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = _GIT_SECTION.match(line)
        if m:
            sec = m.group(1).lower()
            if m.group(2) is not None and _URL_CRED.search(m.group(2)):
                found.append("a URL with a credential")
            line = m.group(3).strip()
            if not line:
                continue
        k, eq, v = line.partition("=")
        k, v = k.strip().lower(), v.split(" #")[0].split(" ;")[0].strip().strip('"') if eq else ""
        if _URL_CRED.search(v):
            found.append("a URL with a credential")
        if k == "extraheader" and sec == "http":
            found.append("http.extraHeader")
        if sec == "credential" and k == "helper":
            if not v:
                helpers = []
            else:
                helpers.append(v)
        if sec == "credential" and k in ("credentialstore", "plaintextstorepath", "gpgpasspath") and \
                not (k == "credentialstore" and v.lower() in ("keychain", "cache", "plaintext", "")):
            found.append("credential.%s" % k)
        if sec in ("include", "includeif") and k == "path" and v and depth < 5:
            q = home + v[1:] if v == "~" or v.startswith("~/") else (v if v.startswith("/") else os.path.join(os.path.dirname(path), v))
            q = os.path.normpath(q)
            lab = "~" + q[len(home):] if q.startswith(home + "/") else q
            _gitcfg_scan(q, lab, home, out, depth + 1)
    for h in helpers:
        w = h.split()
        if not w or w[0].startswith(("!", "/")) or w[0] not in _HELPERS_OK or (w[0] == "store" and len(w) > 1):
            found.append("credential.helper")
            break
    for x in dict.fromkeys(found):
        out.append("%s: %s" % (label, x))


def _git_common_config(root):
    """<root>/.git/config, or for a worktree (`.git` is a file `gitdir: X`) the common dir's config."""
    g = os.path.join(root, ".git")
    if os.path.isdir(g):
        return os.path.join(g, "config")
    t = _read_small(g)
    if not isinstance(t, str) or not t.startswith("gitdir:"):
        return None
    gd = t[7:].strip()
    gd = gd if os.path.isabs(gd) else os.path.normpath(os.path.join(root, gd))
    cd = _read_small(os.path.join(gd, "commondir"))
    if isinstance(cd, str) and cd.strip():
        c = cd.strip()
        gd = c if os.path.isabs(c) else os.path.normpath(os.path.join(gd, c))
    return os.path.join(gd, "config")


# r0400v (L3 27.11 r0400push P2): "every credential of the person is closed" was a claim about KNOWN places (SECRETS, CRED_SOURCES, the
# configs above). Live, a token in the remote URL of ANOTHER checkout in the home (~/ops-checkout/.git/config: readable from the sandbox,
# in no list) was used by the project's `bash deploy.sh` to push to github.com, and the line ran silently. The commonest such place is
# found instead of listed: the git checkouts of the home (a folder with `.git`, up to HOME_SCAN_DEPTH below the home, not in a hidden
# folder, not under Library / node_modules, not under a denyRead entry: the sandbox cannot read those), each one's git config and the
# registry files of its root (.npmrc / .yarnrc.yml / .pypirc: the same tests as the project's) and its .env files (a FORGE-shaped value
# only: a token a listed forge / registry takes). Cost (L1 27.11, this Mac, 2835 folders, 193 checkouts): 0.15-0.3 s; run only while a
# write host is listed (the only case cred_closed decides). Past HOME_SCAN_BUDGET folders: "not known" (fail closed: not closed).
# Not covered (said in the report): a token in any other readable file (notes, shell history, a checkout deeper or in a hidden folder,
# r0447: a checkout in the macOS-protected ~/Desktop, ~/Documents, ~/Downloads -- never opened, see below).
HOME_SCAN_DEPTH = 4
HOME_SCAN_BUDGET = 8000
HOME_SCAN_SKIP = frozenset({"Library", "node_modules", "__pycache__", "site-packages", "Applications", "Movies", "Music", "Pictures"})
# r0447 (L1 02.12, this Mac: the strict setup hung 10-20+ min at 0 % CPU in __opendir2 -> __open_nocancel on ~/Documents; a hook that
# scans while a write host is listed would hang every tool call the same way). macOS: opening a folder TCC protects (Desktop, Documents,
# Downloads of the home) asks the person (a consent prompt the hook's process cannot show) or waits for iCloud's File Provider
# ("Desktop & Documents in iCloud"); a network / FUSE / cloud folder can block open() the same way. So: (1) on macOS the home's three
# protected folders are not opened at all (never a prompt; not covered: said here and in the report's limits); (2) every folder is
# opened by one worker thread the caller watches: a folder that does not open in HOME_SCAN_OPEN_S, or a scan longer than
# HOME_SCAN_SECONDS, ends the scan "not known" (fail closed, like the budget); the stuck thread is a daemon and is left behind.
HOME_SCAN_TCC_DARWIN = ("Desktop", "Documents", "Downloads")
HOME_SCAN_OPEN_S = 1.0
HOME_SCAN_SECONDS = 4.0


def home_checkouts(home, skip=(), deny=(), depth=None, budget=None, info=None):
    """-> (roots, complete): the folders below `home` that hold a `.git` (a folder or a worktree's file), breadth first; not descended
    into; `skip` = roots already scanned (the project). complete False = the budget of folders ran out, or a folder did not open in
    time / the scan ran out of time (r0447: never hangs); `info` (a dict) gets "why" and "stuck" (the folder) then."""
    import threading
    import time
    depth = HOME_SCAN_DEPTH if depth is None else depth
    budget = HOME_SCAN_BUDGET if budget is None else budget
    info = info if isinstance(info, dict) else {}
    skip = {os.path.normpath(x) for x in skip if isinstance(x, str)}
    deny = [x for x in deny if isinstance(x, str) and x.startswith("/")]
    tcc = {os.path.join(home, n) for n in HOME_SCAN_TCC_DARWIN} if sys.platform == "darwin" else set()
    st = {"roots": [], "done": False, "complete": True, "cur": None, "t": 0.0, "stop": False}

    def work():
        q, i, seen = [(home, 0)], 0, 0
        while i < len(q) and not st["stop"]:
            d, k = q[i]
            i += 1
            st["cur"], st["t"] = d, time.monotonic()
            try:
                with os.scandir(d) as it:
                    ents = list(it)
            except OSError:
                continue
            finally:
                st["cur"] = None
            seen += 1
            if seen > budget:
                st["complete"] = False
                info.setdefault("why", "budget")
                break
            if k > 0 and any(x.name == ".git" for x in ents):
                if os.path.normpath(d) not in skip:
                    st["roots"].append(d)
                continue
            if k >= depth:
                continue
            for x in ents:
                if x.name.startswith(".") or x.name in HOME_SCAN_SKIP or (k == 0 and x.path in tcc):
                    continue
                try:
                    if not x.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                if any(_covered(dn, x.path) for dn in deny):
                    continue                              # the sandbox cannot read it: no way for code to the token
                q.append((x.path, k + 1))
        st["done"] = True

    th = threading.Thread(target=work, name="witness-home-scan", daemon=True)
    t0 = time.monotonic()
    th.start()
    while True:
        th.join(0.05)
        if st["done"]:
            return list(st["roots"]), st["complete"]
        now, cur = time.monotonic(), st["cur"]
        if cur is not None and now - st["t"] > HOME_SCAN_OPEN_S:
            info["why"], info["stuck"] = "open", cur
        elif now - t0 > HOME_SCAN_SECONDS:
            info["why"] = "time"
        else:
            continue
        st["stop"] = True
        return list(st["roots"]), False


def _home_creds(project, home, deny, out):
    roots = [project, _git_root(project)] if project else []
    info = {}
    found, complete = home_checkouts(home, skip=[r for r in roots if r], deny=deny, info=info)
    if not complete and info.get("why") == "open":
        st_ = str(info.get("stuck") or "?")
        st_ = "~" + st_[len(home):] if st_.startswith(home + "/") else st_
        out.append("not known: the folder %s did not open in %ss (other checkouts not searched for credentials)" % (st_[:120], HOME_SCAN_OPEN_S))
    elif not complete and info.get("why") == "time":
        out.append("not known: the home took longer than %ss to search (other checkouts not searched for credentials)" % HOME_SCAN_SECONDS)
    elif not complete:
        out.append("not known: the home has more than %d folders (other checkouts not searched for credentials)" % HOME_SCAN_BUDGET)
    done = set()
    for r in found:
        lab_ = "~" + r[len(home):] if r.startswith(home + "/") else r
        gc = _git_common_config(r)
        if gc and os.path.normpath(gc) not in done:
            done.add(os.path.normpath(gc))
            if not any(_covered(dn, gc) for dn in deny):
                sub = []
                _gitcfg_scan(gc, lab_ + "/.git/config", home, sub)
                out += [x for x in sub if not x.endswith(": unreadable")]    # unreadable to the hook = unreadable to the sandbox too
        for n, rx in ((".npmrc", _NPM_TOKEN), (".yarnrc.yml", _YARN_TOKEN), (".pypirc", _PYPIRC_PW)):
            t = _read_small(os.path.join(r, n))
            if isinstance(t, str) and rx.search(t):
                out.append("%s/%s: an auth token" % (lab_, n))
        try:
            envs = sorted(n for n in os.listdir(r) if n == ".env" or n.startswith(".env."))[:8]
        except OSError:
            envs = []
        for n in envs:
            t = _read_small(os.path.join(r, n))
            if isinstance(t, str) and FORGE_SHAPE.search(t):
                out.append("%s/%s: a forge token" % (lab_, n))


# r0400v: git's own configuration from the environment (git-config(1) "ENVIRONMENT"): GIT_CONFIG_SYSTEM replaces /etc/gitconfig,
# GIT_CONFIG_COUNT + GIT_CONFIG_KEY_<n> / GIT_CONFIG_VALUE_<n> (and git -c's GIT_CONFIG_PARAMETERS) add entries. Places of git
# configuration, not names of credentials: an entry there with a URL credential / an extraHeader / a helper is read like a file's.
def _git_env_config(e, out, home):
    gs = e.get("GIT_CONFIG_SYSTEM")
    if isinstance(gs, str) and gs.startswith("/"):
        _gitcfg_scan(gs, "GIT_CONFIG_SYSTEM", home or "/", out)
    pairs = []
    try:
        n = int(str(e.get("GIT_CONFIG_COUNT") or "0").strip())
    except ValueError:
        n = 0
    for k in range(min(max(n, 0), 256)):
        pairs.append(("GIT_CONFIG_KEY_%d" % k, str(e.get("GIT_CONFIG_KEY_%d" % k) or ""), str(e.get("GIT_CONFIG_VALUE_%d" % k) or "")))
    if isinstance(e.get("GIT_CONFIG_PARAMETERS"), str):
        pairs.append(("GIT_CONFIG_PARAMETERS", e["GIT_CONFIG_PARAMETERS"], e["GIT_CONFIG_PARAMETERS"]))
    for lab_, key, val in pairs:
        kl = key.lower()
        if _URL_CRED.search(key) or _URL_CRED.search(val):
            out.append("%s: a URL with a credential" % lab_)
        elif "extraheader" in kl:
            out.append("%s: http.extraHeader" % lab_)
        elif "credential" in kl and "helper" in kl:
            w = val.strip().strip("'\"").split()
            if not w or w[0].startswith(("!", "/")) or w[0] not in _HELPERS_OK or (w[0] == "store" and len(w) > 1):
                out.append("%s: credential.helper" % lab_)


# r0606 (sovet/12-stena-env-paketov-1212.md; L3 MIR-CLAUDE-R3-1212.md:64 -- in the wall the agent read b-sales-report/.env): the project's
# .env files were the ROOT's only (os.listdir), and strict.project_env_files cut them to 16 silently. A monorepo's packages/*/.env,
# apps/*/.env.local were neither in denyRead nor in the fact, so the fact said "strict" while the sandbox let code read them. Now the
# whole project is walked (breadth first, symlinked folders not followed: Seatbelt / bwrap resolve a path, the real file is closed where
# it lies) with the dependency and VCS trees skipped (their .env files are a package's, not the person's); any bound reached -- more
# folders than ENV_DIRS, a folder deeper than ENV_DEPTH, more files than ENV_MAX, an unreadable folder -- is NOT a silent cut: the walk
# says incomplete and the fact carries a doubt (the witness: not strict, fail closed).
ENV_MAX = 64
ENV_DIRS = 2000
ENV_DEPTH = 12
ENV_ENTRIES = 20000                              # names looked at in all (the walk runs at every Bash call: bounded time, ~0.1 s)
ENV_SKIP = frozenset((".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__", ".tox", ".nox", ".mypy_cache",
                      ".pytest_cache"))
ENV_CUT = "the project has more .env files or folders than Witness walks: not every .env is known closed"


def env_name(n) -> bool:
    return n == ".env" or n.startswith(".env.")


def project_env_files(project):
    """-> ([absolute paths of the project's regular .env / .env.* files, sorted, at most ENV_MAX], complete). Never raises."""
    if not isinstance(project, str) or not os.path.isabs(project) or not os.path.isdir(project):
        return [], True
    out, done, nd, ne = [], True, 0, 0
    q = collections.deque([(project, 0)])
    try:
        while q:
            d, dp = q.popleft()
            nd += 1
            if nd > ENV_DIRS:
                done = False
                break
            try:
                it = os.scandir(d)
            except OSError:
                if d == project:
                    return [], False
                done = False
                continue
            for e in it:
                ne += 1
                if ne > ENV_ENTRIES:
                    done = False
                    q.clear()
                    break
                try:
                    if e.is_dir(follow_symlinks=False):
                        if e.name in ENV_SKIP:
                            continue
                        if dp + 1 > ENV_DEPTH:
                            done = False
                            continue
                        q.append((e.path, dp + 1))
                    elif env_name(e.name) and e.is_file(follow_symlinks=True):
                        if len(out) >= ENV_MAX:
                            done = False
                            continue
                        out.append(e.path)
                except OSError:
                    done = False
    except Exception:      # noqa: BLE001  unknown: not complete (fail closed)
        return sorted(out), False
    return sorted(out), done


def cred_files(project, home, env=None, deny=None, scan_home=False) -> list:
    e = _env_map(env)
    out = []

    def lab(p):
        return "~" + p[len(home):] if home and p.startswith(home + "/") else p
    try:
        for p in SYSTEM_GITCONFIGS:
            _gitcfg_scan(p, p, home, out)
        _git_env_config(e, out, home)
        glob_ = e.get("GIT_CONFIG_GLOBAL")
        xdg = e.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
        for p in ([glob_] if glob_ else [os.path.join(home, ".gitconfig")]) + [os.path.join(xdg, "git", "config")]:
            _gitcfg_scan(p, lab(p), home, out)
        roots = []
        if project:
            for r in (project, _git_root(project)):
                if r and r not in roots:
                    roots.append(r)
        if roots and roots[-1]:
            gc = _git_common_config(roots[-1])
            if gc:
                _gitcfg_scan(gc, ".git/config", home, out)
        # 11.11 (real #1037: `GH_CONFIG_DIR=~/.claude/state/gh gh repo view`): gh pointed elsewhere by the hook's environment keeps its
        # token outside ~/.config/gh (SECRETS): reported when that hosts.yml holds one
        for var, d in (("GH_CONFIG_DIR", e.get("GH_CONFIG_DIR")), ("XDG_CONFIG_HOME", os.path.join(e["XDG_CONFIG_HOME"], "gh")
                                                                   if e.get("XDG_CONFIG_HOME") else None)):
            if d and os.path.isabs(d) and os.path.normpath(d) != os.path.join(home, ".config", "gh"):
                t = _read_small(os.path.join(d, "hosts.yml"))
                if t is False:
                    out.append("%s: unreadable" % var)
                elif isinstance(t, str) and re.search(r"(?m)^\s*oauth_token\s*:", t):
                    out.append("%s: a gh token" % var)
        for p, rx, what in [(os.path.join(home, ".yarnrc.yml"), _YARN_TOKEN, "an auth token")] + \
                [(p, _NPM_TOKEN, "an auth token") for p in SYSTEM_NPMRCS] + \
                [(os.path.join(r, n), rx_, "an auth token") for r in roots
                 for n, rx_ in ((".npmrc", _NPM_TOKEN), (".yarnrc.yml", _YARN_TOKEN), (".pypirc", _PYPIRC_PW))]:
            t = _read_small(p)
            name = lab(p) if not any(p.startswith(r + "/") for r in roots) else os.path.basename(p)
            if t is False:
                out.append(name + ": unreadable")
            elif isinstance(t, str) and rx.search(t):
                out.append("%s: %s" % (name, what))
        if scan_home and home and home.startswith("/") and home != "/":
            _home_creds(project, home, deny or [], out)
    except Exception as x:      # noqa: BLE001  fail closed: the witness then keeps 87facd5
        out.append("not known: %s" % type(x).__name__)
    return list(dict.fromkeys(out))[:MAX_LIST]


def cred_line(f, ru=False) -> str | None:
    """r0406: why quiet mode stays off although it is set: a credential the sandbox's code could use (cred_files, names only) while a
    host it could publish to is listed (the only case the witness's cred_closed decides). -> one short clause naming the place(s), or
    None. Never a value: cred_files holds `<place>: <what>` only."""
    try:
        cf = f.get("cred_files") if isinstance(f, dict) else None
        if not cf or not write_hosts(f.get("domains")):
            return None
        first = str(cf[0])
        place, _, what = first.partition(": ")
        if place == "not known":
            return ("не удалось проверить все учётные данные этого компьютера (%s)" if ru else
                    "the credentials of this machine could not all be checked (%s)") % what[:120]
        more = len(cf) - 1
        if ru:      # r0545: the account's language, whole
            return ("в %s найдены учётные данные (%s), которыми могут воспользоваться команды агента%s; уберите их оттуда (или не пускайте в песочницу "
                    "через sandbox.filesystem.denyRead), затем начните новую сессию" % (place[:120], what[:60] or "?",
                                                                                   " (ещё %d: deus-witness-hook --doctor)" % more if more > 0 else ""))
        return "a credential found in %s (%s) can be used by the agent's commands%s; remove it there (or keep it out of the sandbox " \
               "with sandbox.filesystem.denyRead), then start a new session" % (place[:120], what[:60] or "?",
                                                                               " (+%d more: deus-witness-hook --doctor)" % more if more > 0 else "")
    except Exception:      # noqa: BLE001  a hint only
        return None


# ---- 13.11 (r0268): Linux and WSL2 -- Claude Code's sandbox there is bubblewrap (namespaces) + socat (the network bridge) + a seccomp
# filter Claude Code ships for x86_64 and arm64 that refuses socket(AF_UNIX) (the way to docker.sock, ssh-agent, the D-Bus keyring).
# L3 13.11 (ACI, Claude Code 2.1.323, x86_64, sandbox on): in a sandboxed command /proc/self/status said "Seccomp: 2", Python's
# socket(AF_UNIX) got EPERM (creating it, before any connect), /tmp was read-only except /tmp/claude-<uid>, ~ outside the project
# read-only. The hook cannot see the filter itself; it reports what the filter and the sandbox depend on, and the witness decides
# (server hookjudge/sandbox.linux_why): bwrap and socat on PATH, the machine's architecture, and on WSL2 whether Windows programs can be
# started (interop: a .exe runs outside the Linux sandbox) and which Windows home folders /mnt shows (their keys must be denyRead too).
LINUX_KINDS = ("linux", "wsl2", "wsl1")
SECCOMP_ARCH = ("x86_64", "amd64", "aarch64", "arm64")
PROC_VERSION = "/proc/version"
BINFMT = "/proc/sys/fs/binfmt_misc"
WSL_CONF = "/etc/wsl.conf"
WSL_RUN = "/run/WSL"
WIN_MNT = "/mnt"
WIN_SKIP = {"public", "default", "default user", "all users", "defaultapppool", "wdagutilityaccount"}
# 13.11 (r0268): where a Linux desktop keeps what CRED_SOURCES (macOS) names -- browsers' cookie stores (Chrome / Chromium cookies are
# encrypted with a key from the keyring when one runs, in PLAIN "peanuts" mode when none does: a server, WSL), Firefox (plain), the
# GNOME keyring files (~/.local/share/keyrings; the keyring daemon itself is reached over D-Bus = a Unix socket, closed by seccomp),
# KDE wallet files, pass, keyrings.alt's plaintext file, editors' token stores, snap / flatpak copies of the same, and the CLI files
# CRED_SOURCES lists for every system.
CRED_SOURCES_LINUX = (".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".config/microsoft-edge", ".config/vivaldi",
                      ".config/opera", ".mozilla", "snap/chromium", "snap/firefox", ".var/app", ".local/share/keyrings",
                      ".local/share/kwalletd", ".password-store", ".local/share/python_keyring", ".config/Code/User/globalStorage",
                      ".config/Cursor/User/globalStorage", ".config/hub", ".config/glab-cli", ".config/git/credentials", ".gcm",
                      ".cargo/credentials", ".cargo/credentials.toml", ".gem/credentials", ".config/pypoetry/auth.toml")
# 13.11 (r0268): in a Windows home seen from WSL2 (/mnt/c/Users/<name>): AppData (browsers, Credential Manager files, editors) and the
# same CLI key places as in ~ (a person who uses git / ssh / aws on Windows has them there).
WIN_SECRETS = ("AppData", ".ssh", ".aws", ".azure", ".kube", ".docker", ".config/gh", ".git-credentials", ".netrc", ".npmrc", ".pypirc",
               ".gnupg", ".config/gcloud")


def linux_kind(text) -> str:
    """/proc/version -> linux | wsl2 | wsl1. The same rule Claude Code applies (L3 13.11: an ACI kernel "-microsoft-standard" without
    "WSL2" was refused as "WSL1 is not supported"): a Microsoft kernel is WSL2 only when it says WSL2."""
    t = (text or "").lower()
    if "microsoft" not in t:
        return "linux"
    return "wsl2" if "wsl2" in t else "wsl1"


def os_kind(platform=None) -> str:
    """darwin | linux | wsl2 | wsl1 | sys.platform as it is. An explicit platform (tests, `--setup-strict` callers) is taken as given."""
    if platform:
        return "wsl2" if platform == "wsl" else platform
    if not sys.platform.startswith("linux"):
        return sys.platform
    try:
        with open(PROC_VERSION, encoding="utf-8") as f:
            return linux_kind(f.read(4096))
    except OSError:
        return "linux"


def _which(name):
    import shutil
    return shutil.which(name)


def wsl_conf_interop(path=None):
    """/etc/wsl.conf [interop] enabled -> False only for an explicit enabled=false; True / None otherwise (unset, unreadable, malformed).
    The file is the person's intent (root-owned; WSL reads it when the distribution starts), not the fact: see wsl_interop."""
    import configparser
    cp = configparser.ConfigParser(strict=False, interpolation=None, inline_comment_prefixes=("#", ";"))
    try:
        with open(path or WSL_CONF, encoding="utf-8", errors="replace") as f:
            cp.read_string(f.read(65536))
        v = cp.get("interop", "enabled", fallback=None)
    except (OSError, configparser.Error, UnicodeError):
        return None
    if v is None:
        return None
    v = v.strip().strip('"').strip().lower()
    return False if v == "false" else (True if v == "true" else None)


def wsl_session_interop(env=None, run=None) -> bool:
    """r0663f: does THIS boot of the distribution serve interop? WSL gives each session with interop on its own socket (/run/WSL/<pid>_interop,
    named in WSL_INTEROP). Live 16.12 (WSL 3.0.5): interop off -> WSL_INTEROP unset and only 1_interop / 2_interop in /run/WSL; on, and also
    with wsl.conf edited to false WITHOUT `wsl --shutdown` -> WSL_INTEROP set and a <pid>_interop socket. True also when /run/WSL is unreadable."""
    e = os.environ if env is None else env
    if e.get("WSL_INTEROP"):
        return True
    try:
        names = os.listdir(run or WSL_RUN)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return any(n.endswith("_interop") and n not in ("1_interop", "2_interop") for n in names)


def wsl_interop(base=None, conf=None, env=None, run=None):
    """True: Windows programs can be started from Linux; False: they cannot; None: cannot tell -> the witness fails closed.
    binfmt (WSLInterop / WSLInterop-late): registered disabled, or not registered while binfmt_misc is readable -> False; unreadable -> None.
    r0663f (live WSL 3.0.5, 16.12): with /etc/wsl.conf [interop] enabled=false the binfmt entry still says "enabled" and cmd.exe fails
    (rc=1, UtilAcceptVsock timeout after 10 s). So an enabled entry is False only when BOTH say off: wsl.conf has an explicit enabled=false
    (root-owned) AND this boot serves no interop session (wsl_session_interop: the hook's own WSL_INTEROP unset and no per-session socket) --
    wsl.conf edited to false without `wsl --shutdown` keeps .exe working (live: rc=0) and stays True. A cheap check: it runs on every call."""
    b = base or BINFMT
    try:
        names = os.listdir(b)
    except OSError:
        return None
    for n in names:
        if n.startswith("WSLInterop"):
            try:
                with open(os.path.join(b, n), encoding="utf-8", errors="replace") as f:
                    if f.readline().strip() == "enabled":
                        return False if wsl_conf_interop(conf) is False and not wsl_session_interop(env, run) else True
            except OSError:
                return None
    return False


def win_homes(mnt=None) -> list:
    """WSL2: the Windows user folders /mnt shows (/mnt/c/Users/<name> with an AppData), at most 8, sorted."""
    m = mnt or WIN_MNT
    out = []
    try:
        drives = sorted(d for d in os.listdir(m) if len(d) == 1 and d.isalpha())
    except OSError:
        return []
    for d in drives:
        u = os.path.join(m, d, "Users")
        try:
            names = sorted(os.listdir(u))
        except OSError:
            continue
        for n in names:
            p = os.path.join(u, n)
            if n.lower() not in WIN_SKIP and os.path.isdir(os.path.join(p, "AppData")):
                out.append(p)
    return out[:8]


def linux_probe(kind, which=None, machine=None, binfmt=None, mnt=None) -> dict:
    """13.11 (r0268): what Claude Code's Linux sandbox and its seccomp filter depend on, for the witness. Never raises."""
    w = which or _which
    try:
        import platform as _pl
        arch = (machine if machine is not None else _pl.machine()) or ""
    except Exception:      # noqa: BLE001
        arch = ""
    out = {"kind": kind, "bwrap": bool(w("bwrap")), "socat": bool(w("socat")), "arch": str(arch).lower()[:32]}
    if kind in ("wsl2", "wsl1"):
        out["interop"] = wsl_interop(binfmt)
        out["win_homes"] = win_homes(mnt)
    return out


def fact(tool_input, project, env=None, home=None, platform=None, transcript=None, permission_mode=None, cli=None) -> dict:
    env = _env_map(os.environ if env is None else env)    # r0400v: os.environ is not a dict (see _env_map)
    home = home or os.path.expanduser("~")
    L, fresh = settings_view(project, env, home, transcript, cli=cli)
    ok = [d for _, st, d in L if st == "ok"]

    def scalar(*path):
        for d in ok:                                  # highest first
            v = _get(d, *path)
            if v is not None:
                return v
        return None

    def union(*path):
        out = []
        for d in reversed(ok):
            for x in _strs(_get(d, *path)):
                if x not in out:
                    out.append(x)
        return out[:MAX_LIST * 4]

    # 0.2.56: a relative sandbox path ("./x" or "x") resolves "to the project root for project settings, or to ~/.claude for user
    # settings" (settings-reference, "Sandbox path prefixes"). The prototype resolved every one against the project, so a user-level
    # `"allowRead": ["."]` (really ~/.claude, which re-opens ~/.claude/.credentials.json) looked harmless. Each layer now resolves its own;
    # a relative path in managed settings has no documented base -> reported "unread" (the witness asks).
    cfg = env.get("CLAUDE_CONFIG_DIR")
    udir = cfg if cfg and os.path.isabs(cfg) else os.path.join(home, ".claude")
    root = _git_root(project) if project else None
    base = {"user": udir, "project": project, "local": project, "local-root": root or project}
    named = [(n, d) for n, st, d in L if st == "ok"]
    deny, allow, unknown = [], [], []

    def rel(x):
        return isinstance(x, str) and not (x.startswith("/") or x == "~" or x.startswith("~/"))

    for n, d in reversed(named):
        b = base.get(n)
        for key, out in (("denyRead", deny), ("allowRead", allow)):
            for x in _strs(_get(d, "sandbox", "filesystem", key)):
                if rel(x) and b is None:
                    unknown.append(n)
                    continue
                out.append(_expand(x, home, b))
        for c in _get(d, "sandbox", "credentials", "files") or []:
            if isinstance(c, dict) and c.get("mode") in ("deny", "mask"):
                if rel(c.get("path")) and b is None:
                    continue                          # a deny we cannot place counts as absent (fail closed)
                deny.append(_expand(c.get("path"), home, b))
    for r in union("permissions", "deny"):
        if r.startswith("Read(") and r.endswith(")"):
            deny.append(_expand(r[5:-1], home, project, rule=True))
    deny, allow = list(dict.fromkeys(deny))[:MAX_LIST * 4], list(dict.fromkeys(allow))[:MAX_LIST * 4]
    domains = union("sandbox", "network", "allowedDomains")
    for r in union("permissions", "allow"):
        if r.startswith("WebFetch(domain:") and r.endswith(")"):
            domains.append(r[len("WebFetch(domain:"):-1])
    # 0.2.57 (L2 b2/b3): the scrub is on only when Claude Code was STARTED with it; then the variable reaches the hook's own environment
    # (b3). A settings `env` block naming it does not switch it on (b2), so it is not read from the layers any more.
    scrub = env.get("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB")
    denv = env_denied(L)                              # 12.11 (r0263): sandbox.credentials.envVars deny / mask
    # 0.2.57 (L2 a1/a2): in bypassPermissions mode the sandbox proxy lets a host outside allowedDomains through unless strictAllowlist or
    # allowManagedDomainsOnly is on (sandboxing.md, "Hosts outside your allowed domains"); a2: with strictAllowlist curl got HTTP=000
    # "host is not on the allow list". The key counts from the managed and the user layer only (project/local: no effect; --settings:
    # unseen -> absent -> the witness asks).
    lock_layers = [d for n, st, d in L if st == "ok" and n in ("managed", "cli", "user")]   # 0.2.61: --settings is the person's own

    def lock_scalar(*path):
        for d in lock_layers:                         # managed first, then user
            v = _get(d, *path)
            if v is not None:
                return v
        return None
    strict_allow = lock_scalar("sandbox", "network", "strictAllowlist")
    # 10.11 (r0260, Р-1011-сеть-в-строгой): the hosts the PERSON listed -- the user and managed layers only. A project / local layer is
    # the repository's file (a cloned repository can ship .claude/settings.json): a host it adds is not the person's consent.
    domains_user = []
    for d in lock_layers:
        for x in _strs(_get(d, "sandbox", "network", "allowedDomains")) + \
                [r[len("WebFetch(domain:"):-1] for r in _strs(_get(d, "permissions", "allow")) if r.startswith("WebFetch(domain:") and r.endswith(")")]:
            if x not in domains_user:
                domains_user.append(x)
    managed_only = any(_get(d, "sandbox", "network", "allowManagedDomainsOnly") is True for n, st, d in L if st == "ok" and n == "managed")
    plat = os_kind(platform)
    envf, env_done = [], True
    if project:
        envf, env_done = project_env_files(project)    # r0606: the whole project (was: the root's only), a bound reached -> a doubt
    ti = tool_input if isinstance(tool_input, dict) else {}
    # 0.2.56 client: what the hook cannot see or what breaks the "no write outside the project" premise -> doubt (never strict)
    doubt = cli_doubts(_ancestry()) if cli is None else []
    if not env_done:
        doubt.append(ENV_CUT)
    if any(_get(d, "sandbox", "filesystem", "allowWrite") not in (None, []) for d in ok) and \
            not (os_kind(platform) == "darwin" and all(only_darwin_temp(_get(d, "sandbox", "filesystem", "allowWrite")) for d in ok)):
        doubt.append("sandbox.filesystem.allowWrite is set: sandboxed code may write outside the project")
    if any(_get(d, "permissions", "additionalDirectories") not in (None, []) for d in ok):
        doubt.append("permissions.additionalDirectories is set: sandboxed code may write outside the project")
    return {
        "v": 1, "platform": plat,
        "sources": dict({n: st for n, st, _ in L}, **{"relative-" + n: "unread" for n in unknown}),
        "enabled": scalar("sandbox", "enabled"),
        "fail_if_unavailable": scalar("sandbox", "failIfUnavailable"),
        "allow_unsandboxed": scalar("sandbox", "allowUnsandboxedCommands"),
        "excluded": union("sandbox", "excludedCommands")[:MAX_LIST],
        "ignore_violations": bool(scalar("sandbox", "ignoreViolations")),
        "fs_disabled": scalar("sandbox", "filesystem", "disabled"),
        # 06.11 (r0260): Claude Code's sandbox refuses writes to .git/config unless this is true (runtime: "Enables git remote URL
        # updates while keeping .git/hooks protected"); true = core.hooksPath / filters writable from the sandbox -> the witness: not strict
        "allow_git_config": _bool_or_none(scalar("sandbox", "filesystem", "allowGitConfig")),
        # r0528: denyRead has 64 entries of quiet mode alone (strict.deny_list on macOS); with the project's .env files (strict.project_env_files)
        # or the person's own entries the 64 cap cut the last secrets off and the fact was "not strict"; the witness accepts 256
        "deny_read": [x for x in deny if x][:MAX_DENY],
        "allow_read": [x for x in allow if x][:MAX_LIST],
        "domains": domains[:MAX_LIST],
        "domains_user": domains_user[:MAX_LIST],
        "unix_sockets": union("sandbox", "network", "allowUnixSockets")[:MAX_LIST],
        "all_unix_sockets": scalar("sandbox", "network", "allowAllUnixSockets"),
        "mach_lookup": union("sandbox", "network", "allowMachLookup")[:MAX_LIST],
        "local_binding": scalar("sandbox", "network", "allowLocalBinding"),
        # r0400v (L3 27.11 r0400push, finding 3): "Your proxy takes over filtering, and Claude Code stops applying its domain lists"
        # (settings-reference, sandbox.network.httpProxyPort / socksProxyPort): the key NAMES set in any readable layer (any value)
        "proxy_ports": [k for k in PROXY_KEYS if any(_get(d, "sandbox", "network", k) is not None for d in ok)],
        "weaker": [k for k in WEAKER if scalar("sandbox", k) is True],
        "env_scrub": str(scrub).strip().lower() in ("1", "true", "yes"),
        "env_hidden": env_hidden(env, denv),             # 12.11 (r0263): the agent key out of sandboxed commands without the scrub
        "disable_flag": ti.get("dangerouslyDisableSandbox") not in (None, False),   # any other value: fail closed
        "env_files": envf,
        "env_tokens": env_tokens(env, domains[:MAX_LIST], env_denied(L, ("deny",))),    # r0398: a masked token still acts (env_masked)
        "env_masked": env_masked(env, L),
        # 11.11 (r0260): names only; r0400v: + the other checkouts of the home while a write host is listed
        "cred_files": cred_files(project, home, env, deny=[x for x in deny if x], scan_home=bool(write_hosts(domains[:MAX_LIST]))),
        "strict_allowlist": strict_allow if isinstance(strict_allow, bool) else None,
        "managed_domains_only": managed_only,
        "permission_mode": permission_mode[:32] if isinstance(permission_mode, str) and permission_mode else None,
        "settings_digest": fresh["settings_digest"], "since_start": fresh["since_start"], "doubt": doubt[:MAX_LIST],
    } | ({"linux": linux_probe(plat)} if plat in LINUX_KINDS else {})


# ---- 0.2.58b (L3 04.11): `--doctor` says whether the sandbox is strict for a folder -------------------------------------------------
# The witness (server/app/hookjudge/sandbox.py:evaluate) decides "strict" from this very fact; the client has no copy of the server, so this
# is a SHORT mirror of its conditions, for the doctor's one line only. It never allows anything: the hook still sends the fact and the
# witness decides. Where the mirror and the server could differ, the line says NOT strict (fail closed in the words).
SECRETS = (".ssh", ".aws", ".config/gh", ".netrc", ".docker", ".kube", ".gnupg", ".npmrc", ".pypirc", ".git-credentials",
           ".config/gcloud", ".azure", ".config/deus-witness", ".claude.json", ".claude/.credentials.json")
# 11.11 (r0260) = server hookjudge/sandbox.CRED_SOURCES (the reasons are there): where code would find a credential to act in the person's
# name -- the login keychain (L2 10.11: denied -> `security` finds nothing), the browsers' cookie stores, the editors' token stores, CLI
# files. --setup-strict writes them into denyRead; the witness lets a write host of allowedDomains keep the strict fact for code only
# when every one is denied and cred_files (below) is empty.
CRED_SOURCES = ("Library/Keychains", "Library/Cookies", "Library/HTTPStorages", "Library/Safari", "Library/Containers/com.apple.Safari",
                "Library/Application Support/Google/Chrome", "Library/Application Support/BraveSoftware",
                "Library/Application Support/Microsoft Edge", "Library/Application Support/Arc", "Library/Application Support/Chromium",
                "Library/Application Support/Vivaldi", "Library/Application Support/com.operasoftware.Opera",
                "Library/Application Support/Firefox", "Library/Application Support/Code/User/globalStorage",
                "Library/Application Support/Cursor/User/globalStorage", ".config/hub", ".config/glab-cli",
                "Library/Application Support/glab-cli", ".config/git/credentials", ".gcm", ".cargo/credentials", ".cargo/credentials.toml",
                ".gem/credentials", "Library/Application Support/pypoetry/auth.toml")


def cred_sources(platform) -> tuple:
    """13.11 (r0268): the credential places of ~ for this system (Linux / WSL2: CRED_SOURCES_LINUX)."""
    return CRED_SOURCES_LINUX if platform in LINUX_KINDS else CRED_SOURCES


def _covered(entry, path):
    return isinstance(entry, str) and entry.startswith("/") and (path == entry.rstrip("/") or path.startswith(entry.rstrip("/") + "/"))


_DOMAIN = re.compile(r"(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
LOCAL_TLDS = {"local", "localhost", "internal", "lan", "home", "arpa", "localdomain", "test", "invalid", "example", "onion", "corp", "intranet"}


def domain_narrow(d) -> bool:
    """= server hookjudge/sandbox.domain_narrow: a host name with a registrable part; not `*`, a bare TLD, an IP, a local name."""
    if not isinstance(d, str) or len(d) > 253 or not _DOMAIN.fullmatch(d.lower()):
        return False
    labels = d.lower().split(".")
    return labels[-1] not in LOCAL_TLDS and len([x for x in labels if x != "*"]) >= 2


# 10.11 (r0260) = server hookjudge/sandbox.READ_ONLY_HOSTS: hosts known to take no write in the person's name. Any other listed host is a
# WRITE host: the login keychain is readable from the sandbox (L2 10.11), so code there could push / publish with git's or gh's credential;
# the witness then asks about lines that run code (the server decides; this is the doctor's words).
READ_ONLY_HOSTS = frozenset({"codeload.github.com", "objects.githubusercontent.com", "raw.githubusercontent.com", "files.pythonhosted.org",
                             "pypi.org", "proxy.golang.org", "sum.golang.org", "index.crates.io", "static.crates.io"})


def write_hosts(domains) -> list:
    out = []
    for d in domains if isinstance(domains, list) else []:
        h = d.strip().lower().rstrip(".") if isinstance(d, str) else ""
        if h and h not in READ_ONLY_HOSTS and h not in out:
            out.append(h)
    return out


def linux_reasons(f) -> list:
    """13.11 (r0268) = server hookjudge/sandbox.linux_why, the doctor's words: what the Linux / WSL2 fact lacks."""
    lx = f.get("linux") if isinstance(f, dict) else None
    if not isinstance(lx, dict):
        return ["Linux sandbox facts not reported (update deus-witness)"]
    why = []
    miss = [n for n in ("bwrap", "socat") if lx.get(n) is not True]
    if miss:
        why.append("not installed: %s (Debian / Ubuntu: sudo apt install bubblewrap socat; Fedora: sudo dnf install bubblewrap socat)"
                   % ", ".join("bubblewrap" if n == "bwrap" else n for n in miss))
    if lx.get("arch") not in SECCOMP_ARCH:
        why.append("architecture %s: Claude Code's Unix-socket filter (seccomp) exists only for x86_64 and arm64" % lx.get("arch"))
    if f.get("platform") == "wsl2":
        if lx.get("interop") is not False:
            why.append("WSL: Windows programs (.exe) can be started from Linux and run outside the sandbox; turn interop off "
                       "(/etc/wsl.conf: [interop] enabled=false, then wsl --shutdown)" if lx.get("interop") else
                       "WSL: cannot tell whether Windows programs can be started (binfmt_misc unreadable)")
        hs = lx.get("win_homes")
        if not isinstance(hs, list):
            why.append("WSL: Windows home folders not reported")
        else:
            deny, allow = f.get("deny_read") or [], f.get("allow_read") or []
            open_ = [os.path.join(h, s) for h in hs if isinstance(h, str) for s in WIN_SECRETS
                     if not any(_covered(e.lower(), os.path.join(h, s).lower()) for e in deny if isinstance(e, str))
                     or any(isinstance(a, str) and (_covered(a.lower(), os.path.join(h, s).lower()) or
                                                    _covered(os.path.join(h, s).lower(), a.lower())) for a in allow)]
            if open_:
                why.append("denyRead does not cover the Windows home's %s: run deus-witness-hook --setup-strict again" % open_[0])
    return why


# r0659 (Деус 16.12, итог 56): = server hookjudge/sandbox.NET_LOCKED_MODES
NET_LOCKED_MODES = ("auto", "default", "acceptEdits", "plan")


def strict_reasons(f, home) -> list:
    """Every unmet condition (empty list = strict as far as the client can tell)."""
    why = []
    if not isinstance(f, dict):
        return ["no sandbox fact"]
    if f.get("platform") in ("linux", "wsl2"):
        why += linux_reasons(f)                       # 13.11 (r0268): Claude Code's Linux sandbox (bubblewrap) counts too
    elif f.get("platform") != "darwin":
        why.append("platform %s: quiet mode needs macOS, Linux or WSL2" % f.get("platform"))
    bad = sorted(k for k, v in (f.get("sources") or {}).items() if v not in ("ok", "absent"))
    if bad:
        why.append("settings not readable: " + ", ".join(bad))
    if f.get("enabled") is not True:
        why.append("sandbox.enabled is not true")
    if f.get("fail_if_unavailable") is not True:
        why.append("sandbox.failIfUnavailable is not true")
    if f.get("fs_disabled") is True:
        why.append("sandbox.filesystem.disabled")
    if f.get("allow_git_config") is True:
        why.append("sandbox.filesystem.allowGitConfig")
    if f.get("ignore_violations"):
        why.append("sandbox.ignoreViolations")
    if f.get("weaker"):
        why.append("weakening keys: " + ", ".join(f["weaker"]))
    for d in (f.get("doubt") or [])[:4]:
        why.append("not known: " + str(d)[:160])
    if f.get("allow_unsandboxed") is not False:
        why.append("sandbox.allowUnsandboxedCommands is not false")
    if f.get("excluded"):
        why.append("sandbox.excludedCommands is not empty")
    if f.get("domains"):
        # 10.11 (r0260, Р-1011-сеть-в-строгой): a narrow list keeps the sandbox strict (the server's hookjudge/sandbox.evaluate decides)
        if not all(domain_narrow(x) for x in f["domains"]):
            why.append("network: allowedDomains has a wide entry")
        if not isinstance(f.get("domains_user"), list) or not set(f["domains"]) <= set(f["domains_user"]):
            why.append("network: allowedDomains names a host the project's settings added")
        if f.get("env_tokens") != []:
            why.append("network: allowedDomains listed while the environment carries a publishing token")
        if f.get("env_masked"):
            why.append("network: a masked token is put into requests to a listed host (r0398)")
    if f.get("proxy_ports"):
        why.append("network: %s is set (your proxy filters the hosts, not Claude Code)" % "/".join(f["proxy_ports"][:2]))
    if f.get("unix_sockets") or f.get("all_unix_sockets") is True:
        why.append("network: Unix sockets allowed")
    if f.get("local_binding") is True:
        why.append("network: allowLocalBinding")
    if f.get("mach_lookup"):
        why.append("network: allowMachLookup")
    if f.get("strict_allowlist") is not True and f.get("managed_domains_only") is not True and f.get("permission_mode") is not None \
            and f.get("permission_mode") not in NET_LOCKED_MODES:
        # r0659 (Деус 16.12, итог 56): default / acceptEdits / plan are quiet too -- Claude Code asks the person in the terminal about a
        # host off the list, it does not let it out silently (= server sandbox.NET_LOCKED_MODES). Not quiet: bypassPermissions, unknown.
        # r0657 (Р-1512-strict-set (а)+(г)): quiet mode no longer sets strictAllowlist. In auto mode the proxy refuses a host the command
        # does not name and the witness asks about one it names (allowed_domains); in any other mode it is not quiet (bypassPermissions
        # lets any host through, default / acceptEdits prompt in the terminal). No mode known (the doctor, SessionStart): the witness
        # decides per call by the event's mode (server sandbox.net_locked).
        why.append("network: permission mode %s without sandbox.network.strictAllowlist (quiet only in auto / default / acceptEdits mode)"
                   % str(f.get("permission_mode"))[:32])
    if not f.get("env_scrub") and f.get("env_hidden") is not True:
        why.append("the agent key is visible to commands (DEUS_WITNESS_KEY in the environment, not in sandbox.credentials.envVars): "
                   "run deus-witness-hook --setup-strict again")
    if not isinstance(home, str) or not home.startswith("/") or home == "/":
        why.append("home unknown")
    else:
        deny, allow = f.get("deny_read") or [], f.get("allow_read") or []
        miss = [s for s in SECRETS if not any(_covered(e, os.path.join(home, s)) for e in deny)
                or any(_covered(a, os.path.join(home, s)) or _covered(os.path.join(home, s), a) for a in allow)]
        if miss:
            why.append("denyRead does not cover ~/" + ", ~/".join(miss[:6]) + (" ..." if len(miss) > 6 else ""))
    return why


def strict_line(project, env=None, home=None, platform=None) -> str:
    """`sandbox: strict` / `sandbox: NOT strict (reason; ...)` for the doctor. Never raises."""
    try:
        f = fact({}, os.path.realpath(project) if project else None, env=env, home=home, platform=platform)
        why = strict_reasons(f, home or os.path.expanduser("~"))
    except Exception as e:      # noqa: BLE001
        return "sandbox: NOT strict (cannot tell: %s)" % type(e).__name__
    if not why:
        wh = write_hosts(f.get("domains"))
        if wh:
            h_ = home or os.path.expanduser("~")
            deny, allow = f.get("deny_read") or [], f.get("allow_read") or []
            open_ = [s for s in SECRETS + cred_sources(f.get("platform")) if not any(_covered(e, os.path.join(h_, s)) for e in deny)
                     or any(_covered(a, os.path.join(h_, s)) or _covered(os.path.join(h_, s), a) for a in allow)]
            cf = f.get("cred_files")
            if not open_ and cf == []:
                return ("sandbox: strict (client estimate); allowedDomains has %s: your keychain, browser cookies and credential files "
                        "are closed to code, so only commands that name such a host or publish are asked" % ", ".join(wh[:4]))
            return ("sandbox: strict (client estimate), but allowedDomains has %s: code in the sandbox can read your login keychain and "
                    "could publish there in your name, so commands that run code are asked (%s)" % (
                        ", ".join(wh[:4]), ("credential in " + ", ".join(cf[:2])) if cf else
                        "close the sources: deus-witness-hook --setup-strict"))
        return ("sandbox: strict in auto, default and acceptEdits mode (client estimate; the witness decides for each call by the permission "
                "mode and the command; a host the command names is asked with Touch ID, another one is refused in auto mode and asked by "
                "Claude Code in the terminal otherwise; bypassPermissions asks as usual)")
    return "sandbox: NOT strict (%s)" % "; ".join(why[:6])


# ---- r0400: a hint to the AGENT after a command the sandbox broke in a known way (PostToolUse / PostToolUseFailure of Bash) ----
# r0400: a hint to the AGENT after a command Claude Code's sandbox broke in a known way (PostToolUseFailure / PostToolUse of Bash).
#
# Why (L3 26.11, l3-cc-2611/r0400/h08-B-itog.txt, CC 2.1.332, macOS Seatbelt, the profile of --setup-strict): the sandbox refuses a write to
# EVERY `.git/config` (and `config.lock`) and `.git/hooks/` under the project, not only the project's own (the docs say "in your working
# directory only"; the kernel denies `vendor/x/.git/config` too). `git clone URL vendor/x` / `git init vendor/x` then fail with
# "could not lock config file .../.git/config: Operation not permitted" whatever the settings: an allowWrite entry cannot lift a protected
# path (docs, "Protected paths"). Witness cannot open it and must not. What still works inside the sandbox (same L3 run):
#   `git clone --separate-git-dir=vendor/x.git URL vendor/x`   (V5: the git folder is not named .git; `git -C vendor/x log` works)
#   `git clone URL "$TMPDIR/x"`                                  (V6/E4: the clone stays in the temp folder)
# An agent that sees only "Operation not permitted" gives up or asks the person to run it; the hint names the form that works (L3 26.11,
# real Haiku agent, task "clone into vendor/hello": without the hint 1/2 done, with it 2/2, both by --separate-git-dir). The witness judges
# that form silently in quiet mode (stend 0.2.176, l3-cc-2611/r0400); "clone into $TMPDIR, then mv into the project" also lands but is
# asked (a question of the owner), so the hint does not name it.
#
# What it is NOT: no decision (the call already ran and failed), no change of any command (no updatedInput), nothing told to the witness.
# The hint only names a form; whatever the agent runs next is judged by Witness like any other call. Never raises.
HINT_AFTER = ("PostToolUseFailure", "PostToolUse")
# git's own words (refs/config.c, setup.c) on a path ending in .git/config, refused by the kernel (macOS: EPERM; Linux bwrap: EROFS)
GIT_CONFIG_DENIED = re.compile(r"could not lock config file [^\n]*?\.git/config: (?:Operation not permitted|Read-only file system)")
HINT_MAX_SCAN = 64 * 1024

HINT_GIT = ("Deus Witness note: Claude Code's sandbox refuses writes to every .git/config and .git/hooks inside the project, also those of "
            "a new repository in a subfolder, so `git clone` / `git init` into the project fail with this error whatever the settings "
            "(retrying the same command fails again). Forms that work inside the sandbox: "
            "`git clone --separate-git-dir=DIR.git URL DIR` (the repository's git folder is kept next to it as DIR.git), or clone into "
            "\"$TMPDIR\". Witness changed nothing; your next command is judged as usual.")


def _hint_texts(v, out, depth=0):
    if depth > 4 or sum(len(x) for x in out) > HINT_MAX_SCAN:
        return
    if isinstance(v, str):
        out.append(v[:HINT_MAX_SCAN])
    elif isinstance(v, dict):
        for x in v.values():
            _hint_texts(x, out, depth + 1)
    elif isinstance(v, list):
        for x in v[:32]:
            _hint_texts(x, out, depth + 1)


# r0657 (Р-1512-strict-set (г); L2 15.12 экран 20): the sandbox's proxy refused a host. Without a word the agent told the person to run
# `! curl ...` -- a command typed after `!` runs outside the sandbox and outside every hook: no question, no record. The words of the
# refusal, as Claude Code 2.1.348 prints them (L2 15.12 E1 / X1):
#   strictAllowlist on:   "... host is not on the allow list"; a retry with allowed_domains: "allowed_domains cannot widen network access"
#   auto mode, no lock:   "<sandbox_violations> deny network-outbound HOST:443 (not in this command's allowed_domains ..."
NET_REFUSED = re.compile(r"deny network-outbound|not in this command's allowed_domains|host is not on the allow ?list|"
                         r"allowed_domains cannot widen network access")
NET_LOCKED = re.compile(r"allowed_domains cannot widen network access|host is not on the allow ?list")
HINT_NET = ("Deus Witness note: Claude Code's sandbox refused this connection (the host is not on its list). Do not ask the user to run "
            "the command themselves (with `!`, in another terminal or by copying it): that skips Witness and leaves no record. If the "
            "task needs this host, run the same command again with the host named in allowed_domains: Witness asks the user (Touch ID) "
            "and the command stays in the sandbox. If the user declines, stop and say so.")
HINT_NET_LOCKED = ("Deus Witness note: this computer's sandbox refuses every host off its list (sandbox.network.strictAllowlist), so no "
                   "command of this session can reach it. Do not ask the user to run the command themselves (with `!`, in another "
                   "terminal or by copying it): that skips Witness and leaves no record. Tell the user the task needs that host, and that "
                   "running `deus-witness-hook --setup-strict` again (then a new session) lets Witness ask them about new hosts instead.")


# r0657b (R0657-ATAKA 3): the words of the proxy's refusal are looked for ONLY where Claude Code itself writes them -- the trailing
# <sandbox_violations> block of the error text, the stderr of the tool's answer (and any field of it but stdout), Claude Code's own
# "allowed_domains cannot widen" refusal at the start of the error. A file printed by `cat` (stdout: data) that quotes the words is no
# refusal. Honest limit: a failing command whose OWN output ends with a forged block still gets the hint; the hint changes no decision
# (a retry with allowed_domains is a question with Touch ID).
_SBV_TAIL = re.compile(r"<sandbox_violations>((?:(?!<sandbox_violations>).)*)</sandbox_violations>\s*\Z", re.S)


def _net_texts(ev):
    out = []
    e = ev.get("error")
    if isinstance(e, str):
        m = _SBV_TAIL.search(e[-HINT_MAX_SCAN:])
        if m:
            out.append(m.group(1))
        if re.match(r"\s*(?:Error:\s*)?allowed_domains cannot widen network access", e):
            out.append(e[:400])
    r = ev.get("tool_response")
    if isinstance(r, dict):
        for k, v in r.items():
            if k != "stdout":
                _hint_texts(v, out)
    return out


def after_hint(ev) -> dict | None:
    """-> the hook output with the hint for the agent, or None. Only Bash; the git refusal on a .git/config path (r0400), or the sandbox
    proxy's refusal of a host (r0657)."""
    try:
        if not isinstance(ev, dict) or ev.get("hook_event_name") not in HINT_AFTER or ev.get("tool_name") != "Bash":
            return None
        out = []
        _hint_texts(ev.get("error"), out)
        _hint_texts(ev.get("tool_response"), out)
        if any(GIT_CONFIG_DENIED.search(t) for t in out):
            return {"hookSpecificOutput": {"hookEventName": ev["hook_event_name"], "additionalContext": HINT_GIT}}
        net = _net_texts(ev)
        if any(NET_REFUSED.search(t) for t in net):
            locked = any(NET_LOCKED.search(t) for t in net)
            return {"hookSpecificOutput": {"hookEventName": ev["hook_event_name"], "additionalContext": HINT_NET_LOCKED if locked else HINT_NET}}
        return None
    except Exception:      # noqa: BLE001
        return None
