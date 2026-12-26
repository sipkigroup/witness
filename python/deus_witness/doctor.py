"""deus-witness doctor: where can the agent go around the witness.

  deus-witness doctor [--json] [--no-network] [--project DIR]

Reads client configs ONLY (never writes): Claude Desktop, Claude Code (~/.claude.json, ~/.claude/settings.json, project .mcp.json,
.claude/settings.json, .claude/settings.local.json), Cursor (~/.cursor/mcp.json). A MCP server is "behind the proxy" when its
`command` is deus-witness-mcp. Prints `coverage: C0|C1|C2|C3` and `bypass: <what> -> <how to close>`; rc 0 for C2/C3, 2 for C0/C1.
The level is a claim of the operator made from local files, not a proof. --no-network: no socket is opened (the proxy runs this
light part at start and sends it as POST /v1/coverage)."""
import argparse
import difflib
import json
import os
import re
import socket
import sys

from . import _compat, links

TOOL = "doctor-0.2"
PROXY_CMD = "deus-witness-mcp"
BUILTINS = ("Bash", "Write", "Edit", "WebFetch")          # Claude Code built-in executing tools (5.1, 5.3)
EGRESS = (("1.1.1.1", 443), ("example.com", 443))
CLAIM = "operator-declared: a claim made from local client configs, not a proof"
HOW_DENY = 'add "%s" to permissions.deny in ~/.claude/settings.json (or the project .claude/settings.json)'


def _home() -> str:
    return _compat.home()


def shell_present(windows=None, exists=None, env=None) -> tuple:
    """-> (present, name). POSIX: /bin/sh. Windows has no /bin/sh but always has a command interpreter (%COMSPEC%, cmd.exe), so a
    shell counts as present there: C3 ("no shell") is never claimed from this machine's files on Windows."""
    if (_compat.IS_WINDOWS if windows is None else windows):
        e = os.environ if env is None else env
        return True, e.get("COMSPEC") or "cmd.exe"
    return (exists or os.path.exists)("/bin/sh"), "/bin/sh"


def desktop_paths(home: str) -> list:
    """Claude Desktop config: macOS, Windows (%APPDATA%), Linux."""
    p = [os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
         os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config"), "Claude", "claude_desktop_config.json")]
    if os.environ.get("APPDATA"):
        p.append(os.path.join(os.environ["APPDATA"], "Claude", "claude_desktop_config.json"))
    return p


def _read(path: str):
    """-> (data, error). Read only; a missing file is (None, None)."""
    try:
        with open(path, "rb") as f:
            raw = f.read(4 * 1024 * 1024)
    except FileNotFoundError:
        return None, None
    except OSError as e:
        return None, type(e).__name__
    try:
        d = json.loads(raw.decode("utf-8-sig"))
    except ValueError:
        return None, "NOT_JSON"
    return (d, None) if isinstance(d, dict) else (None, "NOT_OBJECT")


def is_proxied(spec) -> bool:
    if not isinstance(spec, dict) or not isinstance(spec.get("command"), str):
        return False
    base = os.path.basename(spec["command"].replace("\\", "/"))
    return base in (PROXY_CMD, PROXY_CMD + ".exe", PROXY_CMD + ".cmd")


def _servers(d: dict) -> dict:
    s = d.get("mcpServers") if isinstance(d, dict) else None
    return s if isinstance(s, dict) else {}


def _deny_rules(d: dict) -> list:
    p = d.get("permissions") if isinstance(d, dict) else None
    deny = p.get("deny") if isinstance(p, dict) else None
    return [x for x in deny if isinstance(x, str)] if isinstance(deny, list) else []


def _denied_fully(tool: str, rules: list) -> bool:
    """A rule closes the tool only when it is the whole tool: "Bash", "Bash(*)" or "Bash(**)"; "Bash(rm:*)" is a partial deny."""
    return any(r.strip() in (tool, tool + "()", tool + "(*)", tool + "(**)") for r in rules)


def collect(home: str = None, project: str = None) -> dict:
    """Read every known config. -> {configs:[{client, kind, path, error}], servers:[{client, path, name, proxied, remote}],
    claude_code: bool, cursor: bool, deny: [rules]}."""
    home = home or _home()
    project = os.path.abspath(project or os.getcwd())
    out = {"configs": [], "servers": [], "claude_code": False, "cursor": False, "deny": []}

    def add(client, kind, path):
        d, err = _read(path)
        if d is None and err is None:
            return None
        out["configs"].append({"client": client, "kind": kind, "path": path, "error": err})
        return d or {}

    def servers(client, path, srv):
        for name, spec in sorted(srv.items()):
            remote = isinstance(spec, dict) and not spec.get("command") and bool(spec.get("url") or spec.get("type") in ("http", "sse"))
            out["servers"].append({"client": client, "path": path, "name": str(name), "proxied": is_proxied(spec), "remote": remote})

    seen = set()
    for p in desktop_paths(home):
        if p in seen:
            continue
        seen.add(p)
        d = add("claude-desktop", "mcp", p)
        if d is not None:
            servers("claude-desktop", p, _servers(d))

    p = os.path.join(home, ".claude.json")
    d = add("claude-code", "user-state", p)
    if d is not None:
        out["claude_code"] = True
        servers("claude-code", p, _servers(d))
        prj = d.get("projects")
        if isinstance(prj, dict) and isinstance(prj.get(project), dict):
            servers("claude-code", p + " [projects." + project + "]", _servers(prj[project]))
    read = set()
    for kind, p in (("user-settings", os.path.join(home, ".claude", "settings.json")),
                    ("project-mcp", os.path.join(project, ".mcp.json")),
                    ("project-settings", os.path.join(project, ".claude", "settings.json")),
                    ("project-settings-local", os.path.join(project, ".claude", "settings.local.json"))):
        if os.path.abspath(p) in read:      # project == HOME: the project .claude/settings.json IS the user one, read once
            continue
        read.add(os.path.abspath(p))
        d = add("claude-code", kind, p)
        if d is not None:
            out["claude_code"] = True
            servers("claude-code", p, _servers(d))
            out["deny"] += _deny_rules(d)

    p = os.path.join(home, ".cursor", "mcp.json")
    d = add("cursor", "mcp", p)
    if d is not None:
        out["cursor"] = True
        servers("cursor", p, _servers(d))
    return out


def probe_egress(timeout: float = 3.0) -> list:
    """-> [(host:port, reachable)]. Only called without --no-network."""
    res = []
    for host, port in EGRESS:
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            s.close()
            res.append(("%s:%d" % (host, port), True))
        except (OSError, Exception):    # noqa: BLE001  any failure = no egress
            res.append(("%s:%d" % (host, port), False))
    return res


def hook_cover(home: str = None, project: str = None) -> dict:
    """0.2.40: the deus-witness-hook (settings.json hooks or the Claude Code plugin as Claude Code registered it), read with the same
    code as `deus-witness-hook --doctor`. -> {"active": [(file, matcher)], "unsure": [(file, matcher, plugin id)]}. Never raises."""
    from .hook import failsafe
    e = dict(os.environ)
    if home:
        e["HOME"] = home
    e.pop("CLAUDE_PLUGIN_ROOT", None)          # only a hook process inside Claude Code has it; this is a terminal command
    prj = os.path.abspath(project or os.getcwd())
    out = {"active": [], "unsure": []}
    try:
        active, _, _ = failsafe.find_state(prj, e)
        out["active"] = [(p, m) for p, m, _ in active]
        for pl in failsafe.plugin_state(prj, e):
            if pl["enabled"] is None:
                d = failsafe._load(pl["hooks"]) or {}
                for grp in ((d.get("hooks") or {}).get("PreToolUse") or []):
                    if isinstance(grp, dict) and any(isinstance(h, dict) and "deus-witness-hook" in str(h.get("command", "")) for h in grp.get("hooks") or []):
                        out["unsure"].append((pl["hooks"], str(grp.get("matcher", "")), pl["id"]))
    except Exception:          # noqa: BLE001  the doctor reports what it can read
        pass
    return out


def _covers(entries, tool: str) -> bool:
    for ent in entries:
        try:
            if re.fullmatch(ent[1], tool):
                return True
        except re.error:
            pass
    return False


def diagnose(home: str = None, project: str = None, network: bool = True, pass_net_tools=None, in_proxy: bool = False) -> dict:
    """The doctor as a function. pass_net_tools: names of pass tools with a network effect (the proxy gets them from POST /v1/catalog);
    None = not known here. in_proxy: called by a running deus-witness-mcp (so a proxy IS in place even if no config shows it)."""
    c = collect(home, project)
    bypass, unsure = [], []
    hk = hook_cover(home, project)
    hooked = []                                # what the deus-witness-hook takes to the witness in Claude Code (0.2.40)
    unproxied = [s for s in c["servers"] if not s["proxied"]]
    proxied = [s for s in c["servers"] if s["proxied"]]
    for s in list(unproxied):
        if s["client"] == "claude-code" and _covers(hk["active"], "mcp__%s__tool" % s["name"]):
            hooked.append("MCP server %s (Claude Code)" % s["name"])
            continue
        if s["remote"]:
            how = "remove it, or run it through a local stdio bridge behind deus-witness-mcp"
        else:
            how = 'wrap it: "command": "deus-witness-mcp", "args": ["--", <old command>, <old args>...] in %s' % s["path"]
        bypass.append({"kind": "mcp", "what": "MCP server %s (%s) not behind deus-witness-mcp" % (s["name"], s["client"]), "how": how})
    if c["claude_code"]:
        for t in BUILTINS:
            if _covers(hk["active"], t):
                hooked.append(t)
            elif not _denied_fully(t, c["deny"]) and _covers(hk["unsure"], t):
                unsure.append(t)
            elif not _denied_fully(t, c["deny"]):
                bypass.append({"kind": "builtin", "what": "%s (Claude Code built-in, allowed)" % t, "how": HOW_DENY % t})
    if c["cursor"]:
        bypass.append({"kind": "builtin", "what": "Cursor agent built-in terminal/edit tools (not controlled by ~/.cursor/mcp.json)",
                       "how": "turn off the agent terminal and auto-run in Cursor settings, or run the agent in the sandbox (deploy/sandbox)"})
    for t in sorted(set(pass_net_tools or [])):
        bypass.append({"kind": "pass-net", "what": "pass tool %s has a network effect the witness does not see" % t,
                       "how": "give it a class (message/publish/...) in the agent toolmap, or forbid the tool"})
    if pass_net_tools is None:
        notes = ["pass tools with a network effect are checked by deus-witness-mcp at start (agent toolmap), not here"]
    else:
        notes = []
    if not proxied and in_proxy:
        bypass.append({"kind": "config", "what": "the client config that started this proxy is not among the configs read",
                       "how": "run `deus-witness doctor` in the agent working directory and put every MCP server behind deus-witness-mcp"})
    if not proxied and not in_proxy and not hk["active"]:
        level = "C0"
    elif bypass:
        level = "C1"
    else:
        level = "C2"
    c3 = []
    shell, shell_name = shell_present()
    if shell:
        c3.append({"what": "shell %s present" % shell_name, "how": "run the agent in the sandbox image without a shell (deploy/sandbox)"})
    egress = None
    if network:
        egress = probe_egress()
        for hp, ok in egress:
            if ok:
                c3.append({"what": "egress to %s open" % hp, "how": "egress proxy with an allow list (model API, witness, tool hosts)"})
    else:
        c3.append({"what": "egress not probed (--no-network)", "how": "run `deus-witness doctor` without --no-network"})
    if level == "C2" and not c3:
        level = "C3"
    return {"coverage": level, "operator_declared": True, "claim": CLAIM, "tool": TOOL, "network": network,
            "configs": c["configs"], "servers": c["servers"], "deny": c["deny"], "bypass": bypass,
            "c3_gaps": c3 if level in ("C2", "C3") else [], "notes": notes,
            "hook": {"files": sorted({p for p, _ in hk["active"]}), "witnessed": hooked,
                     "unsure": {"files": sorted({p for p, _, _ in hk["unsure"]}), "tools": unsure}},
            "checks": {"shell": shell, "egress": [{"to": hp, "open": ok} for hp, ok in egress] if egress is not None else None}}


def coverage_body(r: dict, pass_net_tools=None) -> dict:
    """The POST /v1/coverage body from a diagnose() result."""
    return {"level": r["coverage"], "unwitnessed": [b["what"] for b in r["bypass"]], "tool": TOOL, "pass_net_tools": sorted(set(pass_net_tools or []))}


def rc_of(level: str) -> int:
    return 0 if level in ("C2", "C3") else 2


def render(r: dict) -> str:
    lines = ["deus-witness doctor (%s, %s)" % (TOOL, "no network" if not r["network"] else "with network probes"),
             "note: coverage level is %s" % r["claim"]]
    if r["configs"]:
        lines.append("configs read (read only):")
        for c in r["configs"]:
            lines.append("  %s %s %s%s" % (c["client"], c["kind"], c["path"], " (%s)" % c["error"] if c["error"] else ""))
    else:
        lines.append("configs read: none found (Claude Desktop, Claude Code, Cursor)")
    for s in r["servers"]:
        lines.append("  mcp %s/%s: %s" % (s["client"], s["name"], "behind deus-witness-mcp" if s["proxied"] else "NOT behind the proxy"))
    lines.append("coverage: %s" % r["coverage"])
    hk = r.get("hook") or {}
    if hk.get("files"):
        lines.append("hook: deus-witness-hook in %s takes %s to the witness (fail-closed or not: run `uvx --from deus-witness "
                     "deus-witness-hook --doctor`)" % (", ".join(hk["files"]), ", ".join(hk.get("witnessed") or []) or "no listed tool"))
    un = hk.get("unsure") or {}
    if un.get("tools"):
        lines.append("unsure: %s -> the deus-witness plugin is installed (%s) but no settings file says whether it is enabled; if "
                     "/plugin in Claude Code shows it enabled, its hook takes these to the witness" % (", ".join(un["tools"]), ", ".join(un["files"])))
    if r["coverage"] == "C0" and not un.get("tools"):
        lines.append("bypass: everything (no MCP server behind deus-witness-mcp, no deus-witness-hook) -> install the Claude Code plugin "
                     "or put your MCP servers behind deus-witness-mcp (see README)")
    for b in r["bypass"]:
        lines.append("bypass: %s -> %s" % (b["what"], b["how"]))
    for g in r["c3_gaps"]:
        lines.append("c3-gap: %s -> %s" % (g["what"], g["how"]))
    for n in r["notes"]:
        lines.append("note: %s" % n)
    return "\n".join(lines)


SUBCOMMANDS = ("deleted", "review", "ask-next-time", "start", "doctor", "try", "run", "audit", "lock", "jail", "uninstall")
USAGE = ("deus-witness deleted [NAME] [--restore]     <- files gone? what Claude Code deleted or moved; no account, nothing is sent\n"
         "       deus-witness review                         <- what it did without asking; no account, nothing is sent\n"
         "       deus-witness ask-next-time RULE [--project DIR]\n"
         "       deus-witness start [--project DIR]          <- be asked on your phone, through our server: plugin, account, sandbox, first question\n"
         "       deus-witness audit [--json] [--project DIR]\n"
         "       deus-witness audit start | stop [--delete] | status | report [--days N] [--json] [--share FILE]\n"
         "       deus-witness try [--project DIR] [--no-browser] [--force]\n"
         "       deus-witness run [--] claude <args...>\n"
         "       deus-witness lock --print | --plan | --check\n"
         "       deus-witness jail --plan | --check | run -- <agent command>\n"
         "       deus-witness doctor [--json] [--no-network] [--project DIR]\n"
         "       deus-witness uninstall [--yes] [--forget-key] [--lang ru]\n"
         "       deus-witness --version\n"
         "       deus-witness [--url U] [--no-verify-aar] -- <upstream MCP server command...>")
EPILOG_TEMPLATE = """on this computer only, no account:
  deleted   which files Claude Code deleted or moved, and which text its history still holds; --restore writes that text into a new
            folder, never over a file (see: deus-witness deleted --help)
  review    up to three steps it took without asking that look most important (see: deus-witness review --help)
  ask-next-time
            make Claude Code itself ask before such a step from now on (see: deus-witness ask-next-time --help)
questions on your phone and the rest:
  start     to be asked on your phone, start with this, in your project's folder: adds the Witness plugin to Claude Code, makes a trial account (two
            passkey touches on the page it opens), turns on the sandbox you ticked there, starts Claude Code with one trial question
            (see: deus-witness start --help)
  audit     how open is your Claude Code to the agent: grade A-F, what it can do without asking, how to close each (read only, no
            network, no account; --json for machines; exit code 0 always)
  audit start|stop|status|report
            audit-only mode: records what Claude Code's agent does (blocks nothing), and `report` shows, on this computer, where
            Deus Witness would have asked or stopped it (a local estimate; nothing is sent; see: deus-witness audit report --help)
  try       a trial account in one command: agent key saved locally, two passkey touches in the browser when the agent first needs you;
            run again, it replaces the previous trial while that has no passkey; --force: replace any saved key (see: deus-witness try --help)
  lock      pin the Witness hook with Claude Code managed settings (root copy of the hook; bypassPermissions off): --print the
            settings file, --plan the steps and ONE sudo command for you to run, --check LOCKED / NOT LOCKED (see: deus-witness lock --help)
  jail      run the agent under its own OS account (no rights on your home and the Witness folders; the project is shared):
            --plan the steps and ONE root script, --check JAILED / NOT JAILED, run -- <agent> as root (see: deus-witness jail --help)
  doctor    where can the agent go around the witness (reads client configs, changes nothing)
  run       run Claude Code (CI, cron) and fail when the Witness hook did not run in it: refuses --bare / CLAUDE_CODE_SIMPLE
            before the run, exit 3 after it when no Witness hook ran (see: deus-witness run --help)
  --        run the MCP proxy in front of an upstream MCP server (same as deus-witness-mcp --):
              uvx deus-witness -- npx -y @modelcontextprotocol/server-filesystem /tmp/sandbox
            needs DEUS_WITNESS_KEY in the environment (the agent key, shown once on the Agents page of {site})
Claude Code hook (built-in Bash / Edit / Write):  uvx --from deus-witness deus-witness-hook --help
Setup: {quickstart}"""


def epilog(url=None) -> str:
    """The links name the witness this machine is set up for (a self-hosted one), not ours."""
    return EPILOG_TEMPLATE.replace("{site}", links.site(url)).replace("{quickstart}", links.quickstart(url))


EPILOG = epilog()                              # the default service's text (kept for callers of 0.2.69 and older)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="deus-witness", formatter_class=argparse.RawDescriptionHelpFormatter, usage=USAGE, epilog=epilog(links.configured_url()))
    sub = ap.add_subparsers(dest="cmd", required=True)
    # the other subcommands are served by cli() before this parser runs; they are registered here only so that --help lists them all
    for name, hlp in (("deleted", "what did Claude Code delete or move? deus-witness deleted NAME looks for one file"),
                      ("review", "what did my agent do WITHOUT asking? reads Claude Code's history here, shows the 3 most important"),
                      ("ask-next-time", "ask before this kind of call from now on: deus-witness ask-next-time 'Bash(npm publish:*)'"),
                      ("start", "be asked on your phone: plugin, trial account, sandbox, first question (works through our server)"),
                      ("try", "make a trial account in one command (agent key saved locally, passkey touches in the browser)"),
                      ("run", "run Claude Code in CI / cron and fail when the Witness hook did not run in it"),
                      ("audit", "how open is your Claude Code: grade A-F, no account, no network (also: audit start|stop|status|report)"),
                      ("lock", "pin the Witness hook with Claude Code managed settings (--print, --plan, --check)"),
                      ("jail", "run the agent under its own OS account (--plan, --check, run -- <agent>)"),
                      ("uninstall", "remove Witness: its sandbox settings back from your backup, the plugin, its marks (--forget-key: the key too)")):
        sub.add_parser(name, help=hlp, add_help=False)
    d = sub.add_parser("doctor", help="where can the agent go around the witness (reads configs, changes nothing)")
    d.add_argument("--json", action="store_true")
    d.add_argument("--no-network", action="store_true", help="no network probes (no socket is opened)")
    d.add_argument("--project", default=None, help="project directory (default: current)")
    o = ap.parse_args(argv)
    r = diagnose(project=o.project, network=not o.no_network)
    print(json.dumps(r, indent=1, ensure_ascii=False) if o.json else render(r))
    return rc_of(r["coverage"])


DELETED_TOO = ("deleted", "delete", "deletes", "deletion", "undelete", "restore", "recover", "removed", "lost", "удалил", "удалила", "удалено", "удалённое", "удаленное", "вернуть", "восстановить")


def did_you_mean(word, argv=()):
    """A misspelled command -> two lines with the right one, ready to copy; a command, an option, or a word like none of them -> None."""
    if word in SUBCOMMANDS or word.startswith("-"):
        return None
    got = difflib.get_close_matches(word.lower().replace("_", "-"), SUBCOMMANDS, 1, 0.6)
    if not got:
        return None
    from . import review, reviewguard, reviewlang
    review._set_run(os.environ)
    if got[0] in ("review", "deleted", "ask-next-time"):         # these speak Russian to whoever asked for it; the others are English
        review._set_lang(list(argv), os.environ, print)
    elif got[0] == "uninstall":                       # and this one
        review._set_lang(list(argv), os.environ, print)
    return reviewlang.t("There is no command %s. Did you mean:\n  %s %s%s", reviewguard.printable(word)[:40], review.RUN, got[0], reviewlang.flag())


def cli() -> None:
    argv = sys.argv[1:]
    if argv in (["--version"], ["-V"]):       # alone on the line only; the number of the package that runs, nothing else is read
        from . import __version__
        print("deus-witness " + __version__)
        return
    if argv[:1] == ["run"]:                   # 0.2.41: deus_witness/run.py (before the `--` proxy form: `run -- claude ...`)
        from .run import run as run_run
        sys.exit(run_run(argv[1:]))
    if argv[:1] == ["audit"] and argv[1:2] and argv[1] in ("start", "stop", "status", "report"):   # audit-only recording
        from .auditlog import main as auditlog_main
        sys.exit(auditlog_main(argv[1:]))
    if argv[:1] == ["audit"]:                 # 0.2.64: deus_witness/audit.py (read only, no network, rc 0 always)
        from .audit import main as audit_main
        sys.exit(audit_main(argv[1:]))
    if argv[:1] == ["review"]:                # deus_witness/review.py (local, no network)
        from .review import main as review_main
        _compat.print_and_exit(review_main, argv[1:])
    if argv and argv[0] != "deleted" and argv[0].lower() in DELETED_TOO:      # a person whose files are gone does not remember the word: it only reads, so it is run at once
        print("deus-witness deleted", file=sys.stderr)
        argv = ["deleted"] + argv[1:]
    if argv[:1] == ["deleted"]:               # deus_witness/deleted.py (local, no network; writes only with --restore, only a new folder)
        from .deleted import main as deleted_main
        _compat.print_and_exit(deleted_main, argv[1:])
    if argv[:1] == ["ask-next-time"]:         # one narrow permissions.ask rule in the project's .claude/settings.local.json
        from .review import ask_main
        _compat.print_and_exit(ask_main, argv[1:])
    if argv[:1] == ["lock"]:                  # deus_witness/lock.py (prints; never runs sudo, never writes system folders)
        from .lock import main as lock_main
        sys.exit(lock_main(argv[1:]))
    if argv[:1] == ["jail"]:                  # deus_witness/jail.py (--plan prints; run needs root, drops to the agent account)
        from .jail import main as jail_main
        sys.exit(jail_main(argv[1:]))
    if argv[:1] == ["start"]:                 # (No. 1, 12): deus_witness/start.py
        from .start import run as start_run
        sys.exit(start_run(argv[1:]))
    if argv[:1] == ["uninstall"]:             # (screen 25): deus_witness/uninstall.py
        from .uninstall import run as uninstall_run
        sys.exit(uninstall_run(argv[1:]))
    if argv[:1] == ["try"]:                   # 0.2.28: deus_witness/trial.py
        from .trial import run as trial_run
        sys.exit(trial_run(argv[1:]))
    # `uvx deus-witness -- <upstream...>` (MCP Registry launch form): same as `deus-witness-mcp -- <upstream...>`.
    # Only when "--" is present and the first argument is not a known subcommand; without "--" the doctor is unchanged.
    if "--" in argv and argv[0] not in SUBCOMMANDS:
        from .proxy import main as proxy_main
        proxy_main(argv)
        return
    near = did_you_mean(argv[0], argv[1:]) if argv else None
    if near:
        print(near, file=sys.stderr)
        sys.exit(2)
    sys.exit(main())


if __name__ == "__main__":
    cli()
