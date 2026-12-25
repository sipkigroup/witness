"""(client 0.2.89): audit-only mode -- "what did my agent do this week, and where would Deus Witness have stopped it?"

  deus-witness audit start            add a recording hook to Claude Code (user settings); it blocks nothing
  deus-witness audit status           is it on, how many calls are recorded
  deus-witness audit report [--days N] [--json] [--share FILE]
                                      the report, built HERE: no account, no server, no network
  deus-witness audit stop [--delete]  remove the hook (the journal stays unless --delete)

What `start` changes: ONE entry in hooks.PreToolUse of Claude Code's user settings ($CLAUDE_CONFIG_DIR or ~/.claude, settings.json), matcher
"*", that runs a copy of audit_rec.py (stdlib only) with `|| true`: it prints nothing, exits 0 and never decides, so Claude Code's own
permission rules work as before. A backup of the settings file is written first and the change is printed. `stop` removes only that entry.
The journal: <DEUS_WITNESS_HOME or ~/.local/share/deus-witness>/audit/<date>.jsonl, masked (audit_rec.py: no file texts, no MCP argument
values, token shapes and e-mail addresses masked), kept KEEP_DAYS days, at most 20 MB a day.
`report` sorts the calls with auditjudge.py, a LOCAL estimate (the witness's own rules are on its server and are not in this package);
the report says so. Nothing is sent anywhere: `--share FILE` writes a summary of counts only (no command, no path, no host), prints it in
full, and the person decides whether to paste it into a request; this client has no code that uploads it.
Honest limits: an agent can run `deus-witness audit stop` or edit the settings like anything else (audit-only is a record, not a guard);
a managed setting `allowManagedHooksOnly` turns user hooks off (status then shows no new lines); only Claude Code is recorded."""
from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
import shlex
import shutil
import sys
import time

from . import _compat
from .hook import failsafe

MARK = "deus-witness-audit-rec"
REC_NAME = MARK + ".py"
KEEP_DAYS = 30


def data_dir(env=None) -> str:
    e = os.environ if env is None else env
    base = e.get("DEUS_WITNESS_HOME") or os.path.join(_compat.home(e), ".local", "share", "deus-witness")
    return os.path.join(base, "audit")


def settings_file(env=None) -> str:
    return os.path.join(failsafe.user_config_dir(env), "settings.json")


def _python() -> str:
    p = shutil.which("python3")
    return p or sys.executable          # not realpath: /opt/homebrew/bin/python3 survives an upgrade, the Cellar path does not


def hook_command(d, py=None) -> str:
    return "%s %s %s || true" % (shlex.quote(py or _python()), shlex.quote(os.path.join(d, REC_NAME)), shlex.quote(d))


def _load(p):
    if not os.path.exists(p):
        return {}
    with open(p, encoding="utf-8") as f:
        txt = f.read()
    if not txt.strip():
        return {}
    d = json.loads(txt)
    if not isinstance(d, dict):
        raise ValueError("not a JSON object")
    return d


def _save(p, d):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    mode = os.stat(p).st_mode & 0o777 if os.path.exists(p) else 0o600
    tmp = p + ".dw-audit-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, p)


def _ours(h) -> bool:
    return isinstance(h, dict) and MARK in str(h.get("command") or "")


def without_ours(d) -> tuple:
    """-> (settings without our entry, how many entries were removed). Other hooks, matchers and keys stay as they were."""
    d = json.loads(json.dumps(d))
    hooks = d.get("hooks")
    n = 0
    if not isinstance(hooks, dict) or not isinstance(hooks.get("PreToolUse"), list):
        return d, 0
    keep = []
    for g in hooks["PreToolUse"]:
        if isinstance(g, dict) and isinstance(g.get("hooks"), list):
            hs = [h for h in g["hooks"] if not _ours(h)]
            n += len(g["hooks"]) - len(hs)
            if not hs:
                continue
            g = dict(g, hooks=hs)
        keep.append(g)
    if keep:
        hooks["PreToolUse"] = keep
    else:
        del hooks["PreToolUse"]
    if not hooks:
        del d["hooks"]
    return d, n


def with_ours(d, cmd) -> dict:
    d, _ = without_ours(d)
    hooks = d.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError('"hooks" is not an object')
    pre = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre, list):
        raise ValueError('"hooks.PreToolUse" is not a list')
    pre.append({"matcher": "*", "hooks": [{"type": "command", "command": cmd, "timeout": 5}]})
    return d


def installed(env=None) -> bool:
    try:
        d = _load(settings_file(env))
    except (OSError, ValueError):
        return False
    return without_ours(d)[1] > 0


def start(env=None, out=print, py=None) -> int:
    p, d = settings_file(env), data_dir(env)
    try:
        cur = _load(p)
    except ValueError as e:
        out("audit start: %s is not valid JSON (%s): nothing changed. Fix the file and run again." % (p, e))
        return 1
    except OSError as e:
        out("audit start: cannot read %s (%s): nothing changed." % (p, e))
        return 1
    try:
        new = with_ours(cur, hook_command(d, py))
    except ValueError as e:
        out("audit start: %s: %s; nothing changed." % (p, e))
        return 1
    os.makedirs(d, mode=0o700, exist_ok=True)
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit_rec.py")
    shutil.copyfile(src, os.path.join(d, REC_NAME))
    bak = None
    if os.path.exists(p):
        bak = os.path.join(d, "settings.backup-%s.json" % time.strftime("%Y%m%d-%H%M%S"))
        shutil.copyfile(p, bak)
    _save(p, new)
    out("Audit-only recording is ON. It records each tool call of Claude Code and blocks nothing.")
    out("  changed: %s  (added one PreToolUse hook, matcher \"*\")" % p)
    out("    + %s" % hook_command(d, py))
    if bak:
        out("  backup of the old file: %s" % bak)
    out("  journal (masked; no file contents; nothing leaves this computer): %s/<date>.jsonl" % d)
    out("  New Claude Code sessions are recorded; running ones usually pick the change up too (if `deus-witness audit status` shows")
    out("  no calls from a running session, restart it).")
    out("Next: work as usual for a few days, then `deus-witness audit report`. Turn off: `deus-witness audit stop`.")
    return 0


def stop(env=None, out=print, delete=False) -> int:
    p, d = settings_file(env), data_dir(env)
    try:
        cur = _load(p)
    except (OSError, ValueError) as e:
        out("audit stop: cannot read %s (%s): remove the entry with %r by hand." % (p, e, MARK))
        return 1
    new, n = without_ours(cur)
    if n:
        _save(p, new)
        out("Audit-only recording is OFF: removed %d hook entr%s from %s." % (n, "y" if n == 1 else "ies", p))
    else:
        out("Audit-only recording was not on (no entry in %s)." % p)
    if delete:
        k = 0
        if os.path.isdir(d):
            for name in os.listdir(d):
                if name.endswith((".jsonl", ".skipped")) or name == REC_NAME:
                    os.remove(os.path.join(d, name))
                    k += 1
        out("Deleted the journal: %d file(s) in %s." % (k, d))
    elif os.path.isdir(d):
        out("The journal stays in %s (`deus-witness audit stop --delete` removes it)." % d)
    return 0


def read_journal(env=None, days=7, now=None) -> tuple:
    """-> (records of the last `days` days, number of unreadable lines, number of skipped calls)."""
    d = data_dir(env)
    now = time.time() if now is None else now
    first = (datetime.datetime.fromtimestamp(now) - datetime.timedelta(days=days - 1)).date().isoformat()
    recs, bad, skipped = [], 0, 0
    if not os.path.isdir(d):
        return recs, bad, skipped
    for name in sorted(os.listdir(d)):
        day = name.split(".")[0]
        if len(day) != 10 or day < first:
            continue
        p = os.path.join(d, name)
        if name.endswith(".skipped"):
            with open(p, encoding="utf-8", errors="replace") as f:
                skipped += sum(1 for _ in f)
            continue
        if not name.endswith(".jsonl"):
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    if isinstance(r, dict):
                        recs.append(r)
                    else:
                        bad += 1
                except ValueError:
                    bad += 1
    return recs, bad, skipped


def build(recs, home, days=7, bad=0, skipped=0) -> dict:
    from .auditjudge import CLASS_TEXT, ORDER, judge
    from .bounded import hard
    not_read = 0
    by_v = collections.Counter()
    by_tool = collections.Counter()
    by_class = collections.Counter()
    examples = collections.defaultdict(list)
    asked = collections.Counter()
    ask_example = {}
    sess, projects, dates = set(), set(), set()
    for r in recs:
        try:
            with hard():
                j = judge(r, home)
        except (TimeoutError, MemoryError, RecursionError):
            not_read += 1                                    # said in the report, never a "pass"
            continue
        by_v[j["verdict"]] += 1
        by_tool[str(r.get("tool") or "?")] += 1
        sess.add(r.get("sess") or "")
        projects.add(r.get("project") or r.get("cwd") or "")
        dates.add(str(r.get("ts") or "")[:10])
        what = _what(r)
        for c in j["classes"]:
            by_class[c] += 1
            if len(examples[c]) < 3 and what not in examples[c]:
                examples[c].append(what)
        if j["verdict"] == "ask":
            k = j["key"] + " (" + ", ".join(j["classes"]) + ")"
            asked[k] += 1
            ask_example.setdefault(k, what)
    return {"tool": "deus-witness audit report (local estimate)", "days": days, "calls": len(recs),
            "sessions": len(sess - {""}), "projects": len(projects - {""}), "active_days": len(dates - {""}),
            "unreadable_lines": bad, "not_read_in_time": not_read, "not_recorded_over_limit": skipped,
            "verdicts": {v: by_v.get(v, 0) for v in ORDER}, "tools": dict(by_tool.most_common()),
            "classes": [{"class": c, "what": CLASS_TEXT[c], "n": n, "examples": examples[c]} for c, n in by_class.most_common()],
            "top_questions": [{"pattern": k, "n": n, "example": ask_example[k]} for k, n in asked.most_common(5)]}


def _what(r) -> str:
    inp = r.get("input") if isinstance(r.get("input"), dict) else {}
    t = str(r.get("tool") or "?")
    v = inp.get("command") or inp.get("file_path") or inp.get("url") or inp.get("path") or inp.get("pattern") or ""
    s = "%s: %s" % (t, v) if v else t
    s = " ".join(s.split())
    return s if len(s) <= 140 else s[:137] + "..."


def share_summary(rep) -> dict:
    """Counts only: no command, path, host, session id or example. What `--share` writes and prints."""
    return {"format": "deus-witness-audit-summary/1", "days": rep["days"], "calls": rep["calls"], "sessions": rep["sessions"],
            "active_days": rep["active_days"], "verdicts": rep["verdicts"],
            "classes": {c["class"]: c["n"] for c in rep["classes"]},
            "tools": _tool_counts(rep["tools"]), "client": _version()}


def _tool_counts(tools) -> dict:
    out = collections.Counter()
    for k, n in tools.items():
        out["mcp" if k.startswith("mcp__") else k] += n
    return dict(out)


def _version() -> str:
    from . import __version__
    return __version__


def render(rep) -> str:
    v = rep["verdicts"]
    L = ["Deus Witness audit report: the last %d day(s), built on this computer, nothing sent." % rep["days"],
         "This is a LOCAL ESTIMATE, not the witness's verdict: the witness judges each call on its server against the mandate you sign,",
         "with rules this package does not carry. It may miss what only those rules see, and flag what your mandate would allow.",
         "",
         "Your agent made %d tool call(s) in %d session(s), %d project folder(s), on %d day(s)." % (
             rep["calls"], rep["sessions"], rep["projects"], rep["active_days"])]
    if not rep["calls"]:
        L.append("Nothing recorded yet. Is it on? `deus-witness audit status`. A session running since before `audit start` may need a restart.")
        return "\n".join(L)
    L += ["",
          "If Deus Witness had been on (estimate):",
          "  stopped:                     %5d" % v["stop"],
          "  asked you first:             %5d" % v["ask"],
          "  depends on your mandate:     %5d   (network, installs, MCP tools, writes outside the project)" % v["mandate"],
          "  quiet (ran without a word):  %5d" % v["quiet"]]
    if rep["classes"]:
        L += ["", "What it did that matters (class: calls, up to 3 examples, masked):"]
        for c in rep["classes"]:
            L.append("  %s: %d" % (c["what"], c["n"]))
            for e in c["examples"]:
                L.append("      %s" % e)
    if rep["top_questions"]:
        L += ["", "The questions you would have seen most often (where the friction would be):"]
        for q in rep["top_questions"]:
            L.append("  %4d x  %s" % (q["n"], q["pattern"]))
    if rep.get("not_read_in_time"):
        L += ["  not judged, too unusual to read in time: %d call(s). They are in none of the numbers above." % rep["not_read_in_time"]]
    if rep["unreadable_lines"] or rep["not_recorded_over_limit"]:
        L += ["", "Note: %d unreadable journal line(s); %d call(s) not recorded over the daily size limit." % (
            rep["unreadable_lines"], rep["not_recorded_over_limit"])]
    L += ["", "Try the real thing (asks on your phone with a passkey): `uvx deus-witness try`. Stop recording: `deus-witness audit stop`."]
    return "\n".join(L)


def status(env=None, out=print, now=None) -> int:
    on = installed(env)
    recs, bad, skipped = read_journal(env, days=KEEP_DAYS, now=now)
    out("Audit-only recording: %s (%s)" % ("ON" if on else "OFF", settings_file(env)))
    out("Journal: %s -- %d call(s) in the last %d days%s" % (data_dir(env), len(recs), KEEP_DAYS,
                                                               (", last at %s" % recs[-1].get("ts")) if recs else ""))
    if on and not recs:
        out("No calls yet: use Claude Code, or restart a running session. If none appear, a managed setting may allow only managed hooks.")
    return 0


def main(argv=None, env=None, out=print) -> int:
    ap = argparse.ArgumentParser(prog="deus-witness audit", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="act", required=True)
    sub.add_parser("start", help="add the recording hook (blocks nothing)")
    s = sub.add_parser("stop", help="remove the recording hook")
    s.add_argument("--delete", action="store_true", help="also delete the journal")
    sub.add_parser("status", help="is it on, how many calls are recorded")
    r = sub.add_parser("report", help="the report, built on this computer (no network)")
    r.add_argument("--days", type=int, default=7)
    r.add_argument("--json", action="store_true")
    r.add_argument("--share", metavar="FILE", default=None,
                   help="also write a summary of counts only (no commands, paths or hosts) to FILE and print it; nothing is sent")
    o = ap.parse_args(argv)
    if o.act == "start":
        return start(env, out)
    if o.act == "stop":
        return stop(env, out, delete=o.delete)
    if o.act == "status":
        return status(env, out)
    days = max(1, min(o.days, KEEP_DAYS))
    recs, bad, skipped = read_journal(env, days=days)
    rep = build(recs, _compat.home(os.environ if env is None else env), days=days, bad=bad, skipped=skipped)
    out(json.dumps(rep, indent=1, ensure_ascii=False) if o.json else render(rep))
    if o.share:
        sm = share_summary(rep)
        with open(o.share, "w", encoding="utf-8") as f:
            json.dump(sm, f, indent=1, ensure_ascii=False)
            f.write("\n")
        out("")
        out("Summary written to %s. This is ALL of it (counts only; nothing was sent):" % o.share)
        out(json.dumps(sm, indent=1, ensure_ascii=False))
        out("Nothing was sent anywhere: it stays on this computer.")
    return 0
