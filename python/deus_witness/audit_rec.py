"""(client 0.2.89): the audit-only recorder of `deus-witness audit start` -- a Claude Code PreToolUse hook that ONLY writes one line.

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
