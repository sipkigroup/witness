"""r0456 (owner 03.12: "a question with no context is useless -- brake disc: repair / replace / remove, all three are right in their own
context"). The person's task and the project, beside a QUESTION, never beside a call Witness lets run without asking.

The task = the LAST REAL REQUEST OF THE PERSON in this Claude Code session, read from the session's transcript (`transcript_path`, given
in every hook event). The plugin has no UserPromptSubmit hook; the transcript is the source. Rules of the record (checked on a live
transcript, BOTY-KONTEKST-ISPOLNENIE-0312):
  - a request of the person is `type: "user"` whose `message.content` is a STRING (or a list of `text` blocks only);
  - NOT the person: a list with a `tool_result` block (the output of a tool -- a downloaded page, a file the agent read: a prompt
    injection would sit exactly there), `isSidechain` (a subagent's prompt, written by the AI), `isMeta` (hook output, hand-backs),
    `isCompactSummary` (the summary after compaction), `rowSource` "harness" / "hook" ("[Request interrupted ...]"), and, in newer
    versions, any `origin.kind` other than "human".
Nothing found -> "none" (honest: no request from a person in this session -- cron, `claude -p` with no prompt record, a resumed session).

Privacy (docs/data.md "The task beside a question"): the text is cut to TASK_MAX characters after the secret shapes are masked
(mask.mask_value), and goes to the witness only in POST /v1/hook/task, which the hook makes only for a call the witness turned into a
question. A call let through silently sends nothing of it. DEUS_WITNESS_TASK=off: only a salted hash goes (the screen says "hidden by a
setting"); the salt and the text stay in the local journal (tasks.jsonl in the client's home folder) for an auditor with this computer."""
import hashlib
import json
import os
import re
import secrets
import time

from . import mask

TASK_MAX = 200
PROJ_LINE_MAX = 100
TAIL_BYTES = 4 * 1024 * 1024                      # the last 4 MB of the transcript: the newest request is there
_TAGS = re.compile(r"<(system-reminder|local-command-stdout|local-command-stderr|command-message)>.*?</\1>", re.S)
_CMD = re.compile(r"<command-name>\s*(/?[^<\s]*)\s*</command-name>")
_ARGS = re.compile(r"<command-args>(.*?)</command-args>", re.S)
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁦-⁩]")


def _human_text(rec):
    """-> the person's own text of one transcript record, or None when the record is not a request of the person."""
    if not isinstance(rec, dict) or rec.get("type") != "user":
        return None
    if rec.get("isSidechain") or rec.get("isMeta") or rec.get("isCompactSummary") or rec.get("isVisibleInTranscriptOnly"):
        return None
    if rec.get("rowSource") in ("harness", "hook", "system"):
        return None
    org = rec.get("origin")
    if isinstance(org, dict) and org.get("kind") not in (None, "human"):
        return None
    if rec.get("toolUseResult") is not None or rec.get("sourceToolUseID") or rec.get("sourceToolAssistantUUID"):
        return None
    msg = rec.get("message")
    c = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(msg, dict) and msg.get("role") not in (None, "user"):
        return None
    if isinstance(c, list):
        if not c or any(not isinstance(b, dict) or b.get("type") != "text" for b in c):
            return None                                   # a tool_result (or an image only): never the person's words
        c = "\n".join(b.get("text") for b in c if isinstance(b.get("text"), str))
    if not isinstance(c, str):
        return None
    if c.lstrip().startswith(("<local-command-stdout>", "<local-command-stderr>", "[Request interrupted", "Caveat: The messages below")):
        return None
    m = _CMD.search(c)
    if m:                                                # a slash command the person typed: its name and its arguments
        a = _ARGS.search(c)
        c = (m.group(1) + " " + (a.group(1) if a else "")).strip()
    c = _TAGS.sub(" ", c)
    c = _CTRL.sub(" ", c)
    c = re.sub(r"\s+", " ", c).strip()
    return c or None


def last_request(transcript_path):
    """-> the text of the person's last request in the session (whole, not yet cut), or None. Never raises."""
    try:
        if not isinstance(transcript_path, str) or not os.path.isabs(transcript_path):
            return None
        with open(transcript_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            n = f.tell()
            f.seek(max(0, n - TAIL_BYTES))
            raw = f.read()
        lines = raw.split(b"\n")
        if n > TAIL_BYTES:
            lines = lines[1:]                             # the first line may be cut in the middle
        for ln in reversed(lines):
            if b'"user"' not in ln:
                continue
            try:
                rec = json.loads(ln)
            except ValueError:
                continue
            t = _human_text(rec)
            if t:
                return t
    except Exception:      # noqa: BLE001  no task known: "none" on the screen
        return None
    return None


def _cut(s, n):
    s = mask.mask_value(s, n + 64)
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"


def project(root):
    """-> {"name": folder name, "line": first line of README.md / README / CLAUDE.md (masked, cut) or ""} or None."""
    try:
        if not isinstance(root, str) or not os.path.isabs(root):
            return None
        name = os.path.basename(os.path.realpath(root).rstrip("/")) or root
        line = ""
        for fn in ("README.md", "README", "README.txt", "readme.md", "CLAUDE.md"):
            p = os.path.join(root, fn)
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    head = f.read(4096)
            except OSError:
                continue
            for ln in head.splitlines():
                ln = _CTRL.sub(" ", ln).strip().lstrip("#").strip()
                ln = re.sub(r"[*_`]+", "", ln).strip()
                if ln and not ln.startswith(("<", "[!", "![", "---", "===")):
                    line = _cut(ln, PROJ_LINE_MAX)
                    break
            if line:
                break
        return {"name": _cut(_CTRL.sub(" ", name), 80), "line": line}
    except Exception:      # noqa: BLE001
        return None


def mode(env):
    v = str((env or {}).get("DEUS_WITNESS_TASK") or "on").strip().lower()
    return "off" if v in ("off", "0", "no", "false", "hidden") else "on"


def body(ev, env, rids):
    """-> the body of POST /v1/hook/task for the questions `rids` of this call, plus the local journal line. Never raises (None)."""
    try:
        tp = ev.get("transcript_path") if isinstance(ev, dict) else None
        root = (env or {}).get("CLAUDE_PROJECT_DIR") or (ev.get("cwd") if isinstance(ev, dict) else None)
        full = last_request(tp)
        t = _cut(full, TASK_MAX) if full else None
        md = mode(env)
        out = {"v": 1, "rids": [r for r in rids if isinstance(r, str)][:16], "proj": project(root)}
        if t is None:
            out["task"] = {"k": "none"}
            return out, None
        salt = secrets.token_hex(16)
        h = hashlib.sha256((salt + "\n" + t).encode("utf-8")).hexdigest()
        if md == "off":
            out["task"] = {"k": "hidden", "h": h}
        else:
            out["task"] = {"k": "said", "t": t, "h": h, "n": salt}
        return out, {"t": int(time.time()), "rids": out["rids"], "text": t, "salt": salt, "h": h, "mode": md}
    except Exception:      # noqa: BLE001
        return None


def journal(env, line):
    """the local record of what was sent for a question (text, salt, hash): an auditor with this computer matches the receipt's hash."""
    try:
        from ..trial import home_dir
        d = home_dir(env)
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = os.path.join(d, "tasks.jsonl")
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
    except Exception:      # noqa: BLE001  no journal: the question still carries the task
        pass


def send(w, ev, env, rids):
    """POST /v1/hook/task for the questions of this call. Never raises; a failure leaves the screen saying the request did not arrive."""
    try:
        b = body(ev, env, rids)
        if b is None or not b[0]["rids"]:
            return False
        if b[1] is not None:
            journal(env, b[1])
        (w.hook_task if hasattr(w, "hook_task") else lambda b_: w._call("POST", "/v1/hook/task", json=b_))(b[0])
        return True
    except Exception:      # noqa: BLE001
        return False
