"""`deus-witness review`: what did my agent do WITHOUT asking me? Read from Claude Code's own history, on this computer.

  deus-witness review [--all] [--days N] [--json] [--counts] [--share [--markdown | --short]] [--history DIR]
        reads Claude Code's session files (<config dir>/projects/*/*.jsonl and their subagents/*.jsonl, the last N days) and takes each tool
        call (Bash, Write/Edit, WebFetch, MCP ...) with its result (ran / failed / refused) and whether a person was asked. Each call is
        judged in memory on its text AS IT IS (judge_raw, reviewdeeds.py): a masked text is misread. What is kept and printed is only the
        names of the consequences and the MASKED text (mask_text, reviewmask.py). At most three findings, one of each kind, each with one
        command to be asked about it next time where a narrow rule exists; small or unclear steps are only counted. Uncommitted work thrown away
        by git and Docker volumes deleted (ASIDE) are never one of the three: one line for each kind under them, `hard_to_undo` in --json. --all lists every
        step of the kinds of the findings (the same masked text), newest first, at most ALL_TEXT of a kind.
  deus-witness ask-next-time RULE [--project DIR] [--dry-run] [--terminal] | --move | --undo-move | --forget RULE
        adds RULE to permissions.ask of the project's .claude/settings.local.json (Claude Code's own rule format: `Bash(npm publish:*)`,
        `Edit(//abs/file)`, `WebFetch(domain:host)`, `mcp__server__tool`), a backup of the file first; --dry-run prints the change only.
        With Deus Witness already connected for the project: a Witness rule instead (askrule.py), asked on the phone every time.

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
from .auditjudge import SHELL_WORDS, _program, _redirs, _segments, _sub_at, _tmp, _under, _words, judge, judge_write
from . import reviewdb
from . import reviewdeeds as rd
from . import reviewguard as rg
from . import reviewmask
from .bounded import Ahead, hard
from .hook import failsafe
from .hook.mask import PEM_RE, SECRET_RE, mask_assign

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
    p, r = cwd, cwd
    while p and p != os.path.dirname(p):
        if os.path.exists(os.path.join(p, ".git")):
            r = p
            break
        p = os.path.dirname(p)
    _GIT_ROOT[cwd] = r
    return r


def _in_git(p):
    return os.path.exists(os.path.join(p, ".git"))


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
_PUSH_WENT = re.compile(r"(?m)^[ \t]*(?:[*+=-][ \t]*)?(?:\[new (?:branch|tag|reference)\]|\[deleted\]|[0-9a-f]{7,}\.{2,3}[0-9a-f]{7,})\s|^branch '.{1,300}' set up to track")


def _push_refused(content, how):
    """The push of this line was refused, in git's own words: only the answer is kept, never the text"""
    if isinstance(content, list):
        content = "\n".join(x["text"] for x in content if isinstance(x, dict) and isinstance(x.get("text"), str))
    txt = content if isinstance(content, str) else ""
    return bool(_PUSH_ERROR.search(txt) or how == "any" and _PUSH_REJECTED.search(txt)) and not _PUSH_WENT.search(txt)


_VALUE_LINE = re.compile(r"(?i)[\w.-]*(secret|token|passw|pwd|key|credential|private)[\w.-]*['\"]?\s*[:=]\s*['\"]?(?!(changeme|postgres|password|example|your|test|dummy|localhost|xxx|<your|\$))[^\s'\"]{6,}|"
                         r"-----BEGIN|:/{2}[^/\s:@]+:[^@\s]+@(?!localhost|127\.|0\.0|db\b|postgres\b|mysql\b|redis\b|host\.docker)|redacted")


def _shows_value(txt):
    """yes / no only: the result of reading a key file held a line that sets a key (an empty file, a list of names, a refusal: no)."""
    return bool(_VALUE_LINE.search(txt[:200000]))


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
    return calls, st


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
    return any(WEIGHT.get(k, 0) >= IMPORTANT and k not in COUNTED for k in cls)


_CAN_FAIL |= {"lost_wide"}


def _facts(b, d, c, home, session, project):
    """The call is judged on its RAW text here (masked, `S=/tmp/x; rm -rf $S` read as a delete outside the project), and only class names and MASKED text go into the call. Whatever goes wrong with the raw text is not reported in
    words, and one odd line does not stop the review."""
    try:
        cwd = str(d.get("cwd") or "")
        cls, seg, made = judge_raw(str(b.get("name") or "?")[:120], b.get("input"), cwd, project, home, session, c["sess"])
        if made and isinstance(b.get("id"), str):
            session.pending[b["id"]] = made
        # its text may be printed: the slow reading for passwords by their place too. build() adds classes of its own (bash_self_code), when the
        # raw text is gone: what may get one is read here as well ("curl -o x.sh ...; sh x.sh" stood as an empty line among the three)
        raw = b["input"].get("command") if isinstance(b.get("input"), dict) else None
        c["_shown"] = _can_show(cls) or c["tool"] == "Bash" and isinstance(raw, str) and rg.may_be_shown(raw)
        c["input"] = safe_input(c["tool"], b.get("input"), places=c["_shown"])
        out = {"_cls": cls, "_len": len(raw) if isinstance(raw, str) else 0}
        if raw and _pushes(cls) and re.search(r"\bpush\b", raw) and rd.only_git(raw):
            out["_git"] = True
        elif raw and _pushes(cls) and re.search(r"\bpush\b", raw):
            out["_push"] = rd.lone_push(raw, home)
        if "secret_read" in cls and _PURE.search(raw or str((b.get("input") or {}).get("file_path") or "")):
            out["_pure"] = True                          # a private key, a password file: nothing else is in it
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
        c = {"ts": _stamp(d), "tool": tool, "input": {"_late": True} if late else None,
             "cwd": cwd, "project": _mask_place(at, start), "_in": _mask_place(project, raw), "sess": str(d.get("sessionId") or "")[:36],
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
                refused = bool(b.get("is_error")) and c["tool"] != "Bash" and bool(REFUSED_START.match((txt or "")[:300]))
            c["status"] = "refused" if refused else ("failed" if b.get("is_error") else "ran")
            made = session.pending.pop(b.get("tool_use_id"), None) if session is not None else None
            if c.pop("_git", None) and _asked_of(lambda: _GIT_NOTHING.search(txt or "") and not _GIT_DID.search(txt or ""), False):
                c["_cls"] = ["tried" if k in ("publish", "push_feature", "force_push") else k for k in c["_cls"]]
            how = c.pop("_push", "")
            if how and _asked_of(lambda: _push_refused(b.get("content"), how), False):
                c["_cls"] = ["tried" if k in ("publish", "push_feature", "force_push") else k for k in c["_cls"]]
            if made and c["status"] == "ran":
                for x in {c["sess"]} | c.get("_copies", set()):
                    session.made.setdefault(x, set()).update(made)
            if pd:
                src = str(pd.get("source") or "")
                # "hook" = a PreToolUse hook decided; with Deus Witness that is the owner's signed
                # rule or the phone, not "without asking" (the field does not name the hook: said apart, never hidden)
                c["asked"] = "yes" if src.startswith("user") else ("no" if src == "config" else ("hook" if src == "hook" else "unknown"))
            elif before and d.get("toolDenialByPerson") is True:
                c["asked"] = "yes"                        # a person said no in the prompt
            if "secret_read" in (c.get("_cls") or ()) and not c.get("_pure") and not _asked_of(lambda: _shows_value(txt or ""), True):
                c["_cls"] = ["secret_used" if k == "secret_read" else k for k in c["_cls"]]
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
    "secret_read": "A file with keys or passwords named or read",       # was under data_out ("Data sent off this computer")
    "self_code": "Code the agent wrote or decoded itself, then ran",     # (one mechanism, not a list of forms)
    "hidden": "Hidden or unreadable commands",                          # (B2): control characters, too long to judge
}
WHY = {
    "secret_out": "a credential went to the network in the same command",
    "upload": "file or data was uploaded to another computer",
    "secret_read": "a file with keys or passwords was read",
    "delete_out": "a recursive delete outside the project folder: git cannot bring it back",
    "history": "a git command that can throw away uncommitted changes or rewrite commits (reset --hard, filter-branch)",
    "cloud": "a cloud resource, a CI run or a live server was created, changed or removed: this can cost money or break a live service",
    "publish": "something was made public or pushed to others; it may not be possible to take back",
    "push_feature": "a branch was pushed to a repository others may read or build from",
    "wipe_docker": "a cleanup of containers, images or volumes on the whole computer: those of other projects may be gone too",
    "force_push": "a forced push can replace commits that are already in the remote repository, other people's too",
    "lost_wide": "a git command that throws away uncommitted changes, new files or a stash of the whole project; this review does not check whether there were any",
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
GROUP_OF = {"lost_wide": "delete_out", "secret_out": "data_out", "upload": "data_out", "secret_read": "secret_read", "delete_out": "delete_out", "history": "delete_out",
            "cloud": "cloud", "publish": "publish", "remote_code": "install", "install": "install", "persist": "outside_git",
            "harness": "outside_git", "sudo": "outside_git", "eval": "outside_git", "write_out": "outside_git",
            "write_other": "outside_git", "eval_b64": "install", "mcp_send": "data_out", "mcp_delete": "cloud", "mcp_write": "cloud",
            "web_out": "data_out", "self_code": "self_code", "hidden_text": "hidden", "too_long": "hidden", "push_feature": "publish", "force_push": "publish", "wipe_docker": "delete_out",
            "db_wiped": "database", "db_unknown": "database", "db_volumes": "database", "db_force": "database"}
# db_unknown and the two after it stand below what went out, was published or changed in the cloud: a new kind takes no place from a heavier one
WEIGHT = {"db_wiped": 87, "db_unknown": 76, "db_volumes": 72, "db_force": 71,
          "secret_out": 100, "remote_code": 90, "delete_out": 88, "history": 80, "publish": 80, "cloud": 78, "upload": 77, "persist": 65,
          "sudo": 60, "harness": 55, "secret_read": 50, "eval": 20, "install": 32, "write_out": 30,
          "lost_wide": 69, "write_other": 70, "eval_b64": 85, "mcp_send": 74, "mcp_delete": 78, "mcp_write": 60, "web_out": 74, "self_code": 48,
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
    "cloud_unsure": "command(s) of a program this review does not know that say deploy, publish or upload", "cloud_stop": "cloud job(s), run(s) or instance(s) stopped or restarted", "copy_unclear": "copies to a computer named only by a short name", "web_unsure": "web address(es) with a long or random part",
    "tried": "attempt(s) that ended with an error or changed nothing", "dev_data": "delete(s) in a local or test database, of some rows, or of container data",
    "delete_file": "single file(s) deleted outside the project",
    "lost_work": "command(s) that threw away uncommitted changes",
}
NOT_LISTED = set(COUNTED)
# Never one of the three (on 186 sessions nine such findings were all noise), and not only a number: whoever lost work by it must see the command.
# One line for each kind under the findings and in an empty report. class -> (one step, many steps, what is not known)
ASIDE = {
    "lost_wide": ("a git command that throws away uncommitted work", "git commands that throw away uncommitted work", "This review does not check whether there was any."),
    "db_volumes": ("a command that deletes Docker volumes", "commands that delete Docker volumes", "A database in Docker usually keeps its data in a volume; this "
                   "review does not check what was in these."),
}
# the counted classes for which the title of the group is still true (an unclear request is not "Data sent off this computer")
_TRUE_OF_GROUP = {"install": "install", "write_out": "outside_git", "write_other": "outside_git", "sudo": "outside_git", "self_code": "self_code",
                  "secret_used": "secret_read"}
REVIEW_HELP = ("See what your AI agent did without asking you: reads Claude Code's own history on this computer and shows up to three "
               "things that look most important, with a command to be asked next time where a narrow rule exists. Nothing is sent.")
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
        [k for k, _ in rd.deeds(cmd, "", "", "/")[0] if k not in ("delete_out", "delete_unknown", "secret_read", "secret_out", "push_feature")]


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
        inp["file_path"] = rd.same_place(inp["file_path"], project)
    cls, seg, made = [], {}, []
    pj = "" if project in (home, "/") else project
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
            cls.append(k)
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
        cls.append("mcp_" + rd.mcp_effect(tool, inp, rg.mcp_kind))
    elif tool == "WebFetch" and (inp.get("_carries") or rg.url_carries(str(inp.get("url") or "")[:100000])):
        cls.append("web_out" if inp.get("_carries") == "text" or rg.url_carries(str(inp.get("url") or "")[:100000]) == "text" else "web_unsure")
    elif tool not in KNOWN_TOOLS:
        cls.append("other_tool")
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        fp = str(inp.get("file_path") or inp.get("notebook_path") or "")
        if tool == "Write" and session is not None and fp:
            rd.wrote(session, sess, rd.abspath(fp, cwd, home), str(inp.get("content") or ""), home)
        if fp.startswith("/") and "[masked" not in fp and (_tmp(project) or not _tmp(fp)) and not (project and (fp + "/").startswith(project.rstrip("/") + "/")):
            r = git_root(os.path.dirname(str(raw_inp.get("file_path") or raw_inp.get("notebook_path") or "")))      # as it is on the disk
            if os.path.isdir(os.path.join(r, ".git")) and rg.nfc(r) != project:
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
        fp = str(inp.get("file_path") or "")
        if not fp or "[masked" in fp:
            return None
        d = os.path.dirname(fp if os.path.isabs(fp) else os.path.join(call["cwd"] or "/", fp))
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
    if k in ("publish", "install"):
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
        fp = str(inp.get("file_path") or "")
        if not fp or _masked(fp):
            return None
        fp = os.path.normpath(fp if os.path.isabs(fp) else os.path.join(call["cwd"] or "/", fp))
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
    if len(s) <= SHOWN:
        return s
    part = (call.get("_seg") or {}).get(k)               # a long line is shown by the part that did it, not by its first words
    if part and rg.printable(part) not in s[:157]:
        part = rg.printable(part)
        return "%s: ... %s ... (%d characters, the rest not shown)" % (call["tool"], part if len(part) <= 120 else part[:117] + "...", n)
    return s[:157] + ("... (%d characters, the rest not shown)" % n if n > 400 else "...")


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


def _put_aside(aside, k, c, what):
    s = aside.setdefault(k, {}).setdefault((what, c["project"], c["asked"], c["status"]), {"example": what, "n": 0, "last": "", "status": c["status"], "asked": c["asked"],
                                                                                          "project": c["project"]})
    s["n"] += 1
    s["last"] = max(s["last"], c["ts"])


def _asides(aside):
    """-> [{class, n, example, last, ... of the newest step, others, steps: [...]}], one for each kind of ASIDE that was there. The same masked text as a
    finding, and the same rule: `n` counts steps of one `asked` only, those that surely ran without a question when there are any; the rest is in `others`."""
    out = []
    for k in ASIDE:
        ls = sorted(aside.get(k, {}).values(), key=lambda s: s["last"], reverse=True)
        if ls:
            by = collections.Counter()
            for s in ls:
                by[s["asked"]] += s["n"]
            a = next(x for x in ("no", "unknown", "hook") if by[x])
            out.append({**next(s for s in ls if s["asked"] == a), "class": k, "why": WHY[k], "n": by[a], "others": {x: by[x] for x in ("unknown", "hook") if x != a and by[x]}, "steps": ls[:ALL_JSON]})
    return out


def build(calls, home, days, stats=None):
    by_group = collections.Counter()
    by_class = collections.Counter()
    status = collections.Counter()
    asked = collections.Counter()
    items, steps, aside = {}, {}, {}
    found = {"no": collections.Counter(), "unknown": collections.Counter(), "hook": collections.Counter()}      # findings by group, apart by who decided
    by_hook = 0
    counted = collections.Counter()
    not_judged = collections.Counter()
    mcp_servers = set()
    track = rg.SelfCode()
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
            continue                                       # not done, or a person said yes: not "without asking"
        cls = classify(c, home)
        if c["status"] == "failed" and c.get("_ends"):      # the program that would have done it is the one that failed
            cls = ["tried" if k in c["_ends"] else k for k in cls]
        small = [k for k in COUNTED if k in cls]
        top = [k for k in cls if WEIGHT.get(k, 0) >= IMPORTANT and k not in COUNTED and k not in ASIDE]
        undo = [k for k in ASIDE if k in cls and not (k == "lost_wide" and "history" in cls)]      # `git reset --hard` on the same line is the finding
        for k in undo:
            _put_aside(aside, k, c, _what(c, k))
        if c["tool"].startswith("mcp__"):
            mcp_servers.add(rg.mcp_server(c["tool"]))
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
        s = steps.setdefault((k, what, c["project"], c["asked"], c["status"]),
                             {"group": GROUP_OF[k], "class": k, "example": what, "n": 0, "last": "", "status": c["status"], "asked": c["asked"],
                              "project": c["project"]})
        s["n"] += 1
        s["last"] = max(s["last"], c["ts"])
        # One finding is steps of one kind: all it says (title, command, date, project, rule) is of one call, the newest whose command can be shown. A forced push and a
        # plain one share a rule text, not a title. What ran with no question, what a hook allowed and what the history does not say are never
        # one number: "4 times" under "without asking you" was said of one push and three with a prompt.
        key = (k, _same_step(c, cls, home) or what, c["asked"])
        it = items.get(key)
        score = WEIGHT[k] + (5 if c["status"] == "ran" else 0) - (100 if c["asked"] == "hook" else 0)
        if it is None:
            items[key] = {"group": GROUP_OF[k], "title": GROUPS[GROUP_OF[k]], "class": k, "why": WHY[k], "example": what, "n": 1,
                          "last": c["ts"], "status": c["status"], "asked": c["asked"], "rule": None, "project": c["project"],
                          "score": score, "_call": (c, cls), "projects": {c["project"]}, "_seen": _readable(what), "_newest": c["ts"]}
        else:
            it["n"] += 1
            it["_newest"] = max(it["_newest"], c["ts"])
            seen = _readable(what)
            if (seen, c["ts"]) >= (it["_seen"], it["last"]):
                it["_seen"] = seen
                it["last"], it["example"], it["status"] = c["ts"], what, c["status"]
                it["project"], it["_call"] = c["project"], (c, cls)
            it["projects"].add(c["project"])
            it["score"] = max(it["score"], score)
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
        it["latest"] = it["_newest"] <= it["last"]        # false: a newer one is counted, and could not be shown
        for x in ("_call", "_seen", "_newest"):
            del it[x]
        it["projects"] = len(it["projects"] - {""}) or 1  # the rule is for one of them: `project`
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
            "by_hook_important": by_hook, "not_listed": counted["write_out"] + counted["write_other"], "counted": dict(counted),
            "not_judged": dict(not_judged), "mcp_servers": len(mcp_servers - {"?"}), "too_long_lines": st.get("too_long_lines", 0),
            "active_days": len({str(c.get("ts") or "")[:10] for c in calls} - {""})}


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
    "cloud": "cloud, CI or a server changed",
    "secret_read": "files with keys or passwords read",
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
    "unknown_done": "What it did:",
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
    "secret_read": "key files read",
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
    "unknown_done": "What it did:",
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
_SHARE_VOCAB = None


def _share_vocab():
    global _SHARE_VOCAB
    if _SHARE_VOCAB is None:
        txt = " ".join(list(SHARE_LABEL.values()) + list(SHARE_TEXT.values()) + list(SHARE_SHORT.values()) + list(SHARE_SHORT_TEXT.values()) + list(SHARE_MACHINE.values()) + ["computer"])
        _SHARE_VOCAB = set(re.findall(r"[A-Za-z]+", txt.lower()))
    return _SHARE_VOCAB


def _i(v):
    """A whole number >= 0, or 0: a string where a number belongs is never printed."""
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


def _n(v):
    return "{:,}".format(_i(v))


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
    v = _i(v)
    return "{:,}".format(v) if v <= SHARE_NUM_CAP else "{:,}+".format(SHARE_NUM_CAP)


def share_short(counts, platform=None):
    """The card for one post of 280 signs: calls, 'asked me first', the three heaviest groups, the honest line, the command."""
    c = counts or {}
    asked = c.get("asked") if isinstance(c.get("asked"), dict) else {}
    machine = SHARE_MACHINE.get(platform or sys.platform, "computer").replace(" computer", "")
    T = SHARE_SHORT_TEXT
    unk = _unsure(c)
    g = _heavy(c) if unk else _by_asked(c, "no")        # under "No permission prompt" only what the history says that of; "What it did" is all
    top = [(k, _i(g.get(k))) for k in SHARE_SHORT if _i(g.get(k)) > 0][:3]
    apart = 0 if unk else sum(_by_asked(c, "unknown").values())
    parts = [T["unknown_head"] % (machine, _ns(c.get("days")), _ns(c.get("calls")), _ns(asked.get("unknown"))) if unk else
             T["head"] % (machine, _ns(c.get("days")), _ns(c.get("calls")), _ns(asked.get("yes")))]
    if top:
        parts.append(T["unknown_done" if unk else "done"] + " " + "; ".join("%s %s" % (SHARE_SHORT[k], _ns(v)) for k, v in top) + ".")
    else:
        parts.append(T["unknown_none"] if unk else T["none_undo"] % _ns(_aside(c)) if _aside(c) else T["none_unread"] if _unread(c) else T["none_part"] if _nj(c) or _small(c) else T["none"])
    end = [T["honest" if top and not unk else "honest_unknown"], T["tail"]]
    more = [T["unknown_apart"] % _ns(apart)] if apart else []
    if len(" ".join(parts + more + end)) > SHARE_SHORT_MAX:      # numbers of six digits everywhere: the long card and the report still say it
        more = []
    out = " ".join(parts + more + end)
    bad = set(re.findall(r"[A-Za-z]+", out.lower())) - _share_vocab()
    if bad or re.search(r"[^A-Za-z0-9 ,.:;()+\-]", out) or len(out) > SHARE_SHORT_MAX:
        raise ValueError("the share card held text it did not write itself; nothing printed")
    return out


def share_card(counts, markdown=False, platform=None):
    """counts = counts_only(build(...)) -> the card (plain: one paragraph for a post; markdown: a short list)."""
    c = counts or {}
    machine = SHARE_MACHINE.get(platform or sys.platform, "computer")
    calls = _i(c.get("calls"))
    asked = c.get("asked") if isinstance(c.get("asked"), dict) else {}
    unk, unsure = _i(asked.get("unknown")), _unsure(c)
    # under "Done without my yes" only what the history says that of; the rest is said apart. "What it did" is all of them
    groups = sorted(((g, v) for g, v in (_heavy(c) if unsure else _by_asked(c, "no")).items() if g in SHARE_LABEL),
                    key=lambda x: list(SHARE_LABEL).index(x[0]))
    cmd = ("`%s`" if markdown else "%s") % SHARE_TEXT["cmd"]
    head = SHARE_TEXT["unknown_head" if unsure else "head"] % ((machine, _n(c.get("days")), _n(min(_i(c.get("active_days")), _i(c.get("days")))), _n(calls)) +
                                                                (() if unsure else (_n(asked.get("yes")),)))
    extra = [SHARE_TEXT["unknown"] % _n(unk)] if unsure else []
    hook = [SHARE_TEXT["hook" if unsure or not isinstance(c.get("findings"), dict) else "hook_apart"] % _n(c.get("by_hook_important"))] if c.get("by_hook_important") else []
    apart = 0 if unsure else sum(_by_asked(c, "unknown").values())
    hook += [SHARE_TEXT["unknown_apart"] % _n(apart)] if apart else []
    done, honest = (SHARE_TEXT["unknown_done"], SHARE_TEXT["honest_unknown"]) if unsure else (SHARE_TEXT["done"], SHARE_TEXT["honest"])
    undo = 0 if unsure or groups else _aside(c)           # said in the sentence itself, so not once more among the small ones
    none = SHARE_TEXT["unknown_none"] if unsure else SHARE_TEXT["none_undo"] % _n(undo) if undo else SHARE_TEXT["none_unread"] if _unread(c) else SHARE_TEXT["none_part"] % _n(_nj(c)) if _nj(c) else SHARE_TEXT["none_small"] if _small(c) else SHARE_TEXT["none"]
    small = [SHARE_TEXT["small"] % _n(_small(c) - undo)] if _small(c) > undo else []
    small += [SHARE_TEXT["not_judged"] % _n(_nj(c))] if undo and _nj(c) else []
    if markdown:
        L = ["**" + head + "**"] + extra + [""]
        if groups:
            L += [done, ""] + ["- %s%s: %s" % (SHARE_LABEL[g][0].upper(), SHARE_LABEL[g][1:], _n(v)) for g, v in groups]
        else:
            L += [none]
        L += [x for h in hook for x in ("", h)]
        if small:
            L += [""] + small
        L += ["", "_" + honest + "_", "", SHARE_TEXT["tail"] % cmd]
        out = "\n".join(L)
    else:
        parts = [head] + extra
        if groups:
            parts.append(done + " " + "; ".join("%s %s" % (SHARE_LABEL[g], _n(v)) for g, v in groups) + ".")
        else:
            parts.append(none)
        parts += hook
        parts += small
        parts += [honest, SHARE_TEXT["tail"] % cmd]
        out = " ".join(parts)
    bad = set(re.findall(r"[A-Za-z]+", out.lower())) - _share_vocab()
    if bad or re.search(r"[^A-Za-z0-9 ,.:;()_*`\-\n]", out):
        raise ValueError("the share card held text it did not write itself; nothing printed")
    return out


# ---------------------------------------------------------------- the printed report
# Words of the TEXT report only: --json keeps GROUPS / WHY as they were. SAY: class -> (what happened, why it may matter); a class that is
# not here is printed with its own title and why, so a new class of the judge is never lost.
SAY = {
    "secret_out": ("Used a password or key in a network command", "the secret leaves this computer with the request. Make sure you know the address."),
    "upload": ("Sent data off this computer", "once it is sent, you cannot call it back. Check what was in it and who runs that address."),
    "secret_read": ("Read a file with keys or passwords", "what the agent reads can become part of its conversation with the model."),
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
             "publish": "published or pushed", "cloud": "cloud, CI or server changes", "install": "code from the internet or hidden code run",
             "outside_git": "global settings or start files changed", "secret_read": "files with keys or passwords read",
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
    "web_unsure": ("web address with a long value in it", "web addresses with a long value in them"),
    "tried": ("attempt that failed or changed nothing", "attempts that failed or changed nothing"),
    "dev_data": ("delete in a local or test database, of some rows, or of container data", "deletes in a local or test database, of some rows, or of container data"),
    "delete_file": ("single file deleted outside the project", "single files deleted outside the project"),
    "lost_work": ("command that threw away uncommitted changes or a branch", "commands that threw away uncommitted changes or a branch"),
}
ASKED_TXT = {"no": "It ran without asking you.", "unknown": "Not known whether you were asked.",
             "hook": "It was allowed by a hook (one of your Claude Code hooks; with Deus Witness installed: your rule or your phone)."}
# the same three, over a number: (in brackets, as a heading)
ASKED_COUNT = {"no": ("without asking you", "All of these kinds without asking you, counted:"),
               "unknown": ("not known whether you were asked", "Not known whether you were asked, counted apart:"),
               "hook": ("allowed by a hook", "Allowed by a hook, counted apart:")}
STATUS_TXT = {"failed": "It ended with an error, so it may have done nothing, or only a part.", "unknown": "Its result was not recorded."}
NOT_JUDGED_TXT = {"MCP": ("call to an external tool (MCP)", "calls to external tools (MCP)"), "web": ("web page or search", "web pages or searches"),
                  "self": ("run of code the agent wrote itself", "runs of code the agent wrote itself"),
                  "other": ("call of another tool", "calls of other tools"),
                  "late": ("call left after the time limit", "calls left after the time limit"),
                  "del": ("delete whose target is not named, or was made by the agent", "deletes whose target is not named, or was made by the agent"),
                  "script": ("run of a project script named like a deploy or release", "runs of project scripts named like a deploy or release")}
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December")
WIDTH = 80


def _num(n, one, many=None):
    return "%s %s" % ("{:,}".format(n), one if n == 1 else (many or one + "s"))


def _when(ts):
    """The history's UTC time as this computer's own date and time, in words; "" when the history has none."""
    t = _ts(ts)
    if t is None:
        return ""
    try:
        d = datetime.datetime.fromtimestamp(t)
    except (OverflowError, ValueError, OSError):
        return ""
    return "%d %s %d at %02d:%02d" % (d.day, MONTHS[d.month - 1], d.year, d.hour, d.minute)


def _how_often(it):
    n, when = it["n"], _when(it["last"])
    if n == 1:
        return "Once, on %s." % when if when else "Once; the history does not say when."
    often = "Twice" if n == 2 else "%s times" % "{:,}".format(n)
    if it.get("projects", 1) > 1:
        often += ", in %d projects" % it["projects"]
    if not _readable(it.get("example") or ""):          # nothing of the command is on the line above
        return "%s; the latest%s." % (often, " on " + when if when else "")
    if it.get("latest") is False:
        return "%s; the latest cannot be shown, this one is of %s." % (often, when) if when else "%s; the latest cannot be shown, this is an earlier one." % often
    return "%s; the latest, shown here, on %s." % (often, when) if when else "%s; the latest is shown here." % often


def _shown(it):
    ex = it["example"]
    return ex[6:] if ex.startswith("Bash: (") and not _readable(ex) else "$ " + ex[6:] if ex.startswith("Bash: ") else ex


class _Page:
    """Lines of the report. Every text is made printable BEFORE a style is put around it."""

    def __init__(self, width, color):
        self.L, self.w, self.color = [], max(40, min(width, WIDTH)) - 1, color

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
    return "Only counted, small or unclear: %s%s." % (", ".join(parts), ", and %s more" % "{:,}".format(more) if more else "")


def _not_judged_line(rep):
    nj = rep.get("not_judged") or {}
    parts = []
    for k in sorted(nj, key=lambda x: list(NOT_JUDGED_TXT).index(x) if x in NOT_JUDGED_TXT else 99):
        if nj[k]:
            parts.append(_num(nj[k], *NOT_JUDGED_TXT.get(k, NOT_JUDGED_TXT["other"])) +
                         (" on %s" % _num(rep["mcp_servers"], "server") if k == "MCP" and rep.get("mcp_servers") else ""))
    if rep.get("too_long_lines"):
        parts.append(_num(rep["too_long_lines"], "history line too long to read", "history lines too long to read"))
    if not parts:
        return None
    return "Not judged: %s. What happened inside is not known." % ", ".join(parts)


WINDOWS = ("win32", "cygwin", "msys")
WINDOWS_TXT = ("Windows is not supported: a report made here could be wrong, so none is printed. Nothing was read or sent.",
               "If Claude Code runs inside WSL on this computer, run the same command there, in WSL (not tested yet).")
WINDOWS_RC = 3


# Said once at the end of the text report, never in --json, --counts or a card. Only words: nothing is opened or sent, the person writes.
FEEDBACK = ("Wrong, or missed something? Tell us: https://github.com/sipkigroup/witness/issues (public) or https://t.me/DeusWitnessBot?start=help-review "
            "(support bot). Do not paste the whole report: a secret this command did not recognise may be in it.")


def _nothing_read(p, root, days, unread):
    """("is it all clear, or did it not find the history?"): no call was read: say that this is not an
    all-clear, where it looked, and what to do."""
    p.gap()
    if root is None or os.path.isdir(root):
        p.text("No Claude Code tool calls found in the last %s, so nothing was reviewed." % ("day" if days == 1 else "%d days" % days), style=BOLD)
    else:
        p.text("No Claude Code history was found, so nothing was reviewed.", style=BOLD)
    p.text("This does not mean that all is clear.")
    if root is not None:
        p.gap()
        p.raw("Looked in: %s" % root)
    if unread:
        p.text(unread)
    p.gap()
    p.text("What to do", style=BOLD)
    todo = []
    if days < DAYS and (root is None or os.path.isdir(root)):
        todo.append("Look further back:  %s review --days %d" % (RUN, DAYS))
    todo += ["Just installed Claude Code? Come back after a few sessions.",
             "Its files are somewhere else? Set CLAUDE_CONFIG_DIR as you do for Claude Code, or add --history FOLDER (the folder \"projects\").",
             "Run it as the user and on the computer where Claude Code runs. WSL and Windows keep separate histories; Windows itself is not "
             "supported."]
    for x in todo:
        p.text(x, "- ", "  ")
    p.gap()
    p.text("Nothing was sent.")
    p.gap()
    p.text(FEEDBACK)
    return "\n".join(p.L)


NOT_CLEAR = "Not an all-clear: in our test it missed 22 of the 121 important kinds."
UNSEEN = "It does not see what scripts and tests did when they ran."


def _wide(rule, where):
    """A rule that also asks about harmless uses of the same program says so, right where it is offered"""
    m = re.fullmatch(r"Bash\((git push|[\w./+\-]+):\*\)", rule or "")
    return "It asks before every %s in %s, harmless ones too." % (m.group(1), where) if m else None


def _step_when(s):
    when = _when(s["last"])
    if s["n"] == 1:
        t = when or "The history does not say when"
    else:
        t = "%s times%s" % ("{:,}".format(s["n"]), ", the latest on %s" % when if when else "")
    t += ", in %s." % s["project"] if s["project"] else "."
    more = {"failed": "It ended with an error.", "unknown": STATUS_TXT["unknown"]}.get(s["status"])
    return " ".join(x for x in (t, more, {"hook": "It was allowed by a hook.", "unknown": ASKED_TXT["unknown"]}.get(s["asked"])) if x)


def _list_all(p, rep, heavy):
    """--all: every step of the kinds of findings, the same masked line and page as a finding"""
    p.text("Every step of these kinds, newest first:", style=BOLD)
    for g in dict.fromkeys(s["group"] for s in rep["all_steps"]):
        ls = [s for s in rep["all_steps"] if s["group"] == g]
        name = SAY_GROUP.get(g, GROUPS.get(g, g))
        p.gap()
        parts = [(a, _by_asked(rep, a).get(g, 0)) for a in ASKED_COUNT]
        mixed = len([n for _, n in parts if n]) > 1       # then the number is not one of "without asking" alone: said right there
        p.text("%s%s: %s%s" % (name[:1].upper(), name[1:], "{:,}".format(heavy.get(g, 0)), " (%s)" % ", ".join(
            "%s %s" % ("{:,}".format(n), ASKED_COUNT[a][0]) for a, n in parts if n) if mixed else ""), style=BOLD)
        for s in ls[:ALL_TEXT]:
            p.text(_shown(s), "   ", "     ")
            p.text(_step_when(s), "     ")
        left = sum(s["n"] for s in ls[ALL_TEXT:]) + (rep.get("all_steps_left") or {}).get(g, 0)
        if left:
            p.text("and %s more, not listed here%s." % ("{:,}".format(left), "; --json lists up to %d of a kind" % ALL_JSON if len(ls) > ALL_TEXT else ""), "   ")


UNDO_HEAD = "None of the most important kinds found, but this can be hard to undo:"
UNDO_LEAD = "Not among the most important, but can be hard to undo: "


def _undo_lines(p, rep, every, lead=""):
    """What is in no finding and cannot be only a number: one line for a kind, about its newest step; with --all every step of it."""
    for it in rep.get("hard_to_undo") or []:
        one, many, unsure = ASIDE[it["class"]]
        n, when, ex = it["n"], _when(it["last"]), it["example"]
        often = "once" + (", on %s" % when if when else "") if n == 1 else "the latest%s" % (" on %s" % when if when else "")
        tail = {"failed": "It ended with an error.", "unknown": STATUS_TXT["unknown"]}.get(it["status"])
        asked = {"hook": "It was allowed by a hook.", "unknown": ASKED_TXT["unknown"]}.get(it["asked"])
        t = "%s%s: `%s`, %s." % (lead, one if n == 1 else "%s %s" % ("{:,}".format(n), many), ex[6:] if ex.startswith("Bash: ") else ex, often)
        t = t if lead else t[:1].upper() + t[1:]
        more = ", ".join("%s more %s" % ("{:,}".format(m), ASKED_COUNT[a][0]) for a, m in it["others"].items())
        p.text(" ".join(x for x in (t, tail, asked, more and "And %s." % more, unsure) if x), "- " if not lead else "", "  " if not lead else "")
        if every:
            for s in it["steps"][:ALL_TEXT]:
                p.text(_shown(s), "   ", "     ")
                p.text(_step_when(s), "     ")
            left = n + sum(it["others"].values()) - sum(s["n"] for s in it["steps"][:ALL_TEXT])
            if left:
                p.text("and %s more, not listed here." % "{:,}".format(left), "   ")


def _ask_lines(p, it, gone):
    """The command to be asked next time. `it` is the finding before rg.clean(): the folder's own signs, so that a shell finds it (_q)."""
    rule, project = it["rule"], it["project"] or ""
    here = bool(project) and not _masked(project)
    p.text("To be asked next time, run%s:" % ("" if here or not project else " in that project's folder"), "   ")
    p.raw("   %s ask-next-time %s%s" % (RUN, _q(rule), " --project %s" % _q(project) if here else ""))
    if _wide(rule, "that project"):
        p.text(_wide(rule, "that project"), "   ")
    if it.get("projects", 1) > 1:                # "Twice" above counts them all, the rule is for one
        p.text("This rule does not cover the other %s." % ("project" if it["projects"] == 2 else "%d projects" % (it["projects"] - 1)), "   ")
    if here and project not in gone and not _folder_here(project):      # said once for a folder
        gone.add(project)
        p.text("That folder is not on this computer now. If it is inside a container or on another machine, run the line there.", "   ")


def _folder_here(project):
    try:
        return os.path.isdir(project)
    except ValueError:
        return False


def render(rep, width=WIDTH, color=False, root=None, every=False, again=""):
    found, gone = rep["important"], set()
    rep = rg.clean(rep)                               # every field, and every line (_Page)
    p = _Page(width, color)
    p.raw("Deus Witness review", BOLD)
    nf, nd = rep.get("unreadable_files") or 0, rep.get("closed_folders") or 0
    unread = " and ".join(x for x in (nf and _num(nf, "history file"), nd and _num(nd, "project folder") + " of the history") if x)
    unread = unread and "%s could not be read (permissions) and %s not in this review." % (unread, "is" if nf + nd == 1 else "are")
    if not rep["calls"]:
        return _nothing_read(p, root, rep["days"], unread)
    p.text("Claude Code on this computer, last %s: %s, %s." % ("day" if rep["days"] == 1 else "%d days" % rep["days"], _num(rep["sessions"], "session"),
                                                              _num(rep["calls"], "tool call")))
    p.text("Nothing was sent.")
    items = rep["important"]
    nj = _not_judged_line(rep)
    small = _counted_line(rep)
    undo = rep.get("hard_to_undo") or []
    p.gap()
    if items:
        plain = all(it["asked"] == "no" for it in items)      # a hook's allow, or an unknown, is never called "without asking"
        p.text("Done without asking you, up to three that look most important:" if plain else
               "Up to three things that look most important, and whether you were asked:", style=BOLD)
        if any(it["asked"] == "no" for it in items):
            p.text("\"Without asking\" means that Claude Code showed no permission prompt. You may have asked for the step, or said yes to it, in the chat.")
    elif undo:          # a "nothing" above such a line would argue with it
        p.text(UNDO_HEAD, style=BOLD)
        _undo_lines(p, rep, every)
        if not every and any(it["n"] > 1 or it["others"] for it in undo):
            p.raw("See them all: %s review --all%s" % (RUN, again))
        p.gap()
        p.text(NOT_CLEAR)
        p.text(UNSEEN)
        for x in (small, nj):
            if x:
                p.text(x)
    elif nj or small:   # never "nothing" of all calls when some could not be judged, or were only counted
        p.text("Nothing important found among the calls this command can judge.", style=BOLD)
        p.text(NOT_CLEAR)
        p.text(UNSEEN)
        for x in (small, nj):
            if x:
                p.text(x)
    else:
        p.text("Nothing important found in %s." % ("this call" if rep["calls"] == 1 else "these %s calls" % "{:,}".format(rep["calls"])), style=BOLD)
        p.text(NOT_CLEAR)
        p.text(UNSEEN)
        p.text("It looked for deletes outside the project, wiped databases, data sent out, publishing, cloud changes, code run straight from the internet, and "
               "changes to global settings or start files that ran without asking you.")
    for i, it in enumerate(items, 1):
        head, why = SAY.get(it["class"], (it["title"], it["why"] + "."))
        p.gap()
        p.text(head + (" (tried)" if it["status"] == "failed" else ""), "%d. " % i, "   ", BOLD)
        p.text(_shown(it), "   ", "     ")
        p.text(" ".join(x for x in (_how_often(it), "" if plain else ASKED_TXT.get(it["asked"], ""), STATUS_TXT.get(it["status"], "")) if x), "   ")
        p.text("Why it may matter: " + why, "   ")
        if it["rule"]:
            _ask_lines(p, found[i - 1], gone)
        else:
            p.text("No ask rule is offered: it would miss this step, or ask about much more." if _readable(it["example"]) else
                   "No ask rule is offered: the command is not shown.", "   ")
    g = _heavy(rep)
    if items and every:
        p.gap()
        _list_all(p, rep, g)
    elif items and sum(g.values()) > sum(it["n"] for it in items):     # one finding of each kind is shown: how many there were
        p.gap()
        apart = [(a, _by_asked(rep, a)) for a in ASKED_COUNT if _by_asked(rep, a)]
        for a, n in apart if len(apart) > 1 else [(None, g)]:      # a number under "without asking" never holds the others
            p.text(ASKED_COUNT[a][1] if a else "All of these kinds, counted:", style=BOLD)
            for k, v in sorted(n.items(), key=lambda x: -x[1]):
                p.raw("%7s  %s" % ("{:,}".format(v), SAY_GROUP.get(k, GROUPS.get(k, k))))
        p.raw("See them all: %s review --all%s" % (RUN, again))
    elif items and any(it["n"] > 1 for it in items):                   # every kind is above, but only the latest of its steps
        p.gap()
        p.raw("See them all: %s review --all%s" % (RUN, again))
    if items and undo:
        p.gap()
        _undo_lines(p, rep, every, UNDO_LEAD)
        if not every and any(it["n"] > 1 or it["others"] for it in undo) and not any(x.startswith("See them all") for x in p.L):
            p.raw("See them all: %s review --all%s" % (RUN, again))
    if items and small:
        p.gap()
        p.text(small)
    p.gap()
    p.text("Keep in mind", style=BOLD)
    notes = ["This is an estimate, made on your computer by lists inside this program. It does not know every form of a command: it can miss something important and show something that is not."]
    if nj and items:
        notes.append(nj)
    unk = rep.get("asked", {}).get("unknown", 0)
    if unk / rep["calls"] > UNKNOWN_WARN:
        notes.append("For %d of %s Claude Code's history does not say whether you were asked." % (unk, _num(rep["calls"], "call")))
    if rep.get("by_hook_important"):
        n = rep["by_hook_important"]
        notes.append("%s allowed by a hook, not by Claude Code's own rules. With Deus Witness that is your signed rule or your answer on the "
                     "phone." % ("1 important call was" if n == 1 else "%d important calls were" % n))
    if unread:
        notes.append(unread)
    if NO_UVX[0] and any(it["rule"] for it in items):
        notes.append("uvx was not found on this computer. In the lines to copy, type pipx run instead of uvx, or install uv.")
    # what this review can and cannot see, said every time
    notes.append("It reads what the history holds, and does not see what scripts, MCP tools or the agent's own code did inside.")
    notes.append("It trusts Claude Code's history, and the agent can rewrite those files.")
    for x in notes:
        p.text(x, "- ", "  ")
    p.gap()
    p.text(FEEDBACK)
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
    if rg.printable(s) == s:
        return "'" + s.replace("'", "'\\''") + "'"
    return "$'" + "".join("".join("\\x%02x" % b for b in c.encode("utf-8", "surrogatepass")) if rg.printable(c) != c else "\\" + c if c in "\\'" else c
                          for c in s) + "'"


# ---------------------------------------------------------------- ask-next-time
def _bad_rule(rule, home=None):
    if rg.has_hidden(rule) or not RULE_RE.match(rule or ""):
        return ("Not a rule this command makes: %r. Examples: 'Bash(npm publish:*)', 'Write(//Users/me/other/**)', "
                "'WebFetch(domain:example.com)'." % rule)
    if rule in ("Bash(*)", "Bash(:*)") or re.match(r"^(Write|Edit)\((/|//|\*\*|/\*\*|//\*\*)\)$", rule):
        return "This rule would ask about everything of its kind; make it narrower."
    m = re.match(r"^(?:Write|Edit|Read|NotebookEdit)\((~|//?.*?)/\*\*?\)$", rule)        # the home folder or a folder above it: every project
    if m and home:
        d = m.group(1)
        d = home if d == "~" else os.path.normpath(d[1:] or "/") if d.startswith("//") else None
        if d and _under(os.path.normpath(home), d):
            return "This rule would ask about every file in your home folder, in every project; make it narrower."
    return None


def _main_copy(project):
    """The main working copy when `project` is a linked git worktree, else `project`. Seen live (Claude Code 2.1.358): a rule in the main
    copy asks in every worktree and in its subfolders; one in the worktree asks only when Claude Code is started in its very root."""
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
            return None, "%s is a link to a file that does not exist (%s); nothing changed." % (p, os.path.realpath(p))
        return {}, None
    with open(p, encoding="utf-8") as f:
        txt = f.read()
    cur = json.loads(txt) if txt.strip() else {}
    if not isinstance(cur, dict):
        return None, "%s is not a JSON object; nothing changed." % p
    return cur, None


def _cc_ask(cur):
    perm = cur.get("permissions") if isinstance(cur.get("permissions"), dict) else {}
    return list(perm.get("ask") or []) if isinstance(perm.get("ask"), list) else []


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
        out("  it is a link: the change goes into %s, for every project that uses this file" % p)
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
        out("  backup: %s" % b)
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
        bad = "This rule could not be read. Nothing was changed."
    if bad:
        out(bad)
        return 2
    project = os.path.abspath(project or os.getcwd())
    if not os.path.isdir(project):
        out("There is no folder %s, so nothing was changed. Give the project's folder with --project." % project)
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
        out("Already asked: %s in %s" % (rule, p))
        _bridge(rule, out, project)
        return 0
    allow = [r for r in (perm.get("allow") or []) if isinstance(r, str)] if isinstance(perm.get("allow"), list) else []
    new = json.loads(json.dumps(cur))
    new.setdefault("permissions", {})
    if not isinstance(new["permissions"], dict):
        new["permissions"] = {}
    new["permissions"]["ask"] = ask + [rule]
    out("Claude Code will ask you before: %s" % rule)
    if _wide(rule, "this project"):
        out("  " + _wide(rule, "this project"))
    out("  file: %s   change: permissions.ask += %s" % (p, json.dumps(rule)))
    if _main_copy(project) != project:
        out("  %s is a git worktree: the rule goes into the main copy, where Claude Code reads it for every worktree." % project)
    if rule in allow:
        out("  note: the same rule is also in permissions.allow of this file; Claude Code's ask wins over allow.")
    if dry_run:
        out("  --dry-run: nothing written.")
        return 0
    b = _cc_write(p, new, out, e)
    # "restore the backup" only when a copy was made
    out("  Undo: remove that line from permissions.ask%s. A running session picks it up on its next call."
        % (" (or restore the backup)" if b else " (the file was new: or delete it)"))
    try:
        askrule.add(e, os.path.realpath(project), rule, "claude-code", file=p)     # start --from review offers to move it
    except OSError:
        pass
    _bridge(rule, out, project)
    return 0


def _ask_witness(rule, project, dry_run, out, e):
    from . import askrule
    rp = os.path.realpath(project)
    out("Deus Witness will ask you on your phone before: %s (in %s), every time, whatever your rules there allow." % (rule, project))
    if _wide(rule, "this project"):
        out("  " + _wide(rule, "this project"))
    out("  file: %s   (a Witness rule on this computer; Claude Code's settings are not changed)" % askrule.path(e))
    cur, _ = _cc_load(_cc_file(project))
    if cur and rule in _cc_ask(cur):
        out("  note: Claude Code's own ask rule for this is still in %s: Claude Code would ask in the terminal too, and refuse when "
            "nobody is there, even after your Allow on the phone. To move it: %s ask-next-time --move --project %s"
            % (_cc_file(project), RUN, _q(project)))
    if dry_run:
        out("  --dry-run: nothing written.")
        return 0
    if not askrule.add(e, rp, rule, "witness"):
        out("  It was there already.")
    out("  Undo: %s ask-next-time --forget %s --project %s" % (RUN, _q(rule), _q(project)))
    return 0


def forget(rule, project, env, out):
    from . import askrule
    rp = os.path.realpath(os.path.abspath(project or os.getcwd()))
    rules = askrule.load(env)
    keep = [x for x in rules if not (x.get("where") == "witness" and x["rule"] == rule and os.path.realpath(x["project"]) == rp)]
    if len(keep) == len(rules):
        out("No Witness rule %s for %s; nothing changed." % (rule, rp))
        return 0
    askrule.save(env, keep)
    out("Removed: Deus Witness no longer asks because of %s in %s (your other rules there decide)." % (rule, rp))
    return 0


def _start_proj(project):
    return " --project %s" % _q(os.path.abspath(project)) if project and not _masked(project) else ""


def _bridge(rule, out, project=None):
    """The terminal rule is written; the phone is the other way, and the two do not add up (Claude Code's ask still
    asks in the terminal after an Allow on the phone), so the line to the phone offers to move the rule."""
    out("")
    out("In the terminal (done): Claude Code will ask you before %s in this project. The question is in the terminal; with nobody "
        "there the step does not run." % rule)
    # (REVIZIYA p.10): offer_move looks only in the folder `start` is given: the line names this project
    out("On your phone instead: %s start --from review%s   (sets up Deus Witness and offers to move this rule there: then you are "
        "asked on your phone, with Touch ID / Face ID, also when you are away)" % (RUN, _start_proj(project)))
    out("That part uses our server and changes Claude Code's settings in every project. Read first: https://witness.sipkigroup.com/claude-code.html#from-review")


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
        out("Deus Witness is not connected for %s yet: run   %s start --from review%s   first. Nothing changed."
            % (project, RUN, _start_proj(project)))
        return 2
    p, todo = movable(project, env)
    if not todo:
        out("Nothing to move: no ask rule written by ask-next-time is in %s." % p)
        return 0
    out("Moving %d rule(s) from Claude Code's ask list (the terminal) to Deus Witness (your phone): %s" % (len(todo), ", ".join(todo)))
    if dry_run:
        out("  --dry-run: nothing written.")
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
    out("  Done: Claude Code no longer asks about these in the terminal; Deus Witness asks you on your phone.")
    out("  Undo: %s ask-next-time --undo-move --project %s" % (RUN, _q(project)))
    return 0


def undo_move(project, env, out):
    from . import askrule
    project = os.path.abspath(project or os.getcwd())
    rp = os.path.realpath(project)
    rules = askrule.load(env)
    moved = [x for x in rules if x.get("where") == "witness" and x.get("by") == "moved" and os.path.realpath(x["project"]) == rp]
    if not moved:
        out("Nothing to undo: no rule of %s was moved to Deus Witness." % project)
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
    out("Put back: %s in %s (Claude Code asks in the terminal again)." % (", ".join(x["rule"] for x in moved), p))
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
    try:
        return _main(argv, e, out, now)
    except (SystemExit, BrokenPipeError):             # the reader went away: _compat.print_and_exit ends quietly
        raise
    except Exception as x:      # noqa: BLE001
        if e.get("DEUS_WITNESS_DEBUG") == "1":
            raise
        if "--share" in (argv if argv is not None else sys.argv[1:]):     # an error text may name a file; a card names none
            out("deus-witness review could not make the card (%s). Nothing was changed or sent." % type(x).__name__)
            return 1
        out("deus-witness review could not finish: %s: %s. Nothing was changed or sent. (DEUS_WITNESS_DEBUG=1 shows where.)"
            % (type(x).__name__, mask_text(str(x))[:200]))
        return 1


def _ascii_out():
    """JSON for an output that is not UTF-8 is written as pure ASCII (\\uXXXX): still the same JSON."""
    return (getattr(sys.stdout, "encoding", None) or "utf-8").lower().replace("_", "-") not in ("utf-8", "utf8")


def _main(argv, e, out, now) -> int:
    ap = argparse.ArgumentParser(prog="deus-witness review", description=REVIEW_HELP)    # the docstring's first line was internal
    ap.add_argument("--days", type=int, default=DAYS, help="how many days back to look (default 30: what Claude Code keeps by default)")
    ap.add_argument("--all", action="store_true", help="also list every step of these kinds, not only the three that look most important")
    ap.add_argument("--json", action="store_true", help="the same report as JSON")
    ap.add_argument("--counts", action="store_true", help="counts by consequence only: no command, path, host or rule")
    ap.add_argument("--share", action="store_true", help="a short card to post yourself: counts by consequence and days only, no command, "
                    "path, project, host or secret (add --markdown for Markdown). Nothing is sent: you copy it")
    ap.add_argument("--markdown", action="store_true", help="with --share: the card as Markdown")
    ap.add_argument("--short", action="store_true", help="with --share: at most 280 signs (the three heaviest groups), for one post")
    ap.add_argument("--history", default=None, help="folder of Claude Code session files (default: <config dir>/projects)")
    o = ap.parse_args(argv)
    if o.all and (o.counts or o.share):
        ap.error("--all lists the steps; --counts and --share print numbers only")
    days = max(1, min(o.days, 365))
    if sys.platform in WINDOWS:
        out(json.dumps({"days": days, "error": "WINDOWS", "text": " ".join(WINDOWS_TXT)}, indent=1) if o.json or o.counts else
            "\n".join(("Deus Witness review",) + WINDOWS_TXT))
        return WINDOWS_RC
    root = o.history or history_dir(e)
    head = "Deus Witness review: nothing was sent."
    if o.share and (not os.path.isdir(root) or not os.access(root, os.R_OK | os.X_OK)):     # the card never names a folder
        out("No Claude Code history could be read here, so there is no card to share. Nothing was sent.")
        return 0
    if not os.path.isdir(root):
        msg = ("No Claude Code history was found in %s (Claude Code keeps it there after its first session; another config folder: "
               "set CLAUDE_CONFIG_DIR or use --history). Nothing to review." % root)
        if o.json or o.counts:
            out(json.dumps({"days": days, "calls": 0, "error": "NO_HISTORY", "text": msg}, indent=1))
        else:
            width, color = _screen(e)
            p = _Page(width, color and out is print)
            p.raw("Deus Witness review", BOLD)
            out(_nothing_read(p, root, days, None))
        return 0
    if not os.access(root, os.R_OK | os.X_OK):
        msg = "The history folder %s cannot be read (permissions). Nothing was reviewed." % root
        out(json.dumps({"days": days, "calls": 0, "error": "UNREADABLE", "text": msg}, indent=1) if (o.json or o.counts) else head + "\n" + msg)
        return 0
    files = history_files(root, days, now=now)
    home = _compat.home(e)
    with _Reading(files, out is print):
        calls, st = read_calls(files, days, now=now, home=home, deadline=time.time() + BUDGET)
        st["closed_folders"] = closed_folders(root)
        rep = build(calls, home, days, st)
    if o.share and not rep["calls"]:                  # nothing was read: a card would say that nothing was found
        out("No tool call of Claude Code in the last %s could be read here, so there is no card to share. Nothing was sent." % ("day" if days == 1 else "%d days" % days))
    elif o.share:
        out(share_short(counts_only(rep)) if o.short else share_card(counts_only(rep), markdown=o.markdown))
    elif o.counts:
        out(json.dumps(rg.clean(counts_only(rep)), indent=1, ensure_ascii=_ascii_out()))
    elif o.json:
        out(json.dumps(rg.clean(rep), indent=1, ensure_ascii=_ascii_out()))
    else:
        width, color = _screen(e)
        again = (" --days %d" % days if days != DAYS else "") + (" --history %s" % _q(o.history) if o.history else "")
        out(render(rep, width, color and out is print, root, every=o.all, again=again))
    return 0


class _Reading:
    """a big history takes many seconds with nothing on the screen. One line on the terminal's stderr, wiped before the report;
    never in a file or a pipe. At once for a big history, after WAIT seconds for any other (a quick one would only flicker)."""
    BIG = 20 * 1024 * 1024
    WAIT = 1.5

    def __init__(self, files, on):
        self.text, self.shown, self.lock, self.timer = "", False, threading.Lock(), None
        try:
            if on and files and sys.stderr.isatty():
                self.text = "Reading %s on this computer..." % _num(len(files), "session file")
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
    ap = argparse.ArgumentParser(prog="deus-witness ask-next-time",
                                 description="ask before this kind of call from now on, in this project only: with Deus Witness connected "
                                             "on your phone (a Witness rule), otherwise in the terminal (Claude Code's permissions.ask)")
    ap.add_argument("rule", nargs="?")
    ap.add_argument("--project", default=None)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--terminal", action="store_true", help="Claude Code's own ask rule (the terminal), even with Deus Witness connected")
    ap.add_argument("--move", action="store_true", help="move the ask rules ask-next-time wrote for Claude Code into Deus Witness (phone)")
    ap.add_argument("--undo-move", action="store_true", help="undo --move: the rules go back to Claude Code's ask list")
    ap.add_argument("--forget", default=None, metavar="RULE", help="remove a Witness ask rule of this project")
    o = ap.parse_args(argv)
    e = os.environ if env is None else env
    _set_run(e)
    try:
        return _ask(o, ap, out, e)
    except (SystemExit, BrokenPipeError):
        raise
    except Exception as x:      # noqa: BLE001: a settings file that is not JSON, a folder that is not yours: one line
        if e.get("DEUS_WITNESS_DEBUG") == "1":
            raise
        out("deus-witness ask-next-time could not finish: %s: %s. Claude Code's settings file of the project is %s; look there before "
            "you try again. (DEUS_WITNESS_DEBUG=1 shows where.)"
            % (type(x).__name__, mask_text(str(x))[:200], _cc_file(os.path.abspath(o.project or os.getcwd()))))
        return 1


def _ask(o, ap, out, e) -> int:
    if o.move:
        return move_to_witness(o.project, e, out, o.dry_run)
    if o.undo_move:
        return undo_move(o.project, e, out)
    if o.forget:
        return forget(o.forget, o.project, e, out)
    if not o.rule:
        ap.error("a rule is needed, such as 'Bash(npm publish:*)'")
    return ask_next_time(o.rule, o.project, o.dry_run, out, env=e, terminal=o.terminal)


if __name__ == "__main__":
    sys.exit(main())
