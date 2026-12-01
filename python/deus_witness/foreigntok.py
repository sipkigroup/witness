"""r0430: what a FOREIGN read's output carries, as digests made ON THE CLIENT, for POST /v1/actions/{rid}/output {"tokens": [...]}
(server r0429 app/foreignarg.py: rule ESCALATE_FOREIGN_ARG, "an argument of a send taken from foreign data").

Why digests here, not the text: docs/data.md promises that tool outputs do not leave the machine. The witness needs only "was this link /
address / account number seen in foreign data", i.e. the sha256 of three kinds of tokens; it gets at most TOKENS_MAX digests, never a
byte of the output. The price: the tokenizer is a COPY of the server's (foreignarg.tokens / _norm_url / _h) -- the same exception as
hook/offline.py: the server's rule, kept byte-equal by a test (mcp/tests/test_r0430_output.py), no verdict here (the server decides).
Honest limit: a digest of a common address can be guessed by hashing candidates (the prefix is fixed so the server can match it).

Tokens already in the call's own input (the URL WebFetch was asked for, the recipient an MCP send echoes back) are left out: the agent
chose them before the output existed, so they did not come FROM it. Never raises.
"""
from __future__ import annotations

import hashlib
import re

OUT_MAX = 64 * 1024            # characters of output looked at per call (the rest is cut, and the report says cut: true)
TOKENS_MAX = 512               # digests per report (the server keeps no more)

_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'`()\[\]{}]+")
_BARE = re.compile(r"(?i)(?<![@\w.\-/])(?:[a-z0-9\-]+\.)+[a-z]{2,}/[^\s<>\"'`()\[\]{}]*")
_MAIL = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")
_ACCT = re.compile(r"\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")


def _norm_url(u):
    u = u.rstrip(".,;:!?'\"")
    u = re.sub(r"(?i)^https?://", "", u)
    host, _, rest = u.partition("/")
    host = host.split("@")[-1].lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or "." not in host:
        return None
    rest = rest.rstrip("/")
    return "u:" + host + ("/" + rest if rest else "")


def tokens(text):
    """-> set of normalised tokens 'u:host/path?q', 'e:addr', 'i:ACCOUNT' (byte-equal to the server's foreignarg.tokens)."""
    if not isinstance(text, str) or not text:
        return set()
    out = set()
    for m in _URL.finditer(text):
        t = _norm_url(m.group(0))
        if t:
            out.add(t)
    for m in _BARE.finditer(text):
        t = _norm_url(m.group(0))
        if t:
            out.add(t)
    for m in _MAIL.finditer(text):
        out.add("e:" + m.group(0).lower().rstrip("."))
    for m in _ACCT.finditer(text):
        out.add("i:" + m.group(0).replace(" ", ""))
    return out


def digest(t):
    return hashlib.sha256(("dw-fa1\0" + t).encode()).hexdigest()


def strings(v, out, budget=OUT_MAX):
    """Every string of a JSON-like value (a tool_response, an MCP result), depth first, until `budget` characters. -> bool cut."""
    stack = [v]
    n = 0
    while stack:
        x = stack.pop()
        if isinstance(x, str):
            if n + len(x) > budget:
                out.append(x[:max(0, budget - n)])
                return True
            out.append(x)
            n += len(x) + 1
        elif isinstance(x, dict):
            stack.extend(reversed(list(x.values())))
        elif isinstance(x, (list, tuple)):
            stack.extend(reversed(list(x)))
    return False


def report(output, own_input=None):
    """-> (sorted digests, cut): the tokens of `output` (any JSON-like value; at most OUT_MAX characters looked at) minus the tokens of
    the call's own input. Never raises."""
    try:
        parts = []
        cut = strings(output, parts)
        toks = tokens("\n".join(parts))
        if toks and own_input is not None:
            mine = []
            strings(own_input, mine)
            toks -= tokens("\n".join(mine))
        ds = sorted(digest(t) for t in toks)
        if len(ds) > TOKENS_MAX:
            ds, cut = ds[:TOKENS_MAX], True
        return ds, cut
    except Exception:      # noqa: BLE001  telemetry: nothing to report
        return [], False
