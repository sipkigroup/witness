"""r0427 (live L3 Linux/Codex 29.11): how Codex's sandbox is set, in words, for the witness (facts.agent_sandbox).

Claude Code's sandbox is read by sandbox_fact; Codex has its own (sandbox_mode: read-only | workspace-write | danger-full-access; in
workspace-write the network is closed unless [sandbox_workspace_write] network_access = true). The witness uses this fact ONLY to give the
agent the same ssh notes (SSH_CUT / SSH_EXEC / SSH_EXEC_GO) it gives under Claude Code. It is never a "strict sandbox" fact: it cannot
make a call allowed, and it is not read from the project (a repository's own .codex/config.toml is the repository's file, not the person's).

fact(ev, env, home) -> {"agent": "codex", "mode": str | None, "net": "closed" | "open" | "unknown", "src": "transcript" | "env" | "config" | None}
Order: the last turn_context of the session's rollout (ev.transcript_path) > env CODEX_SANDBOX_NETWORK_DISABLED=1 (Codex sets it for what it
runs under a closed network) > the person's $CODEX_HOME/config.toml (profile, then sandbox_mode). Nothing readable -> "unknown": the witness
then says so and, only where the executor is installed, still offers it. Never raises."""
import json
import os

MAX_TAIL = 262144          # bytes of the rollout's end read
MAX_CFG = 262144
MODES = ("read-only", "workspace-write", "danger-full-access")


def _net(mode, access):
    if mode == "danger-full-access":
        return "open"
    if mode in ("read-only", "workspace-write"):
        return "open" if access is True and mode == "workspace-write" else "closed"
    return "unknown"


def _mode_of(pol):
    """a turn_context's sandbox_policy: {"mode"| "type": "workspace-write", "network_access": bool} (older: {"type": "danger-full-access"}) or a string"""
    if isinstance(pol, str):
        m = pol.strip().lower().replace("_", "-")
        return (m, None) if m in MODES else (None, None)
    if not isinstance(pol, dict):
        return None, None
    m = pol.get("mode") if isinstance(pol.get("mode"), str) else pol.get("type")
    m = m.strip().lower().replace("_", "-") if isinstance(m, str) else None
    if m not in MODES:
        return None, None
    na = pol.get("network_access")
    return m, (na if isinstance(na, bool) else None)


def _find_policy(o):
    if isinstance(o, dict):
        if "sandbox_policy" in o:
            return o["sandbox_policy"]
        for v in o.values():
            if isinstance(v, (dict, list)):
                r = _find_policy(v)
                if r is not None:
                    return r
    elif isinstance(o, list):
        for v in o:
            r = _find_policy(v)
            if r is not None:
                return r
    return None


def _from_transcript(path):
    if not isinstance(path, str) or not os.path.isabs(path) or len(path) > 4096:
        return None
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            n = fh.tell()
            fh.seek(max(0, n - MAX_TAIL))
            data = fh.read(MAX_TAIL).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None
    last = None
    for line in data.splitlines():
        if "sandbox_policy" not in line:
            continue
        try:
            pol = _find_policy(json.loads(line))
        except ValueError:
            continue
        m, na = _mode_of(pol)
        if m:
            last = (m, na)
    return last


def _toml(text):
    try:
        import tomllib
        return tomllib.loads(text)
    except Exception:      # noqa: BLE001  unreadable: no fact
        return None


def _from_config(env, home):
    ch = env.get("CODEX_HOME") if isinstance(env.get("CODEX_HOME"), str) and os.path.isabs(env.get("CODEX_HOME")) else None
    p = os.path.join(ch or os.path.join(home, ".codex"), "config.toml")
    try:
        if os.path.getsize(p) > MAX_CFG:
            return None
        with open(p, "r", encoding="utf-8") as fh:
            d = _toml(fh.read())
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict):
        return None
    src = d
    prof = d.get("profile")
    pd = (d.get("profiles") or {}).get(prof) if isinstance(prof, str) and isinstance(d.get("profiles"), dict) else None
    mode = None
    for layer in ((pd,) if isinstance(pd, dict) else ()) + (d,):
        m = layer.get("sandbox_mode")
        if isinstance(m, str) and m.strip().lower().replace("_", "-") in MODES:
            mode = m.strip().lower().replace("_", "-")
            src = layer
            break
    if mode is None:
        return None
    na = None
    for layer in ((pd,) if isinstance(pd, dict) else ()) + (d,):
        sw = layer.get("sandbox_workspace_write")
        if isinstance(sw, dict) and isinstance(sw.get("network_access"), bool):
            na = sw["network_access"]
            break
    return mode, na


def fact(ev, env, home) -> dict:
    out = {"agent": "codex", "mode": None, "net": "unknown", "src": None}
    try:
        env = env if isinstance(env, dict) else {}
        ev = ev if isinstance(ev, dict) else {}
        r = _from_transcript(ev.get("transcript_path"))
        if r:
            m, na = r
            return {"agent": "codex", "mode": m, "net": _net(m, na), "src": "transcript"}
        if str(env.get("CODEX_SANDBOX_NETWORK_DISABLED") or "").strip() == "1":
            return {"agent": "codex", "mode": None, "net": "closed", "src": "env"}
        if isinstance(home, str) and home:
            r = _from_config(env, home)
            if r:
                m, na = r
                return {"agent": "codex", "mode": m, "net": _net(m, na), "src": "config"}
    except Exception:      # noqa: BLE001  no fact: the witness says "unknown"
        pass
    return out
