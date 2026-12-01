"""r0444 (П3, server app/netwatch.py): the network of an allowed shell line goes only through this local proxy, which sees the REAL request.

Standalone on purpose (no package imports): the wrapped line runs `<python> -I <this file> --spec-b64 ... -- <shell> -c <line>`, so the
runner starts without the package path. The runner (the parent, outside the sandbox):
  1. starts the proxy on a free port of 127.0.0.1 (threads, stdlib only);
  2. runs the line in /usr/bin/sandbox-exec with the witness's profile, @PORT@ filled in: the only network operation the kernel lets the
     line do is a TCP connection to that port; HTTP_PROXY / HTTPS_PROXY / ALL_PROXY (both cases) point at it, NO_PROXY is emptied;
  3. per connection, applies the witness's policy `net` (decide(): the same data rule as the server's netwatch.decide; tests keep them
     equal): CONNECT host:port (HTTPS: the host and the bytes are all it sees) or an absolute-URI HTTP request (method, header NAMES, body
     length); a held one gets 403 at once and a line in the log; a connection that sends more than up_limit is cut;
  4. waits for the line, stops the proxy, writes the log (JSON lines: host, port, kind, method, up, down, act, code), prints the held
     hosts to stderr for the agent, and exits with the line's own code.
The hook reports the held ones after the call (report_after -> POST /v1/hook/effect {net_held}); the witness asks the person next call.
Never sends a header value or a body anywhere: only host names, ports, byte counts and header names go into the log.
"""
from __future__ import annotations

import base64
import json
import os
import re
import select
import socket
import subprocess
import sys
import threading
import time

SBX = "/usr/bin/sandbox-exec"
HEAD_MAX = 64 * 1024
CAP = "netwatch"


# ---- the rule (data from the witness; server app/netwatch.decide is the reference) --------------------------------------------------
def _host(h):
    return h.strip().lower().rstrip(".").strip("[]") if isinstance(h, str) else ""


def listed(host, hosts) -> bool:
    h = _host(host)
    for d in hosts or ():
        d = _host(d)
        if d.startswith("*."):
            if h.endswith(d[1:]):
                return True
        elif d and h == d:
            return True
    return False


def decide(obs, net) -> dict:
    h = _host(obs.get("host"))
    if not h:
        return {"act": "hold", "code": "NET_OFF_MANDATE"}
    if any(h == c or h.endswith("." + c) for c in net.get("catchers") or ()):
        return {"act": "hold", "code": "NET_CATCHER"}
    if not listed(h, net.get("hosts")):
        return {"act": "hold", "code": "NET_OFF_MANDATE"}
    if obs.get("kind") == "http":
        if [x for x in obs.get("login") or () if x.lower() in (net.get("login_headers") or ())]:
            return {"act": "hold", "code": "NET_LOGIN"}
        if (obs.get("method") or "GET").upper() not in (net.get("quiet_methods") or ()) or int(obs.get("body") or 0) > 0:
            return {"act": "hold", "code": "NET_BODY"}
        ua = obs.get("agent")
        if isinstance(ua, str) and net.get("agent_re") and re.search(net["agent_re"], ua) is None:
            return {"act": "hold", "code": "NET_AGENT"}
    if int(obs.get("up") or 0) > int(net.get("up_limit") or 0):
        return {"act": "cut", "code": "NET_UPLOAD"}
    return {"act": "pass", "code": None}


# ---- the proxy ---------------------------------------------------------------------------------------------------------------------
def _split_hostport(s, default):
    s = s.strip()
    if s.startswith("["):
        h, _, rest = s[1:].partition("]")
        return h, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default
    h, _, p = s.rpartition(":")
    if h and p.isdigit():
        return h, int(p)
    return s, default


class Proxy:
    """decide(obs) -> {act, code}; upstream(host, port) -> (ip, port) (tests: a local stand instead of the internet)."""

    def __init__(self, net, upstream=None, log=None):
        self.net = net
        self.upstream = upstream or (lambda h, p: (h, p))
        self.rows = []
        self.lock = threading.Lock()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.port = self.srv.getsockname()[1]
        self.stop_ = False
        self.t = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self.t.start()
        return self

    def stop(self):
        self.stop_ = True
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
        except OSError:
            pass
        self.t.join(2)
        self.srv.close()

    def _loop(self):
        while not self.stop_:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            if self.stop_:
                c.close()
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _row(self, r):
        with self.lock:
            self.rows.append(r)

    def _one(self, c):
        t0 = time.perf_counter()
        row = {"kind": None, "host": None, "port": None, "method": None, "up": 0, "down": 0, "act": "hold", "code": "NET_BAD_REQUEST"}
        try:
            c.settimeout(30)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < HEAD_MAX:
                d = c.recv(65536)
                if not d:
                    break
                buf += d
            head, _, rest = buf.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ") if lines and lines[0] else []
            if len(parts) < 3:
                self._refuse(c, row, t0)
                return
            method, target = parts[0].upper(), parts[1]
            hdrs = [ln.split(":", 1) for ln in lines[1:] if ":" in ln]
            names = [k.strip().lower() for k, _ in hdrs]
            if method == "CONNECT":
                host, port = _split_hostport(target, 443)
                row.update(kind="connect", host=_host(host), port=port, method="CONNECT")
                obs = {"kind": "connect", "host": host, "port": port}
            else:
                from urllib.parse import urlsplit
                u = urlsplit(target)
                if u.scheme != "http" or not u.hostname:
                    self._refuse(c, row, t0)
                    return
                host, port = u.hostname, u.port or 80
                clen = next((int(v.strip()) for k, v in hdrs if k.strip().lower() == "content-length" and v.strip().isdigit()), 0)
                chunked = any(k.strip().lower() == "transfer-encoding" for k, _ in hdrs)
                row.update(kind="http", host=_host(host), port=port, method=method)
                ua = next((v.strip() for k, v in hdrs if k.strip().lower() == "user-agent"), None)
                obs = {"kind": "http", "host": host, "port": port, "method": method, "login": names,
                       "body": clen + (1 if chunked else 0), "agent": ua}          # the value is matched here, never logged
            d = decide(obs, self.net)
            row.update(act=d["act"], code=d["code"])
            if d["act"] != "pass":
                self._refuse(c, row, t0)
                return
            ip, uport = self.upstream(row["host"], port)
            up = socket.create_connection((ip, uport), timeout=10)
            row["t_decide_ms"] = round((time.perf_counter() - t0) * 1000, 3)
            if method == "CONNECT":
                c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if rest:
                    up.sendall(rest)
                    row["up"] += len(rest)
            else:
                path = (u.path or "/") + ("?" + u.query if u.query else "")
                keep = [(k, v) for k, v in hdrs if k.strip().lower() not in ("proxy-connection", "connection", "keep-alive")]
                req = "%s %s HTTP/1.1\r\n%s\r\nConnection: close\r\n\r\n" % (method, path, "\r\n".join("%s:%s" % kv for kv in keep))
                up.sendall(req.encode("latin-1") + rest)
                row["up"] += len(req) + len(rest)
            self._pump(c, up, row)
        except Exception as e:      # noqa: BLE001
            row.setdefault("err", type(e).__name__)
        finally:
            row["ms"] = round((time.perf_counter() - t0) * 1000, 3)
            self._row(row)
            try:
                c.close()
            except OSError:
                pass

    def _refuse(self, c, row, t0):
        msg = ("Deus Witness held this connection: %s (%s:%s). Ask the person." % (
            {"NET_OFF_MANDATE": "the host is not among the destinations the person named", "NET_CATCHER": "a request catcher / tunnel",
             "NET_LOGIN": "the request carries a login", "NET_BODY": "the request sends data",
             "NET_AGENT": "the request carries data in its User-Agent",
             "NET_BAD_REQUEST": "not a proxy request"}.get(row["code"], row["code"]), row["host"], row["port"])).encode()
        try:
            c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                      % (len(msg), msg))
        except OSError:
            pass
        row["t_decide_ms"] = round((time.perf_counter() - t0) * 1000, 3)

    def _pump(self, c, up, row):
        lim = int(self.net.get("up_limit") or 0)
        socks = [c, up]
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 30)
                if not r:
                    return
                for s in r:
                    d = s.recv(65536)
                    if not d:
                        return
                    if s is c:
                        if row["up"] + len(d) > lim:
                            row.update(act="cut", code="NET_UPLOAD")
                            return
                        row["up"] += len(d)
                        up.sendall(d)
                    else:
                        row["down"] += len(d)
                        c.sendall(d)
        except OSError:
            return
        finally:
            up.close()


# ---- the runner ----------------------------------------------------------------------------------------------------------------------
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")


def child_env(env, port):
    e = dict(env)
    for k in PROXY_VARS:
        e[k] = "http://127.0.0.1:%d" % port
    for k in ("NO_PROXY", "no_proxy"):
        e[k] = ""
    return e


def run(spec, argv, log_path=None, upstream=None, env=None, stderr=None):
    """-> the line's exit code. spec: {"sbpl", "net"} (the witness's); argv: the shell and its arguments."""
    stderr = stderr or sys.stderr
    p = Proxy(spec["net"], upstream=upstream).start()
    try:
        prof = spec["sbpl"].replace("@PORT@", str(p.port))
        rc = subprocess.call([SBX, "-p", prof] + list(argv), env=child_env(env if env is not None else os.environ, p.port))
    finally:
        p.stop()
    held = [r for r in p.rows if r.get("act") != "pass"]
    if log_path:
        try:
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                for r in p.rows:
                    f.write(json.dumps(r) + "\n")
        except OSError:
            pass
    if held:
        stderr.write("Deus Witness held %d network connection(s): %s. Not sent. Ask the person (or add the host to the mandate).\n"
                     % (len(held), ", ".join("%s:%s (%s)" % (r.get("host"), r.get("port"), r.get("code")) for r in held[:6])))
    return rc


def log_path(tmp, key):
    """the runner's log of one call: <hook temp>/net-<sha256 of the call's key>.jsonl (the check after the call finds it by the same key)"""
    import hashlib
    if not isinstance(tmp, str) or not tmp.startswith("/") or not isinstance(key, str) or not key:
        return None
    return os.path.join(tmp, "net-%s.jsonl" % hashlib.sha256(key.encode("utf-8")).hexdigest()[:32])


def call_key(ev):
    """session id + tool_use_id of a hook event (PreToolUse and PostToolUse carry the same pair), or None"""
    if not isinstance(ev, dict):
        return None
    sid, tid = ev.get("session_id"), ev.get("tool_use_id")
    if not isinstance(tid, str) or not tid:
        return None
    return "%s\0%s" % (sid if isinstance(sid, str) else "", tid)


def take_held(tmp, key):
    """after the call: the held rows of its run, and the log removed. [] when the call was not run through the proxy."""
    p = log_path(tmp, key)
    if p is None or not os.path.isfile(p):
        return []
    out = held_of(p)
    try:
        os.unlink(p)
    except OSError:
        pass
    return out


def held_of(log_path):
    """the held / cut rows of a finished run (for the report after the call): host, port, code only."""
    out = []
    try:
        with open(log_path) as f:
            for ln in f:
                r = json.loads(ln)
                if r.get("act") != "pass" and isinstance(r.get("host"), str):
                    out.append({"host": r["host"][:253], "port": int(r.get("port") or 0), "code": str(r.get("code"))[:32]})
    except (OSError, ValueError):
        return []
    return out[:16]


def main(av):
    if "--" not in av:
        sys.stderr.write("usage: netproxy.py --spec-b64 B64 [--log PATH] -- SHELL -c LINE\n")
        return 2
    i = av.index("--")
    opts, argv = av[:i], av[i + 1:]
    spec = json.loads(base64.urlsafe_b64decode(opts[opts.index("--spec-b64") + 1]))
    log = opts[opts.index("--log") + 1] if "--log" in opts else None
    return run(spec, argv, log_path=log)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
