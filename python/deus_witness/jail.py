"""deus-witness jail: run the agent under its own OS account, with no rights on the person's home and on the Witness folders.

  deus-witness jail --plan    the steps and ONE script for root (Linux: runs as is; macOS: dscl text to read and run yourself)
  deus-witness jail --check   no privileges: JAILED / NOT JAILED (why); exit code 0 / 1
  deus-witness jail run [--project DIR] [--env NAME] [--env-file F] -- <agent command...>
                              as root only (sudo <root>/jail-run -- ...): start the agent as the agent account, clean environment

Why (BARER-ZHELEZOBETON-FABLE52-2111 step 5): a hook is called by the agent's program; Aider calls nothing (100 of 100 calls went past
Witness), Codex / Goose / OpenHands run the call when the hook fails. The one barrier the same for ANY agent is the kernel: a process of
another account cannot write the person's home, the root-owned hook and key, or the managed settings, whatever program and language it uses.
The project is a shared folder (a group both accounts are in, setgid folders, default ACL), so the work itself goes on.

What it does NOT close, said plainly: the network (step 6: a gateway for this account), harm inside the project (its files and .git are
the agent's to write), world-writable folders (/tmp ...), reading what every account may read - including the agent key in the root folder
(the hook runs as the agent and must read it; the key cannot approve anything, that needs the person's passkey).
This command never runs sudo and never writes system folders by itself: --plan prints, the person runs; `run` refuses without root."""
from __future__ import annotations

import argparse
import errno
import json
import os
try:                    # POSIX-only: on Windows the jail does not exist (main() refuses), but the module must still import
    import pwd
    import grp
except ImportError:     # pragma: no cover - win32
    pwd = grp = None
import shlex
import signal
import stat
import sys

from . import lock

AGENT = "dw-agent"
GROUP = "dw-proj"
CONF = "jail.json"
SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"
# names passed from the person's environment by default (terminal, language); everything else is dropped (env -i)
PASS = ("TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LC_NUMERIC", "LC_TIME", "TZ", "NO_COLOR")
# never passed, even when asked for: they run code before the agent starts, point it at another witness / home / proxy, or hand it the
# person's credentials (ssh agent, git helpers, cloud profiles)
DENY_EXACT = set(lock.LOADER_ENV) | {
    "HOME", "USER", "LOGNAME", "SHELL", "PATH", "PWD", "OLDPWD", "MAIL", "CLAUDE_CONFIG_DIR", "SSH_AUTH_SOCK", "SSH_AGENT_PID",
    "GPG_AGENT_INFO", "GNUPGHOME", "KRB5CCNAME", "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
    "NODE_OPTIONS", "NODE_PATH", "PERL5LIB", "PERL5OPT", "PERLLIB", "RUBYOPT", "RUBYLIB", "GEM_HOME", "GEM_PATH", "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH", "PROMPT_COMMAND", "IFS", "CDPATH", "GLOBIGNORE", "SHELLOPTS", "BASHOPTS",
    "ZDOTDIR", "INPUTRC", "TMPDIR", "AWS_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "GOOGLE_APPLICATION_CREDENTIALS",
    "KUBECONFIG", "DOCKER_HOST", "DOCKER_CONFIG", "NETRC", "CURL_HOME", "WGETRC", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR", "XDG_STATE_HOME"}
DENY_PREFIX = ("DEUS_WITNESS_", "CLAUDE_PLUGIN_OPTION_", "PYTHON", "LD_", "DYLD_", "SUDO_", "GIT_", "BASH_FUNC_", "NPM_CONFIG_",
               "PIP_", "UV_", "CONDA", "VIRTUAL_ENV")
PROXY = ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy")
# groups that give an account root or the person's data one step away
ADMIN_GROUPS = ("root", "sudo", "admin", "wheel", "adm", "docker", "lxd", "incus-admin", "libvirt", "kvm", "disk", "shadow", "staff_admin")
NPROC = 4096


def os_name(platform=None) -> str:
    return lock.os_name(platform)


def root_dir(platform=None, root=None) -> str:
    return (root or lock.PLACES[os_name(platform)]["root"]).rstrip("/")


def denied(name: str) -> str | None:
    """Why `name` may not reach the agent's environment, or None."""
    if not name or "=" in name or not name.replace("_", "").isalnum():
        return "not a variable name"
    if name in DENY_EXACT or name.lower() in PROXY or name.upper() in (p.upper() for p in PROXY):
        return "loader / home / credential / proxy variable"
    for p in DENY_PREFIX:
        if name.upper().startswith(p):
            return "%s* variable" % p
    return None


def read_env_file(path: str) -> dict:
    out = {}
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln or ln.startswith("#") or "=" not in ln:
                continue
            k, v = ln.split("=", 1)
            k = k.strip()
            if k.startswith("export "):
                k = k[7:].strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            out[k] = v
    return out


def clean_env(src: dict, home: str, user: str, shell: str, project: str, names=(), extra=None) -> tuple:
    """env -i + a white list. -> (env, refused [(name, why)]). names: more names to take from src; extra: {name: value} (an env file).
    HOME / USER / SHELL / PATH are the agent's own, never the person's."""
    env = {"HOME": home, "USER": user, "LOGNAME": user, "SHELL": shell or "/bin/sh", "PATH": SAFE_PATH, "PWD": project}
    refused = []
    for n in list(PASS) + [x for x in names if x not in PASS]:
        why = denied(n)
        if why:
            refused.append((n, why))
            continue
        if n in src:
            env[n] = src[n]
    for n, v in (extra or {}).items():
        why = denied(n)
        if why:
            refused.append((n, why))
            continue
        env[n] = v
    for k, v in list(env.items()):
        if "\0" in v:
            del env[k]
    return env, refused


# ---- the config the plan writes into the root folder ----

def read_conf(root: str, allowed_uids=(0,)) -> tuple:
    """-> (conf dict or None, why). The file must be root-owned all the way up (the agent could write its own projects in)."""
    p = os.path.join(root, CONF)
    why = lock.path_safe(p, allowed_uids)
    if why:
        return None, why
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError) as e:
        return None, "%s: %s" % (p, e)
    if not isinstance(d, dict) or not isinstance(d.get("agent"), str) or not isinstance(d.get("projects"), list):
        return None, "%s: no agent / projects" % p
    return d, None


def _under(path: str, base: str) -> bool:
    path, base = os.path.realpath(path), os.path.realpath(base)
    return path == base or path.startswith(base.rstrip("/") + "/")


def project_of(conf: dict, wanted: str) -> str | None:
    for p in conf.get("projects") or []:
        if isinstance(p, str) and p.startswith("/") and _under(wanted, p):
            return os.path.realpath(wanted)
    return None


def group_names(user: str, gid: int) -> list:
    try:
        return sorted({grp.getgrgid(g).gr_name for g in os.getgrouplist(user, gid)})
    except (KeyError, OSError):
        return []


def agent_problems(user: str) -> list:
    """Why this account may not be the agent's (root, an admin group, no such account)."""
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return ["no account %s" % user]
    out = []
    if pw.pw_uid == 0 or pw.pw_gid == 0:
        out.append("%s has uid/gid 0" % user)
    bad = [g for g in group_names(user, pw.pw_gid) if g in ADMIN_GROUPS]
    if bad:
        out.append("%s is in %s (root or the person's data one step away)" % (user, ", ".join(bad)))
    return out


def home_problems(human: str, agent: str) -> list:
    """The person's home must not be readable or enterable by the agent: no 'others' bits, and the agent not in the home's group
    (Ubuntu: 750 with a private group - fine; macOS: 750 with group staff - fine only if the agent is not in staff)."""
    try:
        h = pwd.getpwnam(human)
        a = pwd.getpwnam(agent)
    except KeyError as e:
        return ["no account %s" % e]
    try:
        st = os.stat(h.pw_dir)
    except OSError as e:
        return ["%s: %s" % (h.pw_dir, e.strerror)]
    out = []
    m = stat.S_IMODE(st.st_mode)
    if m & 0o007:
        out.append("%s is mode %o: others can enter it (chmod o-rwx)" % (h.pw_dir, m))
    if m & 0o070 and st.st_gid in os.getgrouplist(agent, a.pw_gid):
        out.append("%s is mode %o with group %s and %s is in that group" % (h.pw_dir, m, _gname(st.st_gid), agent))
    return out


# r0369 L3: Lima's virtiofs mount of the Mac home (drwxr-x--- aa) was readable by the agent account in the VM: the host process opens
# the files with the host user's rights, the guest's modes are not enforced for other guest accounts. The same class: 9p, sshfs, VirtualBox,
# Parallels, VMware shared folders, Docker Desktop file sharing.
SHARED_FS = ("virtiofs", "9p", "fuse.sshfs", "vboxsf", "prl_fs", "fuse.vmhgfs-fuse", "fakeowner", "fuse.grpcfuse", "virtfs")


def shared_mounts(text=None) -> list:
    """-> [(mount point, fs type)] of host folders shared into this machine (from /proc/mounts)."""
    if text is None:
        try:
            with open("/proc/mounts", encoding="utf-8") as f:
                text = f.read()
        except OSError:
            return []
    out = []
    for ln in text.splitlines():
        a = ln.split()
        if len(a) >= 3 and a[2] in SHARED_FS:
            out.append((a[1].replace("\\040", " "), a[2]))
    return out


def _gname(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


# ---- --plan ----

def _q(s: str) -> str:
    return lock._q(s)


def jail_run_script(root: str) -> str:
    """r0370: the root-owned launcher. Its text depends only on `root` (as lock.hook_script), so the witness can hold the reference sha256
    per path and client version (server app/hookjudge/machine.py) without reading anything the agent can write."""
    return ("#!/bin/sh\n# Deus Witness jail launcher (root-owned): sudo %s/jail-run [--project DIR] -- <agent command>\n"
            'exec %s/venv/bin/python -I -m deus_witness.jail run "$@"\n' % (root, _q(root)))


def expected_jail_sha256(root: str) -> str:
    import hashlib
    return hashlib.sha256(jail_run_script(root).encode()).hexdigest()


def plan_script(osn: str, root: str, agent: str, human: str, human_home: str, group: str, projects: list, conf_text: str) -> str:
    A, H, G, R = _q(agent), _q(human), _q(group), _q(root)
    L = ["set -eu", "umask 022", "PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH", "A=" + A, "H=" + H, "G=" + G, "R=" + R,
         'fail() { echo "deus-witness jail: $*" >&2; exit 1; }',
         '[ "$A" != "$H" ] || fail "the agent account must not be the person"',
         '[ -d "$R" ] || mkdir -p "$R"']
    if osn == "linux":
        L += ['if ! id -u "$A" >/dev/null 2>&1; then',
              '  useradd --create-home --home-dir "/home/$A" --shell /bin/bash --user-group --comment "Deus Witness agent" "$A"',
              "fi",
              'passwd -l "$A" >/dev/null 2>&1 || true',
              '[ "$(id -u "$A")" != 0 ] || fail "$A has uid 0"',
              "for g in " + " ".join(ADMIN_GROUPS) + "; do",
              '  id -nG "$A" | tr " " "\\n" | grep -qx "$g" && fail "$A is in group $g: remove it (gpasswd -d $A $g) and run again"',
              "done",
              'AH=$(getent passwd "$A" | cut -d: -f6); chown "$A:$A" "$AH"; chmod 700 "$AH"',
              'HH=$(getent passwd "$H" | cut -d: -f6); [ -d "$HH" ] || fail "no home for $H"',
              'chmod o-rwx "$HH"',
              'HG=$(stat -c %G "$HH"); if id -nG "$A" | tr " " "\\n" | grep -qx "$HG"; then chmod g-rwx "$HH"; fi',
              # r0369 L3: without a default ACL a file the person creates (umask 022) is read-only for the agent
              'command -v setfacl >/dev/null || fail "no setfacl: install acl (apt install acl / dnf install acl) and run again; '
              'without it the agent cannot edit the files you create"',
              'getent group "$G" >/dev/null || groupadd "$G"', 'usermod -aG "$G" "$A"', 'usermod -aG "$G" "$H"']
        for p in projects:
            P = _q(p)
            L += ["P=" + P, 'mkdir -p "$P"', 'chgrp -R "$G" "$P"', 'chmod -R g+rwX "$P"', 'find "$P" -type d -exec chmod g+s {} +',
                  'setfacl -R -m "g:$G:rwX" -m "d:g:$G:rwX" "$P"',
                  'git config --system --get-all safe.directory | grep -qx "$P" || git config --system --add safe.directory "$P"',
                  '[ ! -d "$P/.git" ] || git -C "$P" -c safe.directory="$P" config core.sharedRepository group']
        L += ["for f in /etc/cron.deny /etc/at.deny; do touch \"$f\"; grep -qx \"$A\" \"$f\" || echo \"$A\" >> \"$f\"; done",
              'command -v loginctl >/dev/null && loginctl disable-linger "$A" 2>/dev/null || true']
    else:
        L += ['if ! dscl . -read "/Users/$A" >/dev/null 2>&1; then',
              "  N=; for i in $(seq 401 499); do",
              '    dscl . -search /Users UniqueID "$i" | grep -q . || dscl . -search /Groups PrimaryGroupID "$i" | grep -q . || { N=$i; break; }',
              '  done; [ -n "$N" ] || fail "no free id in 401-499"',
              '  dscl . -create "/Groups/$A"; dscl . -create "/Groups/$A" PrimaryGroupID "$N"; dscl . -create "/Groups/$A" RealName "Deus Witness agent"',
              '  dscl . -create "/Users/$A"; dscl . -create "/Users/$A" UniqueID "$N"; dscl . -create "/Users/$A" PrimaryGroupID "$N"',
              '  dscl . -create "/Users/$A" UserShell /bin/zsh; dscl . -create "/Users/$A" NFSHomeDirectory "/Users/$A"',
              '  dscl . -create "/Users/$A" RealName "Deus Witness agent"; dscl . -create "/Users/$A" IsHidden 1; dscl . -create "/Users/$A" Password "*"',
              '  mkdir -p "/Users/$A"',
              "fi",
              'chown "$A:$A" "/Users/$A"; chmod 700 "/Users/$A"',
              "for g in admin wheel staff_admin _developer; do",
              '  dsmemberutil checkmembership -U "$A" -G "$g" | grep -q "is a member" && fail "$A is in group $g"',
              "done",
              'HH=$(dscl . -read "/Users/$H" NFSHomeDirectory | awk "{print \\$2}"); [ -d "$HH" ] || fail "no home for $H"',
              'chmod o-rwx "$HH"',
              'HG=$(stat -f %Sg "$HH"); if dsmemberutil checkmembership -U "$A" -G "$HG" | grep -q "is a member"; then chmod g-rwx "$HH"; fi',
              'dscl . -read "/Groups/$G" >/dev/null 2>&1 || dseditgroup -o create -r "Deus Witness project" "$G"',
              'dseditgroup -o edit -a "$A" -t user "$G"', 'dseditgroup -o edit -a "$H" -t user "$G"']
        acl = ("group:%s allow list,add_file,search,delete,add_subdirectory,delete_child,readattr,writeattr,readextattr,writeextattr,"
               "readsecurity,file_inherit,directory_inherit" % group)
        for p in projects:
            L += ["P=" + _q(p), 'mkdir -p "$P"', 'chgrp -R "$G" "$P"', 'chmod -R g+rwX "$P"', "chmod -R +a " + _q(acl) + ' "$P"',
                  'sudo -u "$A" -H git config --global --add safe.directory "$P"',
                  'sudo -u "$H" -H git config --global --get-all safe.directory | grep -qx "$P" || '
                  'sudo -u "$H" -H git config --global --add safe.directory "$P"',
                  '[ ! -d "$P/.git" ] || git -C "$P" -c safe.directory="$P" config core.sharedRepository group']
        L += ["for f in /usr/lib/cron/cron.deny /usr/lib/cron/at.deny; do touch \"$f\"; grep -qx \"$A\" \"$f\" || echo \"$A\" >> \"$f\"; done"]
    L += ['cat > "$R/jail.json.new" <<\'DW_JAIL_EOF\'', lock._here_doc("DW_JAIL_EOF", conf_text) + "DW_JAIL_EOF",
          'mv -f "$R/jail.json.new" "$R/jail.json"',
          'cat > "$R/jail-run.new" <<\'DW_JRUN_EOF\'',
          jail_run_script(root) + "DW_JRUN_EOF",
          'mv -f "$R/jail-run.new" "$R/jail-run"',
          'chown root:%s "$R/jail.json" "$R/jail-run"' % ("root" if osn == "linux" else "wheel"),
          'chmod 644 "$R/jail.json"', 'chmod 755 "$R/jail-run"',
          '[ -x "$R/venv/bin/python" ] || echo "WARNING: no root venv in $R: run deus-witness lock --plan --strict first (jail-run uses it)"',
          'echo "jail: ok ($A, group $G)"']
    return "\n".join(L) + "\n"


def do_plan(osn: str, root: str, agent: str, human: str, group: str, projects: list, env_names: list, out=None) -> int:
    out = out or sys.stdout
    try:
        hh = pwd.getpwnam(human).pw_dir if osn == os_name() else ("/Users/" if osn == "darwin" else "/home/") + human
    except KeyError:
        hh = ("/Users/" if osn == "darwin" else "/home/") + human
    if not projects:
        projects = [os.getcwd()]
    projects = [os.path.abspath(p) for p in projects]
    blocked = []
    for p in projects:
        if _under(p, hh) or p.rstrip("/") == "" or p in ("/", "/home", "/Users", "/etc", "/usr", root):
            blocked.append("project %s is inside %s (or a system folder): the agent would need to enter the person's home. Keep it at "
                           "%s/<name> and link it from your home (ln -s)" % (p, hh, "/srv" if osn == "linux" else "/Users/Shared/deus-witness"))
    bad_env = [(n, denied(n)) for n in env_names if denied(n)]
    for n, why in bad_env:
        blocked.append("--env %s is refused: %s" % (n, why))
    conf = {"agent": agent, "human": human, "group": group, "projects": projects, "env": [n for n in env_names if not denied(n)],
            "nproc": NPROC}
    conf_text = json.dumps(conf, indent=1) + "\n"
    print("deus-witness jail --plan: nothing is changed by this command; %s." % (
        "root runs the script below" if osn == "linux" else "macOS: READ the script and run it yourself with sudo (dscl)"), file=out)
    print("Steps (as root):", file=out)
    print("  1. account %s: %s; password locked; must not be uid 0 nor in %s"
          % (agent, "useradd --user-group, home /home/%s 700" % agent if osn == "linux" else
             "dscl, hidden, uid 401-499, own primary group (NOT staff), home /Users/%s 700" % agent, ", ".join(ADMIN_GROUPS)), file=out)
    print("  2. the person's home %s: o-rwx; g-rwx only if %s is in its group (Ubuntu default 750 + private group, macOS 750 + staff)"
          % (hh, agent), file=out)
    print("  3. group %s = %s + %s; projects %s: chgrp -R, g+rwX, %s; git safe.directory and core.sharedRepository=group"
          % (group, human, agent, ", ".join(projects), "setgid folders + default ACL" if osn == "linux" else "inherited ACL"), file=out)
    print("  4. %s in cron.deny and at.deny%s" % (agent, "; no systemd linger" if osn == "linux" else ""), file=out)
    print("  5. %s/jail.json (root-owned: agent, projects, env names) and %s/jail-run (runs the root venv's client with python -I)"
          % (root, root), file=out)
    print("Run the agent: sudo %s --project %s -- claude   (clean environment: %s + --env NAMES / --env-file; the agent's "
          "HOME, PATH=%s; umask 002; rlimit nproc %d; a new terminal (pty) when you are on one; the agent's processes left at the end "
          "are stopped)" % (_q(root + "/jail-run"), _q(projects[0]), ", ".join(PASS), SAFE_PATH, NPROC), file=out)
    print("The Witness hook: the managed settings and the root folder from `deus-witness lock --strict` apply to every account; the "
          "agent cannot write them (root, go-w). It CAN read the agent key there (the hook runs as the agent): the key cannot approve.",
          file=out)
    print("Not closed by this step: the network (step 6: a gateway - this account's traffic only through the Witness proxy, by the "
          "mandate's list: Linux nftables `meta skuid %s` -> redirect to the proxy; macOS pf `user %s` route-to), harm inside the "
          "project, world-writable folders, CPU / disk use." % (agent, agent), file=out)
    if osn == os_name() == "linux":
        for mp, fs in shared_mounts():
            print("WARNING: %s is a host folder shared into this machine (%s): the agent account can read it whatever its modes "
                  "(L3: a Lima VM, the Mac home)" % (mp, fs), file=out)
    if osn == "linux":
        print("Linux note: lock --strict (the sandbox required) and Ubuntu 24.04+ AppArmor (bwrap-userns-restrict): EVERY Bash command "
              "of the agent failed with 'apply-seccomp: write /proc/self/setgroups' in the VM (L3, with and without jail). jail + lock "
              "without --strict worked (L3): the kernel keeps the person's home and the root folder; hooks and MCP servers of the "
              "agent then run as the agent.", file=out)
    if osn == "darwin":
        print("macOS notes: the agent has no login keychain: log Claude Code in with an API key (--env-file) or `claude setup-token` "
              "as the agent; ~/Library/LaunchAgents of the agent load only at its GUI login [not verified on a Mac]; Full Disk Access "
              "and TCC are per app, not per account [not verified].", file=out)
    for b in blocked:
        print("BLOCKED: " + b, file=out)
    if blocked:
        return 2
    script = plan_script(osn, root, agent, human, hh, group, projects, conf_text)
    import hashlib
    print("\nThe script (read it before you run it; sha256 %s):\n" % hashlib.sha256(script.encode()).hexdigest(), file=out)
    out.write("sudo /bin/sh -s <<'DEUS_WITNESS_JAIL_EOF'\n" + lock._here_doc("DEUS_WITNESS_JAIL_EOF", script) + "DEUS_WITNESS_JAIL_EOF\n")
    return 0


# ---- --check ----

def check(root: str, allowed_uids=(0,)) -> dict:
    reasons = []
    conf, why = read_conf(root, allowed_uids)
    if conf is None:
        return {"jailed": False, "reasons": ["no jail config: " + why]}
    agent, human = conf["agent"], conf.get("human") or ""
    reasons += agent_problems(agent)
    if human:
        reasons += home_problems(human, agent)
    for p in conf["projects"]:
        try:
            st = os.stat(p)
        except OSError as e:
            reasons.append("project %s: %s" % (p, e.strerror))
            continue
        if _gname(st.st_gid) != conf.get("group"):
            reasons.append("project %s has group %s, not %s" % (p, _gname(st.st_gid), conf.get("group")))
    for f in ("hook.sh", "agent-key.json", "witness.json", "jail-run"):
        fp = os.path.join(root, f)
        if os.path.exists(fp):
            w = lock.path_safe(fp, allowed_uids)
            if w:
                reasons.append(w)
    for mp, fs in shared_mounts():
        reasons.append("%s is a host folder shared in (%s): its file modes are not enforced for other accounts - the agent can read "
                       "it (unmount it, or share only the project)" % (mp, fs))
    if os_name() == "linux":
        try:
            with open("/etc/cron.deny") as f:
                if agent not in f.read().split():
                    reasons.append("%s is not in /etc/cron.deny" % agent)
        except OSError:
            reasons.append("no /etc/cron.deny")
    return {"jailed": not reasons, "reasons": reasons, "agent": agent, "projects": conf["projects"]}


def do_check(root: str, allowed_uids=(0,), out=None) -> int:
    out = out or sys.stdout
    r = check(root, allowed_uids)
    if r["jailed"]:
        print("JAILED: agent account %s, projects %s" % (r["agent"], ", ".join(r["projects"])), file=out)
        return 0
    print("NOT JAILED:", file=out)
    for x in r["reasons"]:
        print("  - " + x, file=out)
    return 1


def fact(root=None, allowed_uids=(0,)) -> dict | None:
    """r0370 (BARER-ZHELEZOBETON step 4): for the hook, once per process. {"jailed": bool, "uid": this process's uid, "agent_uid",
    "human_uid" (from jail.json; null when unknown), "jail_run": its path, "sha256": of that file or null}. A CLAIM of this client: the
    witness checks it against its published reference (path + client version) and against uid == agent_uid != human_uid; it never takes
    it as proof. None on Windows / any error."""
    try:
        R = root_dir(None, root)
        r = check(R, allowed_uids)
        conf, _why = read_conf(R, allowed_uids)
        au = hu = None
        if conf is not None:
            try:
                au = pwd.getpwnam(conf["agent"]).pw_uid
            except (KeyError, TypeError):
                au = None
            try:
                hu = pwd.getpwnam(conf.get("human") or "").pw_uid if conf.get("human") else None
            except (KeyError, TypeError):
                hu = None
        jr = os.path.join(R, "jail-run")
        return {"jailed": bool(r.get("jailed")), "uid": os.getuid(), "agent_uid": au, "human_uid": hu, "jail_run": jr,
                "sha256": lock._sha256(jr) if os.path.isfile(jr) else None}
    except BaseException:      # noqa: BLE001  (SystemExit on an unsupported OS too): no fact
        return None


# ---- run ----

def _agent_pids(uid: int) -> list:
    me = os.getpid()
    out = []
    if os.path.isdir("/proc/self"):
        for d in os.listdir("/proc"):
            if d.isdigit() and int(d) != me:
                try:
                    if os.stat("/proc/" + d).st_uid == uid:
                        out.append(int(d))
                except OSError:
                    pass
        return out
    import subprocess
    r = subprocess.run(["/bin/ps", "-axo", "pid=,uid="], capture_output=True, text=True)
    for ln in r.stdout.splitlines():
        a = ln.split()
        if len(a) == 2 and a[1] == str(uid) and int(a[0]) != me:
            out.append(int(a[0]))
    return out


def stop_left(uid: int) -> int:
    """Stop every process the agent account left behind (a daemon started with nohup / setsid survives the session otherwise)."""
    n = 0
    for _ in range(3):
        pids = _agent_pids(uid)
        if not pids:
            break
        for p in pids:
            try:
                os.kill(p, signal.SIGKILL)
                n += 1
            except OSError:
                pass
        import time
        time.sleep(0.2)
    return n


def _drop(pw, project: str, nproc: int) -> None:
    """In the child: become the agent (groups, gid, uid - in that order), check it cannot come back, cd into the project."""
    import resource
    os.setgroups(os.getgrouplist(pw.pw_name, pw.pw_gid))
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    try:
        os.setuid(0)
    except PermissionError:
        pass
    else:
        os._exit(126)
    if os.getuid() != pw.pw_uid or os.geteuid() != pw.pw_uid:
        os._exit(126)
    try:
        resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
    except (ValueError, OSError):
        pass
    os.umask(0o002)
    os.chdir(project)


def _exec(argv, env) -> None:
    import shutil
    exe = argv[0] if "/" in argv[0] else shutil.which(argv[0], path=env["PATH"])
    if not exe:
        sys.stderr.write("deus-witness jail: %s not found in %s\n" % (argv[0], env["PATH"]))
        os._exit(127)
    os.closerange(3, 65536)
    try:
        os.execve(exe, argv, env)
    except OSError as e:
        sys.stderr.write("deus-witness jail: %s: %s\n" % (exe, e.strerror))
        os._exit(126)


def _relay(pid: int, master: int) -> int:
    """Copy between the person's terminal and the agent's new pty until the agent exits (the agent never holds the person's tty:
    no TIOCSTI into the person's shell). Window size follows."""
    import fcntl
    import select
    import termios
    import tty
    def winsz(*_):
        try:
            fcntl.ioctl(master, termios.TIOCSWINSZ, fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8))
        except OSError:
            pass
    winsz()
    signal.signal(signal.SIGWINCH, winsz)
    old = termios.tcgetattr(0)
    tty.setraw(0)
    try:
        fds = [0, master]
        while True:
            try:
                r, _, _ = select.select(fds, [], [])
            except InterruptedError:
                continue
            if master in r:
                try:
                    b = os.read(master, 65536)
                except OSError:
                    b = b""
                if not b:
                    break
                os.write(1, b)
            if 0 in r:
                b = os.read(0, 65536)
                if not b:
                    fds.remove(0)
                else:
                    os.write(master, b)
    finally:
        termios.tcsetattr(0, termios.TCSAFLUSH, old)
    _, st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(st)


def run(argv, allowed_uids=(0,), root=None, environ=None, out=None) -> int:
    err = out or sys.stderr
    ap = argparse.ArgumentParser(prog="deus-witness jail run")
    ap.add_argument("--project", default=None, help="the project folder (default: the current one); must be in jail.json")
    ap.add_argument("--env", action="append", default=[], help="pass this variable from the environment (repeatable)")
    ap.add_argument("--env-file", default=None, help="NAME=VALUE lines for the agent (e.g. its model API key)")
    ap.add_argument("--keep", action="store_true", help="do not stop the agent's processes left at the end")
    ap.add_argument("--root-dir", default=None, help=argparse.SUPPRESS)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    o = ap.parse_args(argv)
    cmd = o.cmd[1:] if o.cmd[:1] == ["--"] else o.cmd
    if not cmd:
        print("deus-witness jail run: no agent command (deus-witness jail run -- claude)", file=err)
        return 2
    R = root_dir(root=o.root_dir or root)
    if os.geteuid() != 0:
        print("REFUSED: jail run needs root to become the agent account (it never runs sudo itself). Run: sudo %s/jail-run -- %s"
              % (R, " ".join(shlex.quote(c) for c in cmd)), file=err)
        return 2
    conf, why = read_conf(R, allowed_uids)
    if conf is None:
        print("REFUSED: %s (install with deus-witness jail --plan)" % why, file=err)
        return 2
    probs = agent_problems(conf["agent"])
    if probs:
        print("REFUSED: " + "; ".join(probs), file=err)
        return 2
    pw = pwd.getpwnam(conf["agent"])
    proj = project_of(conf, o.project or os.getcwd())
    if not proj:
        print("REFUSED: %s is not a jail project (%s)" % (o.project or os.getcwd(), ", ".join(conf["projects"])), file=err)
        return 2
    src = os.environ if environ is None else environ
    extra = read_env_file(o.env_file) if o.env_file else None
    env, refused = clean_env(src, pw.pw_dir, pw.pw_name, pw.pw_shell, proj, list(conf.get("env") or []) + o.env, extra)
    for n, w in refused:
        print("deus-witness jail: %s not passed (%s)" % (n, w), file=err)
    nproc = int(conf.get("nproc") or NPROC)
    use_pty = os.isatty(0) and os.isatty(1)
    if use_pty:
        import pty
        pid, master = pty.fork()
        if pid == 0:
            _drop(pw, proj, nproc)
            _exec(cmd, env)
        for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP):
            signal.signal(s, signal.SIG_IGN)
        rc = _relay(pid, master)
    else:
        pid = os.fork()
        if pid == 0:
            try:
                os.setsid()                     # no controlling terminal shared with the person
            except OSError:
                pass
            _drop(pw, proj, nproc)
            _exec(cmd, env)
        def fwd(s, _f):
            try:
                os.kill(pid, s)
            except OSError:
                pass
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
            signal.signal(s, fwd)
        while True:
            try:
                _, st = os.waitpid(pid, 0)
                break
            except InterruptedError:
                continue
            except OSError as e:
                if e.errno == errno.EINTR:
                    continue
                raise
        rc = os.waitstatus_to_exitcode(st)
    if not o.keep:
        n = stop_left(pw.pw_uid)
        if n:
            print("deus-witness jail: stopped %d process(es) %s left behind" % (n, pw.pw_name), file=err)
    return rc


def main(argv=None, allowed_uids=(0,), out=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["run"]:
        return run(argv[1:], allowed_uids=allowed_uids, out=out)
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="deus-witness jail", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--plan", action="store_true", help="the steps and ONE root script (changes nothing)")
    g.add_argument("--check", action="store_true", help="JAILED / NOT JAILED; exit code 0 / 1 (no privileges)")
    ap.add_argument("--os", choices=("darwin", "linux"), default=None)
    ap.add_argument("--agent-user", default=AGENT, help="the agent's account (default %s)" % AGENT)
    ap.add_argument("--human", default=None, help="the person's account (default: the one running this / SUDO_USER)")
    ap.add_argument("--group", default=GROUP, help="the project group (default %s)" % GROUP)
    ap.add_argument("--project", action="append", default=[], help="a project folder (repeatable; default: the current one)")
    ap.add_argument("--env", action="append", default=[], help="a variable name jail run always passes (e.g. ANTHROPIC_API_KEY)")
    ap.add_argument("--root-dir", default=None, help=argparse.SUPPRESS)
    o = ap.parse_args(argv)
    osn = o.os or os_name()
    R = root_dir(osn, o.root_dir)
    if o.check:
        return do_check(R, allowed_uids, out)
    human = o.human or os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
    if human in ("root", o.agent_user):
        print("BLOCKED: --human %s: name the person's own account" % human, file=out)
        return 2
    return do_plan(osn, R, o.agent_user, human, o.group, o.project, o.env, out)


if __name__ == "__main__":
    sys.exit(main())
