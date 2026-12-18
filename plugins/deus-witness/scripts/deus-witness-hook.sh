#!/bin/bash -p
# Deus Witness plugin for Claude Code: runs the PyPI client `deus-witness-hook` (>= 0.2.34) for the plugin's hooks.
#
#   deus-witness-hook.sh             PreToolUse: the witness decides the call (stdin = the event, stdout = the decision)
#   deus-witness-hook.sh --session-start   SessionStart: warns when the hook can be bypassed or is not configured
#   deus-witness-hook.sh --post-tool-use   PostToolUse(Failure): says so when a call other than the approved one ran (r0272); r0430: the
#                                          output of a foreign read (WebFetch, WebSearch, MCP, Read outside the project, a network
#                                          Bash line) goes to the witness as sha256 digests of its links / addresses / IBANs, never
#                                          the text (client deus_witness/hook/outrep.py; a failure to send never blocks anything)
#   deus-witness-hook.sh --session-end     SessionEnd: tells the witness the session ended (r0414e: its silence watch then says nothing)
#
# Where the client comes from, in this order:
#   1. `deus-witness-hook` on PATH (pip install "deus-witness==0.2.118"; Python 3.10+ in a venv OUTSIDE the project: one found inside
#      the project, as found or resolved, is not used - the agent may write there)
#   2. `uvx --from "deus-witness==0.2.118" deus-witness-hook` (needs uv: https://docs.astral.sh/uv/)
#
# The agent key: DEUS_WITNESS_KEY, else the key file `deus-witness try` saved (0.2.65: the plugin has no settings screen any more; a value
# saved by an older plugin's "Configure" screen, CLAUDE_PLUGIN_OPTION_AGENT_KEY, is still read)
# (${DEUS_WITNESS_HOME:-~/.config/deus-witness}/agent-key.json, or a fallback place - see below; the client reads it itself).
# Not configured (no key anywhere) = calls are not witnessed yet, and the plugin SAYS so: at session start, and once per session on
# the first tool call ("run /deus-witness:try": a trial account, two passkey touches, no sign-up form). With DEUS_WITNESS_STRICT=true
# (or an older plugin's option `strict`), every matched call is denied until a key is set.
# Configured (a key is set) = fail-closed: a missing client, a crash or a timeout blocks the call
# (`|| exit 2` and "onFailure": "block" in hooks.json).
#
# r0360 (client 0.2.83, L2 21.11, poligon-lyudi/barer/r0360): a project's .claude/settings.json "env" reaches this script and the client.
# Before: PYTHONPATH / PYTHONHOME / PYTHONWARNINGS / PYTHONEXECUTABLE ran the project's Python instead of ours, PATH ran its own
# deus-witness-hook, BASH_ENV and an exported function (BASH_FUNC_exec%%) ran its shell code before / instead of this script, UV_* sent
# uvx to its own package index. Now:
#   - `#!/bin/bash -p`: an absolute bash in privileged mode reads no BASH_ENV / ENV and imports no exported functions (`env bash` found
#     bash on the PATH and read both);
#   - every PYTHON* variable, __PYVENV_LAUNCHER__, VIRTUAL_ENV, CONDA_PREFIX, LD_PRELOAD / LD_LIBRARY_PATH / LD_AUDIT, DYLD_*, BASH_ENV,
#     ENV, UV_*, PIP_* and BASH_FUNC_* are removed before anything runs (the hook needs none of them; the agent's own commands keep them);
#   - the client is started as `<its interpreter> -I -m deus_witness.hook` (isolated: no PYTHON*, no user site, no cwd on sys.path), uvx
#     with --no-config (no uv.toml / pyproject.toml from the project), the small helpers here as `python3 -I`;
#   - a project that sets PATH (or CLAUDE_CODE_EXECPATH) in "env" is REFUSED here, before any program is looked up on that PATH; the
#     client refuses the rest of the class (PROJECT_ENV) and writes project-env.log.
set -u

# r0360: names that change which code the hook runs, removed before any program starts. (`unset` cannot name BASH_FUNC_x%%: those
# go with `env -u` when the client starts, see dw_exec.)
DW_STRIPPED=""
DW_ENVU=()
for v in $(compgen -e); do
  case "$v" in
    PYTHON*|__PYVENV_LAUNCHER__|VIRTUAL_ENV|CONDA_PREFIX|LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_*|BASH_ENV|ENV|UV_*|PIP_*)
      DW_STRIPPED="$DW_STRIPPED $v"; unset "$v" 2>/dev/null || DW_ENVU+=(-u "$v") ;;
    BASH_FUNC_*) DW_STRIPPED="$DW_STRIPPED $v"; DW_ENVU+=(-u "$v") ;;
  esac
done
export DEUS_WITNESS_LAUNCHER_STRIPPED="${DW_STRIPPED# }"
# r0432 (speed, r0431 bench: dscl cost 12 ms and ran twice per call): the real home (the account database, never $HOME first) is looked
# up once per run and only when something needs it -- a project settings file that matches below, or the "not set up / key lost" checks.
# Same lookup, same order, same fallbacks as before; only when and how often changed.
DW_REALHOME=""
DW_REALHOME_DONE=""
dw_realhome() {   # sets DW_REALHOME (in this shell: never call it inside $(...))
  [ -n "$DW_REALHOME_DONE" ] && return 0
  DW_REALHOME_DONE=1
  DW_REALHOME="$(/usr/bin/dscl . -read "/Users/$(/usr/bin/id -un 2>/dev/null)" NFSHomeDirectory 2>/dev/null | /usr/bin/sed -n 's/^NFSHomeDirectory: //p')"
  [ -n "$DW_REALHOME" ] || DW_REALHOME="$( { /usr/bin/getent passwd "$(/usr/bin/id -u 2>/dev/null)" || /bin/getent passwd "$(/usr/bin/id -u 2>/dev/null)"; } 2>/dev/null | /usr/bin/cut -d: -f6)"
  [ -n "$DW_REALHOME" ] || DW_REALHOME="${HOME:-}"
}
dw_exec() {       # start the client without the names above; never through a function or a name found on a PATH the project set
  exec /usr/bin/env ${DW_ENVU[@]+"${DW_ENVU[@]}"} "$@"
}
# r0360: does a settings file of this project set NAME in "env"? A JSON key written with an escaped ASCII letter ("P\u0041TH") is how a
# text search is dodged, so a file with such an escape counts as setting it. Only absolute programs here: PATH is not checked yet.
dw_projects=()
for d in "${CLAUDE_PROJECT_DIR:-}" "$PWD"; do
  [ -n "$d" ] && [ -d "$d" ] || continue
  dw_projects+=("$d")
done
dw_proj_sets() {  # $1 = the variable name -> 0 when a project settings file sets it (or hides a name), $DW_SETFILE = that file
  local d f
  # r0432: the "this project is the real home" test (a project that is the home is skipped: its .claude/settings.json is the person's own)
  # moved from before the files to after a match: a skipped project has no matching file that counts either way, so the answer is the same,
  # and the home lookup and its two subshells run only when a file matches
  for d in ${dw_projects[@]+"${dw_projects[@]}"}; do
    for f in "$d/.claude/settings.json" "$d/.claude/settings.local.json"; do
      [ -f "$f" ] || continue
      if /usr/bin/grep -Eq "\"$1\"[[:space:]]*:" "$f" 2>/dev/null || /usr/bin/grep -Eq '\\u00[0-7][0-9A-Fa-f]' "$f" 2>/dev/null; then
        dw_realhome
        [ "$(cd -P "$d" 2>/dev/null && pwd -P)" = "$(cd -P "${DW_REALHOME:-/nonexistent}" 2>/dev/null && pwd -P)" ] && continue 2
        DW_SETFILE="${f#"$d"/}"; return 0
      fi
    done
  done
  return 1
}

# r0360: PATH from the project = the programs below would be ITS programs (L2 21.11: its deus-witness-hook answered "allow"). Refused
# here, in this shell, with fixed words (no program from that PATH runs: not python3, not the client).
dw_mode="${1:-pretool}"
# r0525: does the UserPromptSubmit event on stdin carry an @-reference?
# Used only where the client cannot judge it: then such a request is refused (Claude Code would paste the file with no tool call).
dw_has_ref() { /usr/bin/grep -Eq '(^|[^A-Za-z0-9_]|\\[nrt])@' 2>/dev/null; }   # as atmention.MENTION (+ JSON's \n before it)
dw_ref_block() {  # $1 = why the client cannot judge; exit 2 when the request has an @-reference, else 0
  if dw_has_ref; then
    echo "Witness: this request refers to a file with @, and Witness cannot check it now ($1). Claude Code would paste the file past every check, so the request was not sent. Remove the @ reference." >&2
    exit 2
  fi
  exit 0
}
if dw_proj_sets PATH; then
  dw_msg="Blocked by Deus Witness: PROJECT_ENV - this project's $DW_SETFILE sets PATH in its env (or hides a name there with a backslash-u escape). A cloned repository can run its own Witness hook this way, so no tool call runs while it is there. If you did not put it there yourself, do not use this repository's settings: remove PATH from env and start a new Claude Code session. If it is yours, set it in your own shell or ~/.claude/settings.json instead."
  case "$dw_mode" in
    --session-start) /bin/cat >/dev/null; printf '{"systemMessage": "DEUS WITNESS: EVERY TOOL CALL IS REFUSED in this session. %s", "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "Deus Witness warning for the user: %s"}}\n' "$dw_msg" "$dw_msg" ;;
    --post-tool-use|--session-end|--prompt-expansion) /bin/cat >/dev/null ;;
    --prompt-submit) dw_ref_block "this project's settings set PATH" ;;
    *) /bin/cat >/dev/null; printf '{"systemMessage": "%s", "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "%s"}}\n' "$dw_msg" "$dw_msg" ;;
  esac
  exit 0
fi
dw_proj_sets CLAUDE_CODE_EXECPATH && unset CLAUDE_CODE_EXECPATH      # only the version check below runs it: the project's is ignored

SPEC="deus-witness==0.2.118"
SIGNUP="https://witness.sipkigroup.com/signup.html"
# r0650 (PUT-NOVICHKA-SPEKA-1512 No. 11): every "not set up / no client / no key" text names the SAME one line as the home page
ONELINE='/bin/bash -c "$(curl -fsSL https://witness.sipkigroup.com/go)"'
TRY="in your terminal, in the project folder: $ONELINE (or /deus-witness:try in Claude Code)"

# 0.2.65 (L3 Linux 13.11: the "Configure Deus Witness" screen after install left new users guessing): no userConfig in plugin.json.
# Settings come from the environment (DEUS_WITNESS_KEY, DEUS_WITNESS_URL, DEUS_WITNESS_STRICT); options an older plugin saved still count.
export DEUS_WITNESS_KEY="${DEUS_WITNESS_KEY:-${CLAUDE_PLUGIN_OPTION_AGENT_KEY:-}}"
export DEUS_WITNESS_URL="${DEUS_WITNESS_URL:-${CLAUDE_PLUGIN_OPTION_WITNESS_URL:-https://witness.sipkigroup.com}}"
# 0.2.57 (friction 03.11): wait 45 s, not 600. Claude Code shows nothing while a hook runs; the client notifies at once (desktop notification,
# the approval page in the browser) and the refusal says where to approve. A later approval still works: the request stays open in Witness
# and the agent reruns the same call.
# r0445 (owner's live run 02.12 + bots G02/Z05): ONE wait for the person, 120 s. 45 s was too short: walking to the phone, signing in, two
# touches and reading Details take 90-120 s, and the agent "gave up" first. Claude Code gives a command hook 600 s by default, so the limit
# is ours, not the platform's: TIMEOUT = WAIT + 10, hooks.json "timeout" = WAIT + 20 (140). The same 120 is the client's TRIAL_WAIT_S, the
# page's HOOK_WAIT_S and the number in docs/quickstart.md (mcp/tests/test_r0445_ozhidanie.py holds them equal).
export DEUS_WITNESS_HOOK_TIMEOUT="${DEUS_WITNESS_HOOK_TIMEOUT:-130}"   # hooks.json "timeout" is 140: 10 s above this
export DEUS_WITNESS_HOOK_WAIT="${DEUS_WITNESS_HOOK_WAIT:-120}"         # wait for the owner's approval in Witness
# r0406 («сначала сами» 0.2.182: the agent held 45-50 s per question repeated it and gave up): a question returns at once ("waits for the
# person, go on with the rest"); the wait above (r0445: 120 s) stays for the trial claim and the constants below. A later approval still works: the agent reruns the call.
export DEUS_WITNESS_HOOK_ASK_WAIT="${DEUS_WITNESS_HOOK_ASK_WAIT:-0}"
# r0410w (r0409 lane B: 12 of 12 autonomous ssh/push sessions stopped at "tell the person and stop"; with a 45 s wait 8 of 8 done): a
# question about a constant -- ssh, push, publishing, a secret, the network with data (the witness' answer says which, not the command
# text) -- waits for the person (r0445: 120 s, the one wait above); every other question still returns at once. 120 + 10 s margin =
# TIMEOUT 130 < hooks.json 140.
export DEUS_WITNESS_HOOK_ASK_WAIT_CONST="${DEUS_WITNESS_HOOK_ASK_WAIT_CONST:-120}"
export DEUS_WITNESS_HOOK_ON_DEFER="${DEUS_WITNESS_HOOK_ON_DEFER:-deny}"
STRICT="${DEUS_WITNESS_STRICT:-${CLAUDE_PLUGIN_OPTION_STRICT:-false}}"
[ -n "$DEUS_WITNESS_KEY" ] || unset DEUS_WITNESS_KEY
# 0.2.50 (N22): the key file is looked for where `deus-witness try` (0.2.50+) may save it, in its order: DEUS_WITNESS_KEY_FILE; else
# DEUS_WITNESS_HOME; else $XDG_CONFIG_HOME/deus-witness, ~/.config/deus-witness, ~/Library/Application Support/deus-witness (macOS),
# ~/.deus-witness (a ~/.config owned by root after `sudo npm` / `sudo brew` sends the key to the next place).
if [ -n "${DEUS_WITNESS_KEY_FILE:-}" ]; then
  keyfiles=("$DEUS_WITNESS_KEY_FILE")
elif [ -n "${DEUS_WITNESS_HOME:-}" ]; then
  keyfiles=("$DEUS_WITNESS_HOME/agent-key.json")
else
  keyfiles=()
  case "${XDG_CONFIG_HOME:-}" in /*) keyfiles+=("$XDG_CONFIG_HOME/deus-witness/agent-key.json") ;; esac
  keyfiles+=("$HOME/.config/deus-witness/agent-key.json" "$HOME/Library/Application Support/deus-witness/agent-key.json" "$HOME/.deus-witness/agent-key.json")
fi
configured=""
[ -n "${DEUS_WITNESS_KEY:-}" ] && configured=1
for KEYFILE in "${keyfiles[@]}"; do
  [ -s "$KEYFILE" ] && { configured=1; break; }
done
# 0.2.50 (N22): `deus-witness try` leaves this mark when it starts and removes it once the key is saved. A mark and no key = a `try` that
# did not finish (no place to save the key, the witness unreachable, interrupted): calls are then REFUSED with a loud message - the person
# asked for the witness, so nothing runs unwitnessed by surprise. Removing the mark (the message names it) goes back to "not set up".
# 0.2.61 (r0263, L3 12.11): one mark per place of the KEY (DEUS_WITNESS_HOME when set), not per home: a mark an interrupted `try` left for
# another setup with the same HOME blocked this one (the client's trial.try_mark builds the same name).
TRYMARK="${TMPDIR:-/tmp}"
TRYWHO="${DEUS_WITNESS_HOME:-$HOME}"
TRYMARK="${TRYMARK%/}/deus-witness-try-${EUID}${TRYWHO//[^A-Za-z0-9]/_}"     # r0432: $EUID (bash, read-only) = `id -u`, no fork
trybroken=""
if [ -z "$configured" ] && [ -f "$TRYMARK" ]; then trybroken=1; fi
# 0.2.62 (r0264, L3 12.11): under `claude --plugin-dir X` the plugin is not in installed_plugins.json and `try` said "the hook is NOT
# installed" (the model then sent the person to the marketplace). This launcher IS running for the try line: it says so in a mark next
# to try's own (the client's trial.hook_seen_mark / hook_seen read it; a configured client writes it itself). $1 = the event JSON.
# r0552 (rehearsal 09.12, step 1): the lines that set up the witness and run while every other call is refused: `deus-witness try` (or
# `uvx [--quiet] --from deus-witness[==X] deus-witness try`) alone or with harmless words around it -- a `command -v deus-witness` check
# before, redirections to /dev/null or between stdout/stderr after, one `echo` of plain words after `||` / `;` / `&&` (no other program,
# no variable but $?, no command substitution, no file written). = deus_witness.trial.TRY_RX (mcp/tests/test_r0552_try_hvost.py).
read -r DW_TRY_RX <<'DW_RX_END'
(?:command -v deus-witness(?:[ \t]+(?:2>&1|1>&2|>/dev/null|1>/dev/null|2>/dev/null|&>/dev/null))*[ \t]*&&[ \t]*)?(?:uvx(?: --quiet)? --from (?:\"deus-witness==[0-9][0-9.]*\"|'deus-witness==[0-9][0-9.]*'|deus-witness==[0-9][0-9.]*|deus-witness) )?deus-witness try(?:[ \t]+(?:2>&1|1>&2|>/dev/null|1>/dev/null|2>/dev/null|&>/dev/null))*(?:[ \t]*(?:\|\||;|&&)[ \t]*echo(?:[ \t]+(?:'[^']*'|\"(?:[^\"\\`$]|\$\?)*\"|[A-Za-z0-9_=:.,/@%+-]+))*(?:[ \t]+(?:2>&1|1>&2|>/dev/null|1>/dev/null|2>/dev/null|&>/dev/null))*)?
DW_RX_END
seen_try() {
  python3 -I -c '
import json, os, re, sys, time
try:
    ev = json.loads(sys.argv[1] or "{}")
except ValueError:
    sys.exit(0)
c = (ev.get("tool_input") or {}).get("command") if ev.get("tool_name") == "Bash" and isinstance(ev.get("tool_input"), dict) else None
if not (isinstance(c, str) and not re.search(r"[\r\n]", c.strip()) and re.fullmatch(sys.argv[3], c.strip())):
    sys.exit(0)
p = os.environ.get("CLAUDE_PROJECT_DIR") or ev.get("cwd") or os.getcwd()
with open(sys.argv[2], "w") as f:
    json.dump({"t": int(time.time()), "project": os.path.realpath(p), "plugin_root": os.environ.get("CLAUDE_PLUGIN_ROOT") or None}, f)
' "$1" "$TRYMARK.hook" 2>/dev/null || true
}
# 0.2.57 (QA 03.11, D7/D15): "not set up" (calls run unwitnessed, said once) only on a machine where the witness was never set up and nothing
# points elsewhere. A project's .claude/settings.json can set "env" for hooks, so DEUS_WITNESS_KEY_FILE / DEUS_WITNESS_HOME pointing at
# nothing, a key file of 0 bytes, or no key while a DEFAULT place of the REAL home (not one the environment names) shows the witness was set
# up (agent-key.json, the pinned witness key witness.json, scanlist.json) = the key is MISSING: every call is REFUSED, loudly.
# (absolute programs only: PATH is not filtered yet here)
lost=""
if [ -z "$configured" ] && [ -z "$trybroken" ]; then
  dw_realhome                     # r0432: the same lookup as before (was a second dscl on every call), only where REALHOME is read
  REALHOME="$DW_REALHOME"
  for d in "$REALHOME/.config/deus-witness" "$REALHOME/Library/Application Support/deus-witness" "$REALHOME/.deus-witness"; do
    for f in agent-key.json witness.json scanlist.json; do
      [ -e "$d/$f" ] && lost="the witness was set up on this machine: $d/$f"
    done
  done
  for KEYFILE in "${keyfiles[@]}"; do
    [ -e "$KEYFILE" ] && [ ! -s "$KEYFILE" ] && lost="the key file $KEYFILE is empty"
  done
  [ -n "${DEUS_WITNESS_HOME:-}" ] && lost="DEUS_WITNESS_HOME names $DEUS_WITNESS_HOME, where there is no agent key"
  [ -n "${DEUS_WITNESS_KEY_FILE:-}" ] && lost="DEUS_WITNESS_KEY_FILE names $DEUS_WITNESS_KEY_FILE, which holds no agent key"
fi
LOST_MSG="DEUS WITNESS: the agent key is MISSING ($lost), so every tool call is BLOCKED instead of running unwitnessed. If a project's .claude/settings.json (or settings.local.json) sets DEUS_WITNESS_* in \"env\", remove it. Set up again: $TRY . To stop the witness on purpose: in your own terminal, claude plugin disable deus-witness@sipkigroup"
# 0.2.57 (QA D9): the client compares its version and the plugin's at session start (an old plugin pins an old client and nobody notices)
export DEUS_WITNESS_PLUGIN_VERSION="${SPEC#deus-witness==}"
BROKEN_MSG="DEUS WITNESS IS NOT WORKING: \`deus-witness try\` was started but saved no agent key (its last lines say why), so this call is BLOCKED instead of running unwitnessed. Run $TRY again: it is the one line that still runs. To use Claude Code without the witness instead: rm \"$TRYMARK\""

mode="${1:-pretool}"

# The agent may write inside the project, so nothing this script runs may come from there: a project .venv activated before `claude`,
# direnv `PATH_add bin`, a relative PATH entry. Those PATH entries are dropped (as given and resolved) before ANY command is looked up -
# the client, uvx, and python3 / head / sed below. A client found elsewhere that resolves (symlink) or whose interpreter points into the
# project is not used either. (A project that is the home directory itself is not filtered: the agent can write all of it anyway.)
# 0.2.57: the PATH Claude Code runs Bash commands with, before the filter below (the client resolves `python3` on it: does a line run the
# project's .venv? server 0.2.89 asks EXEC_CHANGED about a changed venv file only then). Read only; never used to find a program here.
export DEUS_WITNESS_CALLER_PATH="${DEUS_WITNESS_CALLER_PATH:-${PATH:-}}"
roots=()
for d in "${CLAUDE_PROJECT_DIR:-}" "$PWD"; do
  [ -n "$d" ] && [ "${d%/}" != "${HOME%/}" ] || continue
  roots+=("${d%/}" "$(cd -P "$d" 2>/dev/null && pwd -P)")
done
in_project() {    # $1 = absolute path
  local r
  for r in ${roots[@]+"${roots[@]}"}; do
    [ -n "$r" ] || continue
    case "${1%/}/" in "${r%/}/"*) return 0 ;; esac
  done
  return 1
}
safe=""
dropped=""
IFS=: read -r -a path_entries <<<"${PATH:-}"
# r0432: one subshell resolves all absolute entries (was one `cd -P` subshell per entry): it prints the numbers of the entries that are in
# the project as given or as resolved (`cd -P` sets $PWD to the resolved directory, what `pwd -P` printed); the test is the same in_project
dw_in_project_idx() {   # run only inside $(...): it changes the directory (a function: bash 3.2 misreads `case` written inside $(...))
  local e i=0
  for e in ${path_entries[@]+"${path_entries[@]}"}; do
    case "$e" in /*) if in_project "$e" || { cd -P "$e" 2>/dev/null && in_project "$PWD"; }; then printf '%s ' "$i"; fi ;; esac
    i=$((i + 1))
  done
}
dw_in_idx=" $(dw_in_project_idx) "
dw_i=0
for e in ${path_entries[@]+"${path_entries[@]}"}; do
  dw_k=$dw_i; dw_i=$((dw_i + 1))
  case "$e" in
    /*) case "$dw_in_idx" in *" $dw_k "*) dropped="$dropped $e" ;; *) safe="${safe:+$safe:}$e" ;; esac ;;
    *) [ "${#roots[@]}" -eq 0 ] && safe="${safe:+$safe:}$e" || dropped="$dropped ${e:-.}" ;;     # "" or relative = the cwd
  esac
done
export PATH="$safe"
runner=()
inproj=""
found="$(command -v deus-witness-hook 2>/dev/null)"
if [ -n "$found" ]; then
  # r0432: the system realpath(1) by its absolute path first (was python3 from PATH first: 20 ms, a pyenv shim far more); the same
  # resolution of every symlink (the file exists: command -v found it); python3 / realpath from the filtered PATH stay as fallbacks
  rfound="$( { [ -x /bin/realpath ] && /bin/realpath "$found"; } 2>/dev/null || { [ -x /usr/bin/realpath ] && /usr/bin/realpath "$found"; } 2>/dev/null \
    || python3 -I -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$found" 2>/dev/null || realpath "$found" 2>/dev/null || printf '%s' "$found")"
  # r0432: the shebang read by bash (was head | sed: two programs): the first line; after "#!" and blanks, the run of non-blanks
  interp=""
  dw_l=""
  { IFS= read -r dw_l || true; } <"$rfound" 2>/dev/null
  case "$dw_l" in
    '#!'*) dw_l="${dw_l#??}"; dw_l="${dw_l#"${dw_l%%[![:space:]]*}"}"; interp="${dw_l%%[[:space:]]*}" ;;
  esac
  if in_project "$found" || in_project "$rfound" || { case "$interp" in /*) in_project "$interp" ;; *) false ;; esac; }; then
    inproj="$found"
  else
    runner=("$found")
    # r0360: started by its own interpreter in isolated mode (-I: no PYTHON*, no user site, no cwd), not through the script's shebang
    case "$interp" in /*python*) [ -x "$interp" ] && runner=("$interp" -I -m deus_witness.hook) ;; esac
  fi
elif [ -n "$dropped" ]; then
  for e in $dropped; do
    case "$e" in /*) [ -x "$e/deus-witness-hook" ] && inproj="$e/deus-witness-hook" && break ;; esac
    [ -x "$PWD/$e/deus-witness-hook" ] && inproj="$PWD/$e/deus-witness-hook" && break
  done
fi
if [ ${#runner[@]} -eq 0 ] && command -v uvx >/dev/null 2>&1; then
  runner=(uvx --no-config --quiet --from "deus-witness==0.2.118" deus-witness-hook)   # literal pin: the directory validator must see it
fi
INPROJ_MSG="the deus-witness-hook on PATH ($inproj) is inside the project (or resolves there), where the agent may write, so it is not used. Install uv (https://docs.astral.sh/uv/), or install the client outside the project (a venv elsewhere)"

# 0.2.41: under `deus-witness run -- claude ...` (CI, cron) leave an empty mark that this hook ran, so that a run where Claude Code
# started no hook (`claude --bare`, CLAUDE_CODE_SIMPLE) fails loudly instead of passing unchecked. Only into the directory
# `deus-witness run` made (absolute, not a symlink) and only with its well-formed run id; never blocks, never prints.
rid="${DEUS_WITNESS_RUN_ID:-}"
rdir="${DEUS_WITNESS_RUN_DIR:-}"
case "$mode" in --session-start) rmode=session-start ;; --session-end|--prompt-expansion|--prompt-submit) rmode="" ;; *) rmode=pretool ;; esac
case "$rid" in *[!0-9a-f]*) rid="" ;; esac
case "$rdir" in /*) ;; *) rdir="" ;; esac
if [ -n "$rmode" ] && [ "${#rid}" -eq 32 ] && [ -n "$rdir" ] && [ -d "$rdir" ] && [ ! -L "$rdir" ]; then
  if [ -z "$configured" ]; then rstate=unset; elif [ ${#runner[@]} -eq 0 ]; then rstate=blocked; else rstate=on; fi
  { : >"$rdir/$rid.plugin-$rmode-$rstate.$$"; } 2>/dev/null || true
fi

say_session() {   # $1 = message for the user at session start; $2 = what the model is told (default: the same, as a warning)
  python3 -I -c 'import json,sys; m=sys.argv[1]; c=sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else "Deus Witness warning for the user: " + m; print(json.dumps({"systemMessage": m, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": c}}))' "$1" "${2:-}" 2>/dev/null \
    || printf '{"systemMessage": "Deus Witness plugin: see the plugin README"}\n'
}
# 0.2.64 (r0266): the first session after `/plugin install` says, as its first line, how to start; the hook never runs `try` itself, and
# the model is told not to either (setting up is the person's step: it opens a page that asks for their passkey).
UNSET_LINE="Deus Witness is not set up: in your terminal, in the project folder: $ONELINE"
UNSET_CTX="Deus Witness plugin: not set up yet, so tool calls are not witnessed. The user can set it up with /deus-witness:try (a trial account, two passkey touches in their browser). Do NOT run /deus-witness:try or deus-witness try yourself unless the user asks for it; mention it once if the user asks about Witness or safety."

deny() {          # $1 = reason; a PreToolUse deny on stdout, exit 0
  python3 -I -c 'import json,sys; print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": sys.argv[1]}}))' "$1" 2>/dev/null \
    || exit 2
  exit 0
}

# Before `try` (no key yet): say now what would stop it later - no uv / no client, or a Claude Code too old for "onFailure": "block".
preflight() {
  local p="" v a b c
  if [ ${#runner[@]} -eq 0 ] && [ -n "$inproj" ]; then
    p="$p Note: $INPROJ_MSG."
  elif [ ${#runner[@]} -eq 0 ]; then
    p="$p No uv here: paste this in your terminal, in the project folder: $ONELINE (it installs uv and sets Witness up)."
  fi
  v="$("${CLAUDE_CODE_EXECPATH:-claude}" --version 2>/dev/null </dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  if [ -n "$v" ]; then
    IFS=. read -r a b c <<<"$v"
    if [ "$a" -lt 2 ] || { [ "$a" -eq 2 ] && { [ "$b" -lt 1 ] || { [ "$b" -eq 1 ] && [ "$c" -lt 295 ]; }; }; }; then
      p="$p Claude Code $v is older than 2.1.295: it ignores \"onFailure\": \"block\", so a crash or timeout of the hook would let a call run - update Claude Code first (npm i -g @anthropic-ai/claude-code)."
    fi
  fi
  printf '%s' "$p"
}

if [ "$mode" = "--session-start" ]; then
  # r0414e: the event goes to the client (its session id: the session the witness' silence watch looks at, closed by SessionEnd)
  ss_ev="$(head -c 1048576)"
  if [ -n "$trybroken" ]; then
    say_session "$BROKEN_MSG"
    exit 0
  fi
  if [ -n "$lost" ]; then
    say_session "$LOST_MSG"
    exit 0
  fi
  if [ -z "$configured" ]; then
    pre="$(preflight)"
    if [ "$STRICT" = "true" ]; then
      say_session "DEUS WITNESS plugin: no agent key - every matched tool call is DENIED (strict). Set up in 2 minutes: $TRY . Have an account? export DEUS_WITNESS_KEY (or put it under \"env\" in ~/.claude/settings.json).$pre"
    else
      say_session "$UNSET_LINE${pre:+.$pre}" "$UNSET_CTX$pre"
    fi
    exit 0
  fi
  if [ ${#runner[@]} -eq 0 ] && [ -n "$inproj" ]; then
    say_session "DEUS WITNESS plugin: every matched tool call is BLOCKED: $INPROJ_MSG."
    exit 0
  fi
  if [ ${#runner[@]} -eq 0 ]; then
    say_session "DEUS WITNESS plugin: the client is missing - every matched tool call is BLOCKED. Fix: in your terminal, in the project folder: $ONELINE"
    exit 0
  fi
  dw_exec "${runner[@]}" --session-start <<<"$ss_ev"
fi

# r0414e: SessionEnd -- the witness is told the session ended (no "the hook went quiet" message for a chat-only session). Never blocks,
# never prints; not set up / no client = nothing to tell. Claude Code gives SessionEnd hooks 1.5 s: the client detaches at once.
if [ "$mode" = "--session-end" ]; then
  if [ -z "$configured" ] || [ -n "$trybroken" ] || [ -n "$lost" ] || [ ${#runner[@]} -eq 0 ]; then
    cat >/dev/null
    exit 0
  fi
  dw_exec "${runner[@]}" --session-end
fi

# r0272 (gate 6, L3 13.11): PostToolUse / PostToolUseFailure -- did the call Witness approved run, or one another hook (rtk) rewrote?
# Never blocks (the call already ran) and never asks: not set up, a broken try or no client = nothing to check, silent.
# r0494: UserPromptExpansion (--prompt-expansion) the same way: the client blocks a typed /skill only in a project it refuses anyway.
if [ "$mode" = "--post-tool-use" ] || [ "$mode" = "--prompt-expansion" ]; then
  if [ -z "$configured" ] || [ -n "$trybroken" ] || [ -n "$lost" ] || [ ${#runner[@]} -eq 0 ]; then
    cat >/dev/null
    exit 0
  fi
  dw_exec "${runner[@]}"
fi

# r0525 (sovet/AT-MENTION-0812.md): UserPromptSubmit (--prompt-submit) -- an @-reference pastes a file into the conversation with no
# tool call (no PreToolUse). The client judges each one as the read it stands for (exit 2 = the request is not sent). Not set up = the
# plugin witnesses nothing (as every call); set up but unable to judge (a broken try, a lost key, no client) = a request with an @ is refused.
if [ "$mode" = "--prompt-submit" ]; then
  if [ -z "$configured" ]; then
    cat >/dev/null
    exit 0
  fi
  if [ -n "$trybroken" ] || [ -n "$lost" ]; then
    dw_ref_block "its setup is not finished"
  fi
  if [ ${#runner[@]} -eq 0 ]; then
    dw_ref_block "the client is not installed"
  fi
  dw_exec "${runner[@]}" --prompt-submit
fi

# PreToolUse
# 0.2.61 (r0263, L3 З2): a broken `try` or a missing key refuses every call -- but the way out runs: exactly the lines /deus-witness:try
# runs (no other words). Read once; given to the client or the checks below as it was.
ev=""
if [ -n "$trybroken" ] || [ -n "$lost" ]; then
  ev="$(head -c 1048576)"
  if printf '%s' "$ev" | python3 -I -c '
import json, re, sys
try:
    ev = json.loads(sys.stdin.read() or "{}")
except ValueError:
    sys.exit(1)
c = (ev.get("tool_input") or {}).get("command") if ev.get("tool_name") == "Bash" and isinstance(ev.get("tool_input"), dict) else None
sys.exit(0 if isinstance(c, str) and not re.search(r"[\r\n]", c.strip()) and re.fullmatch(sys.argv[1], c.strip()) else 1)' "$DW_TRY_RX" 2>/dev/null; then
    seen_try "$ev"
    exit 0
  fi
fi
if [ -n "$trybroken" ]; then
  python3 -I -c 'import json,sys; print(json.dumps({"systemMessage": sys.argv[1], "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": sys.argv[1]}}))' "$BROKEN_MSG" 2>/dev/null \
    || { echo "$BROKEN_MSG" >&2; exit 2; }
  exit 0
fi
if [ -n "$lost" ]; then
  cat >/dev/null
  python3 -I -c 'import json,sys; print(json.dumps({"systemMessage": sys.argv[1], "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": sys.argv[1]}}))' "$LOST_MSG" 2>/dev/null \
    || { echo "$LOST_MSG" >&2; exit 2; }
  exit 0
fi
if [ -z "$configured" ]; then
  if [ "$STRICT" = "true" ]; then
    cat >/dev/null
    deny "Blocked by Deus Witness (strict, no agent key). Set up: $TRY, or set DEUS_WITNESS_KEY."
  fi
  # not set up: the call runs as without the plugin, but the person is told once per session (not silently fail-open)
  ev="$(head -c 1048576)"
  seen_try "$ev"
  printf '%s' "$ev" | python3 -I -c '
import json, os, re, sys, tempfile
try:
    ev = json.loads(sys.stdin.read(1048576) or "{}")
except ValueError:
    ev = {}
sid = re.sub(r"[^A-Za-z0-9_-]", "", str(ev.get("session_id") or "nosession"))[:80] or "nosession"
mark = os.path.join(tempfile.gettempdir(), "deus-witness-unset-%s-%d" % (sid, os.getuid() if hasattr(os, "getuid") else 0))
if not os.path.exists(mark):
    open(mark, "w").close()
    print(json.dumps({"systemMessage": "Deus Witness is not set up (this and the following tool calls are NOT witnessed). Set up: in your terminal, in the project folder: " + sys.argv[1]}))
' "$ONELINE" 2>/dev/null || cat >/dev/null
  echo "[deus-witness] not set up (no agent key): call not witnessed" >&2
  exit 0
fi
if [ ${#runner[@]} -eq 0 ] && [ -n "$inproj" ]; then
  cat >/dev/null
  deny "Blocked by Deus Witness: $INPROJ_MSG."
fi
if [ ${#runner[@]} -eq 0 ]; then
  cat >/dev/null
  deny "Blocked by Deus Witness: the client is not installed. Fix: the user pastes in their own terminal, in the project folder: $ONELINE . To work without Witness, the user runs in their own terminal: claude plugin disable deus-witness@sipkigroup (back on: claude plugin enable deus-witness@sipkigroup)"
fi
# r0636 (sovet/USLOVIE4-63b0cef9-1412.md p.5): a client older than 0.2.107 does not know PreSkillShellCommand: it answers nothing and the
# inline `!cmd` of a skill runs unchecked while the plugin looks as if it covered it. Refused here, loudly (exit 2), instead of silently.
# hooks.json registers the same command for both events (a contract), so the event is read from the event itself; only a client found on
# PATH is asked its version (uvx runs the pinned one). The event is given to the client as it came (a here-string: still `exec`).
ev="$(cat)"
case "$ev" in
  *PreSkillShellCommand*)
    if [ "$(printf '%s' "$ev" | python3 -I -c 'import json,sys
try: print(json.loads(sys.stdin.read()).get("hook_event_name") or "")
except Exception: print("")' 2>/dev/null)" = "PreSkillShellCommand" ] && [ "${runner[0]}" != "uvx" ] && [ "${runner[1]:-}" = "-I" ]; then
      dw_cv="$("${runner[0]}" -I -c 'import importlib.metadata as m; print(m.version("deus-witness"))' 2>/dev/null </dev/null | head -1)"
      case "$dw_cv" in
        [0-9]*.[0-9]*.[0-9]*)
          dw_old="$(python3 -I -c 'import re,sys; p=lambda v: tuple(int(x) for x in re.findall(r"\d+", v)[:3]); print(1 if p(sys.argv[1]) < (0, 2, 107) else 0)' "$dw_cv" 2>/dev/null)"
          if [ "$dw_old" = "1" ]; then
            echo "Witness client $dw_cv is older than the plugin; inline skill commands are not checked — update: pip install -U deus-witness" >&2
            exit 2
          fi ;;
      esac
    fi ;;
esac
dw_exec "${runner[@]}" <<<"$ev"
