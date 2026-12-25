# Deus Witness - Claude Code plugin

**Auto mode decides what is safe. Deus Witness proves a human said yes to the dangerous part - and to exactly that.**

Unlike a plain approve button, your passkey signs the hash of the screen you were shown and the hash
of the exact arguments, so a reworded or faked dialog cannot get your signature on another command. Anyone can check the receipt
offline, without us. The whole picture, the limits and how to remove it: [docs/hosted.md](https://github.com/sipkigroup/witness/blob/main/docs/hosted.md).

## Install

One line in a terminal, in any folder (macOS or Linux; on Windows use WSL; needs Claude Code 2.1.295+):

```
/bin/bash -c "$(curl -fsSL https://witness.sipkigroup.com/go)"
```

If Claude Code asks about terminal setup on first start, choose 2 (later).

It installs uv if you have none (no sudo), adds this plugin to Claude Code for your user (it then works in every project), makes your
account and opens a page where you confirm with your passkey (Touch ID on a Mac). Pasted in a project folder, it does not start Claude
Code: open it there as usual. Pasted in the home folder, it opens Claude Code by itself in the folder where you last used it (or in a new
`~/witness-trial`), because your rules cover one project folder, not the home folder. The page then shows Installed, Connected and, after the first call of Claude Code that goes through Witness, Active. The script is short:
<https://witness.sipkigroup.com/go>. Claude Code already open, with uv (`curl -LsSf https://astral.sh/uv/install.sh | sh`, then a new
terminal):

```
/plugin marketplace add sipkigroup/witness
/plugin install deus-witness@sipkigroup
/deus-witness:try
```

`try` makes a trial account and opens a page that asks for your passkey. Before `try` the plugin, by default, witnesses nothing (it says so
when a session starts); after `try`, until both passkey touches are done, only Claude Code's own reads of files that hold no secrets run; every other step,
shell commands included, does not run: it waits up to 120 s for your touches, then it is refused. Fewer questions: `/deus-witness:quiet`.
Details, SSH, an existing account, CI, MCP servers: [docs/install.md](https://github.com/sipkigroup/witness/blob/main/docs/install.md); quiet mode, Linux and WSL2
(`sudo apt install bubblewrap socat` first; tested live on Ubuntu 24.04 and WSL2): [docs/quiet-mode.md](https://github.com/sipkigroup/witness/blob/main/docs/quiet-mode.md).

## What this plugin runs, contacts and downloads

Everything below is in this folder; nothing else is installed by the plugin itself.

**Runs.** One launcher, `scripts/deus-witness-hook.sh`, on these Claude Code events (`hooks/hooks.json`): `SessionStart`, `SessionEnd`,
`PreToolUse`, `PreSkillShellCommand`, `UserPromptSubmit`, `UserPromptExpansion`, `PostToolUse`, `PermissionDenied` and
`PostToolUseFailure`. The launcher runs the Witness client: `deus-witness-hook` if it is on your PATH outside the project, otherwise
`uvx --no-config --quiet --from deus-witness==0.2.129 deus-witness-hook` (a pinned PyPI package; its source is in this repository under
`python/`). Besides the client it uses only system tools (`python3 -I`, `sed`, `head`, `id`, `dscl` on macOS). When a step needs you, the
client opens a page of your witness in your browser. The commands: `/deus-witness:try` runs `deus-witness try` (or the same through
`uvx`); `/deus-witness:quiet` runs `deus-witness-hook --quiet-offer` and, after your passkey, `--setup-strict --yes`;
`/deus-witness:notebook` is answered by the hook itself; `/deus-witness:first` makes one WebFetch of `https://example.com/` (an optional
demo step you run by hand; the install line never runs it).

**Contacts** (also listed in `plugin.json` under `network.hosts`):

| Host | Why |
|---|---|
| `witness.sipkigroup.com` | the hosted witness: every matched tool call is judged there (or `DEUS_WITNESS_URL`, a witness you run yourself) |
| `pypi.org`, `files.pythonhosted.org` | `uvx` downloads the pinned client `deus-witness==0.2.129` |
| `github.com`, `objects.githubusercontent.com`, `releases.astral.sh` | only when uv finds no Python 3.10+: uv downloads its own Python build (python-build-standalone) |
| `example.com` | only `/deus-witness:first`, the optional demo step you run by hand |

**Writes** on your computer: the agent key in `~/.config/deus-witness/` (mode 600) and the client's small state files there; with quiet
mode (on by default with the install line, see below) `~/.claude/settings.json`, with a backup next to it.

The install line itself (not the plugin) also downloads uv from `astral.sh` when you have none, and runs `claude plugin marketplace add`
and `claude plugin install`, which fetch this repository from GitHub.

## What this plugin sends, and where

Before a matched tool call runs, the hook sends the tool input as given (the full command line, file paths, the text
being written or replaced) to the hosted witness at <https://witness.sipkigroup.com> (operated by Sipki LLC), or to a witness you run
yourself (`DEUS_WITNESS_URL`). With it go: the working, project, home (`$HOME`, so your user name too) and temp (`$TMPDIR`) directory
paths; the Claude Code session id; answers to the witness's questions about paths named in the call (does it exist, its real path);
SHA-256 hashes, sizes and paths of project files the call could execute; the git branch of the project; masked values of git settings
that start programs; a digest of Claude Code's settings; and, for shell calls, a summary of Claude Code's sandbox settings with your
permission mode and the names (never the values) of the project's `.env` files and of token-like environment variables. Requests about
your calls carry your agent key (`Authorization`). When a call becomes a question to you, your last request in the session (cut to 200 characters, secret shapes masked), the project's
folder name and the first line of its README go with it (`DEUS_WITNESS_TASK=off`: only a salted hash of the request). Not sent: the rest
of your conversation (Claude's replies, earlier requests), tool outputs, the contents of files the agent reads, the values of other environment variables. The plugin's `uvx` downloads the client from PyPI. What the witness
keeps and for how long: <https://witness.sipkigroup.com/privacy.html>.

Masked previews shrink to ~80 characters once the call is decided and to a hash after 30 days. A quick start account without a passkey is erased after 7 days if your hook never calls; an account in use is kept: it is erased only after 90 days with no call from your hook and no sign-in, and with a passkey you get a push 14 days before. Every field, and every request the client makes: [docs/data.md](https://github.com/sipkigroup/witness/blob/main/docs/data.md).

## Quiet mode changes your Claude Code settings

The install line turns quiet mode on (macOS, Linux, WSL2) once you sign your rules with your passkey: the page says so before you sign it.
It is left as it is when your organization manages Claude Code's settings or when you switched the sandbox off yourself
(`"sandbox": {"enabled": false}`). `/deus-witness:quiet` (and `deus-witness-hook --setup-strict` in a terminal) edits
**`~/.claude/settings.json`** too: the command first prints what it would change, and the plugin asks you to approve it with your passkey
(the agent cannot approve it). What changes: Claude Code's strict sandbox is switched on for every command the agent runs; the network of those commands
is limited to a short list of hosts (npm, PyPI, GitHub downloads; you add your own with `--host`); the places with keys, the login
keychain and browser cookies are added to `sandbox.filesystem.denyRead`; the Witness key and GitHub / npm / PyPI token names are hidden
from commands (`sandbox.credentials`); `permissions.deny` gets `Read(...)` rules for `~/.ssh`, `~/.aws` and the like; npm and uv caches move
into Claude Code's temp folder (`env`); settings that weaken the sandbox are removed and wide host entries are dropped. The old file is
kept next to it as `~/.claude/settings.json.bak-strict-<date>`, and `uvx --from "deus-witness==0.2.129" deus-witness-hook --undo-strict`
(in your terminal) restores it. Quiet mode starts with your next Claude Code session. Without quiet mode the plugin writes no
Claude Code setting. Line by line: [docs/quiet-mode.md](https://github.com/sipkigroup/witness/blob/main/docs/quiet-mode.md).

## Honest limits

- With a key (the install line or `try` saves one): if the witness is unreachable, every call except a read of a non-secret project file is
  blocked (fail closed). Without any key the calls are not witnessed, and the plugin says so at session start.
- Without quiet mode Deus Witness asks about most commands. Quiet mode is not supported inside a container.
- The plugin guards the agent, not the machine owner: someone who can edit your Claude Code settings can disable it. A tool or route
  outside the matcher is not witnessed.
- Other hooks that rewrite tool calls (tested: rtk 1.2.0; everything-claude-code 2.2.3 found no conflict on stdin): Claude Code takes
  the rewrite of the hook that finishes last. A call Deus Witness approved is pinned to the input it judged, and a PostToolUse check tells
  you if a different call ran; a hook that finishes later than Deus Witness can still win, and the check only reports it after the fact.
- Auto mode of Claude Code (client 0.2.76 and newer): when you run Claude Code in auto mode, a call Deus Witness allows by your rules is passed on
  with no decision, so auto mode's own check still sees it. That is not an added safeguard: what protects you is what Deus Witness itself
  refuses or asks you, and that stays refused or asked in every mode. A call you approved yourself, or allowed "from now on", is allowed
  as before. If auto mode stops a call Deus Witness allowed, your journal shows it as "Not run" (this needs the plugin hooks of 0.2.76 or newer).
  Outside auto mode nothing changes. `DEUS_WITNESS_HOOK_ALLOW=allow` brings back the old answer.
- Early (0.x): no outside users or audits yet.

## Turn it off / remove it

Off for now: `claude plugin disable deus-witness@sipkigroup` in your own terminal, then restart Claude Code. Remove it all with one command, in your own terminal: `uvx deus-witness uninstall` (`deus-witness uninstall` if you installed it with pip). It asks you to type yes, puts the sandbox settings back from your backup and removes the plugin and its marketplace; the agent key stays unless you add `--forget-key`.
By hand instead: undo quiet mode first (`uvx --from "deus-witness==0.2.129" deus-witness-hook --undo-strict`), then
`claude plugin uninstall deus-witness@sipkigroup` and `claude plugin marketplace remove sipkigroup`;
`rm -rf ~/.config/deus-witness` deletes the agent key.

Source: <https://github.com/sipkigroup/witness> (`plugins/deus-witness`). License: Apache-2.0. Service: run by Sipki LLC.
