# Deus Witness - Claude Code plugin

**Auto mode decides what is safe. Deus Witness proves a human said yes to the dangerous part - and to exactly that.**

Unlike the approve buttons of apps such as Pushary and Happy, your passkey signs the hash of the screen you were shown and the hash
of the exact arguments, so a reworded or faked dialog cannot get your signature on another command. Anyone can check the receipt
offline, without us. The whole picture, with an 11-second demo: the [repository README](../../README.md).

## Install

One line in a terminal, in your project's folder (macOS or Linux; on Windows use WSL; needs Claude Code 2.1.295+):

```
/bin/bash -c "$(curl -fsSL https://witness.sipkigroup.com/go)"
```

If Claude Code asks about terminal setup on first start, choose 2 (later).

It installs uv if you have none (no sudo), adds this plugin, makes a trial account and starts Claude Code with one trial question
(the script is 40 lines: <https://witness.sipkigroup.com/go>). Claude Code already open, with uv
(`curl -LsSf https://astral.sh/uv/install.sh | sh`, then a new terminal):

```
/plugin marketplace add sipkigroup/witness
/plugin install deus-witness@sipkigroup
/deus-witness:try
```

The plugin runs `uvx --from deus-witness==0.2.115 deus-witness-hook` (a pinned PyPI package whose source is in this repository under
`python/`). `try` makes a trial account and opens a page that asks for two passkey touches. Until you run `try` the plugin, by default,
witnesses nothing (it says so when a session starts); after `try`, nothing runs until you touch the passkey. Fewer questions:
`/deus-witness:quiet`. Details, SSH, an existing account, CI, MCP servers: [docs/install.md](../../docs/install.md);
quiet mode, Linux and WSL2 (`sudo apt install bubblewrap socat` first; not yet tested live there): [docs/quiet-mode.md](../../docs/quiet-mode.md).

## What this plugin sends, and where

Before a matched tool call runs, the hook sends the tool input as given (the full command line, file paths, the text
being written or replaced) to the hosted witness at <https://witness.sipkigroup.com> (operated by Sipki LLC), or to a witness you run
yourself (`DEUS_WITNESS_URL`). With it go: the working, project, home (`$HOME`, so your user name too) and temp (`$TMPDIR`) directory
paths; the Claude Code session id; answers to the witness's questions about paths named in the call (does it exist, its real path);
SHA-256 hashes, sizes and paths of project files the call could execute; the git branch of the project; masked values of git settings
that start programs; a digest of Claude Code's settings; and, for shell calls, a summary of Claude Code's sandbox settings with your
permission mode and the names (never the values) of the project's `.env` files and of token-like environment variables. Requests about
your calls carry your agent key (`Authorization`). Not sent: your conversation (prompts and replies), tool outputs, the contents of
files the agent reads, the values of other environment variables. The plugin's `uvx` downloads the client from PyPI. What the witness
keeps and for how long: <https://witness.sipkigroup.com/privacy.html>.

Masked previews shrink to ~80 characters once the call is decided and to a hash after 30 days. A quick start account without a passkey is erased after 7 days if your hook never calls; an account in use is kept: it is erased only after 90 days with no call from your hook and no sign-in, and with a passkey you get a push 14 days before. Every field, and every request the client makes: [docs/data.md](../../docs/data.md).

## Quiet mode changes your Claude Code settings

`/deus-witness:quiet` (and `deus-witness-hook --setup-strict` in a terminal) edits **`~/.claude/settings.json`**. Nothing is written until
you approve it: the command first prints what it would change, and the plugin asks you to approve it with your passkey (the agent cannot
approve it). What changes: Claude Code's strict sandbox is switched on for every command the agent runs; the network of those commands
is limited to a short list of hosts (npm, PyPI, GitHub downloads; you add your own with `--host`); the places with keys, the login
keychain and browser cookies are added to `sandbox.filesystem.denyRead`; the Witness key and GitHub / npm / PyPI token names are hidden
from commands (`sandbox.credentials`); `permissions.deny` gets `Read(...)` rules for `~/.ssh`, `~/.aws` and the like; npm and uv caches move
into Claude Code's temp folder (`env`); settings that weaken the sandbox are removed and wide host entries are dropped. The old file is
kept next to it as `~/.claude/settings.json.bak-strict-<date>`, and `uvx --from "deus-witness==0.2.115" deus-witness-hook --undo-strict`
(in your terminal) restores it. Quiet mode starts with your next Claude Code session. Without quiet mode the plugin writes no
Claude Code setting. Line by line: [docs/quiet-mode.md](../../docs/quiet-mode.md).

## Honest limits

- If the witness is unreachable, every call except a read of a non-secret project file is blocked (fail closed).
- Without quiet mode Deus Witness asks about most commands. Containers are not supported for quiet mode.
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
By hand instead: undo quiet mode first (`uvx --from "deus-witness==0.2.115" deus-witness-hook --undo-strict`), then
`claude plugin uninstall deus-witness@sipkigroup` and `claude plugin marketplace remove sipkigroup`;
`rm -rf ~/.config/deus-witness` deletes the agent key.

Source: <https://github.com/sipkigroup/witness> (`plugins/deus-witness`). License: Apache-2.0. Service: run by Sipki LLC.
