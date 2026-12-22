# Deus Witness™

[![PyPI](https://img.shields.io/pypi/v/deus-witness)](https://pypi.org/project/deus-witness/) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) [![Releases](https://img.shields.io/github/v/release/sipkigroup/witness)](https://github.com/sipkigroup/witness/releases)

**Auto mode decides what is safe. Deus Witness proves a human said yes to the dangerous part - and to exactly that.**

<p align="center"><img src="docs/img/witness-15s.gif" width="760" alt="The agent runs curl to send notes.txt to paste.example; the phone shows one Deus Witness question with Allow once / Allow this from now on / Deny; after Allow once the call runs and the activity log says: Ran, you allowed it"></p>

Claude Code works on its own. The steps that can't be undone need your Touch ID: publishing, sending data out, a program outside the
sandbox, a file that starts itself later, an irreversible change in your project. You see the exact command in your browser and
answer with one passkey touch; until you answer, the step does not run. The answer is a signed receipt anyone can check
offline, without us.

## Install (one line)

Paste it in a terminal, in any folder (macOS or Linux; on Windows use WSL; needs Claude Code 2.1.295+):

```
/bin/bash -c "$(curl -fsSL https://witness.sipkigroup.com/go)"
```

If Claude Code asks about terminal setup on first start, choose 2 (later).

It installs [uv](https://docs.astral.sh/uv/) if you have none (no sudo), adds the Witness plugin to Claude Code, makes a free trial
account (no sign-up form; two passkey touches on the page it opens) and turns on Claude Code's sandbox with a backup of your settings.
No trial question. Pasted in a project folder, it does not start Claude Code: open it there as usual afterwards.
Pasted in the home folder, it opens Claude Code by itself in the folder where you last used it (or in a new ~/witness-trial).
The page shows Installed, Connected, then Active after the first call that goes through Witness. Your rules cover that one folder;
another folder is added with one touch.
Until both touches are done, only Claude Code's own reads of files that hold no secrets run; every other step, shell commands
included, does not run: it waits up to 120 s for your touches, then it is refused as "no passkey yet" (`TRIAL_NOT_CLAIMED`) and the
link to that page. Your rules last 30 days; when they end, every step of the agent, reads too, is refused until you run
`uvx --from deus-witness deus-witness try` in a terminal in the project folder and touch your passkey (each refusal says so).
The script is 88 lines, read it first if you like: <https://witness.sipkigroup.com/go>.

With uv already: `uvx deus-witness start`. Claude Code already open: `/plugin marketplace add sipkigroup/witness`,
`/plugin install deus-witness@sipkigroup`, `/deus-witness:try`. On a server or over SSH (no browser there):
`uvx --from deus-witness deus-witness try` in your own terminal prints the link. Fewer questions: `/deus-witness:quiet`
([quiet mode](docs/quiet-mode.md)). All install details: [docs/install.md](docs/install.md).

Is the hosted witness up? Status page (kept off our server): <https://sipkigroup.github.io/witness-server/>.

## Using Dictator? (Claude Code from Telegram)
Dictator cannot add plugins from a chat, so set Witness up once on the Mac, in Terminal, in the project folder you give Dictator:
```
cd ~/your-project && /bin/bash -c "$(curl -fsSL https://witness.sipkigroup.com/go)" go --no-launch
```
A page opens on the Mac: press the button and touch Touch ID twice, then press "Turn on notifications in this browser" there (if it says notifications are blocked, allow them for the site, or open the page on your phone). After that, write tasks to Dictator in Telegram as usual: a risky step waits for your touch, and until you answer, the agent tells Dictator it is waiting. Another project folder later: `cd` there and run `uvx --from deus-witness deus-witness try` (one touch).

## What you will see

One screen: what the agent wants to do, what it can harm, the exact command, three buttons - Allow once, Allow this from now on
(narrow: this project, with an end date, revocable), Deny. Everything technical sits under "Details".

<p align="center"><img src="docs/img/question.png" width="300" alt="Deus Witness question on a phone: Your agent wants to send the file notes.txt to paste.example. Its contents would leave this computer for good. High risk. The command. Allow once, Allow this from now on, Deny"></p>

## How it differs

- **Next to auto mode, not against it.** Claude Code's auto mode and sandbox decide the everyday calls; in quiet mode Deus Witness asks
  only for a closed list of reasons and refuses nine kinds of step outright, never asking (among them reading a private key, `rm -rf`
  of your home, download-into-shell, force-push).
- **Proof, not an approve button.** Unlike a plain approve button, your passkey signs the hash of the
  screen you were shown and the hash of the exact arguments. A dialog the agent rewords or fakes (Lies-in-the-Loop, Loopjacking)
  cannot get your signature on another command.
- **Checked without us.** Receipts are verified offline by verifiers written from the [spec](spec/) (JavaScript, Swift, Python). The
  hosted witness anchors new ledger checkpoints every 30 minutes (OpenTimestamps) and publishes a signed checkpoint of all these
  batches at `https://witness.sipkigroup.com/checkpoint`, which it stamps once a day outside our servers (OpenTimestamps and
  FreeTSA), so a rewritten history can be caught.

Our own measurement, not independent, in quiet mode: 0 questions in a replay of 1,626 recorded Claude Code actions (acceptEdits mode,
Dec 16, 2026, repeated Dec 18 for client 0.2.118, not yet repeated for 0.2.122, which the install line now installs); 0 of 432 labeled dangerous calls and 0 of 38 attack probes let through. What these numbers do and do not show: [docs/measured.md](docs/measured.md).

## Honest limits

- **Early (0.x).** No outside users, audits or deployments yet; the spec is a draft specification in `spec/`, not submitted to the IETF.
- **Fail closed.** If the witness is unreachable, every call except a read of a non-secret project file is refused. Switch Deus Witness
  off on purpose: `claude plugin disable deus-witness@sipkigroup`.
- **Data leaves your machine.** The tool input as given (the full command line, file paths, the text being written or replaced), your
  working, project, home and temp directory paths (`$HOME`, so your user name), the Claude Code session id, file hashes and masked
  settings go to the hosted witness (Sipki LLC) or to one you run yourself; the plugin's `uvx` downloads the client from PyPI. When a
  call becomes a question to you, your last request (cut to 200 characters, secrets masked), the project folder name and the first
  line of its README go with it (`DEUS_WITNESS_TASK=off`: only a hash of the request). The rest of your conversation is not sent.
  Every field: [docs/data.md](docs/data.md).
- **Trial account:** A quick start account without a passkey is erased after 7 days if your hook never calls; an account in use is kept: it is erased only after 90 days with no call from your hook and no sign-in, and with a passkey you get a push 14 days before. Right after you make an account Deus Witness offers recovery codes.
- **Few questions only in quiet mode.** Without it Deus Witness asks about most commands. Quiet mode is Claude Code's own sandbox, which
  the install line turns on. It needs Claude Code's strict sandbox: macOS; Linux and WSL2 after
  `sudo apt install bubblewrap socat` (tested live on Ubuntu 24.04 and WSL2). Quiet mode is not supported inside a container: there
  Deus Witness still judges every call, but asks about most commands.

## Turn it off / remove it

Off for now: `claude plugin disable deus-witness@sipkigroup` in your own terminal, then restart Claude Code (back on: `enable`).
Remove it all with one command, in your own terminal: `uvx deus-witness uninstall` (`deus-witness uninstall` if you installed it with pip). It asks you to type yes, puts the sandbox settings back from your backup and removes the plugin and its marketplace; the agent key stays unless you add `--forget-key`.
The agent cannot do this for you: Deus Witness refuses it like any change to its own settings. By hand instead: [undo quiet mode](docs/quiet-mode.md#undo), then
`claude plugin uninstall deus-witness@sipkigroup` and `claude plugin marketplace remove sipkigroup`. Full list of what stays on disk: [docs/install.md](docs/install.md#remove).

## More

- How open is your Claude Code now? No account, nothing sent: `uvx deus-witness audit` in your project folder (grade A-F).
- [Install details, trial, SSH, existing account, CI](docs/install.md) · [Quiet mode, Linux, WSL2](docs/quiet-mode.md) ·
  [What leaves your machine](docs/data.md) · [What we measured](docs/measured.md) · [The plugin](plugins/deus-witness/README.md)
- [What is in this repo, SDKs, MCP proxy, other languages](docs/repo.md) · [Verify an evidence pack](docs/verify.md) ·
  [What the witness sees](docs/coverage-public.md) · [Teams](docs/teams.md) · [Recovery](docs/recovery.md) · [Anchors](docs/anchors.md)
- Vulnerabilities: [`SECURITY.md`](SECURITY.md) (support@sipkigroup.com); bypass reports are the most valuable thing you can send.
  Contributions: [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Apache License 2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)). Copyright 2026 Sipki LLC.
