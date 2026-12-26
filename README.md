# Deus Witness
[![PyPI](https://img.shields.io/pypi/v/deus-witness)](https://pypi.org/project/deus-witness/) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/sipkigroup/witness/blob/main/LICENSE) [![Releases](https://img.shields.io/github/v/release/sipkigroup/witness)](https://github.com/sipkigroup/witness/releases)

<!-- review-top -->
Two commands for Claude Code on macOS, Linux and Windows. They read the history Claude Code already keeps on your computer, and send nothing. Free, no account. On Windows both are new and may miss more: `review` missed 6 of the 17 important kinds in our test; `deleted` was tested on Windows Server 2022, on made-up histories. In WSL, run them inside it (we have not tested that).

## Files gone?

Stop Claude Code first.<br>**Photos, videos, archives?** Our command won't bring them back, and its 70–150 MB can take their place. Save nothing to that disk. Look in iCloud, Dropbox, Time Machine; on Windows, in the Recycle Bin and OneDrive. Not there? A recovery program, installed on another disk (for Windows: Windows File Recovery).<br>**Text or code?** In a terminal; on Windows, in PowerShell, or [by hand in PowerShell](https://witness.sipkigroup.com/compare/claude-code-deleted-files-windows.html) with nothing to install:

```
uvx deus-witness deleted
```

It shows what was deleted or moved and can return text Claude had read or written. [Less on the disk, or no `uvx`: one small file](https://witness.sipkigroup.com/deleted.html#light). Part of its output, on a made-up history:

```
  24 December 2026 at 10:02, without asking you, project ~/proj
  $ cd ~/Downloads && rm holiday.mp4 setup.dmg notes.md
    deleted: holiday.mp4 - not in Claude's history
    deleted: setup.dmg - not in Claude's history
    deleted: notes.md - all of the text, as Claude saw it on 24 December 2026
      at 09:58

Bring back what the history holds
1 file as Claude saw or wrote it. The files go into a new folder; nothing is
written over.
Your own edits, formatters and programs after that time are not in the text.
  uvx deus-witness deleted --restore
```

## See what it did without asking

```
uvx deus-witness review
```

<p align="center"><img src="https://raw.githubusercontent.com/sipkigroup/witness/main/docs/img/review/review.gif" width="410" alt="Example, made-up history. In a terminal, uvx deus-witness review prints a finding: Deleted files outside the project. $ rm -rf /Users/test/backups/2025 Once, on 20 December 2026 at 10:02. Then the line to copy, to be asked next time, is highlighted: uvx deus-witness ask-next-time 'Bash(rm:*)' --project '/Users/test/proj'"></p>

At most three steps, those that look most important to it: files deleted outside the project, data sent out, something published, a change in the cloud. Empty does not mean all clear. [The whole output, every option and limit](https://github.com/sipkigroup/witness/blob/main/docs/review.md).

## What they cannot do

- **It makes mistakes,** either command: it can miss something important and show something that is not. It does not see what scripts, MCP tools and other programs did inside.
- **They trust the history.** The agent can rewrite those files, and Claude Code keeps about 30 days of them by default.
- **"Without asking" means that Claude Code showed no permission prompt.** You may have asked for the step, or said yes to it, in the chat.
- **They do not block or undo.** `deleted --restore` writes the text it has into a new folder. `review` can print a line that makes Claude Code ask you next time.
- **They hide the passwords and keys they recognise,** not every one. Read the output before you paste it anywhere.

## Check that nothing is sent

Neither command opens a network connection, and neither uses your Claude login or token. `uvx` goes to the network before they start: the first time it downloads the package and what it needs from PyPI, about 70–150 MB on your disk (on Windows 143 in our run, more if it has to fetch Python; uv itself, if you have none, is 30 to 50 more); `uv cache clean` takes it away, with what other tools of uv keep there; a Python that uv downloaded: `uv python uninstall VERSION`. The code: [`review.py`](https://github.com/sipkigroup/witness/blob/main/python/deus_witness/review.py), [`deleted.py`](https://github.com/sipkigroup/witness/blob/main/python/deus_witness/deleted.py). `review` keeps one small file for its next run, `~/.config/deus-witness/review-last-check.json`; `--no-save` keeps none. Then run it with the network forbidden (macOS); it finds the same:

```
sandbox-exec -p '(version 1)(allow default)(deny network*)' uvx --offline deus-witness review
```

## How often they miss

**`review`.** Measured on 186 public Claude Code sessions from 152 developers. Our labelling calls 110 of its 148 findings important; 85 of those are publishing (pushes, pull requests), which you may not call important. The other 38 are debatable or noise. It missed 22 of the 121 important kinds. An AI, not a person, labelled the sessions before the run. On 106 public reports of harm by Claude Code where the command is known, it put 48 among its findings and named 7 more below them; 51 it did not show. We built those histories from the reports ourselves, 35 of them from Windows, and added databases and git after seeing what it had missed. It missed most often harm inside scripts that were run, deletes whose path the command does not name, and deletes inside the project.<br>**`deleted`.** We rebuilt 20 public reports of lost files, none from Windows, where the command is known: in 10 it named exactly what was gone, by our count. Expect less in life: with a deleted home folder the history may be gone too. How often text can be returned, we have not measured.

## A separate part: questions on your phone

The same package holds a Claude Code hook and plugin and an MCP proxy: the agent waits before a risky step and you answer with your passkey, on your phone too. **This part works through our server** (Sipki LLC) and needs an account: the command line, the file paths and the text being written go there. The two commands above do not use it. [Set it up, turn it off, every limit](https://github.com/sipkigroup/witness/blob/main/docs/hosted.md) · [Settings of the hook, proxy and SDK](https://github.com/sipkigroup/witness/blob/main/docs/client.md)

## It was wrong, or you are stuck

[Open an issue](https://github.com/sipkigroup/witness/issues) (public), ask the [Telegram bot](https://t.me/DeusWitnessBot?start=help-review) or write to support@sipkigroup.com; [a security hole](https://github.com/sipkigroup/witness/blob/main/SECURITY.md). Unknown command `deleted`? It needs 0.2.129, on Windows 0.2.130: `uvx deus-witness@latest deleted`. No `uvx`? [One small file](https://witness.sipkigroup.com/deleted.html#light), nothing to install (Python 3.9+), or [uv](https://docs.astral.sh/uv/). Early (0.x), no outside audit. Apache-2.0, Sipki LLC, New York; not affiliated with Anthropic.
<!-- /review-top -->
