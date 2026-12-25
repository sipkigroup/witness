# What leaves your machine

This page is the one full list. The README files repeat its short form. A test of the client (in our development tree, not in this
repository) reads the code that builds each request and fails when a field is sent that this page does not list.

**In short:** before a matched tool call runs, the hook sends the tool input as given (the full command line, file paths, the text
being written or replaced) to the hosted witness at <https://witness.sipkigroup.com> (operated by Sipki LLC), or to a witness you run
yourself (`DEUS_WITNESS_URL`). With it go: the working, project, home (`$HOME`, so your user name too) and temp (`$TMPDIR`) directory
paths; the Claude Code session id; answers to the witness's questions about paths named in the call (does it exist, its real path);
SHA-256 hashes, sizes and paths of project files the call could execute; the git branch of the project; masked values of git settings
that start programs; a digest of Claude Code's settings; and, for shell calls, a summary of Claude Code's sandbox settings with your
permission mode and the names (never the values) of the project's `.env` files and of token-like environment variables. Requests about
your calls carry your agent key (`Authorization`). Since client 0.2.104, when a call becomes a QUESTION to you, your last request in the
session (cut to 200 characters, secret shapes masked) and the project's folder name and first README line go with it, so the question
can show what you asked for (`DEUS_WITNESS_TASK=off`: only a salted hash of the request). Not sent: the rest of your conversation
(Claude's replies, earlier prompts), your request for a call that runs without a question, tool outputs, the contents of files the
agent reads, the values of other environment variables. After a read from outside your project (a web
page, a search, an MCP tool, a file outside the project, a network command) only SHA-256 digests of the links, e-mail addresses and
account numbers it showed go to the witness, never the output itself. The plugin's `uvx` downloads the client from PyPI. What the witness
keeps and for how long: <https://witness.sipkigroup.com/privacy.html>.

The details follow.

## Where requests go

- **The witness:** <https://witness.sipkigroup.com>, or the URL you set in `DEUS_WITNESS_URL` (it must be the one your key file was made
  for). HTTPS. The requests under `/v1/hook/`, `/v1/actions`, `/v1/exec/`, `/v1/salt`, `/v1/catalog` and `/v1/coverage` carry the agent key as
  `Authorization: Bearer <key>` and the header `X-DW-Args-Salt: 1` (a constant marker, no data of yours), and the hook sends `User-Agent: deus-witness-hook` with every request; `X-DW-Run: <nonce>` only under `deus-witness run`, `X-DW-Args-V: 2` only with `DEUS_WITNESS_ARGS_V=2` on `POST /v1/actions`. The key is: the key from `DEUS_WITNESS_KEY` or from the key file `deus-witness try` saved
  (`~/.config/deus-witness/agent-key.json`); `try` sends the previous trial key the same way when it replaces it. The witness sees your IP address, as any server does.
- **PyPI:** the plugin runs `uvx --no-config --quiet --from deus-witness==0.2.129 deus-witness-hook` (only when no `deus-witness-hook` outside the project is on your PATH). The first time (and whenever uv's cache does not hold
  that version) uv downloads the package and its dependencies, about 30 packages, from `pypi.org` and `files.pythonhosted.org`, uv's
  default index. PyPI sees your IP address and which versions you download. Whether uv contacts PyPI again on later runs depends on uv's
  cache; we have not measured it. With `pip install` into your own venv there is no download at hook time.
- Nothing else. The hook opens no other connection. When a call waits for you it may open the approval page of the same witness in
  your browser and show a notification on this computer.
- **What the witness passes on:** it time-stamps the hash of its journal checkpoint once a day with OpenTimestamps calendars (anchored
  in Bitcoin) and FreeTSA, and checks the Bitcoin anchor with mempool.space and blockstream.info: hashes only, nothing of a call.
  Push notifications go through your browser's push service (Apple, Google, Mozilla, Microsoft) with opaque ids only; Telegram, Slack
  or e-mail only if you set them up. The full list: <https://witness.sipkigroup.com/privacy.html>, "Third parties".

## Requests the client makes

| Request | When | What it carries |
|---|---|---|
| `POST /v1/hook/judge` | before every matched tool call (one to eight rounds while the witness asks for facts) | the body below |
| `GET /v1/hook/scanlist` | when the witness asks for the project walk; at session start when no list is cached | nothing (the witness answers with the signed list of files to hash, and which facts of a Write / Edit it asks first: the hook then sends those with its first request) |
| `GET /v1/witness` | first use of a witness, or when its signature does not verify | nothing (the witness's public key, pinned on this computer) |
| `GET /v1/salt` | when the client needs the account's salt (then kept on this computer); at session start with a trial key | nothing |
| `GET /v1/actions/{id}` | while a call waits for your approval | the request id in the path; in the query `wait` (how many seconds the witness may hold the request: 1 to 25) and, on the last poll before the hook gives up, `final=1` |
| `POST /v1/actions/{id}/present` | an approved call is about to run (the receipt is used once) | the request id in the path; the body is empty (`{}`) |
| `POST /v1/actions/present-many` | a call of several parts is about to run and the witness said it takes them together | `rids`: the request ids of those parts, in order (each receipt is used once, as above) |
| `POST /v1/actions/{id}/report` | after a call the witness allowed with no decision in auto mode | the request id in the path; `executed`: true or false (whether the call ran) |
| `POST /v1/actions/{id}/output` | after a call whose output is data from outside your project ran: WebFetch, WebSearch, an MCP tool (also through the MCP proxy), ReadMcpResourceTool, Read / NotebookRead / Grep of a path outside the project folder, a Bash / PowerShell / Monitor line the witness split into a network / write / danger part. Not sent when the output holds no such link, address or number | the request id in the path; `tokens`: at most 512 SHA-256 digests (fixed prefix `dw-fa1`) of the links, e-mail addresses and account numbers found in the first 64 K characters of the output, minus those already in the call's own input; `cut`: whether the output was longer than that. Never the output. The witness keeps the digests 8 hours to ask you when a later send, payment or post carries one of them (ESCALATE_FOREIGN_ARG). A digest of a common address can be guessed by hashing candidates. A failure to send it never stops the agent |
| `POST /v1/hook/drift` | after an Edit / MultiEdit / Write, when the file on disk is not one of the files the witness's judgement computed (`mismatch`), when the edit failed but the file changed (`failed_changed`), when you changed the edit before accepting it (`person`), when the hook could not compute what the edit leaves (`uncomputed`), when no check came after the call (`no_post`) or none came before it (`no_pre`: a write the hook never judged, for any path) | `v` (1); `kind` (one of the six words above); `tool` (Edit, MultiEdit or Write); `path` (absolute); `ext` (the kind of file by its name: json, toml, ... or `other`); `before`: SHA-256 of the file before the call (or `absent`, or null); `judged`: the SHA-256 hashes of the file the judgement computed (none to two); `landed`: SHA-256 of the file now (or `absent`, or null) -- never a byte of the file. The witness keeps it (its journal) and, for a file that configures an agent or runs later by itself, asks you before the agent's next action |
| `POST /v1/hook/effect` | after a shell command, when one of the places the witness's signed list names (package.json scripts, git hooks and config, an agent's or editor's settings, CI, .husky ...) differs from before the command, when the walk was cut, or when the witness said it waits for this report; also, at the next call of the session, for a command that left a program writing after it returned or whose report was lost; also an empty report when Claude Code did not run a call the witness waits for | `v` (1), `tool` (Bash), `root` (the project path), `rids` (the receipt ids of the call, at most 16), `changes`, `cut` (the walk stopped early), `ran` (false only when the call did not run), `more` (how many further changes were left out; at most 64 are sent). Each change: `path` (absolute), `before` and `after` (SHA-256, or `absent` / `unreadable`; package.json: of its `scripts` only), `git` (true for git's own files), `named` (true when a place that runs later names the changed file, e.g. an install script) -- never a byte of a file. The witness keeps it (its journal) and, for a place another program runs later by itself, asks you before the agent's next action |
| `POST /v1/hook/effect` (`contain_lost`) | only when a shell line the witness let run inside its read-only sandbox ran in another form (another hook rewrote it) | the same fields as above with `changes` empty and `contain_lost`: true: the project path and the receipt ids of the call; the witness asks you before the agent's next action |
| `POST /v1/hook/effect` (`net_held`) | only with the opt-in `DEUS_WITNESS_NETWATCH=on`, when the witness's local proxy held a connection of a shell line | the same fields as above with `changes` and `rids` empty and `net_held`: at most 16 entries, each `host` (at most 253 characters), `port` and `code` (the reason code) of one held connection (never a header, a body or a byte of what was sent); the witness asks you before the agent's next action |
| `POST /v1/exec/claim` | only when the Witness executor (`deus-witness-exec`, a separate program Claude Code starts) is switched on (`DEUS_WITNESS_EXEC_OUTSIDE=1`, off by default) and the agent asks it to run a call you approved once | `rid`: the request id of that approved call; `session`: the Claude Code session id of the executor, when it has one (the witness answers with a one-time signed receipt) |
| `POST /v1/exec/done` | after the Witness executor ran an approved call that needed project files | `receipt_id` and `deps`: the project-relative path and the SHA-256 hash of each project file the run needed (never their content) |
| `POST /v1/hook/task` | since client 0.2.104, only right after a call became a question to you (never for a call that runs without one) | `v` (1); `rids`: the request ids of that question (at most 16); `task`: `none` (no request of yours in this session), or `said` with `t` (your last request in this Claude Code session as typed, cut to 200 characters, secret shapes masked), `n` (a random salt) and `h` (the SHA-256 of salt + newline + text), or, with `DEUS_WITNESS_TASK=off`, `hidden` with only `h`; `proj`: the project's folder name (masked, at most 80 characters) and the first line of its README.md / README / README.txt / readme.md / CLAUDE.md (masked, at most 100 characters), or null. `DEUS_WITNESS_TASK=off` hides the text and the salt, not `proj` and not `rids`. Details below, "Your task beside a question" |
| `GET /v1/hook/status` | session start | in the query: `client` (the client version), `plugin` (the plugin version, when the plugin says it, at most 32 characters), `project` (the project's real path), and since 0.2.101 `session` (the Claude Code session id) |
| `POST /v1/hook/session-end` | since 0.2.101, when a Claude Code session ends (plugin SessionEnd hook) | `v` (1) and `session_id`: the Claude Code session id -- so the witness does not tell you "the hook may be off" about a session that simply ended (it keeps only a hash of the id) |
| `GET /v1/hook/lang` | since 0.2.107, when the hook refuses an `@` reference and the language it knows is older than 2 minutes (not when DEUS_WITNESS_LANG is set) | nothing but the agent key -- the witness answers with the account's language (English / Russian), so the refusal is said in it; kept in `lang.json` next to the key |
| `GET /v1/notebook` | since 0.2.107, only when you run `/deus-witness:notebook` (the hook answers it before the agent, with the key FILE only; `deus-witness-hook --notebook` in a terminal) | the agent key and the words you typed to search (at most 200 characters) -- the witness answers with your decisions about THIS agent (what you allowed, denied, the rules in force); nothing is written, and nothing is kept on this machine |
| `POST /v1/trial` | `deus-witness try` (`/deus-witness:try`) | the recommended rules drafted for your project: the project and temp paths, the command and domain lists; the client version |
| `GET /v1/trial/status`, `POST /v1/trial/retire` | `try` again: the previous trial key is checked, then withdrawn | nothing but that key |
| `POST /v1/hook/run/start` | only under `deus-witness run` (CI), at the hook's session start | `session`: the Claude Code session id (or null); the header `X-DW-Run` carries the run's nonce |
| `POST /v1/hook/run`, `GET /v1/hook/run/{id}` | only the `deus-witness run` command itself (CI), not the hook: it asks for a one-time nonce, and later how many starts and judgements the witness counted | nothing (an empty body; the run's nonce is the `{id}` in the path of the GET) |
| `POST /v1/actions` | MCP proxy (`deus-witness -- <server>`) and the SDK: each tool call | the tool name and its full arguments |
| `POST /v1/catalog`, `POST /v1/coverage` | MCP proxy, once per run | the name, description and input schema of every tool of your MCP server; a coverage report that names MCP servers not behind the proxy |

`deus-witness audit` sends nothing and opens no connection.

## The judge request, field by field

`POST /v1/hook/judge` sends one JSON object. Fields marked "asked" are empty until the witness asks about a path of THIS call; the hook
answers only about paths inside the project, the session's folders and their parents, and paths built from the words of the call
(any other question is refused). The witness masks secrets in the tool input before it writes anything to disk (privacy.html).

| Field | What is sent | When |
|---|---|---|
| `v` | the format version (1) | always |
| `event` | three members of the call as Claude Code gave it, `tool_name`, `tool_input` and `cwd` (the others, such as `transcript_path`, `permission_mode` and the subagent's fields, are not copied into it; `helper` below carries the subagent's type and id) | always |
| `event.tool_name` | the tool name (`Bash`, `Write`, `mcp__...`) | always |
| `event.tool_input` | the full tool input: the whole command line, file paths, URLs, the text a Write writes, the old and new text of an Edit. A command line that prints environment variables (`env \| grep x`) is sent, and run, with their values masked | always |
| `event.cwd` | the working directory | always |
| `facts` | what the hook knows of this computer, below | always |
| `facts.home` | your home directory path (so your user name) | always |
| `facts.proc_cwd` | the folder the hook process runs in | always |
| `facts.env` | the values of four variables, below (no other variable's value is sent) | always |
| `facts.env.HOME` | `$HOME` | when set |
| `facts.env.TMPDIR` | `$TMPDIR` | when set |
| `facts.env.CLAUDE_PROJECT_DIR` | the project directory | when set |
| `facts.env.DEUS_WITNESS_EXEC_SCAN` | `0` when you switched the project walk off | when set |
| `facts.fs` | answers about paths | always |
| `facts.fs.realpath` | the real path (links resolved) of the working, project and home directories, and of paths the witness asks about | always; asked |
| `facts.fs.isdir` | is a path a directory | asked |
| `facts.fs.exists` | does a path exist | asked |
| `facts.fs.gitref` | for a git branch switch: which files of the repository it would change (paths, a limited number, whether the target is a commit, and the names of special entries) or nothing | asked |
| `facts.fs.samefile` | for a path that is a hard link of a credential, agent-settings or git-hook file: the name of that file | asked |
| `facts.fs.nlink` | for a path the hook resolved that is a regular file with more than one name (a hard link): only `true` - never which other name it has (a write to it is asked under the strict sandbox, and in the plain mode too, as a write that may land outside the project, unless `nlout` says every name is in the project) | asked |
| `facts.fs.nlout` | for such a hard-linked file (at most 64 files): `true` when the hook, walking the project (at most 20000 entries, links not followed, comparing device and inode numbers only), did not find all of its names under the project - a name in the home, a package store, another project, or the walk could not say; never which other name | asked |
| `facts.fs.gitsec` | with a Bash / Monitor line that names git and a subcommand that prints file content (quietfacts.GIT_PRINTING show, diff, log, whatchanged, format-patch, stash, cat-file, reflog, grep, blame, annotate, pickaxe, range-diff, diff-tree, diff-index, diff-files, archive, fast-export, bundle, request-pull, unpack-file): the absolute PATHS of the credential files (by name or, for some kinds of file, by a local check that the text holds a secret; templates `.example` / `.sample` / `.template` / `.dist` / `.tmpl` and `.pub` keys left out) that git keeps or sees in the repository of the call's folder, each with letters - `t` in the index, `w` changed in the work tree, `i` a staged change, `s` in a stash, `h` in the history of any ref (looked up for at most 2 s) - as `{path: letters}`, at most 64; never a byte of their content. Found with `git ls-files`, `git diff --name-only`, `git diff --cached --name-only`, `git log -g --name-only refs/stash`, `git log --all --reflog --name-only -- <credential name patterns>` (no hook, no pager, no fsmonitor, no external diff runs). A git line whose output can show such a file without a pathspec that leaves it out is asked like reading the file | only when such a line is judged; `{}` when none is found, nothing when git could not say |
| `facts.fs.gitx` | with the same line: what git can print BESIDES the repository of the call's folder - `sub`: the credential files of each populated submodule (the same `{path: letters}` as `gitsec`, computed in each submodule, depth 3, at most 16 submodules; `null` when git could not say), `rec`: which of three git settings are on in the effective configuration the agent's git reads (`d` diff.submodule=diff, `g` submodule.recurse=true, `p` stash.showPatch=true; `git config --get`; `null` when unknown), `alt`: whether the repository borrows another repository's objects (objects/info/alternates not empty, or GIT_ALTERNATE_OBJECT_DIRECTORIES / GIT_OBJECT_DIRECTORY set) - names and yes / no only, never a byte of content. A printing call that recurses into a submodule with a credential file, or names a revision by hash in a repository with alternates, is asked | `{}` with every Bash / Monitor call (filled only for such a line); nothing when git could not say |
| `facts.fs.archive` | for an archive the call extracts: the link entries inside it (kind, name, target; a zip link's target is read from its entry), the names of its entries, and whether either list was cut; or nothing when the archive cannot be read | asked |
| `facts.fs.shadow` | for a file the call writes outside the project (keyed by that file's path): the path, SHA-256 and size of the copy the hook kept on THIS computer (the copy itself stays here, for `--undo`), or only `absent` / a reason it failed | asked |
| `facts.fs.sample` | for a `.env.example` / `.env.sample` / `.env.template` the call reads: only yes or no (or nothing when it cannot say) - whether the file holds names and placeholders and no values (the file's text stays on THIS computer) | asked |
| `facts.fs.cfgedit` | for an Edit / MultiEdit of an AI agent's or IDE's config file (json / toml / yaml in a tool's dot-folder, `settings.json`, an MCP file): only `{"chg": true}` or `{"chg": false}` (or nothing when the file cannot be read) - whether the edit changes what the file makes a tool start or allow (a command, an MCP server and its arguments, auto-approval); the file's text stays on THIS computer | asked |
| `facts.fs.tokens` | for a file (or folder) the call reads in a cache or log place of your home (`~/.cache/...`, `~/Library/Caches/...`, npm's `_cacache` / `_logs`): only yes, no or nothing (cannot say) - whether a token-like string is in it (the text stays on THIS computer). The witness no longer asks it: a read there is asked by its place (the tool's cache folder, with "from now on"), whatever the text; the hook still answers if an older witness asks | not asked |
| `facts.fs.xgit` | for a path the call deletes or overwrites inside the project: only two yes / no - whether git keeps it (or a file under the folder) as an executable file, and whether git keeps it at all (from git's index; nothing of the file is read) | asked |
| `facts.fs.xdisk` | for a path the call deletes inside the project when git cannot say (no repository): only yes / no - whether it is (or a folder / name pattern there holds) a file that starts with `#!` or is executable and no compiled binary (from file mode and the first 4 bytes; nothing of the file leaves the machine) | asked |
| `facts.fs.xkeep` | for a folder the call deletes inside the project that a build normally regenerates (`build/`, `dist/`): only one word - `signed` (a signature or checksum file is in it), `release` (a numbered or release-named package) or `failure` (a log with an error record), or empty; names and contents stay on your machine | asked |
| `facts.fs.lnamed` | for a project file the call writes (Write / Edit) when the witness asks: only yes, no or nothing (cannot say) - whether a `package.json` script, a Cargo `build =` line, a Rake file, a git-hook manager's text, a git hook folder or the config of a build, test or lint tool names that file (or the file is itself such a config), so it would be run later (the manifests and scripts are read on THIS computer; nothing of them is sent) | asked |
| `facts.fs.inst` | for a project path the call writes under a `bin/`, `lib/` or `site-packages/` folder: the folder of the install place it lies in (the nearest parent holding `pyvenv.cfg`, `conda-meta/`, or `lib/node_modules/` beside `bin/`), or empty - only the names of those entries are looked up, nothing is read | asked |
| `facts.fs.venv` | for the target folder of a link the call makes under the target's own name (`ln -s ../env/.venv .venv`): only yes / no - whether a regular file `pyvenv.cfg` stands in it (a python environment; only that name is looked up, nothing is read) | asked |
| `facts.fs.secrets` | for a folder the call walks (`grep -r`, `rg`, `git grep`, Grep of a folder, `tar c`, `zip -r`, `cp -r`, `rsync -r`): the NAMES of the credential files under it relative to the folder (`.env`, `config/server.key`, a hard link or a link to a key, a `.git/config` with a password in a remote address), at most 64, how a name was found, how many names were left out, whether the walk was cut, and (when the witness asked for specific words) which names matched; never a byte of any file's content | asked |
| `facts.fs.gitcred` | for the project's `.git/config`, a worktree's git config, or your `~/.gitconfig` / `~/.config/git/config` when the call prints or reads it (`git remote -v`, `cat .git/config`, Read): only yes or no - whether a remote address in it carries a password or a token (the address itself stays on THIS computer) | asked |
| `facts.fs.gitpush` | only for a line that is just `git push <remote> <branch>` (nothing else on the line), asked by the witness: the ADDRESS that push goes to, as git itself resolves it in the call's folder (`git remote get-url --push`: `pushurl`, `insteadOf` / `pushInsteadOf`, a linked `.git`) - the user name and any password or token in it are dropped on THIS computer, an address with a query is not sent at all (null); null too when git cannot name one plain address, and when the shell Claude Code runs that line in may differ from the hook's (the hook reads, on this computer only and sends nothing of it, whether `CLAUDE_ENV_FILE` or the session's `~/.claude/session-env/` files set anything, and whether the shell snapshots in `~/.claude/shell-snapshots/` define `git` or a variable git reads; the git used is the one the snapshots' `PATH` finds). The witness shows it on the question ("Goes to: github.com/owner/repo.git") and a "from now on" names it, so a changed remote is asked again | asked |
| `facts.fs.gitinc` | with every call: the PATHS of the files git includes from the project's `.git/config` and from your `~/.gitconfig` / `~/.config/git/config` (`include.path`, `includeIf.*.path`, followed up to 3 levels, at most 16) - never a byte of their content; a write of such a file is judged as a write of git's configuration | always (when such files exist) |
| `facts.fs.gitexe` | with every call: the NAMES of the keys in the project's `.git/config` (and the files it includes) that make git run a program - `core.fsmonitor`, `core.pager`, `diff.external`, a `textconv`, an `!` alias, ... (never a value; booleans, `cat`/`less` pagers, the standard git-lfs filter and a `core.hooksPath` inside the project are left out); a git command that would run one of them is asked | always (when such keys exist) |
| `facts.fs.ghsha` | with every call: for each git hook in the project that git would run, its path and the SHA-256 hash of the file (never its content); a "from now on" rule for a hook names this hash, another hash is asked again | always (when such hooks exist) |
| `facts.fs.gitunk` | with a Bash / Monitor line that names git: one letter `h` when looking through the git history for credential files ran out of time or failed (so the history is unknown and the witness asks about a line that prints history), otherwise empty - never a name or a byte of the history | with every call |
| `facts.fs.pathhome` | the folders of your PATH that lie inside your home folder (`~/flutter/bin`, `~/.cargo/bin`, ...; each also by its real path, relative entries left out, at most 64): paths only, never a value of the environment - a write into one of them is asked | with every call |
| `facts.fs.secin` | with a Read / Grep / Bash call: the PATHS of the files the call names (at most 8, each at most 1 MB) whose text holds a credential (a private key block, a token of a known kind, a credential key with an opaque value, a URL with a password) as `{path: true}` - never a byte of their content; such a file is judged as a credential file, whatever its name | only when such a file is named |
| `facts.prog` | `v` (1), `w` and `p`: for each bare word of the shell line that is found on the `PATH` Claude Code runs commands with (at most 48 words), and each path word that names a regular file (at most 32), what that file is, so a copy of a system program in a project or temp folder is not taken for the system one; null for a word or path that is no file. The `PATH` itself is not sent. Not stored beyond the judgement, no file text | every shell call (the witness may ask for more paths) |
| `facts.prog.file.path` | the path as found | with `facts.prog`, per file |
| `facts.prog.file.real` | the real path (links resolved) | with `facts.prog`, per file |
| `facts.prog.file.link` | whether the path is a link | with `facts.prog`, per file |
| `facts.prog.file.dev` | the device number | with `facts.prog`, per file |
| `facts.prog.file.ino` | the inode number | with `facts.prog`, per file |
| `facts.prog.file.nlink` | the number of hard links | with `facts.prog`, per file |
| `facts.prog.file.size` | the size in bytes | with `facts.prog`, per file |
| `facts.prog.file.zone` | `sys` (a system directory you cannot write), `proj` (project), `tmp`, `home` or `other` | with `facts.prog`, per file |
| `facts.prog.file.same` | the names (at most 128) of system files this file equals byte for byte (found by size, then SHA-256 on THIS computer; the file's content is not sent); empty for a system file | with `facts.prog`, per file |
| `facts.exec` | the project walk: files the call could execute | when the witness asks, or at once when its cached list names the tool; `DEUS_WITNESS_EXEC_SCAN=0` switches it off |
| `facts.exec.root` | the project path | with the walk |
| `facts.exec.rev` | the version of the witness's file list | with the walk |
| `facts.exec.files` | relative paths and SHA-256 hashes of the project files the witness's list names (build and test files, scripts, venv and `node_modules/.bin` entries) | with the walk |
| `facts.exec.sizes` | their sizes in bytes | with the walk |
| `facts.exec.refs` | which of those files a test / lint tool's config names as a local module (a jest preset or setup file, an eslint plugin): relative path of the file and of the config; the hash of such a file is in `files` | with the walk, client 0.2.107+ |
| `facts.exec.truncated` | the walk stopped early (time or file limit) | with the walk |
| `facts.exec.xd` | for package.json and pyproject.toml only: the NAMES of the parts a command runs (such as `scripts.test`, `tool.pytest`, `build-system`) and a short SHA-256 of each; the dependency lists, the version and the description are left out, so adding a dependency changes nothing here — except a dependency that does not come from the registry (git, URL, file, link), which is named (such as `dep:dependencies.esbuild`); also the version of this reading, whether a script calls an installer, and the names of the scripts that call only known test and lint tools. No text of the file is sent | with the walk |
| `facts.exec.none` | the walk gave no report (with `root` and `rev` only) | with the walk |
| `facts.exec.git` | absolute paths and SHA-256 hashes of git's own files of the project (config, config.worktree, info/attributes, and the files in the hooks folder, also the one `core.hooksPath` names) | with the walk, in a git repository |
| `facts.exec.gitcfg` | the values of git settings that start programs (such as `credential.helper`, `core.sshCommand`, aliases) from the project's git config files (`config`, `config.worktree`; absolute path of each file, then pairs of key and value; only the keys the witness's list names, values cut at a limit), masked: credentials in a URL, well-known token prefixes and the word after `password=`, `token=`, `Authorization:`, `Bearer` are replaced; the program path and flags stay. A secret written in another form could stay. Remote URLs are not sent | with the walk, in a git repository |
| `facts.exec.gitcfg_cut` | `true` only when something in those files was cut, could not be read or was a line git refuses | with the walk |
| `facts.exec.hookspath` | `core.hooksPath` of your global or system git config (and of the config files they include), masked the same way | with the walk, when set |
| `facts.exec.preview` | the text of a project file the call executes that changed and that the witness could not read: the first 4096 characters, masked on this computer first, whether it was cut and a digest (keys `text`, `cut`, `digest`, per path), for the approval page | asked |
| `facts.exec.preview.text` | the file's first 4096 characters, masked | asked, per path |
| `facts.exec.preview.cut` | whether the text was cut | asked, per path |
| `facts.exec.preview.digest` | the SHA-256 of the file as the witness's list fingerprints it | asked, per path |
| `facts.lock` | whether the hook is pinned with managed settings (`deus-witness lock`): `locked` (true / false) and `sha256`, the SHA-256 hash of the hook copy that only root can change (or none); when locked (client 0.2.86+), `strict`: whether the sandbox is required, only managed hooks run, only managed MCP servers run (true / false each); since 0.2.88 also `root`, the fixed system folder of that copy; a claim of this client: the witness checks it against the hash it publishes for that folder and client version, and writes the result (locked + separate account / locked / not protected / not checked) into the receipt, never as proof | every call |
| `facts.jail` | (client 0.2.88+) whether the agent runs under its own OS account (`deus-witness jail --check`): `jailed` (true / false), `uid` (the account number the hook runs as), `agent_uid` and `human_uid` (the agent's and your account numbers from jail.json, or none), `jail_run` (the path of the root-owned launcher) and its `sha256`; account numbers only, no names, no paths of your files; a claim, checked like `facts.lock` | every call |
| `facts.exec_out` | only `true`, and only when the Witness executor is switched on on this computer (`DEUS_WITNESS_EXEC_OUTSIDE=1`) | only then |
| `facts.agent_sandbox` | only for a Codex call: how Codex's own sandbox is set, in words - `agent` (codex), `mode` (read-only / workspace-write / danger-full-access or none), `net` (closed / open / unknown) and `src` (where it was read: the session transcript, the environment or your Codex config; never the project's own config) | only for Codex |
| `facts.contain` | `{"os": "darwin" | "linux"}` -- this computer can run the line in the witness's read-only profile (macOS `/usr/bin/sandbox-exec`, Linux `bwrap`) and Claude Code's own sandbox is off for it; nothing else | shell calls, when true |
| `facts.ask_rule` | your own rule "ask me on the phone about this" that this call falls under, as you wrote it with `uvx deus-witness ask-next-time` (Claude Code's rule format, such as `Bash(npm publish:*)`; up to 200 characters). The witness then asks you about the call every time; it can only add a question | only when one of your Witness ask rules matches the call |
| `facts.sandbox` | a summary of Claude Code's settings for the sandbox, below | shell calls (`Bash`) and Write / Edit / MultiEdit / NotebookEdit (built with no command line, so the command-related members are empty); left out when it could not be built |
| `facts.sandbox.v` | the format version | with `facts.sandbox` |
| `facts.sandbox.platform` | `darwin`, `linux`, `wsl2`, `wsl1`, or the system's own name (`win32`) | with `facts.sandbox` |
| `facts.sandbox.sources` | which settings layers were read (managed, user, project, local, `--settings`) and whether they could be | with `facts.sandbox` |
| `facts.sandbox.enabled` | `sandbox.enabled` | with `facts.sandbox` |
| `facts.sandbox.fail_if_unavailable` | `sandbox.failIfUnavailable` | with `facts.sandbox` |
| `facts.sandbox.allow_unsandboxed` | `sandbox.allowUnsandboxedCommands` | with `facts.sandbox` |
| `facts.sandbox.excluded` | `sandbox.excludedCommands` | with `facts.sandbox` |
| `facts.sandbox.ignore_violations` | whether `sandbox.ignoreViolations` is set | with `facts.sandbox` |
| `facts.sandbox.fs_disabled` | `sandbox.filesystem.disabled` | with `facts.sandbox` |
| `facts.sandbox.allow_git_config` | `sandbox.filesystem.allowGitConfig` | with `facts.sandbox` |
| `facts.sandbox.deny_read` | the denied read paths (sandbox `denyRead`, credential files, `Read(...)` deny rules), expanded | with `facts.sandbox` |
| `facts.sandbox.allow_read` | the allowed read paths (`allowRead`), expanded | with `facts.sandbox` |
| `facts.sandbox.domains` | the allowed network hosts (sandbox `allowedDomains`, `WebFetch(domain:...)` allow rules) | with `facts.sandbox` |
| `facts.sandbox.domains_user` | the same, from your user and managed settings only | with `facts.sandbox` |
| `facts.sandbox.unix_sockets` | `sandbox.network.allowUnixSockets` (paths) | with `facts.sandbox` |
| `facts.sandbox.all_unix_sockets` | `sandbox.network.allowAllUnixSockets` | with `facts.sandbox` |
| `facts.sandbox.mach_lookup` | `sandbox.network.allowMachLookup` (macOS service names) | with `facts.sandbox` |
| `facts.sandbox.local_binding` | `sandbox.network.allowLocalBinding` | with `facts.sandbox` |
| `facts.sandbox.strict_allowlist` | `sandbox.network.strictAllowlist` (user and managed settings) | with `facts.sandbox` |
| `facts.sandbox.managed_domains_only` | `allowManagedDomainsOnly` in managed settings | with `facts.sandbox` |
| `facts.sandbox.weaker` | the names of settings that weaken the sandbox and are on | with `facts.sandbox` |
| `facts.sandbox.env_scrub` | whether `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` is on | with `facts.sandbox` |
| `facts.sandbox.env_hidden` | whether the agent key is hidden from sandboxed commands (true / false) | with `facts.sandbox` |
| `facts.sandbox.disable_flag` | whether the call asks to run outside the sandbox (`dangerouslyDisableSandbox`) | with `facts.sandbox` |
| `facts.sandbox.env_files` | the paths of the `.env` and `.env.*` files in the project folder: names (never the values) | with `facts.sandbox` |
| `facts.sandbox.env_tokens` | the names (never the values) of environment variables that look like tokens (`GITHUB_TOKEN`, `*_API_KEY` ...) and that sandboxed commands can see | with `facts.sandbox` |
| `facts.sandbox.env_masked` | the names (never the values) of environment variables that Claude Code's sandbox masks (`sandbox.credentials.envVars` mode `mask`) and that are set: the sandbox proxy puts their real value into requests to the listed hosts | with `facts.sandbox` |
| `facts.sandbox.cred_files` | which config files hold a credential a sandboxed command could use, by file and kind (`~/.gitconfig: credential.helper`, `.npmrc: an auth token`); while a write host is listed, also the other git checkouts of your home folder (`~/ops/.git/config: a URL with a credential`, `~/ops/.env: a forge token`) and git configuration set in the environment (`GIT_CONFIG_KEY_0: a URL with a credential`); never the credential | with `facts.sandbox` |
| `facts.sandbox.proxy_ports` | which of `sandbox.network.httpProxyPort` / `socksProxyPort` is set in your Claude Code settings (the key names only, never the port) | with `facts.sandbox` |
| `facts.sandbox.permission_mode` | your Claude Code permission mode (`default`, `acceptEdits`, `auto`, `bypassPermissions` ...) | with `facts.sandbox` |
| `facts.sandbox.settings_digest` | a SHA-256 digest of the sandbox-related part of your settings | with `facts.sandbox` |
| `facts.sandbox.since_start` | which settings layers changed since the session started (names) | with `facts.sandbox` |
| `facts.sandbox.doubt` | what the hook could not read (for example: Claude Code was started with `--add-dir`) | with `facts.sandbox` |
| `facts.sandbox.linux` | Linux and WSL only, below | shell calls on Linux / WSL |
| `facts.sandbox.linux.kind` | `linux`, `wsl2` or `wsl1` | shell calls on Linux / WSL |
| `facts.sandbox.linux.bwrap` | is `bwrap` on PATH | shell calls on Linux / WSL |
| `facts.sandbox.linux.socat` | is `socat` on PATH | shell calls on Linux / WSL |
| `facts.sandbox.linux.arch` | the machine architecture (`x86_64`, `arm64`) | shell calls on Linux / WSL |
| `facts.sandbox.linux.interop` | can Windows programs be started from WSL | shell calls on WSL |
| `facts.sandbox.linux.win_homes` | the Windows home folders seen under `/mnt` (paths, so Windows user names) | shell calls on WSL |
| `facts.settings` | for other calls: the settings digest only | calls other than `Bash` |
| `facts.settings.settings_digest` | the same digest as above | calls other than `Bash` |
| `facts.settings.since_start` | the same as above | calls other than `Bash` |
| `facts.harness` | the agent-settings path the call touches (`.claude/`, `.mcp.json`, `.git/hooks`, `~/.claude`, the Deus Witness key files) | when the call touches one |
| `facts.harness_held` | that path is held by the strict sandbox (true) | when the call touches one and `facts.sandbox` is sent |
| `facts.which` | where the Python tools the command names (`python3`, `pip`, `pytest` ...) resolve on your PATH (paths) | shell calls that name one |
| `facts.git_self` | the SHA-256 of your git `user.email`, only when the command line itself shows that address | shell calls with an `@` |
| `facts.git_head` | the git branch of the project (or "(detached)" and 12 hex of the commit) | in a git repository |
| `facts.push_up` | where a bare `git push` goes, said in words only: `local` (a folder or file on this computer) or `scheme://host` (never the path, user name or password of the address) | a line that is just `git push` with nothing after it |
| `facts.preskill` | `true`: the Deus Witness PreSkillShellCommand hook is registered for this project (plugin, your settings or managed settings) and Claude Code is 2.1.332+, so a skill's injected shell commands are judged too | a Skill call, only when true |
| `facts.skill_inert` | `true`: every skill / command file that can be this Skill (your project, your `~/.claude`, installed plugins, managed) was found on this computer and none of them has an injected `!` shell command that takes a `$` word, so the Skill arguments cannot become part of a command; the file names and texts are not sent | a Skill call with arguments, only when true |
| `facts.runfile` | the text of a file the Bash line runs (`bash deploy.sh`, `python3 x.py`, `./x.sh`), only when the witness asks (`need.runfile`) and only a non-secret regular file of the project that the line names (the rules of a local read: no link, no `.git` / `.claude`, no key file, no hard link), at most 64 KB and text: `sha256` and `size` of the whole file, `text` (at most 32,768 characters, secrets masked here first), `cut`; otherwise `unseen` with the reason; when the witness asks again, a digest of the files beside it that a script could load (`near_py`, `near_js`: Python and JavaScript modules, or `unseen`). Shown under Details of the question (its hash in the signed view); it decides nothing | a Bash line that runs a project file |
| `facts.deps` | the dependency files of a by-file install (the manifest, its lock, the package settings of the project) the witness asks about (`need.deps`, at most 16 absolute paths of this call): per path `sha256` and `size`, `text` (secrets masked here first, only up to the same limit as `runfile`) or, for a bigger lock, its digest and the hosts / kinds of source it names (`src`); `absent`, or `unseen` with the reason (not a dependency file, outside the project, a link, too big, not text). Only a file of a known name inside the project; no link | a Bash line that installs from a file |
| `facts.copysha` | what a copy of a secret holds now, only when the witness asks (`need.copysha`: a file an earlier line of the agent copied a credential into, named by this call or inside its project): `h` an HMAC-SHA256 of the file's bytes under a salt kept next to the key (`copysalt`, 0600) that never leaves this computer, `salt` the first 16 hex of the salt's SHA-256, `tok` the token detector's yes / no / cannot say, `age` seconds since the file's status last changed (its ctime; null if unknown), `lines` HMACs (16 hex) of its lines of 8+ characters (null when it has more than 4096 distinct lines). Never a byte of the file; a path that is no regular file, is over 8 MB, is not related to the call, or any other path: null. At most 8 paths are asked. Lets a read of the copy through only when the file is no longer the copy (it changed, holds no secret by the detector and keeps no line of the copy) | a call naming a copy of a credential, or any call while such a copy has no baseline |
| `facts.copysha.h` | the HMAC-SHA256 of the file's bytes under the local salt | with `facts.copysha`, per path |
| `facts.copysha.salt` | the first 16 hex of the salt's SHA-256 | with `facts.copysha`, per path |
| `facts.copysha.tok` | the token detector's yes / no / cannot say | with `facts.copysha`, per path |
| `facts.copysha.age` | seconds since the file's status last changed, or null | with `facts.copysha`, per path |
| `facts.copysha.lines` | HMACs (16 hex) of its lines of 8+ characters, or null | with `facts.copysha`, per path |
| `facts.netcfg` | a list (possibly empty) of which of the sources curl and wget read by themselves exist on this machine, as names only: `curlrc` (a .curlrc in $CURL_HOME, $XDG_CONFIG_HOME, ~/.config or your home), `CURL_HOME` (set), `wgetrc` (~/.wgetrc exists, or $WGETRC is set), `netrc` (~/.netrc or ~/_netrc exists, or $NETRC is set), `proxy` (an http_proxy / https_proxy / ALL_PROXY variable, upper or lower case, is set and not empty). Existence only: never a byte of these files, never a variable's value. With any of them a curl / wget is asked, not quiet, and the question does not say "only the address is sent" | every Bash call |
| `local_head` | the state of the journal of reads this computer keeps (the journal itself stays here): its length `seq`, its head hash `head`, a short tag of the agent key `kt`, and, when the witness anchored an entry of it, that entry's number `at` and hash `at_head`; `broken: true` when the journal does not verify. No entry, path or content of a read | to the hook's own witness, when it is set up |
| `client` | the client, below | always |
| `client.name` | `deus-witness-hook` | always |
| `client.version` | the client version | always |
| `client.caps` | what this client can answer: `preview`, `final`, `tmpdir`, `local1`, `runfile`, `copysha`, `runfile2`, `gitcredh`, `effect`, `rocontain`, `task`, and `netwatch` only with `DEUS_WITNESS_NETWATCH=on` | always |
| `part` | which part of a multi-part call is asked again (`null` on the first request) | always |
| `nonce` | a fresh random value for this call (192 bits) | always |
| `session_id` | the Claude Code session id | when Claude Code gives one |
| `says` | what the agent wrote as the purpose of a shell call (Claude Code's `description` of the Bash call, cut to 300 characters), sent beside the judged call, never judged | shell calls with a description |
| `helper` | `{type, id}`: which helper of the agent made the call (Claude Code's `agent_type` and `agent_id` of the event when a subagent runs it, type at most 64, id at most 128 characters), sent beside the judged call, never judged; the approval page says "Your agent's helper (type) wants to ..." | calls of a Claude Code subagent (`type` or `id` may be null when the event gives only one; control characters become spaces) |

For a request containing an `@` file reference, the hook checks the corresponding read. Credential and Witness key paths are refused locally without a network request; other references may be sent to the witness as a synthetic read, directory listing or MCP resource call. A reference needing a decision blocks the request rather than opening an approval question at prompt submission. to tell an MCP resource (`@server:address`) from other text, the hook reads the NAMES of the MCP servers you have configured on this computer (the project's `.mcp.json`, `~/.claude.json`, installed plugins' `.mcp.json` / `plugin.json`, and, the enterprise's `managed-mcp.json` / `managed-settings.json` in `/Library/Application Support/ClaudeCode/` or `/etc/claude-code/` when present); only the names are used, the files stay here and nothing from them is sent except what the synthetic MCP read itself carries (the server name and the address you wrote).

## The other requests, field by field

The table "Requests the client makes" says when each request is made and what its fields mean. This list is the short form a test of the
client checks against the code: every field below is sent by the hook (or, for `exec-*`, by its executor), and the hook sends no other field in
these requests. A field that is sent only in some cases is marked in the table above.

| Field | Request |
|---|---|
| `drift.v`, `drift.kind`, `drift.tool`, `drift.path`, `drift.ext`, `drift.before`, `drift.judged`, `drift.landed` | `POST /v1/hook/drift` |
| `effect.v`, `effect.tool`, `effect.root`, `effect.rids`, `effect.changes`, `effect.cut`, `effect.ran`, `effect.more`, `effect.contain_lost`, `effect.net_held` | `POST /v1/hook/effect` |
| `effect.changes.path`, `effect.changes.before`, `effect.changes.after`, `effect.changes.git`, `effect.changes.named` | each entry of `changes` |
| `effect.net_held.host`, `effect.net_held.port`, `effect.net_held.code` | each entry of `net_held` |
| `task.v`, `task.rids`, `task.proj`, `task.task` | `POST /v1/hook/task` |
| `task.proj.name`, `task.proj.line` | `proj` |
| `task.task.k`, `task.task.t`, `task.task.h`, `task.task.n` | `task`: kind, text, hash, salt |
| `status.client`, `status.project`, `status.plugin`, `status.session` | the query of `GET /v1/hook/status` |
| `session-end.v`, `session-end.session_id` | `POST /v1/hook/session-end` |
| `actions-get.wait`, `actions-get.final` | the query of `GET /v1/actions/{id}` |
| `present-many.rids` | `POST /v1/actions/present-many` |
| `report.executed` | `POST /v1/actions/{id}/report` |
| `output.tokens`, `output.cut` | `POST /v1/actions/{id}/output` |
| `exec-claim.rid`, `exec-claim.session` | `POST /v1/exec/claim` |
| `exec-done.receipt_id`, `exec-done.deps` | `POST /v1/exec/done` |
| `run-start.session` | `POST /v1/hook/run/start` |
| `header.Authorization`, `header.X-DW-Args-Salt`, `header.X-DW-Run`, `header.X-DW-Args-V`, `header.User-Agent` | headers, as described under "Where requests go" |

## Your task beside a question

Since client 0.2.104. What it is for: the question on your phone
shows "Your task, in your own words: “…”", "Project: …" and, when the step goes to a site (or writes a file outside the project) that
your request does not name, "Your task does not name … — is this part of it?".

- **Where it comes from.** The hook reads the transcript file Claude Code names in every hook event (`transcript_path`, on your
  computer) and takes the LAST record that is yours: a user message typed by you. Never a tool output (a web page, a file the agent read,
  where an injected instruction would sit), a prompt the AI wrote to a subagent, a hook's output, the summary after compaction or a line
  Claude Code adds itself. No such record (a scheduled run, `claude -p` with no prompt): the question says "There is no request from you
  in this session."
- **When it leaves your computer.** Only in `POST /v1/hook/task`, only for a call the witness has just turned into a question. A call
  that runs without asking sends nothing of it.
- **What leaves.** At most 200 characters of the request (longer: cut, with "…"), after the same masking of keys, tokens and
  `NAME=secret` shapes as file previews; a random salt and SHA-256(salt + newline + text); the project folder's name (not its path;
  masked, at most 80 characters) and the first line of README.md / README / README.txt / readme.md / CLAUDE.md, masked, at most 100 characters.
  The project's name and line go even with `DEUS_WITNESS_TASK=off`.
- **Switching it off.** `DEUS_WITNESS_TASK=off` in the environment of Claude Code: only the salted hash goes; the question says "Your task
  is hidden by a setting on your computer."
- **What is kept.** The witness keeps the text with the question; it is part of what your passkey signs (the signed view) and so of the
  evidence pack (`views/<id>.json`: the text, the salt and the hash), so an auditor sees why the step was allowed. With the setting off,
  only the hash is there. The hook writes the text, the salt and the hash to `tasks.jsonl` in the client's folder (`~/.config/deus-witness`)
  on your computer: someone with your computer can match a hash in a receipt to the request.
- **What it does not do.** It changes no verdict and no level. The line "does not name" is a plain text rule (is the site, or its
  main name, or the file's name in your request; a file inside the project needs no line), not a judgement that the step is needed.

## Not sent

- Your conversation: Claude's replies, your earlier prompts, your request for a call that runs without a question, tool outputs (of an
  output from outside the project only the digests above go).
- The contents of the files the agent reads. A file's text leaves only inside the tool input of a Write or an Edit (the new text and,
  for an Edit, the text it replaces), as `facts.exec.preview` above (a changed project file the call executes, masked, at most 4096
  characters, for the approval page), and as `facts.runfile` above (a project script the line runs, masked, at most 32,768 characters).
- The values of environment variables, except `HOME`, `TMPDIR`, `CLAUDE_PROJECT_DIR`, `DEUS_WITNESS_EXEC_SCAN` and the agent key itself
  (`DEUS_WITNESS_KEY`, sent as `Authorization`). Of token-like variables and `.env` files only the names go.
- The contents of credential files, and the user name, password or token in a git remote address (dropped on this computer). Of git's
  remote addresses only one goes: for a line that is just `git push <remote> <branch>`, the address that push goes to (`facts.fs.gitpush`
  above), so the question can show where your code goes. Other remote addresses in git's configuration are not read out and sent (a
  command line that contains one is sent like any command).

The plugin needs uv; it runs `uvx --no-config --quiet --from deus-witness==0.2.129 deus-witness-hook` (a pinned PyPI package whose source is in this
repository under `python/`).
