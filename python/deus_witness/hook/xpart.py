"""r0472 (TRENIE-PROVERKA-0512 p.4): the part of package.json / pyproject.toml that a command RUNS, apart from the dependency bookkeeping.

The problem: `uv add requests` (or the agent's Write that adds a dependency) changes pyproject.toml; package.json changes after `npm install x`.
Both files are executed files (execguard: npm test runs package.json `scripts`, pytest reads [tool.pytest]), so the next `pytest` / `npm test`
the owner allowed "from now on" was asked again (a changed executed file) although nothing it runs changed: only the list of dependencies did.

The law it keeps: a change of what a command RUNS is asked (the agent edits scripts.test, [build-system], [tool.pytest] addopts, a tool
table ...). A change of only the declared dependencies, the version and the descriptive fields runs nothing by itself: a dependency's code
reaches the machine only through an install (npm install / uv sync / uv run / pip install ...), and those commands keep the old rule
(execguard.deps_relevant: for them the whole file counts, as before).

keys(name, data) -> {part: digest16} | None
    the executable parts of the file: each `scripts.<name>` and every other non-descriptive key of package.json; [build-system], each
    project.<key> that is not a dependency list or a description, each tool.<name> table (minus its dependency lists) and every other
    top-level table of pyproject.toml. "!installs" = "1" when any text in those parts calls an installer or a downloader (then a dependency
    change DOES reach what runs: `"test": "npm ci && jest"`). {} = nothing in the file runs. None = cannot tell (does not parse, too big,
    no TOML reader): the file counts as a whole, as before. Names of the parts only, never their text.

r0473 (R0472-ATAKA-0512): closed on doubt, relief only by a white list.
    "!v" = the version of this algorithm (XV): a map of another version (an older hook, a stored map) is compared as a whole file.
    "!installs" stays next to "!many" (a cut of the map never hides it) and is set when the walk of the texts is cut (_texts over 4096).
    "!q:<script>" = "1" for each script of package.json that, with its pre/post scripts and every `npm run` / `yarn run` inside them
    (recursively), calls ONLY known runners that install nothing (jest, vitest, tsc, eslint ...): the witness gives `npm test` the
    relief only when its script is "quiet". sh / bash / make / node <file> / npx / an unknown program / options before an npm
    sub-command / $(...) -> not quiet (asked as before).
    "dep:<list>.<name>" = a dependency whose SOURCE is not the registry (git+..., http(s) URL, file:, link:, github:owner/repo, a path,
    PEP 508 `name @ URL`, a poetry table with git / path / url, [tool.uv.sources]): a part that runs (its change is asked:
    "dependency source changed: dependencies.esbuild"). A registry version range (^4.17.21, >=2, latest) stays inert.

The same file is in the hook (mcp/deus_witness/hook/xpart.py: it adds `xd` = {relative path: keys()} to its report of the executed files)
and here (the server: the text of the agent's Write, LocalFS in tests). A test keeps them byte-equal."""
import hashlib
import json
import re

try:
    import tomllib as _toml
except ImportError:                                  # Python 3.10: tomli when present, else None (the whole file counts: asked more, never less)
    try:
        import tomli as _toml                         # type: ignore
    except ImportError:
        _toml = None

NAMES = ("package.json", "pyproject.toml")
MAX_BYTES = 1024 * 1024
MAX_PARTS = 128
MAX_Q = 64
MAX_TEXTS = 4096
INSTALLS = "!installs"
MANY = "!many"
VER = "!v"
XV = "r0474.1"                                       # the version of this algorithm: another one -> the whole file counts
QP = "!q:"
DEP = "dep:"

# package.json: what npm / node / a tool never runs or loads by itself (everything else -- scripts, config, jest, babel, workspaces, overrides,
# packageManager, main, type, bin ... -- is an executable part)
PKG_INERT = frozenset({"name", "version", "description", "keywords", "author", "contributors", "maintainers", "license", "homepage",
                       "repository", "bugs", "funding", "private", "dependencies", "devDependencies", "peerDependencies",
                       "peerDependenciesMeta", "optionalDependencies", "engines", "os", "cpu"})
# pyproject.toml: [project] keys that are dependency lists or descriptions (requires-python, dynamic, scripts, entry-points stay executable)
PY_PROJECT_INERT = frozenset({"name", "version", "description", "readme", "keywords", "classifiers", "authors", "maintainers", "license",
                              "license-files", "urls", "dependencies", "optional-dependencies"})
PY_TOP_INERT = frozenset({"dependency-groups"})
PY_TOOL_INERT = {"uv": frozenset({"dev-dependencies"}),
                 "poetry": frozenset({"dependencies", "dev-dependencies", "group", "name", "version", "description", "authors", "maintainers",
                                      "readme", "license", "homepage", "repository", "documentation", "keywords", "classifiers"})}

# a text that installs or downloads (a dependency change then reaches what this part runs)
_INSTALL = re.compile(r"(?<![\w.-])(?:npm(?:\s+-\S+)*\s+(?:i|install|ci|add|update|up|upgrade|exec|x|rebuild|dedupe|link)\b|npx\b|"
                      r"pnpm(?:\s+-\S+)*\s+(?:i|install|add|update|up|upgrade|dlx|exec|rebuild|link)\b|pnpx\b|"
                      r"yarn(?:\s+-\S+)*(?:\s+(?:install|add|up|upgrade|dlx|exec|link)\b|(?=\s*(?:$|[;&|)])))|bunx?\b|uvx?\b|pipx?3?\b|"
                      r"python[0-9.]*(?:\s+-\S+)*\s+-m\s*(?:pip|ensurepip|uv|poetry|pdm|pipx)\b|poetry\b|pdm\b|hatch\b|pipenv\b|rye\b|pixi\b|tox\b|nox\b|conda\b|mamba\b|"
                      r"micromamba\b|corepack\b|easy_install\b)", re.I)


def _canon(v) -> bytes:
    return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8", "surrogatepass")


def _dg(v) -> str:
    return hashlib.sha256(_canon(v)).hexdigest()[:16]


def _texts(v, out, n=0):
    if n > MAX_TEXTS:
        return n
    if isinstance(v, str):
        out.append(v)
        return n + 1
    if isinstance(v, dict):
        for k, x in v.items():
            out.append(str(k))
            n = _texts(x, out, n + 1)
    elif isinstance(v, list):
        for x in v:
            n = _texts(x, out, n + 1)
    return n


def _base(name) -> str:
    return str(name or "").replace("\\", "/").rsplit("/", 1)[-1].casefold()


def is_part_file(path) -> bool:
    return _base(path) in NAMES


_PKG_DEPS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
# a registry version: a semver range / a dist-tag / "*" / "", `npm:<name>@<range>` (an alias in the registry), `workspace:<range>`
_REG_RANGE = r"[\w.+\-^~<>=*| ]*"
_REG_NPM = re.compile(r"(?:%s|npm:(?:@[\w.\-]+/)?[\w.\-]+(?:@%s)?|workspace:%s)" % (_REG_RANGE, _REG_RANGE, _REG_RANGE))


def _src_pkg(d, out):
    for sec in _PKG_DEPS:
        v = d.get(sec)
        if v is None:
            continue
        if not isinstance(v, dict):
            out[DEP + sec] = v                       # not a table of name -> version: cannot tell, a part
            continue
        for n, x in v.items():
            if not (isinstance(x, str) and _REG_NPM.fullmatch(x.strip())) or _alias_other(n, x):
                out[DEP + sec + "." + str(n)] = x


def _alias_other(name, spec) -> bool:
    """r0474 (R0473-ATAKA2 E5): `"jest": "npm:evil-jest@1"` puts ANOTHER package under the name (and its bin) -- a change of source."""
    s = spec.strip()
    if not s.startswith("npm:"):
        return False
    t = s[4:]
    tgt = ("@" + t[1:].split("@", 1)[0]) if t.startswith("@") else t.split("@", 1)[0]
    return tgt.casefold() != str(name).strip().casefold()


def _pep508_src(req) -> bool:
    """a PEP 508 requirement that does not come from the index: `name @ URL`, a URL / path, anything not a plain string."""
    if not isinstance(req, str):
        return True
    head = req.split(";", 1)[0]
    return "@" in head or "://" in head or head.strip().startswith((".", "/", "~", "file:", "git+")) or "\\" in head


def _src_py(d, out):
    pr = d.get("project") if isinstance(d.get("project"), dict) else {}
    lists = [("project.dependencies", pr.get("dependencies"))]
    od = pr.get("optional-dependencies")
    if isinstance(od, dict):
        lists += [("project.optional-dependencies." + str(g), x) for g, x in od.items()]
    elif od is not None:
        lists.append(("project.optional-dependencies", od))
    dg = d.get("dependency-groups")
    if isinstance(dg, dict):
        lists += [("dependency-groups." + str(g), x) for g, x in dg.items()]
    elif dg is not None:
        lists.append(("dependency-groups", dg))
    tl = d.get("tool") if isinstance(d.get("tool"), dict) else {}
    uv = tl.get("uv") if isinstance(tl.get("uv"), dict) else {}
    if "dev-dependencies" in uv:
        lists.append(("tool.uv.dev-dependencies", uv.get("dev-dependencies")))
    for name, lst in lists:
        if lst is None:
            continue
        if not isinstance(lst, list):
            out[DEP + name] = lst
            continue
        for i, r in enumerate(lst):
            if _pep508_src(r):
                out[DEP + name + "." + (re.split(r"[\s\[<>=!~;@(]", r, 1)[0] if isinstance(r, str) else str(i))] = r
    po = tl.get("poetry") if isinstance(tl.get("poetry"), dict) else {}
    groups = [("tool.poetry.dependencies", po.get("dependencies")), ("tool.poetry.dev-dependencies", po.get("dev-dependencies"))]
    gr = po.get("group")
    if isinstance(gr, dict):
        groups += [("tool.poetry.group.%s.dependencies" % g, (x or {}).get("dependencies") if isinstance(x, dict) else x) for g, x in gr.items()]
    elif gr is not None:
        groups.append(("tool.poetry.group", gr))
    for name, tb in groups:
        if tb is None:
            continue
        if not isinstance(tb, dict):
            out[DEP + name] = tb
            continue
        for n, x in tb.items():
            if isinstance(x, str) and not _pep508_src("x" + x.replace("@", "")) and "/" not in x and ":" not in x:
                continue
            if isinstance(x, dict) and set(x) <= _POETRY_REG:
                continue
            out[DEP + name + "." + str(n)] = x


_POETRY_REG = frozenset({"version", "extras", "optional", "python", "markers", "platform", "allow-prereleases", "allows-prereleases"})


# ---- the scripts that install nothing (white list). A script is "quiet" when every command of it is one of these.
# r0474 (R0473-ATAKA2 E2b/E3): not here -- the tools that START a package installer themselves: next (installs typescript / @types when it
# sees TypeScript: npm install puts in EVERY declared dependency and runs its scripts), webpack (no webpack-cli -> asks on stdin, then
# npm install -D webpack-cli), tap (its plugins are installed by npm), karma (init). eslint only without --init / --inspect-config (they
# call npm init / npx); see runner_installs.
_RUNNERS = frozenset({"jest", "vitest", "mocha", "ava", "tsc", "vue-tsc", "eslint", "prettier", "stylelint", "vite",
                      "rollup", "esbuild", "rimraf", "echo", "true", ":"})
# r0474: a runner word with these flags starts an installer / a download (eslint --init -> npm init @eslint/config, --inspect-config ->
# npx @eslint/config-inspector; mypy --install-types -> pip install)
_RUNNER_INSTALL_FLAGS = {"eslint": ("--init", "--inspect-config"), "mypy": ("--install-types",), "dmypy": ("--install-types",)}
# r0474 (R0473-ATAKA2 p.3): the only programs that may READ a pipe in a relieved line: output filters (they install nothing)
FILTERS = frozenset({"tail", "head", "grep", "wc", "sort", "uniq", "cat"})


def runner_installs(w) -> bool:
    """r0474: the words of a white-listed runner (after VAR=x) that make it start an installer (eslint --init, mypy --install-types)."""
    if not w:
        return False
    h = w[0].rsplit("/", 1)[-1]
    if h in ("python", "python3") or re.fullmatch(r"python3?(\.\d+)?", h):
        h = w[2] if len(w) >= 3 and w[1] == "-m" else h
    fl = _RUNNER_INSTALL_FLAGS.get(h)
    return bool(fl) and any(x == f or x.startswith(f + "=") for x in w[1:] for f in fl)
_WRAP = frozenset({"c8", "nyc", "cross-env"})     # run the rest of the words (after VAR=value) as a command
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.S)
_NPM_ARG_OK = frozenset({"-s", "--silent", "--if-present"})


def _cmds(text):
    """a script text -> [(words, piped), ...] per simple command (piped: its stdin is a pipe) | None (cannot tell: $ ` \\ newline, a
    sub-shell, an input redirection, a `#` anywhere, does not split).
    r0474 (R0473-ATAKA2 E7): shlex's commenters default '#' starts a comment even INSIDE a word (`echo a#b; npm run setup` read as
    `echo a`); bash only at the start of a word. A line with `#` is not read at all (no relief), and comments are off besides."""
    import shlex
    if not isinstance(text, str) or len(text) > 4096 or re.search(r"[$`\\\n\r#]", text):
        return None
    try:
        lx = shlex.shlex(text, posix=True, punctuation_chars="|&;()<>")
        lx.whitespace_split = True
        lx.commenters = ""
        toks = list(lx)
    except ValueError:
        return None
    out, cur, skip, piped, nxt = [], [], False, False, False
    for t in toks:
        if skip:
            skip = False
            continue
        if t and set(t) <= set("|&;()<>"):
            if "(" in t or ")" in t or "<" in t:
                return None                           # a sub-shell; an input redirection (`< answers`, `<<< yes`): fed stdin
            if ">" in t:
                if cur and cur[-1].isdigit():
                    cur.pop()                         # 2>&1, 2> file
                skip = True                           # the target of the redirection
                continue
            if cur:
                out.append((cur, piped))
            elif t not in (";", "&") and not out:
                return None
            cur = []
            piped = t in ("|", "|&")
            continue
        cur.append(t)
    if cur:
        out.append((cur, piped))
    elif piped:
        return None
    return out


def _words(text):
    """a script text -> [[word, ...] per simple command] | None (see _cmds)."""
    c = _cmds(text)
    return None if c is None else [w for w, _p in c]


def _script_of(w):
    """an npm / yarn command (words) -> the script it runs, "" = not a script run (cannot tell), None = not npm / yarn."""
    if not w or w[0] not in ("npm", "yarn"):
        return None
    if len(w) < 2:
        return ""
    sub, rest = w[1], w[2:]
    if sub in ("test", "t", "tst") or (w[0] == "yarn" and sub == "test"):
        name = "test"
    elif sub in ("run", "run-script", "rum", "urn"):
        if not rest or rest[0].startswith("-"):
            return ""
        name, rest = rest[0], rest[1:]
    else:
        return ""
    for x in rest:
        if x == "--":
            break
        if x.startswith("-") and x not in _NPM_ARG_OK:
            return ""                                 # -w / --workspaces / --prefix ...: another package.json
    return name


def _quiet_cmd(w, scripts, seen, depth):
    while w and _ASSIGN.fullmatch(w[0]):
        w = w[1:]
    if not w:
        return True
    h = w[0]
    if h in _WRAP:
        return _quiet_cmd(w[1:], scripts, seen, depth)
    if h in _RUNNERS:
        return not runner_installs(w)
    if h == "node":
        return len(w) > 1 and w[1] == "--test"        # node's own test runner; `node file.js` runs a file that may install
    s = _script_of(w)
    if s:
        return _quiet_script(s, scripts, seen, depth + 1)
    return False


def _quiet_script(name, scripts, seen, depth=0):
    if depth > 8 or name in seen or not isinstance(scripts.get(name), str):
        return False
    seen = seen | {name}
    for n in ("pre" + name, name, "post" + name):
        if n not in scripts:
            continue
        cmds = _cmds(scripts[n])
        if cmds is None or any(p for _c, p in cmds) or not all(_quiet_cmd(c, scripts, seen, depth) for c, _p in cmds):
            return False                              # r0474: a pipe into a command feeds its stdin (`echo yes | webpack`): not quiet
    return True


def quiet_scripts(d) -> list:
    """r0473: the scripts of package.json whose run (pre / main / post, `npm run` inside, recursively) calls only the white-listed runners."""
    sc = d.get("scripts") if isinstance(d, dict) else None
    if not isinstance(sc, dict):
        return []
    return sorted(n for n in sc if isinstance(n, str) and not n.startswith(("pre", "post")) and _quiet_script(n, sc, frozenset()))


def _parts_pkg(d):
    out = {}
    _src_pkg(d, out)
    for k, v in d.items():
        if k in PKG_INERT:
            continue
        if k == "scripts" and isinstance(v, dict):
            for s, x in v.items():
                out["scripts." + str(s)] = x
        else:
            out[str(k)] = v
    return out


def _parts_py(d):
    out = {}
    _src_py(d, out)
    for k, v in d.items():
        if k in PY_TOP_INERT:
            continue
        if k == "project" and isinstance(v, dict):
            for s, x in v.items():
                if s not in PY_PROJECT_INERT:
                    out["project." + str(s)] = x
        elif k == "tool" and isinstance(v, dict):
            for t, x in v.items():
                if t == "uv" and isinstance(x, dict) and "sources" in x:
                    out[DEP + "tool.uv.sources"] = x["sources"]       # r0473: where a dependency comes from
                    x = {a: b for a, b in x.items() if a != "sources"}
                    if not x:
                        continue
                inert = PY_TOOL_INERT.get(t)
                if inert and isinstance(x, dict):
                    x = {a: b for a, b in x.items() if a not in inert}
                    if not x:
                        continue
                out["tool." + str(t)] = x
        else:
            out[str(k)] = v
    return out


def keys(name, data):
    """-> {executable part: digest16} (+ "!installs") | {} (nothing runs) | None (cannot tell). `data`: bytes or str of the whole file."""
    b = _base(name)
    if b not in NAMES:
        return None
    try:
        if isinstance(data, (bytes, bytearray)):
            if len(data) > MAX_BYTES:
                return None
            text = bytes(data).decode("utf-8")
        elif isinstance(data, str):
            text = data
            if len(text) > MAX_BYTES:
                return None
        else:
            return None
        if text.startswith("﻿"):
            text = text[1:]
        if b == "package.json":
            d = json.loads(text)
        else:
            if _toml is None:
                return None
            d = _toml.loads(text)
    except Exception:      # noqa: BLE001  does not parse: the whole file counts
        return None
    if not isinstance(d, dict):
        return None
    parts = _parts_pkg(d) if b == "package.json" else _parts_py(d)
    out = {k: _dg(v) for k, v in parts.items()}
    txt = []
    cut = _texts(list(parts.values()), txt) > MAX_TEXTS              # r0473: a cut walk may have missed an installer: closed
    inst = cut or any(_INSTALL.search(t) for t in txt if isinstance(t, str))
    qs = quiet_scripts(d) if b == "package.json" else []
    if len(out) > MAX_PARTS:
        out, qs = {MANY: _dg(sorted(out.items()))}, []                 # too many to name: compared as a whole, no script is quiet
    if inst:
        out[INSTALLS] = "1"                                            # r0473: next to "!many", never folded into it
    for n in qs[:MAX_Q]:
        out[QP + n] = "1"
    out[VER] = XV
    return out


def current(m) -> bool:
    """r0473: a map of THIS algorithm (another version: the file counts as a whole)."""
    return isinstance(m, dict) and m.get(VER) == XV


def real(m) -> dict:
    """the parts that run (the pseudo parts "!..." left out)."""
    return {k: v for k, v in (m or {}).items() if not k.startswith("!")}


def valid(m) -> bool:
    """a keys() map as it travels (the hook's report, the server's tables)."""
    return isinstance(m, dict) and len(m) <= MAX_PARTS + MAX_Q + 3 and all(
        isinstance(k, str) and 0 < len(k) <= 200 and isinstance(v, str) and (
            (k == INSTALLS or k.startswith(QP)) and v == "1" or k == VER and re.fullmatch(r"[\w.\-]{1,32}", v) is not None or
            not k.startswith("!") and re.fullmatch(r"[0-9a-f]{16}", v) is not None or k == MANY and re.fullmatch(r"[0-9a-f]{16}", v) is not None)
        for k, v in m.items()) and sum(1 for k in m if not k.startswith("!")) <= MAX_PARTS and sum(1 for k in m if k.startswith(QP)) <= MAX_Q


def changed_parts(old, new) -> list:
    """the parts that differ (added, removed or changed), names only, the pseudo parts left out."""
    o, n = old or {}, new or {}
    return sorted(k for k in set(o) | set(n) if not k.startswith("!") and o.get(k) != n.get(k))[:32]
