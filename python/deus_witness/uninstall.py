"""(screen 25): `deus-witness uninstall` -- one command that leaves Claude Code as it was before Witness.

1. The sandbox Witness wrote (quiet mode): the settings keys it changed go back to the newest settings.json.bak-strict-* (strict.undo:
   `sandbox`, `env`, our permissions.deny rules; every other key stays as it is now). The undo is remembered (strict.refuse), so a hook
   still running cannot write the sandbox again.
2. The plugin and its marketplace: `claude plugin uninstall deus-witness@sipkigroup`, `claude plugin marketplace remove sipkigroup`.
3. The marks next to the agent key (strict-consent.json, quiet-hint.json) -- only after the plugin is gone (with the plugin still there
   the refusal mark is what keeps the sandbox off).
4. The file of the last `deus-witness review` (reviewlast.py), whatever became of the plugin: nothing else reads it. The ask rules that
   `ask-next-time` wrote into a project's settings stay (the person asked for them) and are named, each with the line that takes it back.
A person who only ran `review` or `deleted` never connected Witness to Claude Code (connected() below): then Claude Code is not called, no mark
is written and nothing is said of a plugin or a sandbox; only step 4 is done.
The agent key stays (the account's receipts stay readable; a new install reuses it) unless --forget-key; the backups stay (the person's
way back). From the agent (no terminal) it needs --yes, and the hook lets that line run only with the owner's approval (main.strict_switch).
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys

from . import _compat, askrule, links, reviewlast, trial
from . import reviewlang as rl
from .hook import strict

PLUGIN = "deus-witness@sipkigroup"
MARKET = "sipkigroup"
MARKS = ("strict-consent.json", "quiet-hint.json")
LOCAL = (reviewlast.FILE, askrule.FILE, "backups")      # what `review` and `ask-next-time` keep without Witness being connected

# the words of this command in Russian (--lang ru, DEUS_WITNESS_LANG=ru), as in reviewlang.py: English is the key, {0} the first argument
RU = {
    "leave Claude Code as it was before Deus Witness": "вернуть Claude Code к тому, каким он был до Deus Witness",
    "do not ask (from a script; from Claude Code Witness asks you to approve it)": "не спрашивать (для скрипта; из Claude Code одобрения у вас спросит Witness)",
    "also delete the agent key folder (%s)": "удалить и папку с ключом агента ({0})",
    "language of the text: en (default) or ru": "язык текста: en (по умолчанию) или ru",
    "deus-witness uninstall: run it yourself in a terminal. From Claude Code: `deus-witness uninstall --yes` -- Witness asks you to approve it (passkey). Nothing changed.":
        "deus-witness uninstall: запустите команду сами в терминале. Из Claude Code: `deus-witness uninstall --yes`, тогда Witness попросит вас одобрить это (passkey). "
        "Ничего не изменено.",
    "deus-witness uninstall: run it yourself in a terminal, or add --yes. Nothing changed.":
        "deus-witness uninstall: запустите команду сами в терминале или добавьте --yes. Ничего не изменено.",
    "This removes Deus Witness from Claude Code: its sandbox settings go back to your backup, the plugin and its marketplace are removed. Your other Claude Code settings stay.":
        "Команда уберёт Deus Witness из Claude Code: настройки песочницы вернутся к вашей копии, плагин и его каталог (marketplace) будут удалены. "
        "Остальные настройки Claude Code не изменятся.",
    "Remove Deus Witness? Type yes: ": "Убрать Deus Witness? Напишите yes или да: ",
    "Nothing changed.": "Ничего не изменено.",
    "Deus Witness is not connected to Claude Code here: there is nothing to take out of it.": "Deus Witness здесь к Claude Code не подключён: убирать из него нечего.",
    "This deletes the small file the last `deus-witness review` kept: %s": "Команда удалит небольшой файл, который оставила последняя проверка `deus-witness review`: {0}",
    "This deletes the folder %s": "Команда удалит папку {0}",
    "Delete it? Type yes: ": "Удалить? Напишите yes или да: ",
    "Deleted: %s": "Удалено: {0}",
    "Could not delete: %s": "Не удалось удалить: {0}",
    "1/3 Sandbox: off. %s is back as it was before Witness (only the sandbox, env and Witness's deny rules changed back).":
        "1/3 Песочница: выключена. {0} снова такой, каким был до Witness (возвращены только sandbox, env и запреты, которые добавил Witness).",
    "1/3 Sandbox: could not be undone: %s": "1/3 Песочница: вернуть настройки не удалось: {0}",
    "1/3 Sandbox: nothing of Witness's in %s.": "1/3 Песочница: в {0} ничего от Witness нет.",
    "2/3 Plugin: `claude` is not on PATH; remove it in Claude Code: /plugin uninstall %s": "2/3 Плагин: команда `claude` не найдена в PATH; удалите его в Claude Code: /plugin uninstall {0}",
    "2/3 Plugin: removed (and its marketplace).": "2/3 Плагин: удалён (и его каталог marketplace).",
    "2/3 Plugin: `claude plugin %s` failed:\n%s": "2/3 Плагин: `claude plugin {0}` не сработала:\n{1}",
    "3/3 Witness files: %s deleted (agent key too).": "3/3 Файлы Witness: папка {0} удалена (и ключ агента).",
    "3/3 Witness files: marks removed.": "3/3 Файлы Witness: служебные отметки удалены.",
    "3/3 Witness files: marks removed; your agent key stays in %s (delete it: deus-witness uninstall --forget-key, or rm -rf %s).":
        "3/3 Файлы Witness: служебные отметки удалены; ключ агента остаётся в {0} (удалить его: deus-witness uninstall --forget-key или rm -rf {1}).",
    "3/3 Witness files: none.": "3/3 Файлы Witness: их нет.",
    "3/3 Witness files: kept until the plugin is removed (the mark keeps the sandbox off).":
        "3/3 Файлы Witness: остаются, пока плагин не удалён (отметка не даёт песочнице включиться снова).",
    "Removed too: %s (what the last `deus-witness review` kept).": "Удалено и это: {0} (что оставила последняя проверка `deus-witness review`).",
    "Claude Code still asks because of 1 rule you added with ask-next-time. To take it back:":
        "Claude Code по-прежнему спрашивает из-за правила, которое вы добавили командой ask-next-time. Чтобы его убрать:",
    "Claude Code still asks because of %d rules you added with ask-next-time. To take them back:":
        "Claude Code по-прежнему спрашивает из-за правил, которые вы добавили командой ask-next-time (их {0}). Чтобы их убрать:",
    "Kept: %d backup file(s) %s.bak-strict-* (delete them when you no longer need them).":
        "Остались резервные копии: {1}.bak-strict-* (файлов: {0}). Удалите их, когда они станут не нужны.",
    "Done: Witness is out of Claude Code (start a new Claude Code session).": "Готово: Witness убран из Claude Code (начните новую сессию Claude Code).",
    "Done: Claude Code runs as it did before Witness (start a new Claude Code session).": "Готово: Claude Code работает так же, как до Witness (начните новую сессию Claude Code).",
    "Your account and its journal stay on the server until you delete the account: %s/devices.html (Delete account).":
        "Ваш аккаунт и его журнал остаются на сервере, пока вы не удалите аккаунт: {0}/devices.html (Удалить аккаунт).",
    "What uvx downloaded stays in uv's cache: `uv cache clean` removes it, with what other tools of uv keep there. A Python that uv downloaded: `uv python list --only-installed`, then `uv python uninstall VERSION`.":
        "Скачанное командой uvx остаётся в кэше uv: `uv cache clean` уберёт его, вместе с тем, что там держат другие программы uv. Скачанный Python: `uv python list --only-installed`, затем `uv python uninstall ВЕРСИЯ`.",
    "Questions or a problem? %s - answers right away.": "Вопрос или что-то не так? {0} - отвечаем сразу.",
}


def _t(en, *a):
    s = RU.get(en) if rl.is_ru() else None
    return s.format(*a) if s is not None else en % a if a else en


def _say(out, s):
    print(s, file=out, flush=True)


def sandbox_ours(env) -> bool:
    """True = the settings still hold what --setup-strict changed (undoing would change the file)."""
    p = strict.settings_path(env)
    d = os.path.dirname(p)
    baks = sorted(x for x in os.listdir(d) if x.startswith(os.path.basename(p) + ".bak-strict-")) if os.path.isdir(d) else []
    if not baks:
        return False
    try:
        with open(os.path.join(d, baks[-1]), encoding="utf-8") as f:
            raw = f.read()
        old = json.loads(raw) if raw.strip() else {}
        with open(p, encoding="utf-8") as f:
            cur = json.load(f)
    except (OSError, ValueError):
        return False
    return isinstance(old, dict) and isinstance(cur, dict) and strict.merge_back(old, cur) != cur


def _trace(p, keys=None):
    """Does this file of Claude Code name our plugin or its marketplace (keys: only under these)? A file that is there and cannot be read: yes, we do not know."""
    try:
        with open(p, encoding="utf-8") as f:
            raw = f.read()
        d = json.loads(raw) if raw.strip() else {}
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError, RecursionError):
        return True
    if keys is not None and isinstance(d, dict):
        d = [d.get(k) for k in keys]
    t = json.dumps(d)
    return "deus-witness" in t or MARKET in t


def connected(env) -> bool:
    """Was Witness ever connected to Claude Code by this user, as far as this computer shows? Any sign of it, or anything not known, is a yes:
    then `uninstall` does all its steps. No only when nothing but what `review` and `ask-next-time` keep is here."""
    if env.get("DEUS_WITNESS_KEY") or os.path.lexists(trial.key_path(env)) or _compat.locked_root(env):
        return True
    p = strict.settings_path(env)
    c = os.path.dirname(p)
    try:
        if any(x.startswith(os.path.basename(p) + ".bak-strict-") for x in os.listdir(c)):
            return True
    except FileNotFoundError:
        pass
    except OSError:
        return True
    for d in {trial.home_dir(env), *trial.key_dirs(env)}:
        try:
            if any(x not in LOCAL and not x.startswith(".review-last-") and x != ".DS_Store" for x in os.listdir(d)):
                return True
        except FileNotFoundError:
            continue
        except OSError:
            return True
    if any(r.get("where") == "witness" for r in askrule.load(env)):
        return True
    return _trace(p, ("hooks", "enabledPlugins", "extraKnownMarketplaces")) or any(
        _trace(os.path.join(c, "plugins", f)) for f in ("installed_plugins.json", "known_marketplaces.json"))


def _say_rules(out, rules):
    if rules:
        _say(out, _t("Claude Code still asks because of 1 rule you added with ask-next-time. To take it back:") if len(rules) == 1 else
             _t("Claude Code still asks because of %d rules you added with ask-next-time. To take them back:", len(rules)))
    for r in rules:
        _say(out, "    uvx deus-witness ask-next-time --forget %s --project %s%s" % (shlex.quote(r["rule"]), shlex.quote(r["project"]), rl.flag()))


def _yes(ask, question):
    try:
        return str((ask or input)(question)).strip().lower() in ("yes", "да")
    except EOFError:
        return False


def _only_local(e, o, out, tty, ask, rules) -> int:
    """`uninstall` of a person who only ran `review`, `ask-next-time` or `deleted`: the one file goes, nothing is written."""
    _say(out, _t("Deus Witness is not connected to Claude Code here: there is nothing to take out of it."))
    d, last, rc = trial.home_dir(e), reviewlast.path(e), 0
    what = d if o.forget_key and os.path.isdir(d) and not os.path.islink(d) else last if reviewlast.is_ours(e) else None
    if what:
        if not o.yes:
            if not tty:
                _say(out, _t("deus-witness uninstall: run it yourself in a terminal, or add --yes. Nothing changed."))
                return 1
            _say(out, _t("This deletes the folder %s", d) if what == d else _t("This deletes the small file the last `deus-witness review` kept: %s", last))
            if not _yes(ask, _t("Delete it? Type yes: ")):
                _say(out, _t("Nothing changed."))
                return 1
        if what == d:
            _remove_folder(d)
        else:
            reviewlast.forget(e)
            with contextlib.suppress(OSError):
                os.rmdir(d)                           # only when nothing else is in it
        rc = 1 if os.path.lexists(what) else 0
        _say(out, _t("Could not delete: %s", what) if rc else _t("Deleted: %s", what))
    _say_rules(out, rules)
    _say(out, _cache())
    _say(out, _help())
    return rc


def _cache():
    return _t("What uvx downloaded stays in uv's cache: `uv cache clean` removes it, with what other tools of uv keep there. A Python that uv downloaded: `uv python list --only-installed`, then `uv python uninstall VERSION`.")


def _help():
    return _t("Questions or a problem? %s - answers right away.", links.help_url("cli-uninstall")) if rl.is_ru() else links.help_line("cli-uninstall")


def _remove_folder(d):
    """The key folder, bottom up (files, then folders); a link is removed, never followed. Never raises."""
    for root, dirs, files in os.walk(d, topdown=False):
        for n in files + [x for x in dirs if os.path.islink(os.path.join(root, x))]:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(root, n))
        for n in dirs:
            with contextlib.suppress(OSError):
                os.rmdir(os.path.join(root, n))
    with contextlib.suppress(OSError):
        os.rmdir(d)


def _claude(claude, args, env, runner):
    try:
        r = runner([claude] + args, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.SubprocessError) as x:
        return False, type(x).__name__
    txt = ((r.stdout or "") + (r.stderr or "")).strip()
    gone = any(w in txt.lower() for w in ("not found", "not installed", "no marketplace", "does not exist"))
    return r.returncode == 0 or gone, txt


def run(argv=None, env=None, out=None, runner=subprocess.run, isatty=None, ask=None) -> int:
    e = dict(os.environ if env is None else env)
    out = out or sys.stdout
    argv = list(sys.argv[1:] if argv is None else argv)
    rl.use(rl.asked(argv) or rl.from_env(e))
    if rl.is_ru() and not rl.can_print(out):
        rl.use("en")
        if sys.stderr is not None:
            print(rl.NO_CYRILLIC % out.encoding, file=sys.stderr)
    ap = rl.parser(prog="deus-witness uninstall", description=_t("leave Claude Code as it was before Deus Witness"))
    ap.add_argument("--yes", action="store_true", help=_t("do not ask (from a script; from Claude Code Witness asks you to approve it)"))
    ap.add_argument("--forget-key", action="store_true", help=_t("also delete the agent key folder (%s)", trial.home_dir(e)).replace("%", "%%"))
    ap.add_argument("--lang", choices=rl.LANGS, default=None, help=_t("language of the text: en (default) or ru"))
    o = ap.parse_args(argv)
    tty = (sys.stdin.isatty() and sys.stdout.isatty()) if isatty is None else isatty
    from .review import _in_force                     # Claude Code's own ask rules, written by `ask-next-time`: the person's choice, so they stay and are named
    rules = [r for r in askrule.load(e) if r.get("where") == "claude-code" and _in_force(r["project"], r["rule"])]
    if not connected(e):
        return _only_local(e, o, out, tty, ask, rules)
    if not o.yes:
        if not tty:
            _say(out, _t("deus-witness uninstall: run it yourself in a terminal. From Claude Code: `deus-witness uninstall --yes` -- Witness "
                         "asks you to approve it (passkey). Nothing changed."))
            return 1
        _say(out, _t("This removes Deus Witness from Claude Code: its sandbox settings go back to your backup, the plugin and its "
                     "marketplace are removed. Your other Claude Code settings stay."))
        if not _yes(ask, _t("Remove Deus Witness? Type yes: ")):
            _say(out, _t("Nothing changed."))
            return 1
    rc = 0
    site = links.configured_url(e)                    # before step 3 may delete the key file that names it
    had_key = bool(e.get("DEUS_WITNESS_KEY")) or os.path.exists(trial.key_path(e))      # a person who only used `review` has no key and no account
    # 1. the sandbox
    if sandbox_ours(e):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            r1 = strict.undo(e)
        if r1 == 0:
            _say(out, _t("1/3 Sandbox: off. %s is back as it was before Witness (only the sandbox, env and Witness's deny rules changed back).",
                         strict.settings_path(e)))
        else:
            rc = 1
            _say(out, _t("1/3 Sandbox: could not be undone: %s", buf.getvalue().strip()[-400:]))
    else:
        if os.path.isdir(trial.home_dir(e)):
            strict.refuse(e)                          # a hook still running must not turn it on while the plugin goes
        _say(out, _t("1/3 Sandbox: nothing of Witness's in %s.", strict.settings_path(e)))
    # 2. the plugin
    claude = shutil.which("claude", path=e.get("PATH"))
    plugin_gone = False
    if not claude:
        rc = 1
        _say(out, _t("2/3 Plugin: `claude` is not on PATH; remove it in Claude Code: /plugin uninstall %s", PLUGIN))
    else:
        ok1, t1 = _claude(claude, ["plugin", "uninstall", PLUGIN], e, runner)
        ok2, t2 = _claude(claude, ["plugin", "marketplace", "remove", MARKET], e, runner)
        plugin_gone = ok1
        if ok1 and ok2:
            _say(out, _t("2/3 Plugin: removed (and its marketplace)."))
        else:
            rc = 1
            _say(out, _t("2/3 Plugin: `claude plugin %s` failed:\n%s", "uninstall" if not ok1 else "marketplace remove", (t1 if not ok1 else t2)[-600:]))
    # 3. the marks / the key
    d = trial.home_dir(e)
    note = reviewlast.path(e) if reviewlast.forget(e) else None      # it has nothing to do with the plugin or the sandbox: gone in any case
    if plugin_gone:
        for m in MARKS:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(d, m))
        if o.forget_key and os.path.isdir(d):
            _remove_folder(d)
            _say(out, _t("3/3 Witness files: %s deleted (agent key too).", d))
        elif os.path.isdir(d) and not had_key:
            _say(out, _t("3/3 Witness files: marks removed."))
        elif os.path.isdir(d):
            _say(out, _t("3/3 Witness files: marks removed; your agent key stays in %s (delete it: deus-witness uninstall --forget-key, "
                         "or rm -rf %s).", d, d))
        else:
            _say(out, _t("3/3 Witness files: none."))
    else:
        _say(out, _t("3/3 Witness files: kept until the plugin is removed (the mark keeps the sandbox off)."))
    if note:
        _say(out, _t("Removed too: %s (what the last `deus-witness review` kept).", note))
    _say_rules(out, rules)
    p = strict.settings_path(e)
    pd = os.path.dirname(p)
    baks = [x for x in os.listdir(pd) if x.startswith(os.path.basename(p) + ".bak-strict-")] if os.path.isdir(pd) else []
    if baks:
        _say(out, _t("Kept: %d backup file(s) %s.bak-strict-* (delete them when you no longer need them).", len(baks), p))
    if rc == 0 and rules:
        _say(out, _t("Done: Witness is out of Claude Code (start a new Claude Code session)."))
    elif rc == 0:
        _say(out, _t("Done: Claude Code runs as it did before Witness (start a new Claude Code session)."))
    _say(out, _cache())
    # removing the client does not touch the server (the trust page says so); the one line that tells where to delete the rest
    if had_key:
        _say(out, _t("Your account and its journal stay on the server until you delete the account: %s/devices.html (Delete account).", site))
    _say(out, _help())      # support is one tap away, the answer comes right away
    return rc


def main() -> None:
    sys.exit(run(sys.argv[1:]))
