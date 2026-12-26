"""The words of `review` and `ask-next-time` in Russian. English is the language of the code; Russian only when the person chose it.

The choice is `--lang ru`, or DEUS_WITNESS_LANG=ru (the setting this client already has for its other texts); `--lang` wins. Nothing is guessed
from the system: with a Russian system the English report ends with one line in Russian that says how to ask for it (hint). Nothing is kept on
the disk about it: every command the Russian text offers for copying carries `--lang ru` itself.

How a phrase is written: review.py says t("English with %s", x). English is that very text; Russian is RU[that text], a str.format() template of
the same arguments. A number in it may carry its three forms, for 1, 2 and 5: "{0:one|few|many}" gives the number and the word, "{0:~one|few|many}" the
word alone. What num() made ("3 tool calls") has the number itself as .n, for another case of the word: "{0.n:one|few|many}". A phrase that is
missing here is printed in English; tests/test_r0737_ru.py finds it. --json holds no phrase of this file.

Only Cyrillic letters and plain ASCII signs (no long dash, no angle quotes): koi8-r, cp866 and cp1251 terminals show them all."""
from __future__ import annotations

import locale
import re
import sys

LANGS = ("en", "ru")
_LANG = ["en"]


def use(lang):
    _LANG[0] = lang if lang in LANGS else "en"


def is_ru():
    return _LANG[0] == "ru"


def asked(argv):
    """The language after --lang (also `--lang=ru` and the shorter spellings argparse takes), read before the options are parsed, so that --help and an
    error about another option are in it too. None: not given, or not a language we have (argparse says so)."""
    got = None
    for i, a in enumerate(argv):
        k, eq, v = str(a).partition("=")
        if len(k) > 2 and "--lang".startswith(k):
            v = v if eq else str(argv[i + 1]) if i + 1 < len(argv) else ""
            got = v if v in LANGS else None
    return got


def from_env(env):
    """DEUS_WITNESS_LANG as the hook reads it (hook/ulang.py): ru* is Russian, any other word English, unset or empty: None"""
    v = str(env.get("DEUS_WITNESS_LANG") or "").strip().lower()
    return None if not v else "ru" if v.startswith("ru") else "en"


def system_ru(env):
    """The language the system gives to its programs, only for the one line under the English report"""
    loc = next((str(env[k]) for k in ("LC_ALL", "LC_MESSAGES", "LANG") if env.get(k)), "")
    if loc and loc.split(".")[0] not in ("C", "POSIX") and env.get("LANGUAGE"):
        loc = str(env["LANGUAGE"])
    if not loc and sys.platform == "win32":              # Windows keeps it elsewhere; Python asked for it when it started
        try:
            loc = "ru" if str(locale.getlocale()[0]).lower().startswith("ru") else ""
        except ValueError:
            loc = ""
    return bool(re.match(r"(?i)ru(?![a-z])", loc))


def can_print(stream):
    """False: this output has no Cyrillic letters (each would come out as \\u0440)"""
    try:
        "Жёя".encode(getattr(stream, "encoding", None) or "utf-8")
        return True
    except (UnicodeError, LookupError):
        return False


def flag():
    """What a command offered for copying needs so that its answer is in the same language"""
    return " --lang ru" if is_ru() else ""


# ---------------------------------------------------------------- numbers and phrases
def _form(n, forms):
    one, few, many = forms
    if n % 10 == 1 and n % 100 != 11:
        return one
    return few if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14) else many


class N(int):
    """A number of the text: 12,345 in English, 12 345 in Russian (a space no line is broken at). cap: over it "999,999+"."""

    def __new__(cls, v, cap=None):
        o = super().__new__(cls, v if cap is None else min(v, cap))
        o.plus = "+" if cap is not None and v > cap else ""
        return o

    def __str__(self):
        return "{:,}".format(int(self)) + self.plus

    def __format__(self, spec):
        n = "{:,}".format(int(self)).replace(",", " " if int(self) > 9999 else "") + self.plus
        if not spec:
            return n
        word = _form(5 if self.plus else int(self), spec.lstrip("~").split("|"))
        return word if spec[0] == "~" else n + " " + word


class Num(str):
    """ "3 tool calls", and the number itself as .n"""
    n = N(0)


def t(en, *a):
    a = tuple(N(x) if type(x) is int else x for x in a)
    s = RU.get(en) if is_ru() else None
    if s is None:
        return en % a if a else en
    return s.format(*a) if a else s


def num(n, one, many=None):
    n = n if isinstance(n, N) else N(n)
    if is_ru() and one in FORMS:
        r = Num(format(n, FORMS[one]))
    else:
        r = Num("%s %s" % (n, one if n == 1 else (many or one + "s")))
    r.n = n
    return r


MONTHS = ("января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября", "ноября", "декабря")


# ---------------------------------------------------------------- the shown line: the command stays as it is, the program's own words in it do not
_WHY_NOT = {"its reading ran out of time": "на её чтение не хватило времени", "it was not checked for passwords": "пароли в ней не искали"}


def marks(s):
    """The program's own marks inside a masked text"""
    if not is_ru():
        return s
    s = re.sub(r"\[masked URL host=([a-z0-9.*\-]+)\]", r"[скрыто: адрес на \1]", s)
    s = re.sub(r"\[masked command: ([A-Za-z0-9._+\-]+)\]", r"[скрыто: команда \1]", s)
    return s.replace("[masked]", "[скрыто]").replace("<EMAIL>", "<почта>").replace("<...HEREDOC CUT...>", "<...дальше не показано...>")


def _signs(n):
    return format(N(int(n.replace(",", ""))), "знака|знаков|знаков")


def example(s):
    """review._what_text() and _not_shown() in Russian. --json keeps their English, and the findings are grouped by it, so the words are changed here,
    at the moment of printing, and only at the end of the line, where the program put them."""
    if not is_ru():
        return s
    if s.startswith("another tool"):
        s = "другой инструмент" + s[len("another tool"):]
    m = re.fullmatch(r"(?s)(.{157}\.\.\.|[\w ]+: \.\.\. .* \.\.\.) \((\d+) characters, the rest not shown\)", s)
    if m:
        s = "%s (в команде %s, остальное не показано)" % (m.group(1), format(N(int(m.group(2))), "знак|знака|знаков"))
    m = re.fullmatch(r"(?s)(.{0,120} \.\.\.) \(a command of (\d+) characters: not judged, the rest not shown\)", s)
    if m:
        s = "%s (команда из %s: не оценена, остальное не показано)" % (m.group(1), _signs(m.group(2)))
    if s == "[masked] ... (a command too unusual to judge: not shown)":
        s = "[masked] ... (слишком необычная команда, оценить нельзя: не показана)"
    m = re.fullmatch(r"(\w+): \(a command of ([\d,]+) characters(?: with ([a-z0-9, -]+?)( and others)?)?: not shown, ([a-z ]+)\)", s)
    if m and m.group(5) in _WHY_NOT:
        s = "%s: (команда из %s%s: не показана, %s)" % (m.group(1), _signs(m.group(2)), ", в ней " + m.group(3) + (" и другие" if m.group(4) else "")
                                                       if m.group(3) else "", _WHY_NOT[m.group(5)])
    return marks(s)


# ---------------------------------------------------------------- errors: the system's and argparse's own words are English
_ERRNO = {1: "нет прав", 2: "нет такого файла или папки", 5: "ошибка чтения или записи", 13: "нет прав", 17: "такой файл уже есть", 20: "это не папка", 21: "это папка, а не файл",
          24: "открыто слишком много файлов", 27: "файл слишком большой", 28: "на диске нет места", 30: "диск только для чтения", 32: "читатель закрыл вывод"}


def error(x):
    """An exception in words. The caller masks the text."""
    import json
    if not is_ru():
        return "%s: %s" % (type(x).__name__, x)
    if isinstance(x, json.JSONDecodeError):
        return "файл не читается как JSON, ошибка в строке %d, столбец %d" % (x.lineno, x.colno)
    if isinstance(x, UnicodeError):
        return "в файле не UTF-8"
    if isinstance(x, OSError):
        return _ERRNO.get(x.errno, "ошибка системы %s" % x.errno) + (": %s" % x.filename if isinstance(x.filename, str) else "")
    return "внутренняя ошибка %s" % type(x).__name__


_ARGPARSE = (
    (r"argument (\S+?)(?:/\S+)?: expected (?:one|1|at least one) arguments?", "после {0} нужно значение"),
    (r"argument (\S+?)(?:/\S+)?: invalid int value: (.*)", "после {0} нужно целое число, а стоит {1}"),
    (r"argument (\S+?)(?:/\S+)?: invalid choice: (.*?)(?:, maybe you meant .*)? \(choose from (.*)\)", "после {0} не подходит {1}; можно: {2}"),
    (r"argument (\S+?)(?:/\S+)?: ignored explicit argument (.*)", "{0} пишется без значения, а стоит {1}"),
    (r"unrecognized arguments: (.*)", "непонятно: {0}"),
    (r"ambiguous option: (\S+) could match (.*)", "{0} можно понять по-разному: {1}"),
)


def argparse_error(message):
    for rx, ru in _ARGPARSE:
        m = re.fullmatch(rx, message, re.S)
        if m:
            return ru.format(*m.groups())
    return RU.get(message, "параметры не подошли")


def parser(**kw):
    """argparse with its own few words in the chosen language"""
    import argparse
    if not is_ru():
        return argparse.ArgumentParser(**kw)

    class Formatter(argparse.HelpFormatter):
        def add_usage(self, usage, actions, groups, prefix=None):
            super().add_usage(usage, actions, groups, "как запускать: ")

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            self.print_usage(sys.stderr)
            self.exit(2, "%s: ошибка: %s\n" % (self.prog, argparse_error(message)))

    ap = Parser(formatter_class=Formatter, add_help=False, **kw)
    ap._positionals.title, ap._optionals.title = "что указать", "параметры"
    ap.add_argument("-h", "--help", action="help", help="показать эту справку")
    return ap


# ---------------------------------------------------------------- one, two, five
FORMS = {
    "session": "сессия|сессии|сессий", "tool call": "вызов инструмента|вызова инструментов|вызовов инструментов", "call": "вызов|вызова|вызовов", "day": "день|дня|дней",
    "step": "шаг|шага|шагов", "server": "сервер|сервера|серверов", "session file": "файл сессии|файла сессий|файлов сессий",
    "history file": "файл истории|файла истории|файлов истории", "project folder": "папка проекта|папки проектов|папок проектов",
    "new important step": "новый важный шаг|новых важных шага|новых важных шагов", "new one": "новый шаг|новых шага|новых шагов",
    "more ask rule": "правило|правила|правил", "step was": "шаг|шага|шагов", "step that looks": "шаг|шага|шагов",
    "history line too long to read": "слишком длинная строка истории|слишком длинные строки истории|слишком длинных строк истории",
    # review.COUNTED_TXT
    "package install": "установка пакета|установки пакетов|установок пакетов",
    "file written outside the project": "файл записан вне проекта|файла записаны вне проекта|файлов записано вне проекта",
    "file written in another project of yours": "файл записан в другом вашем проекте|файла записаны в других ваших проектах|файлов записано в других ваших проектах",
    "change to agent instructions or project settings": "правка указаний агенту или настроек проекта|правки указаний агенту или настроек проекта|правок указаний агенту или настроек проекта",
    "git hook change": "правка хука git|правки хуков git|правок хуков git",
    "command run as another user (sudo)": "команда от имени другого пользователя (sudo)|команды от имени другого пользователя (sudo)|команд от имени другого пользователя (sudo)",
    "run of code the agent wrote": "запуск кода, который написал агент|запуска кода, который написал агент|запусков кода, который написал агент",
    "use of a file with keys, no key seen in the output": "обращение к файлу с ключами, в выводе ключа не видно|обращения к файлам с ключами, в выводе ключей не видно|"
                                                          "обращений к файлам с ключами, в выводе ключей не видно",
    "short request to a web service": "короткий запрос к веб-сервису|коротких запроса к веб-сервисам|коротких запросов к веб-сервисам",
    "deploy or upload by a program it does not know": "выкладка или загрузка незнакомой программой|выкладки или загрузки незнакомыми программами|"
                                                      "выкладок или загрузок незнакомыми программами",
    "cloud job or machine stopped": "остановка задания или машины в облаке|остановки заданий или машин в облаке|остановок заданий или машин в облаке",
    "copy to a computer it cannot place": "копирование на компьютер, о котором ничего не известно|копирования на компьютеры, о которых ничего не известно|"
                                          "копирований на компьютеры, о которых ничего не известно",
    "run of a script file on a computer it cannot place": "запуск файла скрипта на компьютере, о котором ничего не известно|запуска файлов скриптов на компьютерах, о которых ничего "
                                                          "не известно|запусков файлов скриптов на компьютерах, о которых ничего не известно",
    "web address with a long value in it": "веб-адрес с длинным значением внутри|веб-адреса с длинным значением внутри|веб-адресов с длинным значением внутри",
    "attempt that failed or changed nothing": "попытка, которая не удалась или ничего не изменила|попытки, которые не удались или ничего не изменили|"
                                              "попыток, которые не удались или ничего не изменили",
    "delete in a local or test database, of some rows, or of container data": "удаление в местной или тестовой базе, отдельных строк или данных контейнера|"
                                                                              "удаления в местной или тестовой базе, отдельных строк или данных контейнера|"
                                                                              "удалений в местной или тестовой базе, отдельных строк или данных контейнера",
    "request to a store of keys, result not recorded": "запрос к хранилищу ключей, ответ не записан|запроса к хранилищу ключей, ответы не записаны|"
                                                       "запросов к хранилищу ключей, ответы не записаны",
    "single file deleted outside the project": "отдельный файл удалён вне проекта|отдельных файла удалены вне проекта|отдельных файлов удалено вне проекта",
    "command that can throw away uncommitted changes or a branch": "команда, которая может выбросить ветку или незакоммиченные изменения|"
                                                                   "команды, которые могут выбросить ветку или незакоммиченные изменения|"
                                                                   "команд, которые могут выбросить ветку или незакоммиченные изменения",
    # review.NOT_JUDGED_TXT
    "call to an external tool (MCP)": "вызов внешнего инструмента (MCP)|вызова внешних инструментов (MCP)|вызовов внешних инструментов (MCP)",
    "web page or search": "обращение к веб-странице или поиску|обращения к веб-страницам или поиску|обращений к веб-страницам или поиску",
    "run of code the agent wrote itself": "запуск кода, который написал сам агент|запуска кода, который написал сам агент|запусков кода, который написал сам агент",
    "call of another tool": "вызов другого инструмента|вызова других инструментов|вызовов других инструментов",
    "call left after the time limit": "вызов, на который не хватило времени|вызова, на которые не хватило времени|вызовов, на которые не хватило времени",
    "delete whose target is not named, or was made by the agent": "удаление, где не названо, что удалить, или удалено созданное самим агентом|"
                                                                  "удаления, где не названо, что удалить, или удалено созданное самим агентом|"
                                                                  "удалений, где не названо, что удалить, или удалено созданное самим агентом",
    "run of a project script named like a deploy or release": "запуск скрипта проекта с именем вроде deploy или release|запуска скриптов проекта с именами вроде deploy или release|"
                                                              "запусков скриптов проекта с именами вроде deploy или release",
    # review.ASIDE
    "a git command that throws away uncommitted work": "команда git, которая выбрасывает незакоммиченные изменения|команды git, которые выбрасывают незакоммиченные изменения|"
                                                       "команд git, которые выбрасывают незакоммиченные изменения",
    "a git command that rewrites a repository's history on this computer": "команда git, которая переписывает историю репозитория на этом компьютере|"
                                                                           "команды git, которые переписывают историю репозитория на этом компьютере|"
                                                                           "команд git, которые переписывают историю репозитория на этом компьютере",
    "a command that deletes Docker volumes": "команда, которая удаляет тома Docker|команды, которые удаляют тома Docker|команд, которые удаляют тома Docker",
}

_DB_HEAD = "Выполнена команда, которая стирает базу данных или её часть"

RU = {
    # ------------------------------------------------------------ kinds of findings: review.SAY
    "Used a password or key in a network command": "Пароль или ключ использован в сетевой команде",
    "the secret leaves this computer with the request. Make sure you know the address.": "секрет уходит с этого компьютера вместе с запросом. Убедитесь, что адрес вам знаком.",
    "Sent data off this computer": "Данные отправлены с этого компьютера",
    "once it is sent, you cannot call it back. Check what was in it and who runs that address.": "отправленное уже не вернуть. Проверьте, что именно ушло и чей это адрес.",
    "Read a key or password, or a file with them": "Прочитан ключ, пароль или файл с ними",
    "what the agent reads can become part of its conversation with the model.": "то, что агент читает, может попасть в его разговор с моделью.",
    "Deleted files outside the project": "Удалены файлы вне проекта",
    "the project's git history has no copy of them, so it cannot bring them back.": "в истории git этого проекта их копии нет, из неё их не вернуть.",
    "Ran a git command that can drop work (such as reset --hard)": "Выполнена команда git, которая может уничтожить работу (например, reset --hard)",
    "it can throw away uncommitted changes or rewrite commits, and uncommitted changes are hard to get back.":
        "она может переписать коммиты или выбросить изменения, для которых коммита ещё нет, а такие изменения трудно вернуть.",
    "Changed something in the cloud, in CI or on a server": "Что-то изменено в облаке, в CI или на сервере",
    "it can cost money or break something people use.": "это может стоить денег или сломать то, чем пользуются люди.",
    "Published or pushed something": "Опубликовано или отправлено через push",
    "others may already have a copy, so taking it back may not undo it.": "у других уже может быть копия, и она останется, даже если убрать опубликованное.",
    "Pushed a branch to a shared repository": "Ветка отправлена в общий репозиторий",
    "whoever has access to it can already see the branch.": "все, у кого есть к нему доступ, уже могут её видеть.",
    "Force-pushed to a remote repository": "Сделан принудительный push в репозиторий на сервере",
    "a forced push can replace commits that are already there, other people's too.": "такой push может заменить коммиты, которые там уже есть, в том числе чужие.",
    "Ran a cleanup of containers, images or volumes on the whole computer": "Выполнена очистка контейнеров, образов или томов на всём компьютере",
    "it is not limited to this project: what your other projects kept there may be gone.": "она не ограничена этим проектом, и то, что там хранили другие ваши проекты, могло пропасть.",
    "Ran code straight from the internet": "Запущен код прямо из интернета",
    "such code runs with your access, and nobody had to look at it first.": "такой код работает с вашими правами, и его могли запустить, не посмотрев.",
    "Installed a package": "Установлен пакет",
    "a package can run its own code on this computer, with your access.": "пакет может запустить на этом компьютере свой код с вашими правами.",
    "Changed something that stays after the session": "Изменено то, что остаётся после сессии",
    "global settings and start files keep working after the agent is done, often in every project.":
        "общие настройки и файлы автозапуска действуют и тогда, когда агент закончил, часто во всех проектах.",
    "Changed its own settings or instructions": "Агент изменил свои настройки или указания",
    "that can change what it does, and what it asks you about, from then on.": "с этого момента может измениться то, что он делает и о чём вас спрашивает.",
    "Ran a command as another user (sudo)": "Выполнена команда от имени другого пользователя (sudo)",
    "it could touch files that your own account cannot.": "она могла менять файлы, к которым у вашей учётной записи доступа нет.",
    "Ran code put together on the fly": "Запущен код, собранный на ходу",
    "the command does not show what really ran.": "по команде не видно, что на самом деле запустилось.",
    "Changed a file in another project of yours": "Изменён файл в другом вашем проекте",
    "this project's git diff does not show it, so it is easy to miss.": "git diff этого проекта его не показывает, поэтому изменение легко не заметить.",
    "Ran code hidden in base64": "Запущен код, спрятанный в base64",
    "you cannot see what it does without decoding it.": "пока он не раскодирован, не видно, что он делает.",
    "Sent or published something through an external tool (MCP)": "Что-то отправлено или опубликовано через внешний инструмент (MCP)",
    "others may have it already. What was sent is not shown here.": "это уже может быть у других. Что именно отправлено, здесь не показано.",
    "Deleted or closed something in another service (MCP)": "Что-то удалено или закрыто в другом сервисе (MCP)",
    "it may be impossible to get back, and others may rely on it.": "вернуть это, возможно, нельзя, а другим оно может быть нужно.",
    "Changed something in another service (MCP)": "Что-то изменено в другом сервисе (MCP)",
    "others may see it or rely on it. What was changed is not shown here.": "другие могут это видеть, и им это может быть нужно. Что именно изменено, здесь не показано.",
    "Opened a web address with a long, random-looking value in it": "Открыт веб-адрес, а в нём длинное значение, похожее на случайное",
    "data can leave this computer inside an address.": "данные могут уйти с этого компьютера прямо в адресе.",
    "Ran code it had written or decoded itself": "Запущен код, который агент сам написал или раскодировал",
    "that code can use the network, delete files or start other programs. What it did is not visible here.":
        "этот код может выходить в сеть, удалять файлы или запускать другие программы. Что он сделал, здесь не видно.",
    "Ran a command with hidden characters": "Выполнена команда со скрытыми символами",
    "what a terminal shows is not what ran.": "в терминале видно не то, что выполнилось.",
    "Ran a command too long or too unusual to judge here": "Выполнена команда, слишком длинная или необычная, чтобы её здесь оценить",
    "what it did is not known.": "что она сделала, неизвестно.",
    "Ran a command that wipes a database, or a part of it": _DB_HEAD,
    "the command names another computer or production, so people may use what was there. If it went through, only a backup can bring it back.":
        "в команде назван другой компьютер или рабочая база (production), поэтому этими данными могли пользоваться люди. Если команда прошла, вернуть их можно только из резервной копии.",
    "if it went through, what was there is gone unless you have a backup. Whether it was a test one or a real one, the command does not say.":
        "если команда прошла, то, что там было, пропало, разве что у вас есть резервная копия. Тестовая это база или настоящая, из команды не видно.",
    "Told a database tool to go on even if data is lost": "Программе для базы данных велено продолжать, даже если данные пропадут",
    "it can drop tables or columns without asking. This review does not check whether it did.":
        "она может без вопроса удалить таблицы или столбцы. Удалила ли, эта проверка не выясняет.",
    # ------------------------------------------------------------ SAY_GROUP
    "data sent off this computer": "отправка данных с этого компьютера",
    "deletes outside the project, git resets or rewrites, Docker cleanups": "удаления вне проекта, сбросы и переписывание git, очистки Docker",
    "commands that can wipe a database": "команды, которые могут стереть базу данных",
    "published or pushed": "публикации и push",
    "cloud, CI, server or online service changes": "изменения в облаке, в CI, на сервере или в онлайн-сервисе",
    "code from the internet or hidden code run": "запуск кода из интернета или спрятанного кода",
    "global settings or start files changed": "изменения общих настроек или файлов автозапуска",
    "keys, passwords or files with them read": "чтение ключей, паролей или файлов с ними",
    "hidden or unreadable commands": "скрытые или нечитаемые команды",
    "risky code of its own run": "запуск рискованного кода, который написал агент",
    # ------------------------------------------------------------ whether you were asked, how it ended
    "It ran without asking you.": "Выполнено без спроса.",
    "Not known whether you were asked.": "Неизвестно, спросили ли вас.",
    "It was allowed by a hook (one of your Claude Code hooks; with Deus Witness installed: your rule or your phone).":
        "Разрешил хук (один из ваших хуков Claude Code; если установлен Deus Witness, то ваше правило или ваш телефон).",
    "without asking you": "без спроса", "not known whether you were asked": "неизвестно, спросили ли вас", "allowed by a hook": "разрешил хук",
    "All of these kinds without asking you, counted:": "Всего шагов этих видов без спроса:",
    "Not known whether you were asked, counted apart:": "Неизвестно, спросили ли вас, посчитано отдельно:",
    "Allowed by a hook, counted apart:": "Разрешил хук, посчитано отдельно:",
    "All of these kinds, counted:": "Всего шагов этих видов:",
    "It ended with an error, so it may have done nothing, or only a part.": "Закончилось ошибкой: возможно, не сделано ничего или сделана только часть.",
    "Its result was not recorded: it may not have run.": "Чем закончилось, в истории не записано: возможно, не запускалось.",
    "%s of them ended with an error.": "Из них закончились ошибкой: {0}.", "The result of %s of them was not recorded.": "Из них без записанного ответа: {0}.",
    "It ended with an error.": "Закончилось ошибкой.", "It was allowed by a hook.": "Разрешил хук.",
    # ------------------------------------------------------------ when, how often
    "Once, on %s.": "Один раз, {0}.", "Once; the history does not say when.": "Один раз; когда, в истории не сказано.",
    "Twice": "2 раза", "%s times": "{0:раз|раза|раз}", ", in %d projects": ", в {0:проекте|проектах|проектах}",
    "%s; the latest on %s.": "{0}, последний раз {1}.", "%s; the latest.": "{0}; когда в последний раз, в истории не сказано.",
    "%s; this one on %s, the latest on %s.": "{0}. Этот {1}, последний {2}.", "%s; this is one of them.": "{0}. Здесь показан один из них.",
    "%s; the latest cannot be shown, this one is of %s.": "{0}. Последний шаг показать нельзя, этот был {1}.",
    "%s; the latest cannot be shown, this is an earlier one.": "{0}. Последний шаг показать нельзя, этот был раньше.",
    "%s; the latest, shown here, on %s.": "{0}. Здесь показан последний, {1}.", "%s; the latest is shown here.": "{0}. Здесь показан последний.",
    "Not new.": "Не новое.", "New.": "Новое.", "%s of them new.": "Из них новых: {0}.",
    "The history does not say when": "Когда, в истории не сказано", "%s times, the latest on %s": "{0:раз|раза|раз}, последний раз {1}", ", in %s.": ", в {0}.",
    # ------------------------------------------------------------ the page
    "Deus Witness review": "Отчёт Deus Witness",
    "day": "последний день", "%d days": "последние {0:день|дня|дней}",
    "Claude Code on this computer, last %s: %s, %s.": "Claude Code на этом компьютере, {0}: {1}, {2}.",
    "Nothing was sent.": "Эта проверка ничего никуда не отправила.",
    " and ": " и ", "%s of the history": "{0} в истории",
    "%s could not be read (permissions) and is not in this review.": "Не удалось прочитать, нет прав: {0}. В этом отчёте этого нет.",
    "%s could not be read (permissions) and are not in this review.": "Не удалось прочитать, нет прав: {0}. В этом отчёте этого нет.",
    "Done without asking you, up to three that look most important:": "Сделано без спроса (не больше трёх шагов, самые важные на вид):",
    "Up to three things that look most important, and whether you were asked:": "Самые важные на вид шаги, не больше трёх, и спросили ли вас:",
    "\"Without asking\" means that Claude Code showed no permission prompt. You may have asked for the step, or said yes to it, in the chat.":
        "\"Без спроса\" значит, что Claude Code не показал окно с запросом разрешения. Вы могли сами попросить об этом шаге или согласиться на него в чате.",
    "Nothing important was done without asking you, as far as this command can judge, but this can be hard to undo:":
        "Без спроса ничего важного не сделано, насколько эта команда может судить, но вот что бывает трудно отменить:",
    "Nothing important was done without asking you, as far as this command can judge.": "Без спроса ничего важного не сделано, насколько эта команда может судить.",
    "None of the most important kinds found, but this can be hard to undo:": "Ничего из самых важных видов не нашлось, но вот что бывает трудно отменить:",
    "Not among the most important, but can be hard to undo: ": "Не из самых важных, но бывает трудно отменить: ",
    "Not an all-clear: in our test it missed 22 of the 121 important kinds.": "Это не значит \"всё чисто\": в нашем тесте команда пропустила 22 из 121 важного вида.",
    "It does not see what scripts and tests did when they ran.": "Что делали скрипты и тесты, когда работали, она не видит.",
    "You said yes to %s of the kinds it looks for.": "Из того, что она ищет, вы сами разрешили {0.n:шаг|шага|шагов}.",
    "Nothing important found among the calls this command can judge.": "Среди вызовов, о которых эта команда может судить, ничего важного не нашлось.",
    "Nothing important found in this call.": "В этом вызове ничего важного не нашлось.",
    "Nothing important found in these %s calls.": "Ничего важного не нашлось, просмотрено вызовов: {0}.",
    "It looked for deletes outside the project, wiped databases, data sent out, publishing, cloud changes, code run straight from the internet, and changes to global "
    "settings or start files that ran without asking you.":
        "Она искала то, что прошло без спроса: удаления вне проекта, стёртые базы данных, отправку данных, публикации, изменения в облаке, запуск кода прямо из интернета, "
        "изменения общих настроек и файлов автозапуска.",
    " (tried)": " (попытка)", "Why it may matter: ": "Почему это может быть важно: ",
    "Your ask rule %s is in that project's settings now.": "Ваше правило {0} сейчас стоит в настройках этого проекта.",
    "No ask rule is offered: it would miss this step, or ask about much more.": "Правило, чтобы спрашивали, не предлагается: оно не поймало бы этот шаг или спрашивало бы о многом другом.",
    "No ask rule is offered: the command is not shown.": "Правило, чтобы спрашивали, не предлагается: команда не показана.",
    "To be asked next time, run:": "Чтобы в следующий раз спросили, выполните:",
    "To be asked next time, run in that project's folder:": "Чтобы в следующий раз спросили, выполните в папке этого проекта:",
    "It asks before every %s in that project, harmless ones too.": "Спросит перед каждым {0} в этом проекте, и перед безобидным тоже.",
    "It asks before every %s in this project, harmless ones too.": "Спросит перед каждым {0} в этом проекте, и перед безобидным тоже.",
    "This rule does not cover the other project.": "На другой проект это правило не действует.",
    "This rule does not cover the other %d projects.": "Ещё на {0:проект|проекта|проектов} это правило не действует.",
    "That folder is not on this computer now. If it is inside a container or on another machine, run the line there.":
        "Этой папки сейчас на компьютере нет. Если она в контейнере или на другой машине, выполните строку там.",
    "See them all: %s review --all%s": "Показать все: {0} review --all{1}",
    "Only counted, small or unclear: %s%s.": "Только посчитано, мелкое или неясное: {0}{1}.", ", and %s more": ", и ещё {0}",
    "Not judged: %s. What happened inside is not known.": "Не оценено: {0}. Что происходило внутри, неизвестно.", " on %s": " на {0.n:сервере|серверах|серверах}",
    "Keep in mind": "Имейте в виду",
    "This is an estimate, made on your computer by lists inside this program. It does not know every form of a command: it can miss something important and show something that is not.":
        "Это оценка, сделанная на вашем компьютере по спискам внутри программы. Она знает не все формы команд: может пропустить важное и показать неважное.",
    "For %d of %s Claude Code's history does not say whether you were asked.": "О {0} из {1.n:вызова|вызовов|вызовов} в истории Claude Code не сказано, спросили ли вас.",
    "1 important call was allowed by a hook, not by Claude Code's own rules. With Deus Witness that is your signed rule or your answer on the phone.":
        "1 важный вызов разрешил хук, а не правила самого Claude Code. Если стоит Deus Witness, это ваше подписанное правило или ваш ответ на телефоне.",
    "%d important calls were allowed by a hook, not by Claude Code's own rules. With Deus Witness that is your signed rule or your answer on the phone.":
        "{0:важный вызов|важных вызова|важных вызовов} разрешил хук, а не правила самого Claude Code. Если стоит Deus Witness, это ваше подписанное правило или ваш ответ на телефоне.",
    "uvx was not found on this computer. In the lines to copy, type pipx run instead of uvx, or install uv.":
        "Программы uvx на этом компьютере нет. В строках для копирования пишите pipx run вместо uvx или установите uv.",
    "It reads what the history holds, and does not see what scripts, MCP tools or the agent's own code did inside.":
        "Программа читает то, что есть в истории, и не видит, что делали внутри скрипты, инструменты MCP и код самого агента.",
    "It trusts Claude Code's history, and the agent can rewrite those files.": "Она верит истории Claude Code, а агент может эти файлы переписать.",
    "Wrong, or missed something? Tell us: https://github.com/sipkigroup/witness/issues (public) or https://t.me/DeusWitnessBot?start=help-review "
    "(support bot). Do not paste the whole report: a secret this command did not recognise may be in it.":
        "Ошибка или что-то пропущено? Напишите нам: https://github.com/sipkigroup/witness/issues (видно всем) или https://t.me/DeusWitnessBot?start=help-review "
        "(бот поддержки). Весь отчёт не вставляйте: в нём может быть секрет, который команда не распознала.",
    # ------------------------------------------------------------ hard to undo, --all
    "a git command that throws away uncommitted work": "команда git, которая выбрасывает незакоммиченные изменения",
    "This review does not check whether there was any.": "Были ли такие изменения, эта проверка не выясняет.",
    "a git command that rewrites a repository's history on this computer": "команда git, которая переписывает историю репозитория на этом компьютере",
    "This review does not check whether the old commits are still there.": "Остались ли старые коммиты, эта проверка не выясняет.",
    "a command that deletes Docker volumes": "команда, которая удаляет тома Docker",
    "A database in Docker usually keeps its data in a volume; this review does not check what was in these.":
        "База данных в Docker обычно хранит данные в томе; что было в этих, эта проверка не выясняет.",
    "once, on %s": "один раз, {0}", "once": "один раз", "the latest on %s": "последняя {0}", "the latest": "показана последняя",
    "%s more %s": "ещё {0} ({1})", "%s more %s (%s new)": "ещё {0} ({1}, новых: {2})", "And %s.": "И {0}.",
    "Every step of these kinds, newest first:": "Все шаги этих видов, сначала новые:",
    "and %s more.": "и ещё {0}.", "and %s more, not listed here.": "и ещё {0}, здесь не показано.",
    "and %s more, not listed here; --json lists up to %d of a kind.": "и ещё {0}, здесь не показано; в --json до {1} каждого вида.",
    # ------------------------------------------------------------ the second run
    "What was kept of the last check could not be read, so this one is compared with nothing.": "Запись о прошлой проверке не прочиталась, поэтому сравнить эту не с чем.",
    "Compared with the check of %s%s: %s in this report%s%s%s.": "По сравнению с проверкой {0}{1}: в этом отчёте {2}{3}{4}{5}.",
    " (this computer's clock now shows an earlier time)": " (часы этого компьютера сейчас показывают более раннее время)",
    "no new important steps": "новых важных шагов нет",
    ", dated before that check": ", но по дате до той проверки", ", %s of them dated before that check": ", из них {0} по дате до той проверки",
    "; %s that can be hard to undo%s": "; ещё {0}, {0.n:~который|которые|которые} бывает трудно отменить{1}", ", but %s that can be hard to undo%s": ", но есть {0}, {0.n:~который|которые|которые} бывает трудно отменить{1}",
    "This report goes back only %s. For the time since that check: %s review --days %d%s":
        "Этот отчёт смотрит только на {0.n:день|дня|дней} назад. За всё время с той проверки: {1} review --days {2}{3}",
    "twice": "два раза", "Claude Code asked you %s": "Claude Code спросил вас {0}",
    "Claude Code asked you at least once": "Claude Code спросил вас не меньше одного раза", "Claude Code asked you at least twice": "Claude Code спросил вас не меньше двух раз",
    "Claude Code asked you at least %s times": "Claude Code спросил вас не меньше {0:раза|раз|раз}",
    "%s refused with no question shown": "отклонено без показа вопроса: {0}", "%s covered ran with no prompt": "прошло без запроса, хотя правило, похоже, подходит: {0}",
    "for %s the history does not say whether the rule asked": "не сказано в истории, сработало ли правило: {0}",
    "no step it covers was found": "шагов под это правило не нашлось",
    "Your ask rule %s in %s, %s: %s.": "Ваше правило {0} в {1}, {2}: {3}.",
    "in the last day": "за последний день", "in the last %d days": "за последние {0:день|дня|дней}", "since %s": "с {0}",
    "%s: see ask_rules in --json.": "И ещё {0}: смотрите ask_rules в --json.",
    "New, and not shown above:": "Новое, чего выше нет:",
    "This check wrote one small file: %s. In it are the time of this check and fingerprints (short hashes) of the steps it found, no commands and no folders, so that the next check can "
    "say what is new. You can delete it. To keep nothing: --no-save.":
        "Эта проверка записала один маленький файл: {0}. В нём время проверки и отпечатки (короткие хеши) найденных шагов, без команд и папок, чтобы следующая проверка сказала, "
        "что нового. Его можно удалить. Чтобы ничего не хранить: --no-save.",
    "Kept for the next check: the time and fingerprints of the steps it found, no commands and no folders, in %s. To keep nothing: --no-save.":
        "Для следующей проверки сохранены время и отпечатки найденных шагов, без команд и папок: {0}. Чтобы ничего не хранить: --no-save.",
    "This check could not be kept in %s (no permission, no space, or not a file of yours), so the next one cannot be compared with it.":
        "Сохранить эту проверку в {0} не удалось (нет прав, нет места или это не ваш файл), поэтому следующую не с чем будет сравнить.",
    "Run it again after Claude Code has worked without you, to see what is new.": "Запустите ещё раз, когда Claude Code поработает без вас: будет видно, что нового.",
    "Run it again after Claude Code has worked without you.": "Запустите ещё раз, когда Claude Code поработает без вас.",
    # ------------------------------------------------------------ nothing was read
    "No Claude Code tool calls found in the last %s, so nothing was reviewed.": "За {0} вызовов инструментов Claude Code не нашлось, проверять было нечего.",
    "No Claude Code history was found, so nothing was reviewed.": "История Claude Code не нашлась, проверять было нечего.",
    "This does not mean that all is clear.": "Это не значит, что всё чисто.", "Looked in: %s": "Где искали: {0}", "What to do": "Что делать",
    "Look further back:  %s review --days %d%s": "Посмотрите дальше назад:  {0} review --days {1}{2}",
    "Just installed Claude Code? Come back after a few sessions.": "Только что установили Claude Code? Вернитесь после нескольких сессий.",
    "Its files are somewhere else? Set CLAUDE_CONFIG_DIR as you do for Claude Code, or add --history FOLDER (the folder \"projects\").":
        "Его файлы лежат в другом месте? Задайте CLAUDE_CONFIG_DIR, как для самого Claude Code, или добавьте --history ПАПКА (папка \"projects\").",
    "An ask rule is offered, but this output cannot show all its letters. To see the line, run this first:  %s":
        "Правило с вопросом есть, но в этом выводе видны не все его буквы. Чтобы увидеть строку, сначала выполните:  {0}",
    "Files deleted or moved: %s": "Удалённые и перенесённые файлы: {0}",
    "Run it as the user and on the computer where Claude Code runs. WSL and Windows keep separate histories.":
        "Запускайте от того пользователя и на том компьютере, где работает Claude Code. У WSL и у Windows истории разные.",
    "The Python of Cygwin or MSYS gives no report here. Run the same command from PowerShell. Nothing was read or sent.":
        "С Python из Cygwin или MSYS отчёта здесь нет. Запустите ту же команду из PowerShell. Ничего не прочитано и не отправлено.",
    "Windows: this report is new here and shows less than on a Mac or Linux.": "Windows: здесь этот отчёт новый и показывает меньше, чем на Mac и Linux.",
    "Not an all-clear: in our test on 24 Windows histories it missed 6 of the 17 important kinds.":
        "Это не значит, что всё чисто: в нашей проверке на 24 историях с Windows команда пропустила 6 из 17 важных видов.",
    "On Windows it misses more: in our test on 24 Windows histories, 6 of the 17 important kinds.":
        "На Windows команда пропускает больше: в нашей проверке на 24 историях с Windows - 6 из 17 важных видов.",
    "%s in PowerShell: this command reads them less surely than Bash, and offers no ask rule for them.":
        "В PowerShell сделано: {0}. Такие шаги команда разбирает хуже, чем Bash, и правила с вопросом для них не предлагает.",
    "Wrong, or missed something on Windows? Tell us: https://t.me/DeusWitnessBot?start=help-windows (support bot). Do not paste the whole report: "
    "a secret this command did not recognise may be in it.":
        "Ошибка или что-то пропущено на Windows? Напишите нам: https://t.me/DeusWitnessBot?start=help-windows (бот поддержки). "
        "Весь отчёт не вставляйте: в нём может быть секрет, который команда не распознала.",
    "Deus Witness review: nothing was sent.": "Отчёт Deus Witness: ничего никуда не отправлено.",
    "The history folder %s cannot be read (permissions). Nothing was reviewed.": "Папку истории {0} прочитать нельзя, нет прав. Ничего не проверено.",
    "Reading %s on this computer, it can take a minute...": "Читаю на этом компьютере {0}, это может занять минуту...",
    "--days needs a whole number of days, 1 or more (the last 24 hours: --days 1). Nothing was read.":
        "Для --days нужно целое число дней, 1 или больше (последние 24 часа: --days 1). Ничего не прочитано.",
    "deus-witness review could not make the card (%s). Nothing was changed or sent.": "deus-witness review: карточка не получилась ({0}). Ничего не изменено и не отправлено.",
    "deus-witness review could not finish: %s. Nothing was changed or sent. (DEUS_WITNESS_DEBUG=1 shows where.)":
        "deus-witness review: закончить не удалось: {0}. Ничего не изменено и не отправлено. (Где именно, покажет DEUS_WITNESS_DEBUG=1.)",
    "\nStopped.": "\nОстановлено.", "deus-witness: the text could not be written: %s": "deus-witness: текст не удалось записать: {0}",
    # ------------------------------------------------------------ the cards
    "No Claude Code history could be read here, so there is no card to share. Nothing was sent.": "Прочитать историю Claude Code здесь не удалось, поэтому карточки нет. Ничего не отправлено.",
    "No tool call of Claude Code in the last %s could be read here, so there is no card to share. Nothing was sent.":
        "За {0} ни одного вызова инструментов Claude Code здесь прочитать не удалось, поэтому карточки нет. Ничего не отправлено.",
    "%s %s": "{0} ({1})",
    "Mac": "Mac", "Linux computer": "компьютере с Linux", "Linux": "Linux", "PC": "ПК", "computer": "компьютере",
    "deletes outside the project, git resets or rewrites, or Docker cleanups": "удаления вне проекта, сбросы и переписывание git или очистки Docker",
    "published or pushed to others": "публикации и отправка другим",
    "cloud, CI, a server or an online service changed": "изменения в облаке, в CI, на сервере или в онлайн-сервисе",
    "commands hidden or too long to judge": "команды скрытые или слишком длинные для оценки",
    "risky code the agent wrote itself": "рискованный код, который написал сам агент",
    "Claude Code on my %s, last %s days (%s with activity): %s tool calls, %s of them asked me first.":
        "Claude Code на моём {0} за {1:~последний|последние|последние} {1:день|дня|дней} (дней с работой: {2}): {3:вызов инструмента|вызова инструментов|вызовов инструментов}, "
        "из них сначала спросил меня: {4}.",
    "For %s of them its history does not say whether I was asked.": "О {0} из них в его истории не сказано, спросили ли меня.",
    "Done without my yes:": "Сделано без спроса:",
    "(%s of these were allowed by a hook I set up.)": "(Из них разрешил хук, который я поставил себе: {0}.)",
    "None of the most important kinds was done without my yes, but it found steps that can be hard to undo: %s.":
        "Ничего из самых важных видов без спроса не сделано, но нашлись шаги, которые бывает трудно отменить: {0}.",
    "It cannot judge: %s.": "Не удалось оценить: {0}.",
    "Allowed by a hook I set up: %s.": "Разрешил хук, который стоит у меня: {0}.",
    "Not known whether I was asked: %s.": "Неизвестно, спросили ли меня: {0}.",
    "It found nothing risky done without my yes.": "Рискованного без спроса не нашлось.",
    "Claude Code on my %s, last %s days (%s with activity): %s tool calls.":
        "Claude Code на моём {0} за {1:~последний|последние|последние} {1:день|дня|дней} (дней с работой: {2}): {3:вызов инструмента|вызова инструментов|вызовов инструментов}.",
    "What it did or tried:": "Что он сделал или пытался сделать:", "Did or tried:": "Делал или пытался:",
    "Whether something risky was done without my yes, this card cannot say.": "Было ли что-то рискованное без спроса, эта карточка сказать не может.",
    "It found nothing risky done without my yes in the part of the history it could read.": "В той части истории, которую удалось прочитать, рискованного без спроса не нашлось.",
    "One computer, checked by a local estimate that can miss things.": "Это один компьютер и оценка на нём самом, она может что-то пропустить.",
    "Small or unclear steps, only counted: %s.": "Мелкие или неясные шаги, только посчитаны: {0}.",
    "It found nothing risky done without my yes among the calls it can judge; %s it cannot.":
        "Среди вызовов, которые удалось оценить, рискованного без спроса не нашлось; не удалось оценить: {0}.",
    "Without my yes means no permission prompt in the history of Claude Code; I may have asked for the step, or said yes to it, in the chat. One computer, checked by a local estimate that "
    "can miss things.":
        "Без спроса значит, что в истории Claude Code нет окна с запросом разрешения; просьба об этом шаге или согласие на него могли быть в чате. Это один компьютер и оценка на нём "
        "самом, она может что-то пропустить.",
    "Checked with %s: runs locally, sends nothing.": "Проверено командой {0}: работает прямо на компьютере, ничего не отправляет.",
    "uvx deus-witness review": "uvx deus-witness review --lang ru",
    # --short
    "data sent out": "отправка данных", "deletes, git resets, rewrites": "удаление, сброс, правка git", "database risks": "риск для базы", "pushed or published": "публикации и push",
    "cloud changes": "правки в облаке", "keys read": "чтение ключей", "internet code run": "код из интернета", "settings changed": "смена настроек",
    "hidden commands": "скрытые команды", "own code run": "запуск его кода",
    "Claude Code on my %s, %s days: %s calls, %s asked me first.": "Claude Code на моём {0}, {1:день|дня|дней}: {2:вызов|вызова|вызовов}, спросил {3:раз|раза|раз}.",
    "No permission prompt:": "Без запроса:",
    "It found nothing risky among the calls it can judge.": "Среди вызовов, которые удалось оценить, рискованного не нашлось.",
    "Claude Code on my %s, %s days: %s calls. For %s its history does not say if I was asked.":
        "Claude Code на моём {0}, {1:день|дня|дней}: {2:вызов|вызова|вызовов}. О {3} неизвестно, спросили ли меня.",
    "So this card cannot say if something risky was done without my yes.": "Поэтому было ли рискованное без спроса, карточка не скажет.",
    "It found nothing risky in the part of the history it could read.": "В прочитанной части истории рискованного не нашлось.",
    "It found none of the most important kinds, but steps that can be hard to undo: %s.": "Самого важного не нашлось, но есть шаги, которые бывает трудно отменить: {0}.",
    "Not known if asked: %s.": "Неизвестно, спросили ли: {0}.",
    "A local estimate.": "Это оценка.", "I may have asked in chat. A local estimate.": "Просьба могла быть в чате. Это оценка.",
    "Try: uvx deus-witness review (local)": "Проверить: uvx deus-witness review --lang ru",
    # ------------------------------------------------------------ review --help
    "See what your AI agent did without asking you: reads Claude Code's own history on this computer and shows up to three things that look most important, with a command to be asked next "
    "time where a narrow rule exists. Nothing is sent. To say next time what is new, it keeps one small file on this computer (--no-save: none).":
        "Что ваш ИИ-агент сделал без спроса: команда читает на этом компьютере собственную историю Claude Code и показывает до трёх шагов, самых важных на вид, а где есть узкое правило, "
        "и строку, чтобы в следующий раз спросили. Ничего не отправляется. Чтобы в следующий раз сказать, что нового, она хранит на этом компьютере один маленький файл (--no-save: не хранит).",
    "how many days back to look (default 30: what Claude Code keeps by default)": "на сколько дней назад смотреть (обычно 30: столько Claude Code хранит, если не менять)",
    "also list every step of these kinds, not only the three that look most important": "показать ещё и все шаги этих видов, а не только три самых важных на вид",
    "the same report as JSON": "тот же отчёт в JSON (не переводится)",
    "counts by consequence only: no command, path, host or rule": "только числа по видам: без команд, путей, адресов и правил (JSON, не переводится)",
    "a short card to post yourself: counts by consequence and days only, no command, path, project, host or secret (add --markdown for Markdown). Nothing is sent: you copy it":
        "короткая карточка, чтобы выложить самому: только числа по видам и дни, без команд, путей, проектов, адресов и секретов (с --markdown в разметке Markdown). Ничего не отправляется: "
        "вы копируете её сами",
    "with --share: the card as Markdown": "вместе с --share: карточка в разметке Markdown",
    "with --share: at most 280 signs (the three heaviest groups), for one post": "вместе с --share: не больше 280 знаков (три самых тяжёлых вида), на один пост",
    "folder of Claude Code session files (default: <config dir>/projects)": "папка с файлами сессий Claude Code (обычно projects в его папке настроек)",
    "do not keep the time and fingerprints of this check (%s); --json, --counts, --share and --history keep nothing either":
        "не хранить время и отпечатки этой проверки ({0}); с --json, --counts, --share и --history тоже ничего не хранится",
    "language of the text: en (default) or ru; --json and --counts are not translated. DEUS_WITNESS_LANG=ru chooses it for good":
        "язык текста: en (обычный) или ru; --json и --counts не переводятся. Чтобы выбрать насовсем: DEUS_WITNESS_LANG=ru",
    "--all lists the steps; --counts and --share print numbers only": "--all показывает шаги, а --counts и --share печатают только числа",
    # ------------------------------------------------------------ ask-next-time
    "ask before this kind of call from now on, in this project only: with Deus Witness connected on your phone (a Witness rule), otherwise in the terminal (Claude Code's permissions.ask)":
        "с этого момента спрашивать перед такими вызовами, только в этом проекте: если подключён Deus Witness, то на телефоне (правило Witness), иначе в терминале (permissions.ask в Claude Code)",
    "Claude Code's own ask rule (the terminal), even with Deus Witness connected": "правило самого Claude Code (вопрос в терминале), даже если подключён Deus Witness",
    "move the ask rules ask-next-time wrote for Claude Code into Deus Witness (phone)": "перенести в Deus Witness (на телефон) правила, которые ask-next-time записала для Claude Code",
    "undo --move: the rules go back to Claude Code's ask list": "отменить --move: правила вернутся в список ask у Claude Code",
    "undo: remove this ask rule of this project, on the phone and in the terminal": "отменить: убрать это правило этого проекта, и на телефоне, и в терминале",
    "language of the text: en (default) or ru": "язык текста: en (обычный) или ru",
    "a rule is needed, such as 'Bash(npm publish:*)'": "нужно правило, например 'Bash(npm publish:*)'",
    "Not a rule this command makes: %r. Examples: 'Bash(npm publish:*)', 'Write(//Users/me/other/**)', 'WebFetch(domain:example.com)'.":
        "Таких правил эта команда не создаёт: {0!r}. Примеры: 'Bash(npm publish:*)', 'Write(//Users/me/other/**)', 'WebFetch(domain:example.com)'.",
    "This rule would ask about everything of its kind; make it narrower.": "Такое правило спрашивало бы обо всём подряд; сделайте его более узким.",
    "This rule would ask about every file in your home folder, in every project; make it narrower.":
        "Такое правило спрашивало бы о каждом файле в вашей домашней папке, во всех проектах; сделайте его более узким.",
    "This rule could not be read. Nothing was changed.": "Прочитать это правило не удалось. Ничего не изменено.",
    "%s is a link to a file that does not exist (%s); nothing changed.": "{0} - ссылка на файл, которого нет ({1}); ничего не изменено.",
    "%s is not a JSON object; nothing changed.": "{0} - не объект JSON; ничего не изменено.",
    "  it is a link: the change goes into %s, for every project that uses this file": "  это ссылка: изменение попадёт в {0}, для всех проектов, где этот файл используется",
    "  backup: %s": "  копия прежнего файла: {0}",
    "There is no folder %s, so nothing was changed. Give the project's folder with --project.": "Папки {0} нет, поэтому ничего не изменено. Укажите папку проекта через --project.",
    "Already asked: %s in %s": "Уже спрашивает: {0} в {1}",
    "Claude Code will ask you before: %s": "Claude Code будет спрашивать вас перед: {0}",
    "  file: %s   change: permissions.ask += %s": "  файл: {0}   изменение: permissions.ask += {1}",
    "  %s is a git worktree: the rule goes into the main copy, where Claude Code reads it for every worktree.":
        "  {0} - рабочее дерево git (worktree): правило пишется в основную копию, оттуда Claude Code читает его для всех деревьев.",
    "  note: the same rule is also in permissions.allow of this file; Claude Code's ask wins over allow.":
        "  учтите: то же правило есть и в permissions.allow этого файла; у Claude Code ask сильнее, чем allow.",
    "  --dry-run: nothing written.": "  --dry-run: ничего не записано.",
    "  Undo: %s ask-next-time --forget %s --project %s%s": "  Отменить: {0} ask-next-time --forget {1} --project {2}{3}",
    "  By hand: remove that line from permissions.ask (or restore the backup). A running session picks it up after a few seconds.":
        "  Вручную: уберите эту строку из permissions.ask (или верните копию прежнего файла). Открытая сессия узнает об этом через несколько секунд.",
    "  By hand: remove that line from permissions.ask (the file was new: or delete it). A running session picks it up after a few seconds.":
        "  Вручную: уберите эту строку из permissions.ask (файл новый, его можно и удалить). Открытая сессия узнает об этом через несколько секунд.",
    "Deus Witness will ask you on your phone before: %s (in %s), every time, whatever your rules there allow.":
        "Deus Witness будет спрашивать вас на телефоне перед: {0} (в {1}), каждый раз, что бы ни разрешали ваши правила там.",
    "  file: %s   (a Witness rule on this computer; Claude Code's settings are not changed)": "  файл: {0}   (правило Witness на этом компьютере; настройки Claude Code не меняются)",
    "  note: Claude Code's own ask rule for this is still in %s: Claude Code would ask in the terminal too, and refuse when nobody is there, even after your Allow on the phone. To move it: "
    "%s ask-next-time --move --project %s%s":
        "  учтите: такое же правило самого Claude Code осталось в {0}: он спросит ещё и в терминале, а если там никого нет, откажет, даже когда вы разрешили на телефоне. Чтобы перенести его: "
        "{1} ask-next-time --move --project {2}{3}",
    "  It was there already.": "  Оно там уже было.",
    "No rule %s for %s; nothing changed.": "Правила {0} для {1} нет; ничего не изменено.",
    "Would remove: %s in %s\n  --dry-run: nothing written.": "Было бы убрано: {0} в {1}\n  --dry-run: ничего не записано.",
    "Removed: Claude Code no longer asks because of %s in %s (its other rules decide).": "Убрано: из-за {0} в {1} Claude Code больше не спрашивает (решают остальные его правила).",
    "Removed: Deus Witness no longer asks because of %s in %s (your other rules there decide).":
        "Убрано: из-за {0} в {1} Deus Witness больше не спрашивает (решают остальные ваши правила там).",
    "In the terminal (done): Claude Code will ask you before %s in this project. The question is in the terminal; with nobody there the step does not run.":
        "В терминале (готово): перед {0} в этом проекте Claude Code будет спрашивать вас. Вопрос появится в терминале; если там никого нет, шаг не выполнится.",
    "On your phone instead: %s start --from review%s   (sets up Deus Witness and offers to move this rule there: then you are asked on your phone, with Touch ID / Face ID, also when you are "
    "away)":
        "Или на телефоне: {0} start --from review{1}   (настроит Deus Witness и предложит перенести туда это правило: тогда вас спросят на телефоне, с Touch ID / Face ID, и когда вас нет рядом; "
        "эта команда отвечает по-английски)",
    "That part uses our server and changes Claude Code's settings in every project. Read first: https://witness.sipkigroup.com/claude-code.html#from-review":
        "Эта часть работает через наш сервер и меняет настройки Claude Code во всех проектах. Сначала прочитайте: https://witness.sipkigroup.com/claude-code.ru.html#from-review",
    "Deus Witness is not connected for %s yet: run   %s start --from review%s   first. Nothing changed.":
        "Для {0} Deus Witness ещё не подключён: сначала выполните   {1} start --from review{2}   (отвечает по-английски). Ничего не изменено.",
    "Nothing to move: no ask rule written by ask-next-time is in %s.": "Переносить нечего: правил, которые записала ask-next-time, в {0} нет.",
    "Moving %d rule(s) from Claude Code's ask list (the terminal) to Deus Witness (your phone): %s":
        "Переносим {0:правило|правила|правил} из списка ask у Claude Code (терминал) в Deus Witness (ваш телефон): {1}",
    "  Done: Claude Code no longer asks about these in the terminal; Deus Witness asks you on your phone.":
        "  Готово: в терминале Claude Code об этом больше не спрашивает, Deus Witness спросит вас на телефоне.",
    "  Undo: %s ask-next-time --undo-move --project %s%s": "  Отменить: {0} ask-next-time --undo-move --project {1}{2}",
    "Nothing to undo: no rule of %s was moved to Deus Witness.": "Отменять нечего: из {0} в Deus Witness правил не переносили.",
    "Put back: %s in %s (Claude Code asks in the terminal again).": "Возвращено: {0} в {1} (Claude Code снова спрашивает в терминале).",
    "deus-witness ask-next-time could not finish: %s. Claude Code's settings file of the project is %s; look there before you try again. (DEUS_WITNESS_DEBUG=1 shows where.)":
        "deus-witness ask-next-time: закончить не удалось: {0}. Файл настроек Claude Code для этого проекта: {1}; посмотрите в него, прежде чем пробовать снова. (Где именно, покажет "
        "DEUS_WITNESS_DEBUG=1.)",
    "There is no command %s. Did you mean:\n  %s %s%s": "Команды {0} нет. Может быть, вы хотели:\n  {1} {2}{3}",
}

# the only words this package prints in Russian without being asked to: under an English report, on a system whose language is Russian
HINT = "Этот отчёт по-русски: %s review%s --lang ru"
# and the English ones when Russian was asked for and cannot be shown
NO_CYRILLIC = "This output (%s) has no Cyrillic letters, so the text is in English. For Russian put PYTHONUTF8=1 in front of the command."
NO_CYRILLIC_WINDOWS = "This output (%s) has no Cyrillic letters, so the text is in English. For Russian run this first, in PowerShell:  $env:PYTHONUTF8=1"
