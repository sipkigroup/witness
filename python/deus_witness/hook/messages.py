"""0.2.16: texts of the codes the hook gives by itself (no witness answer, or a broken one). Every other text comes from the witness with
its answer (the server keeps the table; a test keeps these entries equal to it)."""
from __future__ import annotations

LOCAL = {
    "RESERVED_KEY": ("deny", "the tool input carries the reserved key `_witness`"),
    "EVENT_MALFORMED": ("deny", "Claude Code sent an event the hook cannot read"),
    "EVENT_TOO_LARGE": ("deny", "the tool call is too large to be judged"),
    "WITNESS_NOT_CONFIGURED": ("deny", "the hook has no agent key (set DEUS_WITNESS_KEY)"),
    "WITNESS_UNAVAILABLE": ("deny", "the witness cannot be reached; the call does not run without it"),
    "WITNESS_TIMEOUT": ("deny", "the witness did not answer in time; the call does not run without it"),
    "WITNESS_BUSY": ("deny", "the witness is busy at this moment (too many calls of this agent at once, or the server is full); nothing ran, the witness itself is fine: retry the same call in a few seconds"),     # r0285
    "WITNESS_QUOTA": ("deny", "the daily limit of this account at the witness is used up (the text says when it frees up); nothing ran: reading files of the project still works, tell the user"),     # r0285
    "WITNESS_KEY_CHANGED": ("deny", "the witness key is not the one pinned on this machine"),
    "TRIAL_NOT_CLAIMED": ("deny", "this trial account has no passkey yet (nothing ran): open the trial page from `/deus-witness:try` or `uvx --from deus-witness deus-witness try` (or the link it showed you), touch the passkey, then ask again"),     # 0.2.34
    "TRIAL_REPLACED": ("deny", "a newer `try` (/deus-witness:try or uvx --from deus-witness deus-witness try) replaced the trial account this call was waiting in (that account is gone, nothing ran): retry the same call, it goes to the new trial account"),     # 0.2.29
    "REQUEST_MISMATCH": ("deny", "the receipt is for a different call than the one being run"),
    "HOOK_ERROR": ("deny", "the hook failed; the call does not run (fail-closed)"),
}


# r0543: the same hints for a person whose account language is Russian (hook.ulang); the codes stay Latin names
LOCAL_RU = {
    "RESERVED_KEY": "во входных данных инструмента есть зарезервированный ключ `_witness`",
    "EVENT_MALFORMED": "Claude Code прислал событие, которое хук не может прочитать",
    "EVENT_TOO_LARGE": "вызов инструмента слишком большой, чтобы его оценить",
    "WITNESS_NOT_CONFIGURED": "у хука нет ключа агента (задайте DEUS_WITNESS_KEY)",
    "WITNESS_UNAVAILABLE": "сервер Witness недоступен; без него действие не выполняется",
    "WITNESS_TIMEOUT": "сервер Witness не ответил вовремя; без него действие не выполняется",
    "WITNESS_BUSY": "сервер Witness сейчас занят (слишком много одновременных вызовов этого агента или сервер переполнен); ничего не выполнялось, сам Witness в порядке: повторите тот же вызов через несколько секунд",
    "WITNESS_QUOTA": "дневной лимит этого аккаунта на сервере Witness исчерпан (в тексте сказано, когда он освободится); ничего не выполнялось: чтение файлов проекта по-прежнему работает, скажите об этом пользователю",
    "WITNESS_KEY_CHANGED": "ключ сервера Witness не тот, что закреплён на этом компьютере",
    "TRIAL_NOT_CLAIMED": "у этого пробного аккаунта ещё нет ключа доступа (ничего не выполнялось): откройте страницу пробы через `/deus-witness:try` или `uvx --from deus-witness deus-witness try` (или по показанной ссылке), коснитесь ключа доступа и повторите просьбу",
    "TRIAL_REPLACED": "более новый `try` (/deus-witness:try или uvx --from deus-witness deus-witness try) заменил пробный аккаунт, в котором ждал этот вызов (того аккаунта больше нет, ничего не выполнялось): повторите тот же вызов, он пойдёт в новый пробный аккаунт",
    "REQUEST_MISMATCH": "квитанция выдана на другой вызов, чем тот, который выполняется",
    "HOOK_ERROR": "хук дал сбой; действие не выполняется (безопасный отказ)",
}
