"""r0541 (rehearsal of the owner's walk 13.12, step 8): the refusal of `@.env` was English for a person whose account is Russian -- the hook read
only DEUS_WITNESS_LANG. The language of the hook's own texts to the person, in this order:
  1. DEUS_WITNESS_LANG (ru* / en*): the client's own setting wins, as before;
  2. the ACCOUNT's language (the one the person chose on the quick start page or in Settings), as the witness said it: GET /v1/hook/status
     at SessionStart (member "lang") or GET /v1/hook/lang when the cache is older than TTL_S, kept in <home>/lang.json;
  3. English.
`lang(env)` never touches the network (the texts built in the middle of a call use the cache); `lang(env, fetch=True)` refreshes a stale cache
once (the @ refusal: a moment where the person waits anyway; one short request, only to the witness judge() would use). Never raises."""
import json
import os
import time

TTL_S = 120          # a language changed on the page reaches the next @ refusal within 2 minutes (one short request, at a refusal only)
FILE = "lang.json"
SUPPORTED = ("en", "ru")


def _env_lang(e):
    v = str((e or {}).get("DEUS_WITNESS_LANG") or "").strip().lower()
    if v.startswith("ru"):
        return "ru"
    if v:
        return "en"          # any other value: the client chose not-Russian (as before r0541: English)
    return None


def _path(e):
    from ..trial import home_dir
    return os.path.join(home_dir(e), FILE)


def cached(env=None):
    """-> (lang, t) or (None, 0)."""
    try:
        with open(_path(env if env is not None else os.environ), encoding="utf-8") as f:
            j = json.load(f)
        lg, t = j.get("lang"), j.get("t")
        if lg in SUPPORTED and isinstance(t, (int, float)):
            return lg, t
    except Exception:      # noqa: BLE001  no file, unreadable: nothing known
        pass
    return None, 0


def remember(env, lg, now=None):
    """Keep the account's language the witness said (SessionStart, /v1/hook/lang). Anything else is ignored."""
    if lg not in SUPPORTED:
        return False
    try:
        p = _path(env if env is not None else os.environ)
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"lang": lg, "t": int(now if now is not None else time.time())}, f)
        os.replace(tmp, p)
        return True
    except Exception:      # noqa: BLE001
        return False


def _fetch(e, transport=None, timeout=2.0):
    """GET /v1/hook/lang from the witness judge() would use (the key file's, or a pinned one). -> 'en' | 'ru' | None."""
    from .main import Settings, Witness
    s = Settings(e)
    if not s.key or s.url_conflict or not s.url:
        return None
    w = Witness(s.url, s.key, verify=False, timeout=timeout, pin_new=False, stdlib=True, **({"transport": transport} if transport is not None else {}))
    try:
        if not (s.file_url == w.url or w.url in w._read_pins()):
            return None
        r = w._call("GET", "/v1/hook/lang")
        lg = r.get("lang") if isinstance(r, dict) else None
        return lg if lg in SUPPORTED else None
    finally:
        w.close()


def lang(env=None, fetch=False, transport=None, now=None):
    e = os.environ if env is None else env
    v = _env_lang(e)
    if v:
        return v
    lg, t = cached(e)
    n = now if now is not None else time.time()
    if fetch and (lg is None or n - t > TTL_S):
        try:
            got = _fetch(e, transport)
        except Exception:      # noqa: BLE001  an older witness (404), unreachable: what the cache says
            got = None
        if got:
            remember(e, got, n)
            return got
    return lg or "en"


def ru(env=None) -> bool:
    """r0545: True when the hook's own texts to the person go in Russian whole (the setting, else the account's cached language). Never raises."""
    try:
        return lang(env) == "ru"
    except Exception:      # noqa: BLE001
        return False


def t(env, en, ruv):
    """r0545: the English text as it was, or the Russian one WHOLE for a Russian account."""
    return ruv if ru(env) else en
