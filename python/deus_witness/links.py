"""Links the client prints for people (sign-up, Agents page, quickstart): always on the witness this client is set up for.

r0274 (open server trial 13.11): a self-hosted witness got https://witness.sipkigroup.com in every hint (quickstart, plugin install,
key help) - it sent the self-hoster to somebody else's service. The base is now the configured witness:
  the URL of the saved agent key (`deus-witness try`, agent-key.json), else DEUS_WITNESS_URL, else the default service -
the same order the hook uses to choose where it sends the key (main.Settings, 0.2.32 K1). The open server serves the same pages
(/signup.html, /dl/docs/quickstart.html), so every link works there.
A value that does not look like a plain http(s) URL is never printed (it may come from a project's settings): the default is used.
"""
from __future__ import annotations

import os
import re

DEFAULT_URL = "https://witness.sipkigroup.com"     # the same value as client.DEFAULT_URL / trial.DEFAULT_URL (tests check)
# r0288: the status page of the DEFAULT service, kept off its server (GitHub Actions + Pages of the open repository). Never shown for
# another witness: a self-hoster names their own with DEUS_WITNESS_STATUS_URL (https only), or none is shown.
DEFAULT_STATUS = "https://sipkigroup.github.io/witness-server/"
_PLAIN = re.compile(r"https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~\-/]*)?")


# r0663f (live Windows 16.12): native Windows is not supported -- the witness takes POSIX paths only (every call was refused 400 while the
# client said "is on"). One plain line wherever the person starts or uses Witness on win32; the hook stays fail-closed there.
WINDOWS_TEXT = ("Deus Witness runs on macOS, Linux and Windows through WSL2. On Windows, open Ubuntu (WSL2) and run the install line there.")
WINDOWS_TEXT_RU = ("Deus Witness работает на macOS, Linux и Windows через WSL2. На Windows откройте Ubuntu (WSL2) и выполните строку "
                   "установки там.")


# r0665h (owner 17.12: "a Help button right in the product ... so they know they have support and get an answer right away"): the support bot
# answers at once and reads screenshots; `help-<place>` tells it where the person got stuck (the bot knows: approve, trial, site, cli-start,
# cli-error, cli-uninstall; anything else -> drugoe). The bot is the vendor's support, the same for every witness; it never needs the account.
HELP_BOT = "https://t.me/DeusWitnessBot"
HELP_PLACES = ("approve", "trial", "site", "cli-start", "cli-error", "cli-uninstall")


def help_url(place: str) -> str:
    """The support bot's link for one place (one of HELP_PLACES; anything else is a bug: ValueError)."""
    if place not in HELP_PLACES:
        raise ValueError(place)
    return "%s?start=help-%s" % (HELP_BOT, place)


def help_line(place: str) -> str:
    """One line for the terminal (English, as every text of the client): where to ask, and that the answer comes right away."""
    return "%s %s - answers right away." % ("Questions or a problem?" if place == "cli-uninstall" else "Stuck?", help_url(place))


def native_windows(platform=None) -> bool:
    """True on native Windows (sys.platform win32 / cygwin / msys), never inside WSL (that is linux)."""
    import sys
    p = platform if platform is not None else sys.platform
    return p in ("win32", "cygwin", "msys")


def site(url=None) -> str:
    """The witness base for a link: `url` if it is a plain http(s) URL (no trailing slash), else the default service."""
    if isinstance(url, str):
        u = url.strip().rstrip("/")
        if _PLAIN.fullmatch(u):
            return u
    return DEFAULT_URL


def configured_url(env=None) -> str:
    """The witness this machine is set up for: the saved agent key's URL, else DEUS_WITNESS_URL, else the default."""
    e = os.environ if env is None else env
    try:
        from .trial import load_key
        d = load_key(e)
    except Exception:  # noqa: BLE001  (a hint never fails the caller)
        d = None
    if d is not None and isinstance(d.get("url"), str) and site(d["url"]) == d["url"].strip().rstrip("/"):
        return site(d["url"])
    return site(e.get("DEUS_WITNESS_URL"))


def quickstart(url=None, anchor: str = "") -> str:
    return site(url) + "/dl/docs/quickstart.html" + anchor


def signup(url=None) -> str:
    return site(url) + "/signup.html"


def data(url=None) -> str:
    """r0487 (N01 08.12: the GitHub links were a dead end on the newcomer's path): the full list of what the hook sends, on the witness."""
    return site(url) + "/dl/docs/data.html"


def settings_unattended(url=None) -> str:
    """r0487: the settings.unattended.json template, served by the witness (was a GitHub link)."""
    return site(url) + "/dl/settings.unattended.json"


def status(url=None, env=None):
    """r0288: the status page for the witness at `url` (None = none known). DEUS_WITNESS_STATUS_URL (a plain https URL) wins; the default
    service has DEFAULT_STATUS; any other witness has none (its operator did not tell us one, and ours would be about somebody else)."""
    e = os.environ if env is None else env
    v = (e.get("DEUS_WITNESS_STATUS_URL") or "").strip().rstrip("/")
    if v:
        return v + "/" if v.startswith("https://") and _PLAIN.fullmatch(v) else None
    return DEFAULT_STATUS if isinstance(url, str) and url.strip().rstrip("/") == DEFAULT_URL else None
