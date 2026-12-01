"""r0386-b: the checks draft-deus-aar-06 makes on a Mandate Receipt bundle that the reference rules (mandate_check.check_bundle, aar_ref)
do not make, in the order of -06 Section 14 -- the same composition as the conformance checker spec/conformance/tools/mr_check06.py:

  Section 5   container: one CDE data item (no trailing bytes, no duplicate / unsorted keys), members and types, presented[].times    (M01, M02, M30)
  Section 6.2 every ledger entry: unprotected header empty (alg an integer is checked by aar_ref/cose.verify1)                          (M05)
  Section 4.3 action map of a RECEIPT: text keys, class / agent tstr, recipient tstr, data [* tstr]                                    (M10)

Before r0386-b the client answered VALID on a bundle that is not CDE (T4), on presented.times = 0 (T9) and on alg -8.0 (T10), where
mr_check06 answers MALFORMED / MALFORMED / WITNESS_SIG. A per-entry fault is merged with the reference result by ledger position:
a reference failure at an earlier entry wins, never the other way round."""
import os
import re
import unicodedata

import cbor2

TOP = {"v": str, "principal": str, "ledger": list, "now": int}
OPT = {"checkpoint": bytes, "presented": list, "views": dict, "witness_kid": bytes}


def _uint(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def container(raw):
    """-06 Section 5 -> None if the bundle is a well-formed mr-bundle-0, else the reason (MALFORMED)."""
    try:
        try:                                        # r0435 (D-2): 6.1 CDE = bytewise key order (RFC 8949 4.2.1), not cbor2's length-first
            from .aar_ref import cde                # package deus_witness.verify_pack
        except ImportError:
            from aar_ref import cde                 # the folder of verify_pack.py / mr_check06.py on sys.path
        b = cbor2.loads(raw)
        if cde.dumps(b) != raw:
            return "bundle is not one CDE data item"
    except Exception as e:  # noqa: BLE001
        return "bundle is not CBOR: %s" % type(e).__name__
    if not isinstance(b, dict):
        return "bundle is not a map"
    for k, ty in TOP.items():
        if k not in b or not isinstance(b[k], ty) or isinstance(b[k], bool):
            return "member %s" % k
    if b["v"] != "mr-bundle-0" or not _uint(b["now"]) or not all(isinstance(x, bytes) for x in b["ledger"]):
        return "v / now / ledger"
    for k, ty in OPT.items():
        if k in b and b[k] is not None and not isinstance(b[k], ty):
            return "member %s" % k
    for k in b:
        if k not in TOP and k not in OPT:
            return "unknown member %r" % (k,)
    if isinstance(b.get("views"), dict) and not all(isinstance(k, str) and isinstance(v, dict) for k, v in b["views"].items()):
        return "views"
    for p in b.get("presented") or []:
        if not isinstance(p, dict) or not {"aar", "audience", "request"} <= set(p) or set(p) - {"aar", "proof", "audience", "request", "times"}:
            return "presented member"
        if "times" in p and not (_uint(p["times"]) and p["times"] >= 1):
            return "presented times"
        if not isinstance(p["aar"], bytes) or not isinstance(p["audience"], str) or not isinstance(p["request"], dict):
            return "presented types"
    return None


def _action_ok(a):
    if not isinstance(a, dict) or not all(isinstance(k, str) for k in a):
        return False
    if not isinstance(a.get("class"), str) or not isinstance(a.get("agent"), str):
        return False
    if "recipient" in a and not isinstance(a["recipient"], str):
        return False
    if "data" in a and not (isinstance(a["data"], list) and all(isinstance(x, str) for x in a["data"])):
        return False
    return True


_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_PCT_U = re.compile(r"%[uU]", re.I)
_SEP_TWINS = frozenset("\u2215\u2044\u29f8\uff0f\uff3c\u2216\u29f5\u29f9\u2571\u2572\ufe68\u01c0\u2223")   # slash / backslash look-alikes
_HIDDEN_CATS = frozenset(("Zs", "Zl", "Zp", "Cf", "Cc"))   # Mn is judged after NFC (macOS writes NFD names)
PATH_CLASSES = ("delete", "publish")        # -06 4.5 resource identifiers that `res_match` compares as prefixes (`tmp/*`)


def ambiguous_target(r):
    """r0391e (adversary r0390 item (v)): -> why | None. A resource identifier that an ALLOW decision may not rest on, because a tool that
    resolves paths could read it as another place than the text shows. -06 4.5 compares identifiers byte for byte and says a tool MUST
    resolve paths BEFORE it builds the request; so a record `allow delete tmp/<disguised ..>/x` under a prefix entry `tmp/*` is a record
    the rules do not reproduce (the tool never resolved it). Ambiguous = any of: a backslash or a control character; a percent-encoded
    octet (`%2e`, `%2F`, `%25`: decoded once or twice it is another path); after NFKC (U+2025 -> `..`, fullwidth dot / solidus ->
    `.` `/`) a segment that is only dots, spaces and `;`-parameters (`.`, `..`, `...`, `.. `, `..;x`). Plain non-ASCII names, NFD/NFC
    forms, a trailing dot (`a.`), `..` inside a name (`a..b`) and `~` stay allowed. Own copy (the judge's bashparse reads shell words,
    it does not decode URLs); tests/test_r0391e_verify_path.py holds the table."""
    if not isinstance(r, str):
        return None
    if "\\" in r or any(ord(c) < 32 or ord(c) == 127 for c in r):
        return "a backslash or a control character"
    if _PCT.search(r):
        return "a percent-encoded octet"
    if "%" in r or _PCT_U.search(r):
        return "a percent sign that is not a plain octet (%uXXXX or a lone %)"
    for c in unicodedata.normalize("NFC", r):
        if unicodedata.category(c) == "Mn":   # still there after NFC: it did not compose into a letter (or it follows `.` / `/` / starts a segment)
            return "a combining character that does not compose into a letter (U+%04X)" % ord(c)
    for c in r:
        if c != " " and (c in _SEP_TWINS or unicodedata.category(c) in _HIDDEN_CATS):
            return "a look-alike separator or an invisible / combining character (U+%04X)" % ord(c)
    n = unicodedata.normalize("NFKC", r)
    if n != r and (n.count("/") != r.count("/") or (".." in n and ".." not in r)):
        return "NFKC turns the text into a separator or `..`"
    for seg in n.split("/"):
        core = seg.split(";")[0]
        if seg and core.strip(" .") == "":
            return "a segment of only dots / spaces after NFKC (%r)" % seg
    return None


def checkpoint_before_head(raw, ledger):
    """-> True when the signed checkpoint carries a `t` earlier than the entry it commits to (witness clock monotonic, -04 C3-1)."""
    try:
        cp = cbor2.loads(cbor2.loads(raw["checkpoint"]).value[2])
        e = cbor2.loads(cbor2.loads(ledger[cp["seq"]]).value[2])
        return _uint(cp["t"]) and _uint(e["t"]) and cp["t"] < e["t"]
    except Exception:  # noqa: BLE001  (the reference rules answer for an unreadable checkpoint)
        return False


def entry_faults(ledger):
    """-> (index, code, why) of the first entry outside -06 6.2 (WITNESS_SIG) or 4.3 (MALFORMED), or an `allow` on an ambiguous path
    target (VERDICT_NOT_REPRODUCIBLE, r0391e), or None."""
    for i, raw in enumerate(ledger):
        try:
            t = cbor2.loads(raw)
            prot = cbor2.loads(t.value[0])
            if not isinstance(prot.get(1), int) or isinstance(prot.get(1), bool):
                return i, "WITNESS_SIG", "alg is not an integer"
            if t.value[1] != {}:
                return i, "WITNESS_SIG", "unprotected header not empty"
            e = cbor2.loads(t.value[2])
        except Exception:  # noqa: BLE001  (an undecodable entry is reported by the reference rules)
            continue
        if isinstance(e, dict) and e.get("type") == "RECEIPT" and isinstance(e.get("body"), dict) and "action" in e["body"] \
                and not _action_ok(e["body"]["action"]):
            return i, "MALFORMED", "action map outside Section 4.3"
        if isinstance(e, dict) and e.get("type") == "RECEIPT" and isinstance(e.get("body"), dict) and e["body"].get("verdict") == "allow" \
                and isinstance(e["body"].get("action"), dict) and e["body"]["action"].get("class") in PATH_CLASSES:
            why = ambiguous_target(e["body"]["action"].get("recipient"))
            if why:
                return i, "VERDICT_NOT_REPRODUCIBLE", "allow %s on an ambiguous target (%s): a tool must resolve a path before it asks" \
                    % (e["body"]["action"]["class"], why)
    return None


def check(vdir, require_views=False):
    """-> (lines, invalid code | None, warnings), as mandate_check.check_bundle, with the -06 additions."""
    try:
        from . import mandate_check as MC
    except ImportError:                          # flat import (the module copied next to mandate_check)
        import mandate_check as MC
    with open(os.path.join(vdir, "bundle.cbor"), "rb") as f:
        raw = f.read()
    bad = container(raw)
    if bad:
        return ["container: " + bad], "MALFORMED", []
    try:
        lines, why, warns = MC.check_bundle(vdir, require_views)
    except Exception as e:  # noqa: BLE001
        lines, why, warns = ["error: %s" % type(e).__name__], "MALFORMED", []
    bundle = cbor2.loads(raw)
    ef = entry_faults(bundle["ledger"])
    if ef is None:
        if why is None and bundle.get("checkpoint") and checkpoint_before_head(bundle, bundle["ledger"]):
            return lines + ["checkpoint: t is earlier than the entry it commits to"], "CHECKPOINT_HEAD", warns
        return lines, why, warns
    i, code, msg = ef
    # the reference result's position, as mr_check06.ref_result reads it: a ledger failure with @seq is at that entry; a ledger failure
    # without a position is the checkpoint / inclusion stage (after the entries); a view, a tool rejection or an exception comes later;
    # any other reference failure without a ledger line is an entry-stage failure without a position, which mr_check06 keeps.
    led = [x for x in lines if x.startswith("ledger: invalid")]
    if why is not None:
        m = re.search(r"@(\d+)", led[-1]) if led else None
        if m is not None:
            at = int(m.group(1))
            if at < i or (at == i and code == "MALFORMED" and why in ("WITNESS_SIG", "CHAIN_BREAK", "RELEASE_MISSING")):
                return lines, why, warns
        elif not led and not (why.startswith("VIEW_") or why == "MALFORMED" or any(x.startswith("receipt: rejected") for x in lines)):
            return lines, why, warns
    return lines + ["entry %d: %s" % (i, msg)], code, warns


def main_bundle(argv):
    """`deus-witness-verify-pack <vector dir> [--require-views]` -> exit 0 VALID, 1 INVALID, 3 UNPROVEN (mandate_check.main_bundle + -06)."""
    try:
        from . import mandate_check as MC
    except ImportError:
        import mandate_check as MC
    vd = [a for a in argv if not a.startswith("--")][0]
    try:
        lines, why, warns = check(vd, "--require-views" in argv)
    except Exception as e:  # noqa: BLE001  any unreadable input is INVALID, never a crash
        lines, why, warns = ["error: %s" % type(e).__name__], "MALFORMED", []
    for x in lines:
        print(x)
    print(MC.result_line(why, warns))
    return 1 if why is not None else 3 if warns else 0
