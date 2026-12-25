"""Reference verifier of `dw-release-approval-2`, revision 2.1 (SPEC.md in this directory; 2.1 adds inputs of the verifier:
`expected.now` = null, `expected.subset`, `expected.tsa_accuracy`, `expected.require_release_time` and `others`; the codes
APPROVAL_TIMELINESS_UNPROVEN, RELEASE_TIME_UNPROVEN and MIXED_RECEIPTS; the result PARTIAL; the receipt's media type; no signed
byte changed). r0680 (SPEC 10, the clean-room verifier's five objections, taken): an unknown member
of `expected` and hex that is not lowercase pairs of the right length are RELEASE_EXPECTED; clientDataJSON outside RFC 8259 or
with a name twice at the top level is WA_CLIENTDATA (client_data_ok); a member `pub` off P-256 is RELEASE_REGISTRY_MALFORMED;
the token profile of tsa.py is stricter (vectors: ../vectors/release-strict). r0681 (SPEC 4.3): the signing-origin pin, one more
input of the verifier, `signing_origins`, and the code RELEASE_ORIGIN (vectors: ../vectors/release-origin); no signed byte
changed. Only stdlib + cbor2 + cryptography; the optional
RFC 3161 token (SPEC 4.2) additionally needs tsa.py + asn1crypto, loaded only when a token and TSA roots are given.
Imports (does not copy) ../wa_profile.py: the wa-sig envelope, the challenge, CDE and the RFC 9679 thumbprint are those of
draft-deus-aar-profile-webauthn-00; nothing cryptographic is new here.

Public API: verify(envelope, registries, trust_head, expected, tst=None, tsa_roots=None, others=None, info=None,
signing_origins=None) -> None | "PARTIAL" | code. None alone means "this is the approved release": a publish step tests `is None`, so PARTIAL (the
weaker claim of `subset`) can never pass for it. `info`, a dict the caller hands in, receives approval_time, release_time,
existed_by, checked, of (SPEC 6 "What the result says about time"). `signing_origins` is given by name (it stands after
`others` and `info`, whose places revision 2.1 fixed);  envelope_of, payload_of, origin_of,
registry_hash (of a registry document), signed_registry, registry_of, version_hash (of a signed version), check_registry,
check_chain, signatures_ok, check_payload, timestamp_time, TYP, TYP_REG, V, V_REG, CODES.
Receipt (SPEC 9): make_receipt, receipt_of, verify_receipt, RECEIPT_V, RECEIPT_CODES; receipt_verdict (r0684: the same check as one
explicit word, "VALID" | "PARTIAL" | "NOT_PROVEN" | code, never None -- for a caller that takes this file as a library).
CLI: python verify_ref.py <vector.json> ... (exit 0 when every result equals `expect`).

One source, two places (r0676 day 5): this file is also shipped BYTE-IDENTICAL as mcp/deus_witness/verify_pack/release_ref.py, so
the client checker carries no server code and no path into this repository (test_r0676_verify_release.py::test_release_ref_is_
byte_identical). Inside that package it imports the package's own wa_profile; here, the one in the parent directory."""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
import cbor2
from cryptography.hazmat.primitives.asymmetric import ec

try:                                        # deus_witness.verify_pack.release_ref (the client wheel)
    from . import wa_profile as wa
except ImportError:                         # contract/release/verify_ref.py (loaded by path, as a script, or from sys.path)
    sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..")))
    import wa_profile as wa
cde = wa.cde

V = "dw-release-approval-2"
V_REG = "dw-release-authorizers-2"
TYP = "application/dw-release-approval+cbor"
TYP_REG = "application/dw-release-authorizers+cbor"       # the wa-sig of a member over one registry document (SPEC 4.1)
MAX_TTL = 86400                 # exp - nbf, seconds
MAX_ARTIFACTS, MAX_MEMBERS = 256, 16
PAYLOAD_KEYS = {"v", "rid", "nonce", "repo", "ref", "sha", "version", "artifacts", "dest", "nbf", "exp", "authorizers"}
REG_KEYS = {"v", "repo", "ver", "prev", "rp", "threshold", "members", "revoked"}
SREG_KEYS = {"reg", "sigs"}
EXPECTED_KEYS = {"repo", "ref", "sha", "version", "dest", "artifacts", "now"}           # SPEC 5: present in every `expected`
EXPECTED_OPTIONAL = {"seen_rids", "subset", "tsa_accuracy", "require_release_time",     # may be absent; nothing else may be there
                     "nonce"}                    # r0706: the nonce the caller sent with its request (32 lowercase hex)
_HEX = re.compile(r"(?:[0-9a-f]{2})*")
_RID = re.compile(r"ra_[A-Z2-7]{16}")
_REPO = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}")
_REF = re.compile(r"refs/(?:tags|heads)/[\x21-\x7e]{1,200}")
_FILE = re.compile(r"[\x21-\x2e\x30-\x5b\x5d-\x7e]{1,255}")           # printable ASCII without space, '/' and '\'
_VERSION = re.compile(r"[\x21-\x7e]{1,128}")
_REGISTRY = re.compile(r"[a-z0-9][a-z0-9.-]{0,62}")
_DEST = re.compile(r"[\x21-\x7e]{1,214}")
CODES = ("WA_MALFORMED", "RELEASE_TYP", "RELEASE_PAYLOAD",
         "RELEASE_REGISTRY_MALFORMED", "RELEASE_REGISTRY_UNSIGNED", "RELEASE_REGISTRY_UNTRUSTED", "RELEASE_REGISTRY_UNKNOWN",
         "RELEASE_REGISTRY_SCOPE", "RELEASE_TIMESTAMP", "RELEASE_KEY_NOT_AUTHORIZED", "RELEASE_KEY_REVOKED",
         "KEY_MISMATCH", "WA_CLIENTDATA", "WA_AUTHDATA", "WA_SIG",
         "RELEASE_REPO", "RELEASE_REF", "RELEASE_VERSION", "RELEASE_DEST",
         "RELEASE_ARTIFACT_MISSING", "RELEASE_ARTIFACT_HASH", "RELEASE_ARTIFACT_EXTRA",
         "APPROVAL_TIMELINESS_UNPROVEN", "RELEASE_NOT_YET", "RELEASE_EXPIRED", "RELEASE_TIME_UNPROVEN", "RELEASE_REPLAY",
         "MIXED_RECEIPTS", "RELEASE_EXPECTED",
         "RELEASE_ORIGIN",      # r0681 (SPEC 4.3): only a verifier that pins `signing_origins` ever returns it
         "RELEASE_NONCE")       # r0706 (SPEC 5): only a caller that names `expected.nonce` ever gets it
PARTIAL = "PARTIAL"             # a result, not a failure and not "valid": every file given is an approved one, others were not checked
APPROVAL_DEADLINE_MET, APPROVAL_TIMELINESS_UNPROVEN, RELEASE_TIME_UNPROVEN = \
    "APPROVAL_DEADLINE_MET", "APPROVAL_TIMELINESS_UNPROVEN", "RELEASE_TIME_UNPROVEN"
MAX_ACCURACY = 86400            # seconds: a policy accuracy as long as the longest window says nothing
MAX_OTHERS = 256
SPEC_REVISION = "2.1"           # of the verification rules; the signed objects are still version 2 (SPEC "Revision 2.1")
RECEIPT_CODES = ("RECEIPT_MALFORMED", "RELEASE_OWNER_KID")        # verify_receipt only (SPEC 9.2), on top of CODES
RECEIPT_V = "dw-release-receipt-2"
RECEIPT_MEDIA_TYPE = "application/vnd.deus-witness.release-receipt+cbor"      # SPEC 9.1 (revision 2.1); not registered with IANA
RECEIPT_KEYS = {"v", "envelope", "registries", "tst"}
MAX_TST = 65536                 # bytes of an RFC 3161 TimeStampResp
MAX_CHAIN = 64


def _uint(x):
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x < 2 ** 63


def _b(x, n):
    return isinstance(x, bytes) and len(x) == n


def _s(x, rx):
    return isinstance(x, str) and rx.fullmatch(x) is not None


def _text(x):
    """A string of Unicode text. Python's JSON reader turns the escape of a lone surrogate (`"\\ud800"`) into a str that no UTF-8
    holds and that equals nothing a CBOR text can carry; where the verifier's own inputs are lists of names (r0682: `seen_rids`,
    the names of `expected.artifacts`, `signing_origins`) such a string is refused, as the Rust verifier always did."""
    if not isinstance(x, str):
        return False
    try:
        x.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _map(x, keys):
    return isinstance(x, dict) and all(isinstance(k, str) for k in x) and set(x) == set(keys)


def registry_hash(reg: bytes) -> bytes:
    """SHA-256 of a registry DOCUMENT (SPEC 4): what `prev`, `authorizers.hash` and the anchor name. Signatures are not hashed."""
    return hashlib.sha256(reg).digest()


def signed_registry(reg: bytes, sigs=()) -> bytes:
    """One signed registry version (SPEC 4.1): the document and the members' wa-sig envelopes over it, ascending by kid."""
    return cde({"reg": reg, "sigs": sorted(sigs, key=lambda s: cbor2.loads(s)["kid"])})


def registry_of(signed: bytes):
    """-> (registry document bytes, [wa-sig bytes]) when the bytes are structurally a signed registry version, else None. No check
    of the document or of the signatures."""
    try:
        m = cbor2.loads(signed)
        if not _map(m, SREG_KEYS) or cde(m) != signed:
            return None
    except Exception:
        return None
    if not isinstance(m["reg"], bytes) or not isinstance(m["sigs"], list) or len(m["sigs"]) > MAX_MEMBERS \
            or not all(isinstance(x, bytes) for x in m["sigs"]):
        return None
    return m["reg"], m["sigs"]


def version_hash(signed: bytes):
    """registry_hash of the document inside a signed version (the value to pin as the anchor); None when the bytes are not one."""
    r = registry_of(signed) if isinstance(signed, bytes) else None
    return None if r is None else registry_hash(r[0])


def check_payload(payload: bytes):
    """SPEC 3. -> the decoded map, or None when the bytes are not a well-formed dw-release-approval-2 payload."""
    try:
        p = cbor2.loads(payload)
        if not _map(p, PAYLOAD_KEYS) or cde(p) != payload:
            return None
    except Exception:
        return None
    if p["v"] != V or not _s(p["rid"], _RID) or not _b(p["nonce"], 16):
        return None
    r = p["repo"]
    if not _map(r, ("name", "id", "owner_id")) or not _s(r["name"], _REPO) or not _uint(r["id"]) or not _uint(r["owner_id"]):
        return None
    if not _s(p["ref"], _REF) or not (_b(p["sha"], 20) or _b(p["sha"], 32)) or not _s(p["version"], _VERSION):
        return None
    a = p["artifacts"]
    if not isinstance(a, list) or not 1 <= len(a) <= MAX_ARTIFACTS:
        return None
    for x in a:
        if not _map(x, ("name", "sha256", "size")) or not _s(x["name"], _FILE) or x["name"] in (".", "..") \
                or not _b(x["sha256"], 32) or not _uint(x["size"]):
            return None
    names = [x["name"] for x in a]
    if names != sorted(set(names)):                     # strictly ascending by code point: sorted and distinct
        return None
    d = p["dest"]
    if not _map(d, ("registry", "name")) or not _s(d["registry"], _REGISTRY) or not _s(d["name"], _DEST):
        return None
    if not _uint(p["nbf"]) or not _uint(p["exp"]) or not 0 < p["exp"] - p["nbf"] <= MAX_TTL:
        return None
    z = p["authorizers"]
    if not _map(z, ("ver", "hash")) or not _uint(z["ver"]) or z["ver"] < 1 or not _b(z["hash"], 32):
        return None
    return p


def check_registry(reg: bytes):
    """SPEC 4. -> the decoded map, or None."""
    try:
        g = cbor2.loads(reg)
        if not _map(g, REG_KEYS) or cde(g) != reg:
            return None
    except Exception:
        return None
    if g["v"] != V_REG or not _uint(g["ver"]) or g["ver"] < 1:
        return None
    if not _map(g["repo"], ("id", "owner_id")) or not _uint(g["repo"]["id"]) or not _uint(g["repo"]["owner_id"]):
        return None
    if not ((g["ver"] == 1 and g["prev"] is None) or (g["ver"] > 1 and _b(g["prev"], 32))):
        return None
    rp = g["rp"]
    if not _map(rp, ("rp_id", "origins")) or not isinstance(rp["rp_id"], str) or not rp["rp_id"] \
            or not isinstance(rp["origins"], list) or not rp["origins"] or not all(isinstance(o, str) and o for o in rp["origins"]):
        return None
    m = g["members"]
    if not isinstance(m, list) or not 1 <= len(m) <= MAX_MEMBERS:
        return None
    if not _uint(g["threshold"]) or not 1 <= g["threshold"] <= len(m):
        return None
    for x in m:
        if not _map(x, ("kid", "pub", "cred", "label")) or not _b(x["kid"], 32) or not _b(x["pub"], 65) \
                or not isinstance(x["cred"], bytes) or not 1 <= len(x["cred"]) <= 1023 \
                or not isinstance(x["label"], str) or len(x["label"]) > 32:
            return None
        try:
            if wa.thumbprint(x["pub"]) != x["kid"]:
                return None
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), x["pub"])     # a point of P-256 (SPEC 4)
        except ValueError:
            return None
    kids = [x["kid"] for x in m]
    if kids != sorted(set(kids)):
        return None
    rv = g["revoked"]
    if not isinstance(rv, list) or len(rv) > 1024:
        return None
    for x in rv:
        if not _map(x, ("kid", "t")) or not _b(x["kid"], 32) or not _uint(x["t"]):
            return None
    rk = [x["kid"] for x in rv]
    if rk != sorted(set(rk)) or set(rk) & set(kids):
        return None
    return g


def envelope_of(envelope: bytes):
    """-> the decoded wa-sig map when the bytes are structurally a wa-sig envelope (profile-webauthn-00 section 5 step 1), else None.
    No signature check."""
    try:
        m = cbor2.loads(envelope)
        if not _map(m, wa.KEYS) or m["v"] != wa.V or not isinstance(m["typ"], str) or cde(m) != envelope:
            return None
        if not all(isinstance(m[k], bytes) for k in ("kid", "payload", "authData", "clientDataJSON", "sig")):
            return None
        if len(m["kid"]) != 32 or len(m["sig"]) != 64:
            return None
        return m
    except Exception:
        return None


def payload_of(envelope: bytes):
    """-> (typ, payload bytes) of a wa-sig envelope, or None. No signature check."""
    m = envelope_of(envelope)
    return None if m is None else (m["typ"], m["payload"])


def _hex(x, *sizes):
    """SPEC 5: lowercase hex, two digits per byte, nothing else (no upper case, no white space), of one of the given sizes."""
    if not isinstance(x, str) or _HEX.fullmatch(x) is None or len(x) // 2 not in sizes:
        raise ValueError("hex")
    return bytes.fromhex(x)


def _expected(e):
    """Shape of the verifier's own facts (JSON form: hashes are lowercase hex). -> normalised dict or None.
    Revision 2.1: `now` may be null (the verifier has no time of its own: the time is the verified token's, SPEC 6 step 7); it
    must still be present. `subset` (absent = false) must be a boolean; true = the verifier holds only some of the approved
    files, and then at least one. `tsa_accuracy` (absent = null): seconds the verifier's own policy adds to the genTime of a
    token that states no accuracy. `require_release_time` (absent = false): the caller demands proof of WHEN the files were
    published; no input of this format gives it, so true always ends in RELEASE_TIME_UNPROVEN.
    Revision 2.1, SPEC 10 objections taken (r0680): a member this revision does not define, at any level, is refused (it used to
    be ignored); `sha` and `sha256` are lowercase hex of 20/32 and 32 bytes, else refused here (upper case and white space were
    read, a `sha` of another length was RELEASE_REF at step 6)."""
    try:
        if not (isinstance(e, dict) and EXPECTED_KEYS <= set(e) <= EXPECTED_KEYS | EXPECTED_OPTIONAL):
            return None                                 # SPEC 5: a member this revision does not define is refused, not ignored
        r, d = e["repo"], e["dest"]
        if not _map(r, ("name", "id", "owner_id")) or not _map(d, ("registry", "name")):
            return None
        out = {"repo": {"name": r["name"], "id": r["id"], "owner_id": r["owner_id"]}, "ref": e["ref"], "sha": _hex(e["sha"], 20, 32),
               "version": e["version"], "dest": {"registry": d["registry"], "name": d["name"]}, "now": e["now"],
               "seen_rids": e.get("seen_rids", []), "artifacts": {}, "subset": e.get("subset", False),
               "tsa_accuracy": e.get("tsa_accuracy"), "require_release_time": e.get("require_release_time", False),
               "nonce": _hex(e["nonce"], 16) if "nonce" in e else None}     # r0706: named = 16 bytes of lowercase hex, else refused
        if not (out["tsa_accuracy"] is None or (_uint(out["tsa_accuracy"]) and out["tsa_accuracy"] <= MAX_ACCURACY)) \
                or not isinstance(out["require_release_time"], bool):
            return None
        if not isinstance(out["seen_rids"], list):      # r0676 day 8: a bare rid string was read as its characters -> replay unchecked
            return None
        if not (out["now"] is None or _uint(out["now"])) or not isinstance(out["subset"], bool) or not _uint(r["id"]) or not _uint(r["owner_id"]) or not all(_text(x) for x in out["seen_rids"]):
            return None
        if not isinstance(e["artifacts"], list):
            return None
        for a in e["artifacts"]:
            if not _map(a, ("name", "sha256", "size")) or not _text(a["name"]) or a["name"] in out["artifacts"] \
                    or not _uint(a["size"]):
                return None
            out["artifacts"][a["name"]] = (_hex(a["sha256"], 32), a["size"])
        if out["subset"] and not out["artifacts"]:      # "some of the files" with no file would be valid about nothing
            return None
        return out
    except Exception:
        return None


def origin_of(envelope: bytes):
    """The `origin` member of the clientDataJSON of a wa-sig envelope, read exactly as the profile's step 4 reads it (the same JSON
    reader, so the origin judged here is the origin that was checked against the registry); None when there is none to read."""
    try:
        cd = json.loads(envelope_of(envelope)["clientDataJSON"].decode("utf-8"))
        o = cd.get("origin")
        return o if isinstance(o, str) else None
    except Exception:
        return None


def _origins(x):
    """Shape of the `signing_origins` pin: None (nothing pinned), or a non-empty list of distinct non-empty strings of Unicode
    text (r0682: not a lone surrogate, _text)."""
    return x is None or (isinstance(x, (list, tuple)) and 0 < len(x) <= 16 and all(_text(o) and o for o in x)
                         and len(set(x)) == len(x))


def _no_constant(name):
    raise ValueError("JSON literal " + name)


def client_data_ok(raw: bytes) -> bool:
    """SPEC 6 step 5 (revision 2.1, section 10 objection taken): clientDataJSON is RFC 8259 text (Python's reader also takes NaN,
    Infinity and -Infinity; they are refused) and no member name occurs twice in the top-level object (Python keeps the last one;
    another reader keeps the first or refuses). Checked before profile-webauthn-00 section 5 step 4, whose code it shares:
    WA_CLIENTDATA. The record, the registry signatures alike. No browser emits either.
    r0682: nor a string, name or value at any depth, that holds a lone surrogate (`"\\ud800"`): RFC 8259 8.2 calls the behaviour
    of readers on it unpredictable, and the two verifiers did differ (two names that are two different lone surrogates were two
    names here and one name twice in Rust)."""
    twice = []                                      # one flag per object, innermost first: the last one is the top level

    def pairs(kv):
        d = dict(kv)
        twice.append(len(d) != len(kv))
        return d
    try:
        cd = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=_no_constant)
    except Exception:
        return False                                # not RFC 8259 text: profile-webauthn-00 step 4 gives the same code
    if isinstance(cd, dict) and twice[-1]:
        return False
    todo = [cd]                                     # no recursion: the reader above already took any depth it could
    while todo:
        x = todo.pop()
        if isinstance(x, dict):
            todo.extend(x)
            todo.extend(x.values())
        elif isinstance(x, list):
            todo.extend(x)
        elif isinstance(x, str) and not _text(x):
            return False
    return True


def signatures_ok(reg: bytes, sigs, basis, need=None) -> bool:
    """SPEC 4.1: every envelope in `sigs` is a wa-sig with typ TYP_REG over exactly `reg`, by a distinct member of `basis` (ascending
    by kid), valid for that member's key and basis' relying party; and there are at least basis["threshold"] of them (`need`
    overrides the count only for a collector that checks signatures as they arrive; verify() never passes it)."""
    kids = []
    for raw in sigs:
        m = envelope_of(raw)
        if m is None or m["typ"] != TYP_REG or m["payload"] != reg or not client_data_ok(m["clientDataJSON"]):
            return False
        member = [x for x in basis["members"] if x["kid"] == m["kid"]]
        if not member:
            return False
        entry = {"alg": "ES256", "pub": member[0]["pub"].hex(),
                 "webauthn": {"rp_id": basis["rp"]["rp_id"], "origins": basis["rp"]["origins"]}}
        if wa.verify_envelope(raw, TYP_REG, reg, entry) is not None:
            return False
        kids.append(m["kid"])
    return kids == sorted(set(kids)) and len(kids) >= (basis["threshold"] if need is None else need)


def check_chain(registries):
    """SPEC 6 step 3 without the anchor: -> ([(document bytes, decoded document)], None) or (None, code).
    Structure and links first (RELEASE_REGISTRY_MALFORMED), then who signed each version (RELEASE_REGISTRY_UNSIGNED): version 1 by
    its own members, version n+1 by the members of version n, each with the threshold of the SIGNING version. A version with
    ver > 1 that starts the chain has no predecessor to check against and MUST carry no signatures (it is authenticated only by
    being, or being hashed into, the anchor)."""
    if not isinstance(registries, (list, tuple)) or not registries:
        return None, "RELEASE_REGISTRY_MALFORMED"
    regs, sigs = [], []
    for raw in registries:
        sv = registry_of(raw) if isinstance(raw, bytes) else None
        g = check_registry(sv[0]) if sv is not None else None
        if g is None:
            return None, "RELEASE_REGISTRY_MALFORMED"
        if regs and (g["ver"] != regs[-1][1]["ver"] + 1 or g["prev"] != registry_hash(regs[-1][0]) or g["repo"] != regs[-1][1]["repo"]):
            return None, "RELEASE_REGISTRY_MALFORMED"
        if regs and not {(x["kid"], x["t"]) for x in regs[-1][1]["revoked"]} <= {(x["kid"], x["t"]) for x in g["revoked"]}:
            return None, "RELEASE_REGISTRY_MALFORMED"                # a revocation is never taken back, and its time never moved
        regs.append((sv[0], g))
        sigs.append(sv[1])
    for i, (reg, g) in enumerate(regs):
        if i == 0 and g["ver"] > 1:
            if sigs[i]:
                return None, "RELEASE_REGISTRY_UNSIGNED"             # signatures nobody can check are not carried
            continue
        if not signatures_ok(reg, sigs[i], g if g["ver"] == 1 else regs[i - 1][1]):
            return None, "RELEASE_REGISTRY_UNSIGNED"
    return regs, None


_TSA = []


def _tsa():
    """The RFC 3161 checker: the package's own tsa.py in the client wheel; in this repository lib/tsa/tsa.py. None when it or
    asn1crypto is not installed (then no token can be accepted)."""
    if _TSA:
        return _TSA[0]
    mod = None
    if __package__:                             # the client wheel: only the package's own module, no path outside it
        try:
            from . import tsa as mod
        except Exception:
            mod = None
    else:
        import importlib.util
        for rel in ("../../lib/tsa/tsa.py", "../../mcp/deus_witness/verify_pack/tsa.py"):
            path = os.path.normpath(os.path.join(HERE, rel))
            if os.path.isfile(path):
                try:
                    sp = importlib.util.spec_from_file_location("dw_release_tsa", path)
                    mod = importlib.util.module_from_spec(sp)
                    sp.loader.exec_module(mod)
                    break
                except Exception:
                    mod = None
    _TSA.append(mod)
    return mod


def timestamp_time(tst: bytes, envelope: bytes, tsa_roots):
    """SPEC 4.2. -> genTime (unix seconds) when `tst` is an RFC 3161 TimeStampResp whose imprint is SHA-256(envelope) and which
    verifies offline up to one of the verifier's own TSA roots (certificates, PEM or DER, or a path to them); None otherwise."""
    try:
        r = _tsa().verify(tst, hashlib.sha256(envelope).digest(), tsa_roots)
        return r["gen_time"] if r["ok"] is True and _uint(r["gen_time"]) else None
    except Exception:
        return None


def timestamp_of(tst: bytes, envelope: bytes, tsa_roots):
    """SPEC 4.2. -> (genTime, bound, frac) of a token verified as in timestamp_time, else None. bound = genTime + the token's own
    accuracy, rounded up (None when the token states none); frac = genTime carried a non-zero fraction of a second."""
    try:
        r = _tsa().verify(tst, hashlib.sha256(envelope).digest(), tsa_roots)
        if r["ok"] is not True or not _uint(r["gen_time"]) or not (r["bound"] is None or _uint(r["bound"])):
            return None
        return r["gen_time"], r["bound"], bool(r["frac"])
    except Exception:
        return None


def existed_by(stamp, policy_accuracy):
    """SPEC 4.2: the upper bound of when the stamped record came to exist: genTime + accuracy, in whole seconds, rounded up.
    The accuracy is the token's own, the verifier's policy for a token that states none, the larger when both are there.
    None = no accuracy from either: no conclusion about time can be drawn from this token."""
    gen, bound, frac = stamp
    pol = None if policy_accuracy is None else gen + (1 if frac else 0) + policy_accuracy
    if bound is None:
        return pol
    return bound if pol is None else max(bound, pol)


def verify(envelope: bytes, registries, trust_head: bytes, expected: dict, tst=None, tsa_roots=None, others=None, info=None,
           signing_origins=None):
    """SPEC 6, normative order; the first failing step gives the code. None = the approval covers exactly this release.
    registries: signed registry versions (bytes, SPEC 4.1), consecutive, ascending; the last one is the head (its `revoked` applies);
    trust_head: the anchor, SHA-256 of a registry document the verifier trusts (obtained out of band): the head, or any earlier
    version of the chain (later versions are then accepted only when signed by the members before them);
    expected: what the verifier itself observed (2.1: `now` null = judge the window by the verified token's time, never by a time
    somebody names; `subset` true = the files given are some of the approved ones, not all); tst: RFC 3161 token over the envelope, or None; tsa_roots: the verifier's own TSA
    trust anchors, or None (then a token is not evidence and is ignored).
    others: further records (envelope bytes) the caller holds for the same files; all must be this record, byte for byte.
    info: a dict that receives what the result says about time and about how much was checked (SPEC 6).
    signing_origins (SPEC 4.3): None, or the origins, pinned out of band like the anchor, at which the verifier accepts that a
    signature was made: the approval itself and every registry signature AFTER the anchor must name one of them
    (RELEASE_ORIGIN). The registry's own `rp.origins` still applies; the pin only narrows it."""
    info = {} if info is None else info
    info.update({"approval_time": APPROVAL_TIMELINESS_UNPROVEN, "release_time": RELEASE_TIME_UNPROVEN, "existed_by": None,
                 "checked": 0, "of": 0})
    e = _expected(expected)
    if e is None or not _origins(signing_origins) or not _b(trust_head, 32) or not isinstance(registries, (list, tuple)) or not registries \
            or not (tst is None or (isinstance(tst, bytes) and 0 < len(tst) <= MAX_TST)) \
            or not (others is None or (isinstance(others, (list, tuple)) and len(others) <= MAX_OTHERS
                                       and all(isinstance(x, bytes) for x in others))):
        return "RELEASE_EXPECTED"
    if any(x != envelope for x in others or ()):                     # 2.1: one record per check; files of two records are not one release
        return "MIXED_RECEIPTS"
    # 1 envelope
    env = envelope_of(envelope) if isinstance(envelope, bytes) else None
    if env is None:
        return "WA_MALFORMED"
    tp = (env["typ"], env["payload"])
    if tp[0] != TYP:
        return "RELEASE_TYP"
    # 2 payload
    p = check_payload(tp[1])
    if p is None:
        return "RELEASE_PAYLOAD"
    # 3 registry chain: structure, signatures, anchor
    regs, code = check_chain(registries)
    if code is not None:
        return code
    if not any(registry_hash(raw) == trust_head for raw, _ in regs):
        return "RELEASE_REGISTRY_UNTRUSTED"
    if signing_origins is not None:             # 4.3: the versions the verifier did not pin were signed where it accepts signatures
        anchor = [registry_hash(raw) for raw, _ in regs].index(trust_head)
        for raw in registries[anchor + 1:]:
            if any(origin_of(s) not in signing_origins for s in registry_of(raw)[1]):
                return "RELEASE_ORIGIN"
    head = regs[-1][1]
    signed = [g for raw, g in regs if registry_hash(raw) == p["authorizers"]["hash"] and g["ver"] == p["authorizers"]["ver"]]
    if not signed:
        return "RELEASE_REGISTRY_UNKNOWN"
    if head["repo"] != {"id": p["repo"]["id"], "owner_id": p["repo"]["owner_id"]}:
        return "RELEASE_REGISTRY_SCOPE"
    # 4 time of the record (when the verifier can judge it), then the key
    stamped = bound = None
    if tst is not None and tsa_roots:
        st = timestamp_of(tst, envelope, tsa_roots)
        if st is None:
            return "RELEASE_TIMESTAMP"
        stamped, bound = st[0], existed_by(st, e["tsa_accuracy"])
        info["existed_by"] = bound
        if bound is not None and bound < p["exp"]:
            info["approval_time"] = APPROVAL_DEADLINE_MET
    kid = env["kid"]
    rev = [x for x in head["revoked"] if x["kid"] == kid]
    at = stamped if bound is None else bound
    if rev and (stamped is None or at >= rev[0]["t"] or at < p["nbf"]):
        # no trusted time, or the record is not older than the revocation; or (r0682) it was stamped before its own window had
        # opened: a record prepared ahead by whoever held the key, which would otherwise outlive the revocation for ever (nt08)
        return "RELEASE_KEY_REVOKED"
    member = [x for x in signed[0]["members"] if x["kid"] == kid]
    if not member:
        return "RELEASE_KEY_NOT_AUTHORIZED"
    # 5 passkey assertion (wa-sig, unchanged algorithm; rp of the registry version the signer is a member of)
    entry = {"alg": "ES256", "pub": member[0]["pub"].hex(),
             "webauthn": {"rp_id": signed[0]["rp"]["rp_id"], "origins": signed[0]["rp"]["origins"]}}
    code = wa.verify_envelope(envelope, TYP, tp[1], entry) if client_data_ok(env["clientDataJSON"]) else "WA_CLIENTDATA"
    if code is not None:
        return code
    if signing_origins is not None and origin_of(envelope) not in signing_origins:
        return "RELEASE_ORIGIN"                                      # 4.3: an authentic signature, made on a page that is not the signing page
    # 6 the release itself
    if p["repo"] != e["repo"]:
        return "RELEASE_REPO"
    if p["ref"] != e["ref"] or p["sha"] != e["sha"]:
        return "RELEASE_REF"
    if p["version"] != e["version"]:
        return "RELEASE_VERSION"
    if p["dest"] != e["dest"]:
        return "RELEASE_DEST"
    held, digests = 0, set()
    info["of"] = len({a["sha256"] for a in p["artifacts"]})
    for a in p["artifacts"]:
        if a["name"] not in e["artifacts"]:
            if e["subset"]:                                          # 2.1: the verifier holds only some of the approved files
                continue
            return "RELEASE_ARTIFACT_MISSING"
        if e["artifacts"][a["name"]] != (a["sha256"], a["size"]):
            return "RELEASE_ARTIFACT_HASH"
        held += 1
        digests.add(a["sha256"])
    if len(e["artifacts"]) != held:
        return "RELEASE_ARTIFACT_EXTRA"
    info["checked"] = len(digests)
    # 7 time: the verifier's own clock, or (2.1, `now` null) the upper bound a TSA it trusts puts on the record's existence
    if e["now"] is not None:
        if e["now"] < p["nbf"]:
            return "RELEASE_NOT_YET"
        if e["now"] >= p["exp"]:
            return "RELEASE_EXPIRED"
    else:
        if bound is None:                       # no token, no TSA roots, or no accuracy from the token or from policy
            return APPROVAL_TIMELINESS_UNPROVEN
        if bound < p["nbf"]:
            return "RELEASE_NOT_YET"            # the record provably existed before the window it names had opened
        if bound >= p["exp"]:
            return APPROVAL_TIMELINESS_UNPROVEN  # a bound, not the moment: "not shown to be in time", never "late"
    if e["require_release_time"]:               # when the files were published: nothing in this format proves it, with any input
        return RELEASE_TIME_UNPROVEN
    # 8 one use
    if p["rid"] in e["seen_rids"]:
        return "RELEASE_REPLAY"
    # r0706 (duel step 0): the request this approval was made for. The CI step chose the nonce and sent it with its request; a
    # caller that names it is not handed an approval of the identical release made for another request (SPEC 7 item 15)
    if e["nonce"] is not None and p["nonce"] != e["nonce"]:
        return "RELEASE_NONCE"
    return PARTIAL if e["subset"] else None


# ---------------------------------------------------------------- receipt of one release (SPEC 9)

def make_receipt(envelope: bytes, registries, tst=None) -> bytes:
    """The receipt: the signed record, the signed registry chain it is checked against and, when there is one, the RFC 3161 token
    over the record; one CDE map, nothing else (no note, no copy of the anchor)."""
    return cde({"v": RECEIPT_V, "envelope": envelope, "registries": list(registries), "tst": tst})


def receipt_of(receipt: bytes):
    """-> (envelope bytes, [signed registry version bytes], token bytes | None) when the bytes are a well-formed
    dw-release-receipt-2, else None. No signature check."""
    try:
        m = cbor2.loads(receipt)
        if not _map(m, RECEIPT_KEYS) or m["v"] != RECEIPT_V or cde(m) != receipt:
            return None
    except Exception:
        return None
    regs, tst = m["registries"], m["tst"]
    if not isinstance(m["envelope"], bytes) or not isinstance(regs, list) or not 1 <= len(regs) <= MAX_CHAIN \
            or not all(isinstance(x, bytes) for x in regs) or not (tst is None or (isinstance(tst, bytes) and 0 < len(tst) <= MAX_TST)):
        return None
    return m["envelope"], regs, tst


def verify_receipt(receipt: bytes, expected: dict, owner_kids=None, trust_head=None, later=(), tsa_roots=None, others=(), info=None,
                   signing_origins=None):
    """SPEC 9.2. trust_head: the anchor pinned out of band (SHA-256 of a registry document of the chain); None = nothing pinned,
    the last registry in hand is taken (then only owner_kids can make the result proven). owner_kids: kids (32 bytes) pinned out
    of band; when given, the record must be signed by one of them. A caller with neither reports NOT PROVEN when the rest is valid.
    later: signed registry versions after the one the record names, obtained out of band (revocations published since).
    tsa_roots: the verifier's TSA trust anchors for the token inside the receipt. others: further receipts the caller holds
    for the same files (2.1): each must carry the same record, else MIXED_RECEIPTS. signing_origins: the pin of SPEC 4.3 (with
    nothing but owner_kids pinned it is the only thing that says WHERE that key signed: the receipt's own registry names any
    origin its composer likes). -> None | "PARTIAL" | code (as verify)."""
    rc = receipt_of(receipt) if isinstance(receipt, bytes) else None
    if rc is None:
        return "RECEIPT_MALFORMED"
    env_raw, regs, tst = rc
    more = []
    for o in others or ():
        oc = receipt_of(o) if isinstance(o, bytes) else None
        if oc is None:
            return "RECEIPT_MALFORMED"
        more.append(oc[0])
    env = envelope_of(env_raw)
    if env is not None and owner_kids is not None and env["kid"] not in set(owner_kids):
        return "RELEASE_OWNER_KID"
    p = check_payload(env["payload"]) if env is not None else None
    if p is not None and version_hash(regs[-1]) != p["authorizers"]["hash"]:
        return "RECEIPT_MALFORMED"                                  # the chain ends at the signed version (SPEC 9.1)
    chain_ = list(regs) + list(later)
    if not all(isinstance(x, bytes) for x in chain_):
        return "RELEASE_EXPECTED"
    if trust_head is None:                                          # a damaged last version: verify() names the failing step
        trust_head = version_hash(chain_[-1]) or b"\x00" * 32
    return verify(env_raw, chain_, trust_head, expected, tst, tsa_roots, more or None, info, signing_origins)


NOT_PROVEN, VALID = "NOT_PROVEN", "VALID"      # receipt_verdict only: words of the caller's side of SPEC 9.2, not codes of SPEC 6


def receipt_verdict(receipt: bytes, expected: dict, owner_kids=None, trust_head=None, **more):
    """r0684: verify_receipt for a caller who wants ONE explicit word and never None. verify_receipt keeps its contract (SPEC 9.2,
    the vectors, the Rust and Node verifiers: None = the record holds under the anchor in hand) and leaves "nothing was pinned" to
    its caller -- a caller who takes it as a library and reads None as "valid" accepts a receipt anyone can make with a registry
    of their own. Here that is said by the function itself:
      "VALID"       None of verify_receipt AND something was pinned out of band (a non-empty owner_kids, or trust_head)
      "PARTIAL"     as verify_receipt, and something was pinned
      "NOT_PROVEN"  valid or partial, but neither owner_kids nor trust_head was given: the receipt proves nothing (exit 3 of the CLI)
      code          the first failing step, unchanged
    more: later, tsa_roots, others, info, signing_origins -- handed on unchanged. A publish step tests `== "VALID"`."""
    pinned = bool(owner_kids) or trust_head is not None
    code = verify_receipt(receipt, expected, owner_kids=owner_kids, trust_head=trust_head, **more)
    if code is not None and code != PARTIAL:
        return code
    if not pinned:
        return NOT_PROVEN
    return VALID if code is None else PARTIAL


def verify_vector(v: dict, info=None):
    return verify(bytes.fromhex(v["envelope_hex"]), [bytes.fromhex(x) for x in v["registries_hex"]],
                  bytes.fromhex(v["trust_head_sha256"]), v["expected"],
                  bytes.fromhex(v["tst_hex"]) if v.get("tst_hex") else None, [x.encode() for x in v.get("tsa_roots_pem") or []] or None,
                  [bytes.fromhex(x) for x in v["other_envelopes_hex"]] if "other_envelopes_hex" in v else None, info,
                  v.get("signing_origins"))


if __name__ == "__main__":
    bad = 0
    for f in sys.argv[1:]:
        with open(f) as h:
            v = json.load(h)
        got = verify_vector(v)
        ok = got == v.get("expect")
        bad += not ok
        print("%s %s -> %s%s" % ("ok  " if ok else "FAIL", v.get("id", f), got or "VALID", "" if ok else " (expect %s)" % v.get("expect")))
    sys.exit(1 if bad else 0)
