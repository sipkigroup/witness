"""Reference verifier of `dw-release-approval-2` (SPEC.md in this directory). Only stdlib + cbor2 + cryptography; the optional
RFC 3161 token (SPEC 4.2) additionally needs tsa.py + asn1crypto, loaded only when a token and TSA roots are given.
Imports (does not copy) ../wa_profile.py: the wa-sig envelope, the challenge, CDE and the RFC 9679 thumbprint are those of
draft-deus-aar-profile-webauthn-00; nothing cryptographic is new here.

Public API: verify(envelope, registries, trust_head, expected, tst=None, tsa_roots=None) -> None | code;  envelope_of, payload_of,
registry_hash (of a registry document), signed_registry, registry_of, version_hash (of a signed version), check_registry,
check_chain, signatures_ok, check_payload, timestamp_time, TYP, TYP_REG, V, V_REG, CODES.
Receipt (SPEC 9): make_receipt, receipt_of, verify_receipt, RECEIPT_V, RECEIPT_CODES.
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
         "RELEASE_NOT_YET", "RELEASE_EXPIRED", "RELEASE_REPLAY", "RELEASE_EXPECTED")
RECEIPT_CODES = ("RECEIPT_MALFORMED", "RELEASE_OWNER_KID")        # verify_receipt only (SPEC 9.2), on top of CODES
RECEIPT_V = "dw-release-receipt-2"
RECEIPT_KEYS = {"v", "envelope", "registries", "tst"}
MAX_TST = 65536                 # bytes of an RFC 3161 TimeStampResp
MAX_CHAIN = 64


def _uint(x):
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x < 2 ** 63


def _b(x, n):
    return isinstance(x, bytes) and len(x) == n


def _s(x, rx):
    return isinstance(x, str) and rx.fullmatch(x) is not None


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


def _expected(e):
    """Shape of the verifier's own facts (JSON form: hashes are lowercase hex). -> normalised dict or None."""
    try:
        r, d = e["repo"], e["dest"]
        out = {"repo": {"name": r["name"], "id": r["id"], "owner_id": r["owner_id"]}, "ref": e["ref"], "sha": bytes.fromhex(e["sha"]),
               "version": e["version"], "dest": {"registry": d["registry"], "name": d["name"]}, "now": e["now"],
               "seen_rids": e.get("seen_rids", []), "artifacts": {}}
        if not isinstance(out["seen_rids"], list):      # r0676 day 8: a bare rid string was read as its characters -> replay unchecked
            return None
        if not _uint(out["now"]) or not _uint(r["id"]) or not _uint(r["owner_id"]) or not all(isinstance(x, str) for x in out["seen_rids"]):
            return None
        if not isinstance(e["artifacts"], list):
            return None
        for a in e["artifacts"]:
            if a["name"] in out["artifacts"] or not isinstance(a["name"], str) or not _uint(a["size"]):
                return None
            out["artifacts"][a["name"]] = (bytes.fromhex(a["sha256"]), a["size"])
        return out
    except Exception:
        return None


def signatures_ok(reg: bytes, sigs, basis, need=None) -> bool:
    """SPEC 4.1: every envelope in `sigs` is a wa-sig with typ TYP_REG over exactly `reg`, by a distinct member of `basis` (ascending
    by kid), valid for that member's key and basis' relying party; and there are at least basis["threshold"] of them (`need`
    overrides the count only for a collector that checks signatures as they arrive; verify() never passes it)."""
    kids = []
    for raw in sigs:
        m = envelope_of(raw)
        if m is None or m["typ"] != TYP_REG or m["payload"] != reg:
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


def verify(envelope: bytes, registries, trust_head: bytes, expected: dict, tst=None, tsa_roots=None):
    """SPEC 6, normative order; the first failing step gives the code. None = the approval covers exactly this release.
    registries: signed registry versions (bytes, SPEC 4.1), consecutive, ascending; the last one is the head (its `revoked` applies);
    trust_head: the anchor, SHA-256 of a registry document the verifier trusts (obtained out of band): the head, or any earlier
    version of the chain (later versions are then accepted only when signed by the members before them);
    expected: what the verifier itself observed; tst: RFC 3161 token over the envelope, or None; tsa_roots: the verifier's own TSA
    trust anchors, or None (then a token is not evidence and is ignored)."""
    e = _expected(expected)
    if e is None or not _b(trust_head, 32) or not isinstance(registries, (list, tuple)) or not registries \
            or not (tst is None or (isinstance(tst, bytes) and 0 < len(tst) <= MAX_TST)):
        return "RELEASE_EXPECTED"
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
    head = regs[-1][1]
    signed = [g for raw, g in regs if registry_hash(raw) == p["authorizers"]["hash"] and g["ver"] == p["authorizers"]["ver"]]
    if not signed:
        return "RELEASE_REGISTRY_UNKNOWN"
    if head["repo"] != {"id": p["repo"]["id"], "owner_id": p["repo"]["owner_id"]}:
        return "RELEASE_REGISTRY_SCOPE"
    # 4 time of the record (when the verifier can judge it), then the key
    stamped = None
    if tst is not None and tsa_roots:
        stamped = timestamp_time(tst, envelope, tsa_roots)
        if stamped is None:
            return "RELEASE_TIMESTAMP"
    kid = env["kid"]
    rev = [x for x in head["revoked"] if x["kid"] == kid]
    if rev and (stamped is None or stamped >= rev[0]["t"]):
        return "RELEASE_KEY_REVOKED"                                 # no trusted time, or the record is not older than the revocation
    member = [x for x in signed[0]["members"] if x["kid"] == kid]
    if not member:
        return "RELEASE_KEY_NOT_AUTHORIZED"
    # 5 passkey assertion (wa-sig, unchanged algorithm; rp of the registry version the signer is a member of)
    entry = {"alg": "ES256", "pub": member[0]["pub"].hex(),
             "webauthn": {"rp_id": signed[0]["rp"]["rp_id"], "origins": signed[0]["rp"]["origins"]}}
    code = wa.verify_envelope(envelope, TYP, tp[1], entry)
    if code is not None:
        return code
    # 6 the release itself
    if p["repo"] != e["repo"]:
        return "RELEASE_REPO"
    if p["ref"] != e["ref"] or p["sha"] != e["sha"]:
        return "RELEASE_REF"
    if p["version"] != e["version"]:
        return "RELEASE_VERSION"
    if p["dest"] != e["dest"]:
        return "RELEASE_DEST"
    for a in p["artifacts"]:
        if a["name"] not in e["artifacts"]:
            return "RELEASE_ARTIFACT_MISSING"
        if e["artifacts"][a["name"]] != (a["sha256"], a["size"]):
            return "RELEASE_ARTIFACT_HASH"
    if len(e["artifacts"]) != len(p["artifacts"]):
        return "RELEASE_ARTIFACT_EXTRA"
    # 7 time
    if e["now"] < p["nbf"]:
        return "RELEASE_NOT_YET"
    if e["now"] >= p["exp"]:
        return "RELEASE_EXPIRED"
    # 8 one use
    if p["rid"] in e["seen_rids"]:
        return "RELEASE_REPLAY"
    return None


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


def verify_receipt(receipt: bytes, expected: dict, owner_kids=None, trust_head=None, later=(), tsa_roots=None):
    """SPEC 9.2. trust_head: the anchor pinned out of band (SHA-256 of a registry document of the chain); None = nothing pinned,
    the last registry in hand is taken (then only owner_kids can make the result proven). owner_kids: kids (32 bytes) pinned out
    of band; when given, the record must be signed by one of them. A caller with neither reports NOT PROVEN when the rest is valid.
    later: signed registry versions after the one the record names, obtained out of band (revocations published since).
    tsa_roots: the verifier's TSA trust anchors for the token inside the receipt. -> None | code."""
    rc = receipt_of(receipt) if isinstance(receipt, bytes) else None
    if rc is None:
        return "RECEIPT_MALFORMED"
    env_raw, regs, tst = rc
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
    return verify(env_raw, chain_, trust_head, expected, tst, tsa_roots)


def verify_vector(v: dict):
    return verify(bytes.fromhex(v["envelope_hex"]), [bytes.fromhex(x) for x in v["registries_hex"]],
                  bytes.fromhex(v["trust_head_sha256"]), v["expected"],
                  bytes.fromhex(v["tst_hex"]) if v.get("tst_hex") else None, [x.encode() for x in v.get("tsa_roots_pem") or []] or None)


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
