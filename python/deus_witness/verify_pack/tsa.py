"""RFC 3161 time-stamp client and OFFLINE verifier (the design notes section 7: second anchor of the batch Merkle root).
Dependencies: asn1crypto (MIT) for the request and a second reading of the reply, cryptography (Apache-2.0 / BSD) for signatures
and X.509. No network in verify().

request(digest32, url) -> tsr bytes        SHA-256 imprint, random 64-bit nonce, certReq=true; the reply is checked for status, nonce, imprint
verify(tsr, digest32, ca_bundle) -> {"ok": bool, "gen_time": int|None, "tsa": str|None, "reason": None|code, "bound": int|None, "frac": bool}
  gen_time is genTime cut to whole seconds; frac = genTime had a non-zero fraction; bound = genTime + the token's `accuracy`, rounded
  up to a whole second: the latest moment the stamped bytes can have come to exist by, as the TSA states it. None = the token
  states no accuracy (release SPEC 4.2: the verifier's own policy for that TSA, or no conclusion).
  ca_bundle: list of certificates (DER or PEM bytes), or a path to a PEM/DER file or to a directory of them (trust anchors).
  codes: TSA_MALFORMED, TSA_STATUS, TSA_IMPRINT, TSA_SIG, TSA_ESS, TSA_CHAIN, TSA_EKU, TSA_TIME, TSA_NONCE.
r0269 (class of CVE-2026-33753 / CVE-2026-39984: the certificate that is checked is not the one that signed):
  exactly ONE certificate of the token may match the signer id (two = TSA_MALFORMED); the signed ESS signingCertificate(V2) attribute
  (RFC 3161 2.4.2, RFC 5816) is REQUIRED and its first hash must be the hash of that same certificate (TSA_ESS); every signed attribute
  type appears once with one value; every certificate ABOVE the signer must be a CA (basicConstraints cA, keyCertSign when keyUsage
  is present), so a leaf of the same root cannot mint a TSA certificate (TSA_CHAIN).
r0677 (one profile with the Rust checker, rust-proverka/src/tsa.rs; before, about one single-bit flip of a token in five was still
  accepted here, never with another time):
  - the reply is read by a strict DER reader (one-byte tags, shortest definite lengths, nothing after the outer value, DEFAULT
    values not encoded); BER, padding and trailing bytes are TSA_MALFORMED. asn1crypto reads it a second time and must agree;
  - CMS versions and digestAlgorithms as RFC 5652 5.1 / 5.3; genTime `YYYYMMDDHHMMSS[.f{1,6}]Z`, 1970 or later;
  - hashes SHA-256/384/512 (SHA-1 only inside ESSCertID of signingCertificate version 1, where RFC 2634 fixes it); keys ECDSA
    P-256 / P-384 and RSA 1024..4096 bits PKCS#1 v1.5 (no RSASSA-PSS, no P-521, no EdDSA); the signature algorithm of the signer
    info and of every certificate below the root must agree with the key and with the digest (TSA_SIG / TSA_CHAIN);
  - names and serial numbers are compared byte for byte;
  - the token carries no certificate outside the chain built from the signer to the root (TSA_CHAIN): a spare certificate is
    covered by no signature, and a damaged copy of the root is not replaced by the verifier's own copy.
r0680 (release SPEC 2.1, section 10: the clean-room verifier read the token more strictly, and the reference followed):
  - every SET OF of the reply, of each certificate and of the TSTInfo is in DER order (X.690 11.6), and so are the certificates
    of the token, its signed and its unsigned attributes; no certificate twice (TSA_MALFORMED);
  - SignedData version 3 only, no CRLs inside it; no failInfo beside a granted status; a genTime fraction never ends in 0;
    no critical extension in the TSTInfo (TSA_MALFORMED);
  - no SHA-1 named in an ESSCertIDv2 (TSA_ESS);
  - the signer certificate is not a CA, and its keyUsage, when present, has digitalSignature or nonRepudiation (TSA_EKU);
  - no certificate of the chain, the root included, has a critical extension other than subjectKeyIdentifier, keyUsage,
    basicConstraints, authorityKeyIdentifier and extKeyUsage; a CA's pathLenConstraint bounds the non-self-issued CA
    certificates below it (TSA_CHAIN: such a parent is not taken).
Honest limits: no revocation check (offline: no CRL/OCSP); validity of the chain is judged at genTime, not now; no name
constraints (a certificate that marks them critical is refused)."""
import datetime
import glob
import hashlib
import os
import secrets
import urllib.request

from asn1crypto import core, pem, tsp
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding

OID_TIMESTAMPING = "1.3.6.1.5.5.7.3.8"
HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
MAX_DEPTH = 6
_DER = Encoding.DER


# ------------------------------------------------------------------ request
def make_query(digest32, nonce=None):
    """DER TimeStampReq (RFC 3161 2.4.1): v1, SHA-256 imprint, nonce, certReq=true. -> (der, nonce)"""
    if not isinstance(digest32, (bytes, bytearray)) or len(digest32) != 32:
        raise ValueError("digest32 must be 32 bytes")
    nonce = secrets.randbits(63) | 1 if nonce is None else nonce
    q = tsp.TimeStampReq({"version": "v1",
                          "message_imprint": {"hash_algorithm": {"algorithm": "sha256"}, "hashed_message": bytes(digest32)},
                          "nonce": nonce, "cert_req": True})
    return q.dump(), nonce


def request(digest32, url, timeout=30):
    """POST a query to the TSA at `url`; -> the raw TimeStampResp bytes (what goes to /data/anchors/<batch>.tsr.<tsa>).
    Raises ValueError when the reply is not granted, or its nonce/imprint differ (the signature is checked by verify())."""
    der, nonce = make_query(digest32)
    req = urllib.request.Request(url, data=der, method="POST", headers={"Content-Type": "application/timestamp-query",
                                                                         "Accept": "application/timestamp-reply"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read(1 << 20)
    tst, why = _tst_info(body)
    if why:
        raise ValueError(why)
    if tst["nonce"].native != nonce:
        raise ValueError("TSA_NONCE")
    mi = tst["message_imprint"]
    if mi["hash_algorithm"]["algorithm"].native != "sha256" or mi["hashed_message"].native != bytes(digest32):
        raise ValueError("TSA_IMPRINT")
    return body


# ------------------------------------------------------------------ verify
def _status(tsr):
    """PKIStatus of a TimeStampResp read on its own: asn1crypto's TimeStampResp wrongly requires the token, which a rejection omits."""
    seq = core.Sequence.load(bytes(tsr))
    return tsp.PKIStatusInfo.load(seq[0].dump())["status"].native


def _tst_info(tsr):
    try:
        if _status(tsr) not in ("granted", "granted_with_mods"):
            return None, "TSA_STATUS"
        resp = tsp.TimeStampResp.load(bytes(tsr))
        tok = resp["time_stamp_token"]
        if tok["content_type"].native != "signed_data":
            return None, "TSA_MALFORMED"
        eci = tok["content"]["encap_content_info"]
        if eci["content_type"].native != "tst_info":
            return None, "TSA_MALFORMED"
        tst = eci["content"].parsed
        tst.native                                   # forces a full parse: garbage fails here, not later
        return tst, None
    except Exception:   # noqa: BLE001  (hostile bytes: any parse error is MALFORMED)
        return None, "TSA_MALFORMED"


def _load_bundle(ca_bundle):
    items = []
    if isinstance(ca_bundle, (str, os.PathLike)):
        p = os.fspath(ca_bundle)
        paths = sorted(glob.glob(os.path.join(p, "*"))) if os.path.isdir(p) else [p]
        for f in paths:
            if os.path.isfile(f):
                with open(f, "rb") as fh:
                    items.append(fh.read())
    else:
        items = list(ca_bundle or [])
    out = []
    for b in items:
        b = bytes(b)
        ders = [d for _, _, d in pem.unarmor(b, multiple=True)] if pem.detect(b) else [b]
        for d in ders:
            out.append(x509.load_der_x509_certificate(d))
    return out


# ------------------------------------------------------------------ strict DER (X.690 section 10), r0677
class _Bad(Exception):
    """The bytes are outside the profile. args[0] is the code (TSA_MALFORMED unless said)."""

    def __init__(self, code="TSA_MALFORMED"):
        Exception.__init__(self, code)


_INT, _BITS, _OCTETS, _NULL, _OID, _BOOL, _SEQ, _SET = 0x02, 0x03, 0x04, 0x05, 0x06, 0x01, 0x30, 0x31


def _need(ok):
    if not ok:
        raise _Bad()


class _Rd:
    """A cursor over the TLVs of one constructed value. A TLV is (tag, body, raw). One-byte tags, definite lengths in the shortest
    form, at most 3 length bytes; whatever else BER allows is refused, not repaired."""

    def __init__(self, b):
        self.b = bytes(b)

    def done(self):
        return not self.b

    def any(self):
        b = self.b
        _need(len(b) >= 2 and b[0] & 0x1f != 0x1f)
        if b[1] < 0x80:
            n, hl = b[1], 2
        else:
            k = b[1] - 0x80
            _need(1 <= k <= 3 and len(b) >= 2 + k)             # 0x80 is the indefinite length
            n, hl = int.from_bytes(b[2:2 + k], "big"), 2 + k
            _need(n >= (0x80, 0x100, 0x10000)[k - 1])
        _need(len(b) - hl >= n)
        self.b = b[hl + n:]
        return b[0], b[hl:hl + n], b[:hl + n]

    def take(self, tag):
        t = self.any()
        _need(t[0] == tag)
        return t

    def opt(self, tag):
        return self.any() if self.b and self.b[0] == tag else None

    def end(self):
        _need(not self.b)


def _der_order(b, depth=0):
    """X.690 11.6: the elements of every universal SET (OF) inside `b`, at any depth, ascending by their encodings."""
    _need(depth < 40)
    r = _Rd(b)
    while not r.done():
        t = r.any()
        if t[0] & 0x20:
            _der_order(t[1], depth + 1)
            if t[0] == _SET:
                _sorted(t[1])


def _sorted(body):
    """The TLVs of `body` ascend by their encodings (equal ones allowed, as X.690 allows)."""
    r, prev = _Rd(body), None
    while not r.done():
        raw = r.any()[2]
        _need(prev is None or prev <= raw)
        prev = raw


def _one(b, tag):
    r = _Rd(b)
    t = r.take(tag)
    r.end()
    return t


def _int(t):
    b = t[1]
    _need(t[0] == _INT and b and not (len(b) > 1 and ((b[0] == 0 and not b[1] & 0x80) or (b[0] == 0xff and b[1] & 0x80))))
    return b


def _uint(t):
    b = _int(t)
    _need(not b[0] & 0x80)
    return b[1:] if len(b) > 1 and b[0] == 0 else b


def _oid(t):
    b = t[1]
    _need(t[0] == _OID and b and not b[-1] & 0x80)
    start = True
    for c in b:
        _need(not (start and c == 0x80))
        start = not c & 0x80
    return b


def _true(t):
    """BOOLEAN DEFAULT FALSE: DER encodes it only when TRUE, as 0xff."""
    _need(t[0] == _BOOL and t[1] == b"\xff")


def _bits(t):
    b = t[1]
    _need(t[0] == _BITS and b and b[0] <= 7 and (len(b) > 1 or b[0] == 0) and not (b[0] and b[-1] & ((1 << b[0]) - 1)))
    return b[0], b[1:]


def _bytes_of_bits(t):
    u, b = _bits(t)
    _need(u == 0)
    return b


def _alg(t):
    """AlgorithmIdentifier -> (algorithm OID contents, parameters TLV or None)."""
    _need(t[0] == _SEQ)
    r = _Rd(t[1])
    o = _oid(r.take(_OID))
    p = None if r.done() else r.any()
    r.end()
    return o, p


def _is_null(p):
    return p is not None and p[0] == _NULL and p[1] == b""


def _alg_plain(t):
    o, p = _alg(t)
    _need(p is None or _is_null(p))
    return o


def _o(dotted):
    return core.ObjectIdentifier(dotted).contents


O_SIGNED_DATA, O_TST_INFO = _o("1.2.840.113549.1.7.2"), _o("1.2.840.113549.1.9.16.1.4")
O_CONTENT_TYPE, O_MESSAGE_DIGEST = _o("1.2.840.113549.1.9.3"), _o("1.2.840.113549.1.9.4")
O_SIGNING_CERT, O_SIGNING_CERT_V2 = _o("1.2.840.113549.1.9.16.2.12"), _o("1.2.840.113549.1.9.16.2.47")
O_HASH = {_o("2.16.840.1.101.3.4.2.1"): "sha256", _o("2.16.840.1.101.3.4.2.2"): "sha384", _o("2.16.840.1.101.3.4.2.3"): "sha512"}
O_SHA1 = _o("1.3.14.3.2.26")
O_RSA, O_EC_KEY, O_P256, O_P384 = _o("1.2.840.113549.1.1.1"), _o("1.2.840.10045.2.1"), _o("1.2.840.10045.3.1.7"), _o("1.3.132.0.34")
SIG_ALGS = {_o("1.2.840.10045.4.3.2"): ("ec", "sha256"), _o("1.2.840.10045.4.3.3"): ("ec", "sha384"), _o("1.2.840.10045.4.3.4"): ("ec", "sha512"),
            _o("1.2.840.113549.1.1.11"): ("rsa", "sha256"), _o("1.2.840.113549.1.1.12"): ("rsa", "sha384"),
            _o("1.2.840.113549.1.1.13"): ("rsa", "sha512")}
O_EXT_SKI = _o("2.5.29.14")
_EXT_CONTEXT = {_o("2.5.29.17"), _o("2.5.29.18"), _o("2.5.29.35"), _o("2.5.29.30"), _o("2.5.29.36")}   # alt names, AKI, name / policy constraints
_EXT_SEQS = {_o("2.5.29.31"), _o("2.5.29.32"), _o("2.5.29.46"), _o("1.3.6.1.5.5.7.1.1"), _o("1.3.6.1.5.5.7.1.11")}   # CRL DP, policies, freshest CRL, AIA, SIA


def _epoch(d):
    """14 ASCII digits YYYYMMDDHHMMSS of a real calendar moment (no leap second) -> unix seconds."""
    _need(len(d) == 14 and d.isdigit())
    try:
        t = datetime.datetime(int(d[0:4]), int(d[4:6]), int(d[6:8]), int(d[8:10]), int(d[10:12]), int(d[12:14]))
    except ValueError:
        raise _Bad()
    return (t - datetime.datetime(1970, 1, 1)) // datetime.timedelta(seconds=1)


def _cert_time(t):
    """RFC 5280 4.1.2.5: UTCTime `YYMMDDHHMMSSZ` (1950..2049) or GeneralizedTime `YYYYMMDDHHMMSSZ`."""
    tag, b = t[0], t[1]
    _need(tag in (0x17, 0x18) and b[-1:] == b"Z")
    if tag == 0x17:
        _need(len(b) == 13 and b[:1].isdigit())
        return _epoch((b"19" if b[:1] >= b"5" else b"20") + b[:-1])
    return _epoch(b[:-1])


def _dn(t):
    """Name: SEQUENCE OF SET (non-empty) OF SEQUENCE { type OID, value }, the value a character string that decodes."""
    r = _Rd(t[1])
    while not r.done():
        s = _Rd(r.take(_SET)[1])
        _need(not s.done())
        while not s.done():
            a = _Rd(s.take(_SEQ)[1])
            _oid(a.take(_OID))
            tag, v, _ = a.any()
            a.end()
            try:
                if tag == 0x13:                                 # PrintableString
                    _need(all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?" for c in v))
                elif tag in (0x0c, 0x12, 0x14, 0x16, 0x1a):     # UTF8String, NumericString, TeletexString, IA5String, VisibleString
                    v.decode("utf-8")
                elif tag == 0x1e:                               # BMPString
                    v.decode("utf-16-be")
                else:
                    raise _Bad()
            except UnicodeDecodeError:
                raise _Bad()


def _cert_alg(t):
    """AlgorithmIdentifier inside a certificate: the parameters of the algorithms this checker knows have their type."""
    o, p = _alg(t)
    if o == O_RSA or o in SIG_ALGS:
        _need(p is None or _is_null(p))
    elif o == O_EC_KEY:
        _need(p is not None and (_is_null(p) or p[0] == _SEQ or (p[0] == _OID and _oid(p))))
    elif p is not None and p[0] == _OID:
        _oid(p)
    return o, p


def _ext_shape(oid, value):
    """The value of an extension of a well-known type has that type's outer shape."""
    def items(ok):
        r = _Rd(_one(value, _SEQ)[1])
        n = 0
        while not r.done():
            _need(ok(r.any()))
            n += 1
        return n

    if oid == O_EXT_SKI:
        _one(value, _OCTETS)
    elif oid == _o("2.5.29.15"):                                # keyUsage
        _bits(_one(value, _BITS))
    elif oid == _o("2.5.29.19"):                                # basicConstraints
        r = _Rd(_one(value, _SEQ)[1])
        b, n = r.opt(_BOOL), r.opt(_INT)
        if b:
            _true(b)
        if n:
            _uint(n)
        r.end()
    elif oid in _EXT_CONTEXT:
        items(lambda t: t[0] & 0xc0 == 0x80)
    elif oid in _EXT_SEQS:
        items(lambda t: t[0] == _SEQ)
    elif oid == _o("2.5.29.37"):                                # extKeyUsage
        _need(items(lambda t: bool(_oid(t))) > 0)
    elif oid == _o("2.5.29.54"):                                # inhibitAnyPolicy
        _uint(_one(value, _INT))


def _parse_cert(raw):
    """X.509 (RFC 5280 4.1) read whole, as far as the chain needs it -> the byte ranges that are compared and signed."""
    _der_order(_one(raw, _SEQ)[2])                              # r0680: the RDNs of the names (SET OF) in DER order
    r = _Rd(_one(raw, _SEQ)[1])
    tbs, outer, sig = r.take(_SEQ), r.take(_SEQ), _bytes_of_bits(r.take(_BITS))
    r.end()
    _cert_alg(outer)
    t = _Rd(tbs[1])
    v = t.opt(0xa0)
    if v:
        _need(_int(_one(v[1], _INT)) in (b"\x01", b"\x02"))    # v1 is the DEFAULT and is not encoded; nothing above v3 exists
    serial = _int(t.take(_INT))
    inner = t.take(_SEQ)
    _cert_alg(inner)
    issuer = t.take(_SEQ)
    _dn(issuer)
    val = _Rd(t.take(_SEQ)[1])
    _cert_time(val.any())
    _cert_time(val.any())
    val.end()
    subject = t.take(_SEQ)
    _dn(subject)
    k = _Rd(t.take(_SEQ)[1])
    alg, params = _cert_alg(k.take(_SEQ))
    key = _bytes_of_bits(k.take(_BITS))
    k.end()
    for tag in (0x81, 0x82):                                    # issuerUniqueID, subjectUniqueID: IMPLICIT BIT STRING
        u = t.opt(tag)
        if u:
            _bits((_BITS, u[1], u[2]))
    exts, critical = {}, set()
    x = t.opt(0xa3)
    if x:
        es = _Rd(_one(x[1], _SEQ)[1])
        while not es.done():
            e = _Rd(es.take(_SEQ)[1])
            oid = _oid(e.take(_OID))
            c = e.opt(_BOOL)
            if c:
                _true(c)
                critical.add(oid)
            value = e.take(_OCTETS)[1]
            e.end()
            _need(oid not in exts)
            _ext_shape(oid, value)
            exts[oid] = value
    t.end()
    return {"raw": bytes(raw), "serial": serial, "sig_alg": outer[2] if outer[2] == inner[2] else None, "issuer": issuer[2],
            "subject": subject[2], "key_alg": alg, "key_params": params, "key": key, "exts": exts, "critical": critical}


def _key_kind(c):
    """-> "ec" | "rsa" | None: the key of certificate `c` when it is inside the profile (ECDSA P-256 / P-384 with a named curve,
    the point uncompressed, or compressed for P-256, never the hybrid form OpenSSL also reads; RSA 1024..4096 bits, an odd
    modulus, an odd public exponent 3 <= e < 2^33)."""
    p = c["key_params"]
    if c["key_alg"] == O_EC_KEY and p is not None and p[0] == _OID and p[1] in (O_P256, O_P384):
        return "ec" if c["key"][:1] in ((b"\x04", b"\x02", b"\x03") if p[1] == O_P256 else (b"\x04",)) else None
    if c["key_alg"] == O_RSA and _is_null(p):
        try:
            r = _Rd(_one(c["key"], _SEQ)[1])
            n, e = _uint(r.take(_INT)), _uint(r.take(_INT))
            r.end()
        except _Bad:
            return None
        ev = int.from_bytes(e, "big")
        return "rsa" if 128 <= len(n) <= 512 and n[0] and n[-1] & 1 and len(e) <= 5 and 3 <= ev < 1 << 33 and ev & 1 else None
    return None


def _sig_alg(raw):
    """A signature AlgorithmIdentifier (its whole encoding) -> (key kind, hash name), None outside the profile. rsaEncryption
    (RFC 5652 allows it in a signer info) is ("rsa", None): the hash is the digest algorithm."""
    try:
        o, p = _alg(_one(raw, _SEQ))
    except _Bad:
        return None
    if p is None or _is_null(p):
        if o in SIG_ALGS:
            return SIG_ALGS[o]
        if o == O_RSA and p is not None:
            return "rsa", None
    return None


def _tst_strict(b):
    """RFC 3161 2.4.2 TSTInfo, read whole -> (genTime in unix seconds, imprint algorithm OID, imprint)."""
    r = _Rd(_one(b, _SEQ)[1])
    _int(r.take(_INT))                                          # version
    _oid(r.take(_OID))                                          # policy
    mi = _Rd(r.take(_SEQ)[1])
    imprint_alg, imprint = _alg_plain(mi.take(_SEQ)), mi.take(_OCTETS)[1]
    mi.end()
    _int(r.take(_INT))                                          # serialNumber
    g = r.take(0x18)[1]
    _need(g[-1:] == b"Z" and (len(g) == 15 or (17 <= len(g) <= 22 and g[14:15] == b"." and g[15:-1].isdigit() and g[-2:-1] != b"0")))
    gen_time = _epoch(g[:14])
    _need(gen_time >= 0)
    a = r.opt(_SEQ)
    bound = None                                                # genTime + accuracy, rounded up to a whole second; None = no accuracy stated
    if a:                                                       # accuracy
        a = _Rd(a[1])
        parts = []
        for tag in (_INT, 0x80, 0x81):
            x = a.opt(tag)
            parts.append(int.from_bytes(_int((_INT, x[1], x[2])), "big", signed=True) if x else 0)
        a.end()
        if 0 <= parts[0] < 2 ** 31 and parts[1] >= 0 and parts[2] >= 0:      # a negative accuracy states nothing
            sub = int(g[15:-1].ljust(6, b"0") or b"0") + parts[1] * 1000 + parts[2]        # microseconds: genTime's fraction + accuracy's
            bound = gen_time + parts[0] + (sub + 999999) // 1000000
    o = r.opt(_BOOL)
    if o:
        _true(o)                                                # ordering DEFAULT FALSE
    n = r.opt(_INT)
    if n:
        _int(n)                                                 # nonce
    t = r.opt(0xa0)
    if t:                                                       # tsa: one GeneralName, a context-specific choice
        gn = _Rd(t[1])
        _need(gn.any()[0] & 0xc0 == 0x80)
        gn.end()
    x = r.opt(0xa1)
    if x:                                                       # extensions
        es = _Rd(x[1])
        while not es.done():
            e = _Rd(es.take(_SEQ)[1])
            _oid(e.take(_OID))
            _need(e.opt(_BOOL) is None)                         # r0680: a critical extension of the TSTInfo is not processed
            e.take(_OCTETS)
            e.end()
    r.end()
    return gen_time, imprint_alg, imprint, bound, bool(g[15:-1].strip(b"0"))


def _token(tsr):
    """TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken ContentInfo OPTIONAL } with a CMS SignedData (RFC 5652 5.1)
    around a TSTInfo, read whole and strictly -> the parts verify() needs. Raises _Bad (TSA_MALFORMED or TSA_STATUS)."""
    _der_order(_one(tsr, _SEQ)[2])                              # r0680: SET OF in DER order, the whole reply
    r = _Rd(_one(tsr, _SEQ)[1])
    st = _Rd(r.take(_SEQ)[1])
    status = _int(st.take(_INT))
    s = st.opt(_SEQ)
    if s:                                                       # statusString: PKIFreeText
        s = _Rd(s[1])
        while not s.done():
            s.take(0x0c)
    f = st.opt(_BITS)
    if f:
        _bits(f)                                                # failInfo
    st.end()
    if status not in (b"\x00", b"\x01"):
        raise _Bad("TSA_STATUS")                                # granted | grantedWithMods
    _need(f is None)                                            # r0680: a failure beside a granted status is no grant
    tok = _Rd(r.take(_SEQ)[1])
    r.end()
    _need(_oid(tok.take(_OID)) == O_SIGNED_DATA)
    wrap = tok.take(0xa0)
    tok.end()
    sd = _Rd(_one(wrap[1], _SEQ)[1])
    _need(_int(sd.take(_INT)) == b"\x03")                      # RFC 5652 5.1: eContentType is not id-data, so 3 (r0680: 4, 5 are other formats: not here)
    digest_algs = sd.take(_SET)
    eci = _Rd(sd.take(_SEQ)[1])
    cert_set, crls, sis = sd.opt(0xa0), sd.opt(0xa1), sd.take(_SET)
    sd.end()
    _need(crls is None)                                         # r0680: revocation data inside the token is not read, so not carried
    if cert_set:
        _sorted(cert_set[1])                                    # r0680: SET OF CertificateChoices in DER order
    _need(_oid(eci.take(_OID)) == O_TST_INFO)
    econtent = _one(eci.take(0xa0)[1], _OCTETS)[1]
    eci.end()
    gen_time, imprint_alg, imprint, bound, frac = _tst_strict(econtent)
    certs = []
    cs = _Rd(cert_set[1] if cert_set else b"")
    while not cs.done():                                        # only X.509 certificates; the other CertificateChoices have no place here
        certs.append(_parse_cert(cs.take(_SEQ)[2]))
        _need(all(c["raw"] != certs[-1]["raw"] for c in certs[:-1]))     # r0680: no certificate twice
    sis = _Rd(sis[1])
    si = _Rd(sis.take(_SEQ)[1])
    sis.end()                                                   # exactly one SignerInfo
    si_version = _int(si.take(_INT))
    sid = si.any()
    _need((sid[0], si_version) in ((_SEQ, b"\x01"), (0x80, b"\x03")))    # RFC 5652 5.3
    dalg = _alg_plain(si.take(_SEQ))
    das, listed = _Rd(digest_algs[1]), False
    while not das.done():
        listed |= _alg_plain(das.take(_SEQ)) == dalg
    _need(listed)                                               # RFC 5652 5.1: digestAlgorithms holds the signer's digest algorithm
    attrs = si.opt(0xa0)
    salg = si.take(_SEQ)
    _alg(salg)
    sig = si.take(_OCTETS)[1]
    unsigned = si.opt(0xa1)                                     # unsigned attributes: not evidence
    si.end()
    for x in (attrs, unsigned):
        if x:
            _sorted(x[1])                                       # r0680: SET OF Attribute in DER order
    _der_order(econtent)
    if sid[0] == _SEQ:
        x = _Rd(sid[1])
        iss, serial = x.take(_SEQ), _int(x.take(_INT))
        x.end()
        _dn(iss)
        matches = [c for c in certs if c["issuer"] == iss[2] and c["serial"] == serial]
    else:                                                       # [0] IMPLICIT SubjectKeyIdentifier
        matches = [c for c in certs if O_EXT_SKI in c["exts"] and _one(c["exts"][O_EXT_SKI], _OCTETS)[1] == sid[1]]
    return {"gen_time": gen_time, "bound": bound, "frac": frac, "imprint_alg": imprint_alg, "imprint": imprint, "econtent": econtent, "certs": certs,
            "matches": matches, "dalg": dalg, "attrs": attrs, "salg": salg[2], "sig": sig}


def _signed_attrs(attrs):
    """SignedAttributes -> {type OID: the one value's TLV}; None when a type repeats or does not carry exactly one value
    (r0269: CMS 11.1 / 11.2)."""
    got, shape, a = {}, True, _Rd(attrs[1])
    while not a.done():
        x = _Rd(a.take(_SEQ)[1])
        typ, vals = _oid(x.take(_OID)), _Rd(x.take(_SET)[1])
        x.end()
        n, first = 0, None
        while not vals.done():
            v = vals.any()
            first, n = first or v, n + 1
        shape = shape and n == 1 and typ not in got
        if first:
            got.setdefault(typ, first)
    return got if shape else None


def _verify_sig(pub, kind, sig, data, hash_name):
    """ECDSA, or RSA PKCS#1 v1.5, over `data` under one of HASHES. `kind` is _key_kind() of the certificate that carries `pub`."""
    h = HASHES[hash_name]()
    if kind == "rsa" and isinstance(pub, rsa.RSAPublicKey):
        pub.verify(sig, data, padding.PKCS1v15(), h)
    elif kind == "ec" and isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(sig, data, ec.ECDSA(h))
    else:
        raise InvalidSignature("unsupported key")


def _valid_at(c, t):
    return c.not_valid_before_utc <= t <= c.not_valid_after_utc


def _name(c):
    try:
        cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return cn[0].value if cn else c.subject.rfc4514_string()
    except Exception:   # noqa: BLE001
        return "?"


_CRITICAL_OK = {O_EXT_SKI, _o("2.5.29.15"), _o("2.5.29.19"), _o("2.5.29.35"), _o("2.5.29.37")}   # SKI, keyUsage, basicConstraints, AKI, EKU


def _basic(c):
    """basicConstraints of the parsed certificate `c` -> (cA, pathLenConstraint or None); (False, None) when absent."""
    v = c["exts"].get(_o("2.5.29.19"))
    if v is None:
        return False, None
    r = _Rd(_one(v, _SEQ)[1])
    ca, n = r.opt(_BOOL) is not None, r.opt(_INT)              # DER: cA is encoded only when TRUE (checked in _ext_shape)
    return ca, None if n is None else int.from_bytes(_uint(n), "big")


def _is_ca(c):
    try:
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False
    if not bc.ca:
        return False
    try:
        ku = c.extensions.get_extension_for_class(x509.KeyUsage).value
        return bool(ku.key_cert_sign)
    except x509.ExtensionNotFound:
        return True


ESS_HASH = {O_SHA1: hashlib.sha1, **{o: getattr(hashlib, n) for o, n in O_HASH.items()}}


def _signer_usage_bad(c):
    """keyUsage present and neither digitalSignature nor nonRepudiation (contentCommitment) set."""
    try:
        ku = c.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return False
    return not (ku.digital_signature or ku.content_commitment)


def _ess_ok(v1, v2, signer):
    """RFC 3161 2.4.2 / RFC 2634 5.4 / RFC 5816: the signed signingCertificate (SHA-1) or signingCertificateV2 (default SHA-256) names
    the signer certificate by hash (+ issuerSerial when present). Exactly one of the two attributes; its FIRST entry is read."""
    if (v1 is None) == (v2 is None):
        return False
    try:
        t = v1 or v2
        _need(t[0] == _SEQ)
        r = _Rd(t[1])
        certs = _Rd(r.take(_SEQ)[1])
        r.opt(_SEQ)                                             # policies
        r.end()
        f = _Rd(certs.take(_SEQ)[1])
        while not certs.done():
            certs.take(_SEQ)
        a = f.opt(_SEQ) if v2 else None
        h = hashlib.sha1 if v1 else hashlib.sha256 if a is None else ESS_HASH.get(_alg_plain(a)) if _alg_plain(a) != O_SHA1 else None
        # r0680: SHA-1 is the hash of the ESSCertID of version 1 only; named in an ESSCertIDv2 it is refused
        if h is None or f.take(_OCTETS)[1] != h(signer["raw"]).digest():
            return False
        iss = f.opt(_SEQ)
        if iss:
            x = _Rd(iss[1])
            names, serial = x.take(_SEQ), _int(x.take(_INT))
            x.end()
            g, dirs = _Rd(names[1]), []
            while not g.done():
                n = g.any()
                if n[0] == 0xa4:
                    dirs.append(n[1])                           # directoryName [4] EXPLICIT Name
            if serial != signer["serial"] or not dirs or dirs[0] != signer["issuer"]:
                return False
        f.end()
        return True
    except _Bad:
        return False


def verify(tsr, digest32, ca_bundle):
    """Offline RFC 3161 check: status granted; TSTInfo imprint = SHA-256 digest32; signed attributes (content-type, message-digest);
    signature of the signer; signer cert has the (critical) timeStamping EKU; chain up to a certificate of ca_bundle;
    every certificate of the chain valid at genTime; nothing in the token outside that chain. The profile is in the module text."""
    out = {"ok": False, "gen_time": None, "tsa": None, "reason": None, "bound": None, "frac": False}

    def fail(code):
        out["reason"] = code
        return out

    try:
        tsr = bytes(tsr)
        tok = _token(tsr)                            # r0677: the strict reading; asn1crypto reads the same bytes again below
        tst, why = _tst_info(tsr)
        if why:
            return fail(why)
        gt = tst["gen_time"].native
        sd = tsp.TimeStampResp.load(tsr)["time_stamp_token"]["content"]
        if sd["encap_content_info"]["content"].contents != tok["econtent"] or gt.utcoffset() is None \
                or int(gt.timestamp()) != tok["gen_time"]:
            return fail("TSA_MALFORMED")             # the two readings of the reply differ
        out["gen_time"] = tok["gen_time"]
        out["bound"], out["frac"] = tok["bound"], tok["frac"]
        mi = tst["message_imprint"]
        if mi["hash_algorithm"]["algorithm"].native != "sha256" or mi["hashed_message"].native != bytes(digest32) \
                or O_HASH.get(tok["imprint_alg"]) != "sha256" or tok["imprint"] != bytes(digest32):
            return fail("TSA_IMPRINT")
        certs, matches = tok["certs"], tok["matches"]
        if not matches:
            return fail("TSA_CHAIN")                 # certReq=true: the signer certificate must be in the token
        if len(matches) != 1:
            return fail("TSA_MALFORMED")             # r0269: two certificates answer to the signer id: which one signed is ambiguous
        signer = matches[0]
        hname = O_HASH.get(tok["dalg"])
        if hname is None:
            return fail("TSA_SIG")                   # SHA-2 only: never a SHA-1 message digest or signature
        if not tok["attrs"] or not tok["attrs"][1]:
            return fail("TSA_SIG")
        got = _signed_attrs(tok["attrs"])
        if got is None:
            return fail("TSA_SIG")                   # r0269: CMS 11.1/11.2: one content-type, one message-digest, each with one value
        ct, md = got.get(O_CONTENT_TYPE), got.get(O_MESSAGE_DIGEST)
        if ct is None or ct[0] != _OID or ct[1] != O_TST_INFO:
            return fail("TSA_SIG")
        if md is None or md[0] != _OCTETS or md[1] != hashlib.new(hname, tok["econtent"]).digest():
            return fail("TSA_SIG")
        signed = b"\x31" + tok["attrs"][2][1:]       # the signature is over the SET OF attributes (tag 0x31), not the [0] IMPLICIT form
        scert = x509.load_der_x509_certificate(signer["raw"])
        kind = _key_kind(signer)
        if kind is None or _sig_alg(tok["salg"]) not in ((kind, hname), (kind, None)):
            return fail("TSA_SIG")                   # r0677: the signature algorithm agrees with the key and with the digest algorithm
        try:
            _verify_sig(scert.public_key(), kind, tok["sig"], signed, hname)
        except (InvalidSignature, ValueError, TypeError):
            return fail("TSA_SIG")
        if not _ess_ok(got.get(O_SIGNING_CERT), got.get(O_SIGNING_CERT_V2), signer):
            return fail("TSA_ESS")
        out["tsa"] = _name(scert)
        try:
            eku = scert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
            if not eku.critical or [o.dotted_string for o in eku.value] != [OID_TIMESTAMPING]:
                return fail("TSA_EKU")               # RFC 3161 2.3: exactly one KeyPurposeId, timeStamping, critical
        except x509.ExtensionNotFound:
            return fail("TSA_EKU")
        if _basic(signer)[0] or _signer_usage_bad(scert):
            return fail("TSA_EKU")                   # r0680: the signer is an end entity whose key may sign (RFC 5280 4.2.1.3, 4.2.1.9)
        anchors = [_parse_cert(a.public_bytes(_DER)) for a in _load_bundle(ca_bundle)]
        anchor_ders = {a["raw"] for a in anchors}
        pool = certs + anchors
        loaded = {c["raw"]: x509.load_der_x509_certificate(c["raw"]) for c in pool}
        cur, chain = signer, [signer]
        for _ in range(MAX_DEPTH):
            if cur["raw"] in anchor_ders:
                break
            alg = _sig_alg(cur["sig_alg"]) if cur["sig_alg"] else None
            parent = None
            for p in pool:
                if p["subject"] == cur["issuer"] and p["raw"] != cur["raw"]:
                    if not _is_ca(loaded[p["raw"]]):
                        continue                     # r0269: an end-entity certificate never issues (a TSA leaf is not a CA)
                    if alg is None or alg[1] is None or _key_kind(p) != alg[0]:
                        continue                     # r0677: the certificate's signature algorithm is in the profile and fits the issuer's key
                    pl = _basic(p)[1]
                    if pl is not None and sum(c["subject"] != c["issuer"] for c in chain[1:]) > pl:
                        continue                     # r0680: more non-self-issued CA certificates below p than its pathLenConstraint
                    try:
                        loaded[cur["raw"]].verify_directly_issued_by(loaded[p["raw"]])
                    except Exception:   # noqa: BLE001
                        continue
                    parent = p
                    if p["raw"] in anchor_ders:
                        break
            if parent is None:
                return fail("TSA_CHAIN")
            cur = parent
            chain.append(cur)
        else:
            return fail("TSA_CHAIN")
        if any(c["critical"] - _CRITICAL_OK for c in chain):
            return fail("TSA_CHAIN")                 # r0680: a critical extension this checker does not process (RFC 5280 4.2)
        in_chain = {c["raw"] for c in chain}
        if any(c["raw"] not in in_chain for c in certs):
            return fail("TSA_CHAIN")                 # r0677: no certificate in the token outside the chain just built
        if not all(_valid_at(loaded[c["raw"]], gt) for c in chain):
            return fail("TSA_TIME")
    except _Bad as e:
        return fail(e.args[0])
    except Exception:   # noqa: BLE001
        return fail("TSA_MALFORMED")
    out["ok"] = True
    return out
