"""Core Deterministic Encoding, RFC 8949 Section 4.2.1, as draft-deus-aar-06 Section 6.1 requires (r0435, D-2/D-3/D-6).

Why not cbor2.dumps(canonical=True): cbor2 sorts map keys "shorter encoding first, then bytewise" (RFC 7049 Section 3.9);
Section 6.1 requires the bytewise lexicographic order of the encoded keys (RFC 8949 Section 4.2.1). The two agree for keys of
one major type (the head encodes the length monotonically) and differ only for keys of different major types: {-1, 255}
is 0x20 < 0x18ff by length-first, 0x18ff < 0x20 bytewise. Scalars are encoded by cbor2 itself (shortest integer and
float forms are the same in both rules), so for every map whose keys share one major type the bytes are cbor2's.

dumps(obj)               CDE bytes. Tags (cbor2.CBORTag) are allowed: the COSE envelope is tag 18.
dumps(obj, strict=True)  the receipt profile (Section 6.1 as amended by r0435, PRAVKA-06-r0435.md): no tags at all, integers
                         in [-2^64, 2^64-1] (no bignums), only CBOR data model types; any other value raises CDEError.
Nesting: an item at depth > MAX_DEPTH raises CDEError (the top-level item is at depth 0; every array element, map key, map
value and tag content is one deeper) - the same limit and the same counting as the Rust verifier (rust-proverka MAX_DEPTH).
is_cde(b) / check(b): b is exactly one data item that decodes and re-encodes (strict) to the same bytes.

This file is kept byte-identical in four places (test_r0435_cde_copies): mcp/deus_witness/verify_pack/aar_ref/cde.py (the
reference), mcp/deus_witness/cde.py (the client), server/app/cde.py (the server; it also carries install()),
cloud/yadro/.../cde.py (the kernel the server runs and ships in every evidence pack, r0437)."""
import io

import cbor2

MAX_DEPTH = 128
_UINT_MAX = 2 ** 64 - 1
_ORIG_DUMPS = cbor2.dumps          # captured at import: install() may replace cbor2.dumps afterwards


class CDEError(ValueError):
    """The value has no CDE in this profile (tag in strict mode, bignum, unknown type, too deep, duplicate key)."""


def _head(out, major, n):
    if n < 24:
        out.append((major << 5) | n)
    elif n < 0x100:
        out += bytes(((major << 5) | 24, n))
    elif n < 0x10000:
        out.append((major << 5) | 25)
        out += n.to_bytes(2, "big")
    elif n < 0x100000000:
        out.append((major << 5) | 26)
        out += n.to_bytes(4, "big")
    else:
        out.append((major << 5) | 27)
        out += n.to_bytes(8, "big")


def _enc(x, out, depth, strict):
    if depth > MAX_DEPTH:
        raise CDEError("nesting deeper than %d" % MAX_DEPTH)
    if isinstance(x, str):
        b = x.encode("utf-8")
        _head(out, 3, len(b))
        out += b
    elif isinstance(x, (bytes, bytearray, memoryview)):
        b = bytes(x)
        _head(out, 2, len(b))
        out += b
    elif isinstance(x, bool) or x is None or x is cbor2.undefined:
        out += _ORIG_DUMPS(x)
    elif isinstance(x, int):
        if 0 <= x <= _UINT_MAX:
            _head(out, 0, x)
        elif -_UINT_MAX - 1 <= x < 0:
            _head(out, 1, -1 - x)
        elif strict:
            raise CDEError("integer outside [-2^64, 2^64-1] (bignum)")
        else:
            out += _ORIG_DUMPS(x, canonical=True)          # bignum tag 2/3, shortest content (RFC 8949 3.4.3)
    elif isinstance(x, float):
        out += _ORIG_DUMPS(x, canonical=True)              # shortest form that preserves the value
    elif isinstance(x, cbor2.CBORSimpleValue):
        out += _ORIG_DUMPS(x)
    elif isinstance(x, (list, tuple)):
        _head(out, 4, len(x))
        for i in x:
            _enc(i, out, depth + 1, strict)
    elif isinstance(x, dict) or (hasattr(x, "items") and hasattr(x, "keys")):
        kv = []
        for k, v in x.items():
            kb = bytearray()
            _enc(k, kb, depth + 1, strict)
            kv.append((bytes(kb), v))
        kv.sort(key=lambda p: p[0])                          # bytewise lexicographic order of the encoded keys
        for a, b in zip(kv, kv[1:]):
            if a[0] == b[0]:
                raise CDEError("duplicate map key")
        _head(out, 5, len(kv))
        for kb, v in kv:
            out += kb
            _enc(v, out, depth + 1, strict)
    elif isinstance(x, cbor2.CBORTag):
        if strict:
            raise CDEError("tag %d (tags are not in the receipt profile)" % x.tag)
        _head(out, 6, x.tag)
        _enc(x.value, out, depth + 1, strict)
    elif strict:
        raise CDEError("type %s is not in the receipt profile" % type(x).__name__)
    else:
        out += _ORIG_DUMPS(x, canonical=True)                # a type cbor2 maps to a tag (datetime, set, ...): as before


def dumps(obj, strict=False) -> bytes:
    out = bytearray()
    _enc(obj, out, 0, strict)
    return bytes(out)


def check(b: bytes):
    """-> the decoded value if b is exactly one data item in strict CDE; raises CDEError otherwise."""
    try:
        fp = io.BytesIO(b)
        v = cbor2.CBORDecoder(fp).decode()
        if fp.read(1):
            raise CDEError("trailing data")
    except CDEError:
        raise
    except Exception as e:  # noqa  (CBORDecodeError, RecursionError, ...)
        raise CDEError("not one CBOR data item: %s" % type(e).__name__)
    if dumps(v, strict=True) != bytes(b):
        raise CDEError("not CDE")
    return v


def is_cde(b: bytes) -> bool:
    try:
        check(b)
        return True
    except CDEError:
        return False


def _canonical_dumps(obj, fp=None, *args, canonical=False, **kw):
    """Drop-in for cbor2.dumps installed by install(): canonical=True (and nothing else unusual) -> Section 6.1 CDE."""
    if canonical and fp is None and not args and not kw:
        return dumps(obj)
    if fp is not None:
        return _ORIG_DUMPS(obj, fp, *args, canonical=canonical, **kw)
    return _ORIG_DUMPS(obj, *args, canonical=canonical, **kw)


def install():
    """Process-wide: every cbor2.dumps(x, canonical=True) made after this call yields Section 6.1 CDE (bytewise key order).
    For the server's own code outside the kernel (wa_profile, export, node2 ...: they call cbor2.dumps(canonical=True); the
    kernel under cloud/yadro encodes with cde itself since r0437). Idempotent. Byte-identical to cbor2 for every
    map whose keys share one major type, i.e. for every receipt, entry and checkpoint issued so far."""
    if cbor2.dumps is not _canonical_dumps:
        cbor2.dumps = _canonical_dumps
