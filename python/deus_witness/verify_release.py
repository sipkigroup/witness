"""deus-witness-verify-release: offline check of one release receipt (dw-release-receipt-2, contract/release/SPEC.md section 9).

  deus-witness-verify-release RECEIPT [--trust-head=HEX] [--owner-kid=HEX ...] [--later-registry=FILE ...] [--tsa-roots=FILE ...]
                              [--version=V] [--repo=OWNER/NAME] [--ref=REF] [--sha=HEX] [--dest=REGISTRY:NAME]
                              [--at=UNIX] [--seen-rid=RID ...] [--repo-id=N] [--repo-owner-id=N] [--nonce=HEX] [--] FILE ...

The files are hashed here (base name, SHA-256, size) and must be exactly the approved set. You bring the anchor, obtained out of
band (not from the receipt, not from the server that issued it):
  --trust-head  SHA-256 (64 hex) of a version of the registry of approvers you trust: the first one, or any later one. Versions
                after it are accepted only when the members of the version before signed them, so whoever stores the registry
                cannot add an approver.
  --owner-kid   the thumbprint (64 hex) of a passkey; the approval must then be signed by exactly that key.
Facts not given on the command line (version, repo, ref, sha, dest) are taken from the receipt and printed as "not compared". The
time is --at, else this machine's clock: a later audit passes the time of the publish step with --at (SPEC 7 item 6).
--tsa-roots: root certificate(s) (PEM/DER) of the time-stamp authorities YOU trust. With them the RFC 3161 token inside the receipt
is checked, and a key revoked later does not void an approval time-stamped before the revocation. Without them a token is not
evidence and a revoked key is refused whenever it signed (needs the `verify` extra: asn1crypto).

Last line: RESULT: VALID (exit 0) | RESULT: INVALID <code> (exit 1) | RESULT: NOT PROVEN (exit 3: everything checks, but neither
--trust-head nor --owner-kid was given, so who signed is not established) ; exit 64: wrong usage.
No network, no server code: the checker is deus_witness.verify_pack.release_ref, a byte-identical copy of the reference
contract/release/verify_ref.py."""
import argparse
import hashlib
import os
import re
import sys
import time

from .verify_pack import release_ref as vr

EXIT_VALID, EXIT_INVALID, EXIT_NOT_PROVEN, EXIT_USAGE = 0, 1, 3, 64
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
WHY = {
    "RECEIPT_MALFORMED": "the file is not a dw-release-receipt-2 (CDE map of v, envelope, registries ending at the signed version, tst)",
    "RELEASE_OWNER_KID": "the approval was signed by another key than the --owner-kid you pinned",
    "WA_MALFORMED": "the signed record inside the receipt is damaged",
    "RELEASE_TYP": "the record is not a release approval",
    "RELEASE_PAYLOAD": "what was signed is not a well-formed release approval",
    "RELEASE_REGISTRY_MALFORMED": "the registry chain in the receipt is damaged or broken",
    "RELEASE_REGISTRY_UNSIGNED": "a version of the registry of approvers is not signed by the members of the version before it",
    "RELEASE_REGISTRY_UNTRUSTED": "the registry chain does not contain the --trust-head you pinned",
    "RELEASE_TIMESTAMP": "the time-stamp token in the receipt does not verify under your --tsa-roots (forged, for another record, "
                         "or the checker is not installed: pip install 'deus-witness[verify]')",
    "RELEASE_REGISTRY_UNKNOWN": "the approval names a registry version the chain does not contain",
    "RELEASE_REGISTRY_SCOPE": "the registry belongs to another repository",
    "RELEASE_KEY_REVOKED": "the signer's key is revoked",
    "RELEASE_KEY_NOT_AUTHORIZED": "the signer is not a member of the registry version the approval names",
    "WA_CLIENTDATA": "the passkey assertion is for another challenge or origin",
    "WA_AUTHDATA": "the passkey assertion is for another site, or without user verification",
    "WA_SIG": "the signature does not verify",
    "RELEASE_REPO": "the approval is for another repository",
    "RELEASE_REF": "the approval is for another ref or commit",
    "RELEASE_VERSION": "the approval is for another version",
    "RELEASE_DEST": "the approval is for another destination",
    "RELEASE_ARTIFACT_MISSING": "an approved file is not among the files given",
    "RELEASE_ARTIFACT_HASH": "a file differs from the approved one (SHA-256 or size)",
    "RELEASE_ARTIFACT_EXTRA": "a file was given that was not approved",
    "RELEASE_NOT_YET": "the time is before the approval window",
    "RELEASE_EXPIRED": "the time is after the approval window",
    "RELEASE_REPLAY": "this approval (rid) was already used (--seen-rid)",
    "RELEASE_EXPECTED": "the verifier's own inputs are not well-formed",
    "RELEASE_NONCE": "the approval was made for another request than the one this run sent (--nonce)",
}


class Usage(Exception):
    pass


class _P(argparse.ArgumentParser):
    def error(self, message):
        raise Usage(message)


def _parser():
    p = _P(prog="deus-witness-verify-release", description=__doc__.split("\n\n")[0], add_help=True)
    p.add_argument("receipt")
    p.add_argument("files", nargs="*")
    p.add_argument("--owner-kid", action="append", default=[])
    p.add_argument("--later-registry", action="append", default=[])
    p.add_argument("--trust-head")
    p.add_argument("--tsa-roots", action="append", default=[])
    p.add_argument("--version")
    p.add_argument("--repo")
    p.add_argument("--ref")
    p.add_argument("--sha")
    p.add_argument("--dest")
    p.add_argument("--at", type=int)
    p.add_argument("--seen-rid", action="append", default=[])
    p.add_argument("--repo-id", type=int)           # r0676 day 8: GITHUB_REPOSITORY_ID; the name alone follows a re-created repository
    p.add_argument("--repo-owner-id", type=int)     # GITHUB_REPOSITORY_OWNER_ID
    p.add_argument("--nonce")                       # 32 hex the CI step sent with its request: binds the approval to that request
    return p


def _hex32(s, what):
    if not isinstance(s, str) or not _HEX64.fullmatch(s):
        raise Usage("%s: 64 hex characters" % what)
    return bytes.fromhex(s)


def _read(path, what):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        raise Usage("%s %s: %s" % (what, path, e.strerror or e))


def _artifacts(paths):
    out, seen = [], set()
    for path in paths:
        if os.path.isdir(path):
            raise Usage("%s is a directory: give the files (dist/*)" % path)
        name = os.path.basename(path)
        if name in seen:
            raise Usage("two files named %s" % name)
        seen.add(name)
        h, n = hashlib.sha256(), 0
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
                    n += len(chunk)
        except OSError as e:
            raise Usage("file %s: %s" % (path, e.strerror or e))
        out.append({"name": name, "sha256": h.hexdigest(), "size": n})
    return out


def _signed(raw):
    """-> (envelope map, payload map) read from the receipt WITHOUT any check (only to fill facts not given and to print)."""
    rc = vr.receipt_of(raw)
    env = vr.envelope_of(rc[0]) if rc else None
    p = vr.check_payload(env["payload"]) if env else None
    return env, p


def run(argv, out=sys.stdout):
    a = _parser().parse_intermixed_args(argv)
    owners = [_hex32(k.lower(), "--owner-kid") for k in a.owner_kid]
    head = _hex32(a.trust_head, "--trust-head") if a.trust_head is not None else None
    later = [_read(f, "--later-registry") for f in a.later_registry]
    roots = [_read(f, "--tsa-roots") for f in a.tsa_roots] or None
    if a.at is not None and a.at < 0:
        raise Usage("--at: unix seconds")
    if a.dest is not None and ":" not in a.dest:
        raise Usage("--dest: REGISTRY:NAME, e.g. pypi:fastcsv")
    nonce = None
    if a.nonce is not None:
        if not re.fullmatch(r"[0-9a-f]{32}", a.nonce):
            raise Usage("--nonce: 32 lowercase hex")
        nonce = bytes.fromhex(a.nonce)
    for x in (a.repo_id, a.repo_owner_id):
        if x is not None and not 0 <= x < 2 ** 63:
            raise Usage("--repo-id / --repo-owner-id: GitHub's numeric ids")
    if a.sha is not None and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", a.sha):
        raise Usage("--sha: the commit id, 40 or 64 lowercase hex")
    raw = _read(a.receipt, "receipt")
    arts = _artifacts(a.files)
    now = int(time.time()) if a.at is None else a.at
    env, p = _signed(raw)

    compared, taken = ["files"], []

    def fact(name, given, from_receipt):
        if given is not None:
            compared.append(name)
            return given
        taken.append(name)
        return from_receipt

    if p is not None:
        repo = dict(p["repo"])
        if a.repo is not None:
            compared.append("repo name")
            repo["name"] = a.repo
        else:
            taken.append("repo")
        if a.repo_id is not None:
            compared.append("repo id")
            repo["id"] = a.repo_id
        else:
            taken.append("repo id")           # live run B (22.12): a fact not given is named, never left out of both lists
        if a.repo_owner_id is not None:
            compared.append("repo owner id")
            repo["owner_id"] = a.repo_owner_id
        else:
            taken.append("repo owner id")
        dest = fact("dest", {"registry": a.dest.split(":", 1)[0], "name": a.dest.split(":", 1)[1]} if a.dest else None, dict(p["dest"]))
        expected = {"repo": repo, "ref": fact("ref", a.ref, p["ref"]), "sha": fact("sha", a.sha, p["sha"].hex()),
                    "version": fact("version", a.version, p["version"]), "dest": dest, "artifacts": arts, "now": now,
                    "seen_rids": list(a.seen_rid)}
    else:   # nothing readable was signed: the verifier will refuse; the facts below only have to be well-formed
        expected = {"repo": {"name": a.repo or "x/x", "id": 0, "owner_id": 0}, "ref": a.ref or "refs/heads/x", "sha": a.sha or "0" * 40,
                    "version": a.version or "x", "dest": {"registry": "x", "name": "x"}, "artifacts": arts, "now": now,
                    "seen_rids": list(a.seen_rid)}

    code = vr.verify_receipt(raw, expected, owner_kids=owners or None, trust_head=head, later=later, tsa_roots=roots)
    if code is None and nonce is not None:
        if p["nonce"] != nonce:                       # only after the whole of SPEC 6 passed (p is then the signed payload)
            code = "RELEASE_NONCE"
        else:
            compared.append("nonce")
    if nonce is None and p is not None:
        taken.append("nonce")
    w = lambda s="": print(s, file=out)
    w("receipt: %s (%d bytes, %s)" % (a.receipt, len(raw), vr.RECEIPT_V))
    if code is not None:
        w("refused: %s" % WHY.get(code, code))
        if p is not None and code.startswith("RELEASE_ARTIFACT"):
            got = {x["name"]: x for x in arts}
            for x in p["artifacts"]:
                g = got.pop(x["name"], None)
                state = "missing" if g is None else ("ok" if (g["sha256"], g["size"]) == (x["sha256"].hex(), x["size"]) else "DIFFERS")
                w("  %-8s %s" % (state, x["name"]))
            for n in sorted(got):
                w("  %-8s %s" % ("EXTRA", n))
        w("RESULT: INVALID %s" % code)
        return EXIT_INVALID
    kid = env["kid"].hex()
    w("rid: %s" % p["rid"])
    w("release: %s (repository id %d, owner id %d) %s @ %s, version %s -> %s:%s"
      % (p["repo"]["name"], p["repo"]["id"], p["repo"]["owner_id"], p["ref"], p["sha"].hex(), p["version"],
         p["dest"]["registry"], p["dest"]["name"]))
    w("files: %d of %d match by SHA-256 and size" % (len(arts), len(p["artifacts"])))
    for x in p["artifacts"]:
        w("  ok  %s  %s  %d" % (x["sha256"].hex(), x["name"], x["size"]))
    w("compared with what you gave: %s; taken from the receipt, not compared: %s"
      % (", ".join(compared), ", ".join(taken) if taken else "nothing"))
    w("time: %d inside [%d, %d) (%s)" % (now, p["nbf"], p["exp"], "--at" if a.at is not None else "this machine's clock"))
    rc = vr.receipt_of(raw)
    w("registry: version %d; %s" % (p["authorizers"]["ver"], "every version is signed by the members before it, back to your --trust-head"
                                    if head else "NOT anchored (pin --trust-head: the hash of a version you obtained out of band)"))
    stamped = vr.timestamp_time(rc[2], rc[0], roots) if rc[2] is not None and roots else None
    w("trusted time: %s" % ("RFC 3161 token, the record existed at %d (a TSA of your --tsa-roots)" % stamped if stamped is not None else
                            "token present, NOT checked (give --tsa-roots)" if rc[2] is not None else
                            "none (a key revoked later is refused whenever it signed)"))
    w("this run: %s" % ("the nonce is the one you gave (--nonce): this approval was made for your request" if nonce is not None else
                        "NOT checked: give --nonce=<the nonce your CI step sent, in <rid>.json next to the receipt>; without it an "
                        "earlier approval of the identical release inside its window also verifies (SPEC section 7, item 15)"))
    w("single use: %s" % ("checked against %d --seen-rid" % len(a.seen_rid) if a.seen_rid else "not checked (stateless; --seen-rid)"))
    w("not proven: that the files were built from the commit, that the person understood them, that a publication happened "
      "(SPEC section 7)")
    if not owners and head is None:
        w("signer: kid %s -- NOT anchored: give --trust-head=<hash of the registry obtained out of band> or --owner-kid=<kid>; "
          "anyone can make a receipt with a registry of their own" % kid)
        w("RESULT: NOT PROVEN")
        return EXIT_NOT_PROVEN
    w("signer: kid %s = %s, passkey with user verification"
      % (kid, "your --owner-kid" if owners else "a member of the registry version the approval names, under your --trust-head"))
    w("RESULT: VALID")
    return EXIT_VALID


def main(argv=None):
    try:
        return run(sys.argv[1:] if argv is None else argv)
    except Usage as e:
        print("deus-witness-verify-release: %s" % e, file=sys.stderr)
        print("usage: deus-witness-verify-release RECEIPT --trust-head=HEX [--owner-kid=HEX] FILE ...", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
