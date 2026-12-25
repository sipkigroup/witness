"""deus-witness-verify-release: offline check of one release receipt (dw-release-receipt-2, media type
application/vnd.deus-witness.release-receipt+cbor; contract/release/SPEC.md section 9, revision 2.1).

  deus-witness-verify-release RECEIPT [--trust-head=HEX] [--owner-kid=HEX ...] [--later-registry=FILE ...] [--tsa-roots=FILE ...]
                              [--version=V] [--repo=OWNER/NAME] [--ref=REF] [--sha=HEX] [--dest=REGISTRY:NAME]
                              [--at=TIME | --time-from-token] [--tsa-accuracy=SECONDS] [--require-release-time]
                              [--some-files] [--also-receipt=FILE ...] [--seen-rid=RID ...] [--repo-id=N]
                              [--repo-owner-id=N] [--nonce=HEX] [--signing-origin=ORIGIN ...] [--] FILE ...

The files are hashed here (base name, SHA-256, size) and must be exactly the approved set. With --some-files (SPEC revision 2.1)
you say that you hold only some of them, a single downloaded wheel for instance: each file given must then be one of the approved
files, by name, SHA-256 and size; files you did not give are listed as NOT checked and the result is never VALID: the last line
is RESULT: PARTIAL 1 OF 2 UNIQUE DIGESTS and the exit status is 4, also when you gave every file (the full claim is asked
without --some-files). A publish step never uses --some-files, and a step that tests for exit 0 cannot take PARTIAL for an
approval. The count is inside ONE approval: --also-receipt names further receipts you hold for these files, and when one of them
carries another record the result is MIXED_RECEIPTS (check each receipt by itself).
You bring the anchor, obtained out of
band (not from the receipt, not from the server that issued it):
  --trust-head  SHA-256 (64 hex) of a version of the registry of approvers you trust: the first one, or any later one. Versions
                after it are accepted only when the members of the version before signed them, so whoever stores the registry
                cannot add an approver.
  --owner-kid   the thumbprint (64 hex) of a passkey; the approval must then be signed by exactly that key.
  --signing-origin  (SPEC 4.3) the origin of the page where approvals are signed, e.g. https://sign.example.org; may be repeated.
                The approval, and every change of the registry after your --trust-head, must then have been signed on a page of
                that origin (the browser writes the origin into what the passkey signs), else RELEASE_ORIGIN. Without it a
                signature asked for by ANY page of the origins the registry names counts, the sign-in page included: a server
                that controls those pages can have a person sign a release while they believe they sign in. The pin is worth
                what separates that origin from the server that issued the receipt.
Facts not given on the command line (version, repo, ref, sha, dest) are taken from the receipt and printed as "not compared". The
time is --at (Unix seconds, or a date with its zone: 2026-12-01T10:01:00Z), else this machine's clock: a later audit passes
the time of the publish step with --at. Both are a time somebody names. A later audit that will not take a time on anybody's word
gives --time-from-token with --tsa-roots (SPEC revision 2.1). The RFC 3161 token inside the receipt then gives an UPPER BOUND: the
signed record existed by genTime + accuracy. The accuracy is the token's own; for a token that states none it is your policy for
that TSA, --tsa-accuracy=SECONDS; with neither, nothing is concluded. Bound before the end of the window: APPROVAL_DEADLINE_MET.
No token, no --tsa-roots, no accuracy, or a bound at or past the end: APPROVAL_TIMELINESS_UNPROVEN (not "late": a bound is not
the moment). There is no silent fall-back to a clock.
When the files were PUBLISHED is not proven by anything in a receipt: every result prints RELEASE_TIME_UNPROVEN, and
--require-release-time (you need that proof) always ends in RESULT: INVALID RELEASE_TIME_UNPROVEN (SPEC 7 item 6).
--tsa-roots: root certificate(s) (PEM/DER) of the time-stamp authorities YOU trust. With them the RFC 3161 token inside the receipt
is checked, and a key revoked later does not void an approval time-stamped before the revocation. Without them a token is not
evidence and a revoked key is refused whenever it signed (needs the `verify` extra: asn1crypto).

Last line: RESULT: VALID (exit 0) | RESULT: PARTIAL k OF n UNIQUE DIGESTS (exit 4, with --some-files) | RESULT: INVALID <code>
(exit 1) | RESULT: NOT PROVEN (exit 3: everything checks, but neither --trust-head nor --owner-kid was given, so who signed is
not established) ; exit 64: wrong usage. Exit 0 is only ever the whole approved release.
No network, no server code: the checker is deus_witness.verify_pack.release_ref, a byte-identical copy of the reference
contract/release/verify_ref.py."""
import argparse
import hashlib
import os
import re
import sys
import time

from .verify_pack import release_ref as vr

EXIT_VALID, EXIT_INVALID, EXIT_NOT_PROVEN, EXIT_PARTIAL, EXIT_USAGE = 0, 1, 3, 4, 64
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
WHY = {   # r0680: plain words for a person who is not a programmer (test_r0680_auditor_plain.py); the code stays on the RESULT line
    "RECEIPT_MALFORMED": "this file is not a release receipt, or it is damaged",
    "RELEASE_OWNER_KID": "the approval was signed with another passkey than the owner key you named",
    "WA_MALFORMED": "the signed approval inside the receipt is damaged",
    "RELEASE_TYP": "what was signed is not a release approval",
    "RELEASE_PAYLOAD": "what was signed is not a well-formed release approval",
    "RELEASE_REGISTRY_MALFORMED": "the list of approvers inside the receipt is damaged, or its versions do not follow each other",
    "RELEASE_REGISTRY_UNSIGNED": "a version of the list of approvers was not signed by the approvers of the version before it "
                                 "(someone changed the list on their own)",
    "RELEASE_REGISTRY_UNTRUSTED": "whoever signed is not on the list of approvers your trust head names: the receipt brings a list of "
                                  "its own",
    "RELEASE_TIMESTAMP": "the time stamp inside the receipt is not from a time-stamp authority you trust, or is for another record "
                         "(or the time-stamp checker is not installed: pip install 'deus-witness[verify]')",
    "RELEASE_REGISTRY_UNKNOWN": "the approval names a version of the list of approvers that the receipt does not contain",
    "RELEASE_REGISTRY_SCOPE": "the list of approvers belongs to another repository",
    "RELEASE_KEY_REVOKED": "the passkey that signed was withdrawn by the project (reported lost or replaced), and nothing shows the "
                           "approval was made before that",
    "RELEASE_KEY_NOT_AUTHORIZED": "whoever signed is not on the list of approvers",
    "WA_CLIENTDATA": "the approval was changed after signing, or was made on another web site",
    "WA_AUTHDATA": "the approval was made for another web site, or without the person's fingerprint, face or PIN",
    "WA_SIG": "the signature is forged, or the receipt was changed after signing",
    "RELEASE_REPO": "the approval is for another repository",
    "RELEASE_REF": "the approval is for another tag, branch or commit",
    "RELEASE_VERSION": "the approval is for another version",
    "RELEASE_DEST": "the approval is for another place of publication (package name or registry)",
    "RELEASE_ARTIFACT_MISSING": "a file the person approved is not among the files you gave",
    "RELEASE_ARTIFACT_HASH": "a file you gave is not the file the person approved (its contents or size differ)",
    "RELEASE_ARTIFACT_EXTRA": "a file you gave was not approved",
    "RELEASE_NOT_YET": "the time of the check is before the approval window opened",
    "RELEASE_EXPIRED": "the approval window ended before the time of the check",
    "RELEASE_REPLAY": "this approval was already used once (you listed it as seen)",
    "RELEASE_EXPECTED": "the values you gave the checker are not well-formed",
    "RELEASE_NONCE": "the approval was made for another request than the one your run sent",
    # r0682 merge: the codes of SPEC revision 2.1 and of the signing-origin pin (4.3), in the same plain words
    "RELEASE_ORIGIN": "a signature (the approval, or a later change of the list of approvers) was not made on the signing page you "
                      "named; a signature taken on another page, a sign-in page for instance, looks like this",
    "APPROVAL_TIMELINESS_UNPROVEN": "nothing you trust shows that the approval existed before its window ended (no time stamp inside "
                                    "the receipt, no time-stamp authority named by you, or a time stamp too coarse to tell). Not "
                                    "shown to be in time; this does not say it was late",
    "RELEASE_TIME_UNPROVEN": "nothing inside a receipt proves when the files were published; a time stamp of the approval does not",
    "MIXED_RECEIPTS": "the receipts you gave carry different approvals: files are counted inside one approval, check each receipt by "
                      "itself",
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
    p.add_argument("--at")                          # r0680: Unix seconds or a date with its zone (2026-12-01T10:01:00Z)
    p.add_argument("--time-from-token", action="store_true")    # SPEC revision 2.1: expected.now = null
    p.add_argument("--some-files", action="store_true")         # SPEC revision 2.1: expected.subset = true -> PARTIAL, exit 4
    p.add_argument("--tsa-accuracy", type=int)                  # expected.tsa_accuracy: your policy for a token that states none
    p.add_argument("--require-release-time", action="store_true")   # expected.require_release_time: always RELEASE_TIME_UNPROVEN
    p.add_argument("--also-receipt", action="append", default=[])   # further receipts held for the same files: one record, or MIXED_RECEIPTS
    p.add_argument("--seen-rid", action="append", default=[])
    p.add_argument("--repo-id", type=int)           # r0676 day 8: GITHUB_REPOSITORY_ID; the name alone follows a re-created repository
    p.add_argument("--repo-owner-id", type=int)     # GITHUB_REPOSITORY_OWNER_ID
    p.add_argument("--signing-origin", action="append", default=[])     # SPEC 4.3 (r0681): where signatures may have been made
    p.add_argument("--nonce")                       # 32 hex the CI step sent with its request: binds the approval to that request
    return p


AT_HELP = "--at: the time of publication in UTC, e.g. 2026-12-01T10:01:00Z or '2026-12-01 10:01:00 UTC' (or Unix seconds)"


def _when(s):
    """--at -> Unix seconds. r0680: an auditor has a date (the registry's release history), not Unix seconds. A date must say its
    zone (Z, UTC or +03:00): a bare local time would silently depend on the computer's zone."""
    s = s.strip()
    if re.fullmatch(r"[0-9]+", s):
        return int(s)
    iso = re.sub(r"(?i)\s*(z|utc)$", "+00:00", s)
    try:
        import datetime
        d = datetime.datetime.fromisoformat(iso)
    except ValueError:
        raise Usage(AT_HELP)
    if d.tzinfo is None or not re.search(r"[+-][0-9]{2}:?[0-9]{2}$", iso):
        raise Usage(AT_HELP + "; give the zone")
    return int(d.timestamp())


def _utc(t):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))


def is_manifest_name(name):
    """A container image is approved as its raw manifest file; the SHA-256 of those bytes is the image digest (display only)."""
    n = name.lower()
    return n == "manifest" or n.endswith("manifest.json") or n.endswith(".manifest")


def image_digest_line(name, hexhash):
    return "sha256:" + hexhash if is_manifest_name(name) else None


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
    at = _when(a.at) if a.at is not None else None
    if at is not None and a.time_from_token:
        raise Usage("--at and --time-from-token: one of them (a time you name, or the time the token proves)")
    if a.tsa_accuracy is not None and not 0 <= a.tsa_accuracy <= vr.MAX_ACCURACY:
        raise Usage("--tsa-accuracy: seconds, 0..%d" % vr.MAX_ACCURACY)
    also = [_read(f, "--also-receipt") for f in a.also_receipt]
    if a.some_files and not a.files:
        raise Usage("--some-files: give at least one file")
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
    now = None if a.time_from_token else int(time.time()) if at is None else at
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
                    "seen_rids": list(a.seen_rid), "subset": bool(a.some_files), "tsa_accuracy": a.tsa_accuracy,
                    "require_release_time": bool(a.require_release_time)}
    else:   # nothing readable was signed: the verifier will refuse; the facts below only have to be well-formed
        expected = {"repo": {"name": a.repo or "x/x", "id": 0, "owner_id": 0}, "ref": a.ref or "refs/heads/x", "sha": a.sha or "0" * 40,
                    "version": a.version or "x", "dest": {"registry": "x", "name": "x"}, "artifacts": arts, "now": now,
                    "seen_rids": list(a.seen_rid), "subset": bool(a.some_files), "tsa_accuracy": a.tsa_accuracy,
                    "require_release_time": bool(a.require_release_time)}

    if nonce is not None:                           # r0706: compared by the verifier itself (SPEC 5 `expected.nonce`), as by the Rust one
        expected["nonce"] = a.nonce
    pin = list(dict.fromkeys(a.signing_origin)) or None
    for o in pin or ():
        _check_origin_form(o)
    info = {}
    code = vr.verify_receipt(raw, expected, owner_kids=owners or None, trust_head=head, later=later, tsa_roots=roots, others=also,
                             info=info, signing_origins=pin)
    partial = code == vr.PARTIAL                      # every file given is an approved one; never the same as valid
    if partial:
        code = None
    if code is None and nonce is not None:            # RELEASE_NONCE is the verifier's own code since r0706 (end of SPEC 6)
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
                state = ("not given" if a.some_files else "missing") if g is None else ("ok" if (g["sha256"], g["size"]) == (x["sha256"].hex(), x["size"]) else "DIFFERS")
                w("  %-8s %s" % (state, x["name"]))
            for n in sorted(got):
                w("  %-8s %s" % ("EXTRA", n))
        if p is not None and code in ("RELEASE_EXPIRED", "RELEASE_NOT_YET") and now is not None:
            w("  approval window: %s to %s" % (_utc(p["nbf"]), _utc(p["exp"])))
            w("  time of the check: %s (%s)" % (_utc(now), "the --at you gave" if at is not None else
              "this computer's clock; to check a release made in the past, give --at=<the time it was published, "
              "e.g. 2026-12-01T10:01:00Z>"))
        w("meaning: this receipt does not show that these files were approved; do not trust the release on the strength of it")
        w("RESULT: INVALID %s" % code)
        return EXIT_INVALID
    kid = env["kid"].hex()
    w("rid: %s" % p["rid"])
    w("release: %s (repository id %d, owner id %d) %s @ %s, version %s -> %s:%s"
      % (p["repo"]["name"], p["repo"]["id"], p["repo"]["owner_id"], p["ref"], p["sha"].hex(), p["version"],
         p["dest"]["registry"], p["dest"]["name"]))
    if partial:
        w("files: %d of %d unique digests checked (%d of %d approved names), each by SHA-256 and size (--some-files: PARTIAL. This "
          "says each file given is one of the approved files of this one approval, not that the release is complete; files not "
          "given were NOT checked)" % (info["checked"], info["of"], len(arts), len(p["artifacts"])))
    else:                 # the line of version 2, unchanged: the set is equal
        w("files: %d of %d match by SHA-256 and size" % (len(arts), len(p["artifacts"])))
    given = {x["name"] for x in arts}
    for x in p["artifacts"]:
        w("  %s  %s  %s  %d" % ("ok" if x["name"] in given else "NOT CHECKED", x["sha256"].hex(), x["name"], x["size"]))
        d = image_digest_line(x["name"], x["sha256"].hex())
        if d:
            w("      image digest %s   (compare with the digest the registry shows for the image)" % d)
    w("compared with what you gave: %s; taken from the receipt, not compared: %s"
      % (", ".join(compared), ", ".join(taken) if taken else "nothing"))
    rc = vr.receipt_of(raw)
    if now is None:       # not refused, so the token verified under --tsa-roots and its bound is inside the window
        w("time: the record existed by %d, inside [%d, %d) (--time-from-token: an upper bound, genTime + accuracy of the RFC 3161 "
          "token; proven to whoever trusts that TSA)" % (info["existed_by"], p["nbf"], p["exp"]))
    else:
        w("time: %s inside the approval window %s to %s (%s)" % (_utc(now), _utc(p["nbf"]), _utc(p["exp"]),
                                                                  "--at: a time you named, not proven" if at is not None
                                                                  else "this machine's clock"))
    w("approval time: %s" % ("APPROVAL_DEADLINE_MET (a TSA of your --tsa-roots: the signed record existed by %d, before the end "
                             "of its window %d)" % (info["existed_by"], p["exp"]) if info["approval_time"] == vr.APPROVAL_DEADLINE_MET
                             else "APPROVAL_TIMELINESS_UNPROVEN (no time-stamp you trust bounds it before the end of the window%s)"
                             % ("; the time above is the time of this check" if now is not None else "")))
    w("release time: RELEASE_TIME_UNPROVEN (when the files were published is not proven by a receipt, with or without a token)")
    w("registry: version %d; %s" % (p["authorizers"]["ver"], "every version is signed by the members before it, back to your --trust-head"
                                    if head else "NOT anchored (pin --trust-head: the hash of a version you obtained out of band)"))
    stamped = vr.timestamp_time(rc[2], rc[0], roots) if rc[2] is not None and roots else None
    w("trusted time: %s" % ("RFC 3161 token, the record existed at %d (a TSA of your --tsa-roots)" % stamped if stamped is not None else
                            "token present, NOT checked (give --tsa-roots)" if rc[2] is not None else
                            "none (a key revoked later is refused whenever it signed)"))
    w("signed at: %s (%s)" % (vr.origin_of(rc[0]), ("your --signing-origin; the registry versions after your --trust-head are held to it as well" if head else
                                                    "your --signing-origin; checked on this approval only: with no --trust-head the registry is not anchored") if pin else
                              "NOT pinned: any page of this origin can ask the passkey for this signature, a sign-in page included; "
                              "give --signing-origin=<the origin of the signing page> (SPEC 4.3)"))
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
    if partial:
        w("RESULT: PARTIAL %d OF %d UNIQUE DIGESTS" % (info["checked"], info["of"]))
        return EXIT_PARTIAL
    w("RESULT: VALID")
    return EXIT_VALID


_ORIGIN_RE = re.compile(r"^https://(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*|\[[0-9a-f:]+\])(?::([1-9][0-9]{0,4}))?$")


def _check_origin_form(o):
    """SPEC 4.3 compares strings: a pin written another way than the browser writes the origin would read as RELEASE_ORIGIN on every
    record, and a person reads that as an attack. So the SHAPE is checked here, before any verdict, with the right spelling named."""
    m = _ORIGIN_RE.match(o)
    if m and (m.group(1) is None or (int(m.group(1)) <= 65535 and m.group(1) != "443")):
        return
    fixed = o.strip()
    if "://" not in fixed:
        fixed = "https://" + fixed
    fixed = re.sub(r"^http://", "https://", fixed, flags=re.I)
    scheme, _, rest = fixed.partition("://")
    host = re.split(r"[/?#]", rest, 1)[0].lower()
    host = re.sub(r":443$", "", host)
    raise Usage("--signing-origin %r is not written the way a browser writes an origin (https://host or https://host:port, lower case, "
                "no path, no trailing slash, no :443). Try: --signing-origin=%s://%s. This is a mistake in the pin, not a verdict "
                "on the receipt." % (o, scheme.lower(), host))


def main(argv=None):
    try:
        return run(sys.argv[1:] if argv is None else argv)
    except Usage as e:
        print("deus-witness-verify-release: %s" % e, file=sys.stderr)
        print("usage: deus-witness-verify-release RECEIPT --trust-head=HEX --at=TIME FILE ...  (--help for all options)", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
