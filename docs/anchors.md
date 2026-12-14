# Anchors: Bitcoin as an internal guarantee, RFC 3161 timestamps

The ledger of each organisation is append-only and signed by the witness; checkpoints are collected into an hourly **batch** and the
Merkle root of the batch is anchored outside. An anchor proves one thing: **this root (and so every checkpoint under it) existed no
later than time T.** It does not prove that the actions were good, that the witness was honest about what it was asked, or anything
about calls that never reached the witness (see the coverage page).

## 1. Bitcoin through OpenTimestamps (since 0.1)
- What: the batch root is submitted to OpenTimestamps calendars; after the calendar's transaction is mined (hours), the `.ots` proof
  can be upgraded and checked against a Bitcoin block header.
- What it proves: the root existed before that block. **No trusted third party**: anyone with a Bitcoin node (or block headers) can
  check it; nobody, including us, can backdate it.
- Limits: `pending` for hours after the batch; precision is block time (minutes to hours); checking needs the `opentimestamps` tool and
  block headers; it says nothing about time *after* the root was made.
- In the interface (profile `smb`) it is shown under "Details -> internal guarantee": it is a free layer that protects the evidence
  against our own later edits, not a headline feature for a small business.

## 1a. Long-term (post-quantum) check
**Post-quantum (honest status):** signatures are classical today (Ed25519 witness, ES256 passkeys); every 30 minutes the log is hash-anchored to Bitcoin via OpenTimestamps, so a receipt anchored in a Bitcoin block before a large quantum computer exists cannot be back-dated or forged later -- *when checked with* `--pq-cutoff=YYYY-MM-DD` (only entries under a Bitcoin block before that day count; a calendar's `pending` promise and RFC 3161 tokens do not; otherwise `RESULT: NOT PROVEN`, exit 3); traffic to the hosted witness already uses hybrid post-quantum TLS (X25519MLKEM768), the self-host kit's Caddy >= 2.10 too; a post-quantum server signature (ML-DSA) is in progress.
- `verify_pack.py <pack> --pq-cutoff=2030-01-01 [--pq-headers=<json {"<height>": "<80-byte header hex>"}>]`: per batch `pq anchor <batch>: PROVEN before <date> (bitcoin block H, <time>; ...)` or `NOT PROVEN (<why>)`, then `pq: N of M receipt entries ...`.
- Block date: from headers you give (Merkle root and proof of work checked locally, >= 2^74 hashes; compare the printed block hash with your own node) or online (both explorers must confirm the block and agree on its time). Offline without headers: NOT PROVEN.
- What is proven of a receipt is its ledger entry (action, verdict, mandate) under the hash chain; the `.aar.cose` signature itself is classical. A header's time can run ~2 h ahead: a block counts if its time + 2 h is before the cutoff.

## 2. RFC 3161 timestamps (0.2, second anchor)
- What: the same batch root is sent as a timestamp request to each Time-Stamping Authority that is enabled (see section 3); the signed
  responses (`.tsr`) and the TSA certificate chains go into the evidence pack (`anchors/<batch>.tsr.<tsa>`, roots in `anchors/tsa-ca/`).
- What it proves: the TSA signed that it saw the root at `genTime`. `verify_pack.py` checks it offline: the TSA signature, that
  `messageImprint` equals the root, and `genTime` (`tsa <batch>: OK (<tsa>, ...)`).
- **A TSA is a trusted third party** (unlike Bitcoin): you trust its key, its clock and its certificate chain; the root of trust in the
  pack comes from the pack's author (the verifier prints its fingerprint; `--tsa-ca` lets you pin your own).
- **These are NOT qualified time stamps (eIDAS)** and not "legally binding" anywhere: call them "RFC 3161 time stamp from FreeTSA".
  Qualified stamps are separate paid services, not part of the free tier.
- Profile `enterprise` shows both anchors.

### 2.1 Switching it on: `DW_TSA_URL` (0.2.9)
Off by default: with neither `DW_TSA_URL` nor `DW_TSA=on` set, no timestamp request ever leaves the server.
- `DW_TSA_URL=https://tsa.example/tsr` - the RFC 3161 endpoint of ONE TSA you chose (your company's TSA, or a public one whose terms
  allow it: setting the URL is your statement that they do; see section 3 for the services excluded in code).
- `DW_TSA_CA=/path/root.pem` - **required**: the TSA's root certificate (PEM or DER). Without it no reply can be verified, so the server
  refuses to start rather than collect tokens nobody can check. Compare its fingerprint with the TSA's published one over a second channel.
- `DW_TSA_NAME=corp-tsa` - optional short name (`a-z 0-9 -`, default: from the URL host); the token is `anchors/<batch>.tsr.<name>`.
- Checked at start-up: an `http(s)` URL with a host, no `user:password` in it, not Sectigo / Apple / GlobalSign / Entrust, a readable root;
  otherwise the process does not start (`startup refused: DW_TSA_URL: ...`).
- Every batch (every 30 min, the same job as Bitcoin) asks this TSA once for a token over the batch root; the token is kept only if it
  verifies against `DW_TSA_CA` (signature, imprint = root, chain, timeStamping EKU), next to the batch's `.json`/`.ots` in the anchors
  folder, and goes into the evidence pack with the root (`anchors/tsa-ca/<name>.pem`). `verify_pack.py` checks it offline;
  `--tsa-ca=<dir>` pins your own copy of the root instead of trusting the one in the pack.
- With `DW_ANCHOR=off` and `DW_TSA_URL` set, batches are still made and stamped by the TSA only (a closed perimeter with an internal TSA):
  no Bitcoin, and no inclusion promises (those need `DW_ANCHOR=on`, 0.2.5).
- A TSA that is down or answers wrongly never fails the batch: the log says `tsa=0 ok failed=<name>`, the next batch asks again.
- `DW_TSA=on` + `lib/tsa/providers.json` (section 3) still works; both can be on, a name is never asked twice.
- The browser check of the pack (`packcheck.js`) does not verify RFC 3161 tokens; `verify_pack.py` does.

## 3. Status in 0.2.1 - read this before relying on the second anchor
- Which TSA may be asked (decision of 19.10.2026; the provider terms have not been read first-hand yet): a provider in `cloud/lib/tsa/providers.json` is queried only if `take: true` AND `terms: "allowed"` AND its root
  certificate is on disk. **FreeTSA** is `take: true` (commercial use allowed per research, 1 request/s, no SLA, own root, not
  qualified); **DigiCert** is off (`terms: "unconfirmed"`) until it confirms in writing. **Sectigo, Apple, GlobalSign, Entrust** are
  excluded in the server (by name and by host): their free endpoints are for code signing only.
- 13.11.2026: the FreeTSA root `ca/freetsa.pem` is in the repository (file SHA-256 2151b611... checked on freetsa.org and on
  the web.archive.org copy), its terms are quoted first-hand in `lib/tsa/USLOVIYA.md` (commercial use allowed, 1 request/s per IP,
  no SLA), one live stamp verified offline. It is asked once a day for the log checkpoint (section 3a) and, with `DW_TSA=on`, per batch.
- Even then there is ONE free TSA, not two: there is no promise of two free independent TSAs. A
  second independent TSA = DigiCert after a written answer, or a paid TSA under contract.
- The whole path was exercised against **two local test TSAs** only. A run of the server's own pack tests
  (19.10.2026) printed `tsa 20261019T020441Z-b2995c14: OK (tsa-a, tsa-b)` and, for the Bitcoin anchor with `DW_ANCHOR=off`,
  `anchor 20261019T020441Z-b2995c14: pending (inclusion in batch root proven; not stamped)`.

## 3a. Public log of batches and its daily stamp
- Every batch (section 1) is also appended, in order, to ONE public append-only log (leaf = `deus-witness/batch/v1`, batch id, batch
  root; no account ids). `GET /checkpoint` serves its C2SP tlog-checkpoint (signed note, Ed25519, key name = origin
  `<DW_ISS host>/batches`, the witness key; `GET /tlog/vkey`). Proofs: `/tlog/proof/inclusion?index=&size=`,
  `/tlog/proof/consistency?old=&new=` (RFC 9162), `/tlog/leaf?batch=`, old checkpoints at `/tlog/checkpoint/<size>`.
- Why: with per-account batches alone the witness could show two people two batch histories (split view, RFC 9162 11.3). Anyone can
  now keep the checkpoint they saw: the same size with another root, or a larger size without a consistency proof, proves a fork
  (`verify_pack.py --checkpoint=<note> [--consistency=<json>]`, `verify/tlogcheck.py fork|consistency`).
- Second witness: the checkpoint is ready for c2sp.org/tlog-witness (`add-checkpoint` = old size + consistency proof + this note);
  a returned type-0x04 cosignature is checked and stored with `tlog.store_cosigned()`. No second witness runs yet.
- Daily stamp: once a day (`DW_TLOG_STAMP_EVERY`, default 86400 s) and on request (`python -m app.jobs tlog-stamp`) SHA-256 of the
  checkpoint TEXT is stamped by OpenTimestamps (`DW_ANCHOR=on`) and by every allowed TSA (`DW_TLOG_TSA=on` by default: FreeTSA,
  1 request a day; plus `DW_TSA_URL`). A service that is down never blocks an agent: the stamp row stays `queued`/`partial` and is
  retried (30 min, doubling, at most 6 h); a later stamped checkpoint supersedes older queued ones (it covers them by consistency).
- Receipts carry an unsigned member `anchor`: `{"status": "queued"}` until a stamped log checkpoint covers their batch, then
  `{"status": "stamped", "batch", "log_index", "stamp": {"size", "tsa", "ots"}}`. The window "action exists, time not yet proven"
  is up to ~24 h + 30 min by design; until then the time is the witness's clock only.
- In the pack: `tlog/checkpoint.note`, `tlog/vkey`, `tlog/inclusion/<batch>.json`, `tlog/stamps/<size>.note|.ots|.tsr.<tsa>`;
  checker lines `tlog ...`.

## 4. Which anchor answers which question
| question | ledger + witness signature | Bitcoin (OTS) | RFC 3161 (each enabled TSA) |
|---|---|---|---|
| was entry N changed or removed later? | yes (hash chain, checkpoints) | yes, against our own later edits too | yes, for the batch time |
| did the root exist by time T? | no (the witness's own clock) | yes, block time, trustless | yes, `genTime`, trusting the TSA |
| how soon is it checkable? | at once | hours (`pending` first) | at once |
| who must be trusted? | the witness | nobody (Bitcoin consensus) | each TSA |
| what the action was, whether it was good | receipt + mandate + approvals | no | no |
| calls that bypassed the witness | no | no | no |
