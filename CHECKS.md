# SCITT CCF Profile rev06 MUST-check Negative Vectors

Negative conformance vectors for draft-ietf-scitt-receipts-ccf-profile-06, Section 3.2
(CCF Inclusion Proof verification). Each vector exercises one MUST-check from the draft;
a verifier that skips the checks (raw compute_root) accepts 7 of them, crashes on 1
(denial-of-service surface), while a strict verifier rejects all 8.

- `verify_ccf.py` — dual-mode verifier: strict (rev06 MUST checks) / raw (compute_root only)
- `build_vectors.py` — deterministic vector construction (H1 honest baseline + N1-N8)
- `replay.py` — idempotent replay, `python3 replay.py` → ALL PASS
- `vectors.json` — vector digests + verdict split
- `manifest.json` — SHA-256 locks for all files + source draft text

Verdict split: honest baseline accepted by both modes with identical root; N1 (oversized
64-byte path element) is the surface named in the draft's own second-preimage note —
raw accepts and computes a root, strict rejects.

Individual submission context, not an RFC or IETF endorsement.
Guigui Wang | Correctover
