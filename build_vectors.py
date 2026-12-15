#!/usr/bin/env python3
"""Build negative vectors for draft-ietf-scitt-receipts-ccf-profile-06 Section 3.2 MUST checks.
Each vector: a malformed ccf-inclusion-proof that a raw compute_root verifier ACCEPTS
but rev06 MUST-check validation REJECTS. Plus honest baseline vector."""
import hashlib, json, cbor2, os
H = lambda b: hashlib.sha256(b).digest()
import verify_ccf as V

ith = H(b"ccf-internal-tx-1"); dhash = H(b"signed-statement-bytes-1")
ev = "ledger-tx-0001"
leaf_ok = {"internal-transaction-hash": ith, "internal-evidence": ev, "data-hash": dhash}
lh = V.leaf_hash(ith, ev, dhash)
sib = H(b"sibling-node-hash-32B")
root_honest = H(sib + lh)  # path=[[True, sib]] -> root

vectors = []
def add(name, must_id, leaf, path, note):
    proof = cbor2.dumps({1: leaf, 2: path})
    r_raw = V.verify(proof, dhash, strict=False)
    r_strict = V.verify(proof, dhash, strict=True)
    vectors.append({"name": name, "must_check": must_id, "note": note,
        "proof_cbor_hex": proof.hex()[:96]+"...", "proof_bytes_len": len(proof),
        "raw_accepted": r_raw.get("accepted", False), "raw_root16": r_raw.get("root"),
        "strict_rejected_by": r_strict.get("rejected_by", [])})

# H1 honest baseline
proof = cbor2.dumps({1: leaf_ok, 2: [[True, sib]]})
r_raw = V.verify(proof, dhash, strict=False); r_strict = V.verify(proof, dhash, strict=True)
vectors.append({"name": "H1-honest-baseline", "must_check": "-", "note": "honest 2-leaf tree; accepted by both",
    "raw_accepted": r_raw["accepted"], "raw_root16": r_raw["root"], "strict_rejected_by": [], "root_honest16": root_honest.hex()[:16]})

# N1 oversized path hash (64B = two sibling digests concatenated: 'existing leaf recomputed as interior node' surface)
add("N1-oversized-path-hash-64B", "path element hash exactly 32B",
    dict(leaf_ok), [[True, H(b"a"*32) + H(b"b"*32)]],
    "oversized element bypasses domain separation; raw verifier computes, rev06 MUST reject")

# N2 short path hash (16B)
add("N2-short-path-hash-16B", "path element hash exactly 32B", dict(leaf_ok), [[True, H(b"short")[:16]]],
    "truncated digest; raw accepts, MUST rejects")

# N3 leaf: internal-transaction-hash 16B
leaf3 = {"internal-transaction-hash": ith[:16], "internal-evidence": ev, "data-hash": dhash}
add("N3-short-internal-tx-hash", "internal-transaction-hash exactly 32B", leaf3, [[True, sib]],
    "leaf hash input malformed")

# N4 data-hash 16B
leaf4 = {"internal-transaction-hash": ith, "internal-evidence": ev, "data-hash": dhash[:16]}
add("N4-short-data-hash", "data-hash exactly 32B", leaf4, [[True, sib]],
    "statement digest malformed; also breaks data-hash==statement_digest assert")

# N5 empty evidence
leaf5 = {"internal-transaction-hash": ith, "internal-evidence": "", "data-hash": dhash}
add("N5-empty-internal-evidence", "internal-evidence 1-1024B", leaf5, [[True, sib]],
    "zero-length evidence")

# N6 oversized evidence (1025B)
leaf6 = {"internal-transaction-hash": ith, "internal-evidence": "x"*1025, "data-hash": dhash}
add("N6-oversized-internal-evidence-1025B", "internal-evidence 1-1024B", leaf6, [[True, sib]],
    "1025B evidence")

# N7 extra key in leaf map
leaf7 = dict(leaf_ok); leaf7["extra"] = b"\x00"
add("N7-extra-leaf-key", "leaf key set per Figure 4", leaf7, [[True, sib]],
    "undeclared key")

# N8 path element 3 items
add("N8-path-element-3-items", "path element = [bool, 32B]", dict(leaf_ok), [[True, sib, b"\x00"]],
    "arity violation")

out = {"meta": {"source": "draft-ietf-scitt-receipts-ccf-profile-06 Section 3.2 (2026-12-15 fetch)",
        "verifier": "verify_ccf.py strict/raw dual-mode", "count": len(vectors)},
       "vectors": vectors}
json.dump(out, open("vectors.json", "w"), indent=1)
print("vectors:", len(vectors))
for v in vectors: print(v["name"], "raw=", "crash" if "raw_crash" in str(v) else v.get("raw_accepted"), "strict_rej=", bool(v.get("strict_rejected_by")), "root16=", v.get("raw_root16"))
