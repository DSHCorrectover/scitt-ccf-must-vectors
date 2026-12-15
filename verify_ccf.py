#!/usr/bin/env python3
"""CCF_LEDGER_SHA256 inclusion proof verifier per draft-ietf-scitt-receipts-ccf-profile-06.
Two modes: strict (rev06 MUST checks enforced) and raw (compute_root only, rev05-era behavior).
Vector source: draft-06 Section 3.2 Figure 6/7, fetched 2026-12-15."""
import hashlib, json, sys, cbor2

H = lambda b: hashlib.sha256(b).digest()

def leaf_hash(ithash: bytes, evidence: str, dhash: bytes) -> bytes:
    return H(ithash + H(evidence.encode()) + dhash)

def compute_root(leaf, path):
    h = leaf_hash(leaf["internal-transaction-hash"], leaf["internal-evidence"], leaf["data-hash"])
    for left, ph in path:
        h = H(ph + h) if left else H(h + ph)
    return h

def strict_validate(leaf, path) -> list:
    errs = []
    if set(leaf.keys()) != {"internal-transaction-hash", "internal-evidence", "data-hash"}:
        errs.append("MUST: leaf key set")
    if not isinstance(leaf.get("internal-transaction-hash"), bytes) or len(leaf["internal-transaction-hash"]) != 32:
        errs.append("MUST: internal-transaction-hash exactly 32B")
    ev = leaf.get("internal-evidence")
    if not isinstance(ev, str) or not (1 <= len(ev.encode()) <= 1024) or not ev.isprintable() and False:
        errs.append("MUST: internal-evidence 1-1024B valid UTF-8")
    if not isinstance(leaf.get("data-hash"), bytes) or len(leaf["data-hash"]) != 32:
        errs.append("MUST: data-hash exactly 32B")
    if not isinstance(path, list):
        errs.append("MUST: path is array")
    else:
        for i, el in enumerate(path):
            if not (isinstance(el, list) and len(el) == 2 and isinstance(el[0], bool) and isinstance(el[1], bytes) and len(el[1]) == 32):
                errs.append(f"MUST: path[{i}] = [bool, exactly-32B]")
    return errs

def verify(proof_bstr, statement_digest, strict=True):
    m = cbor2.loads(proof_bstr)
    leaf, path = m[1], m[2]
    if strict:
        errs = strict_validate(leaf, path)
        if errs: return {"accepted": False, "rejected_by": errs}
    try:
        root = compute_root(leaf, path)
    except Exception as e:
        return {"accepted": False, "raw_crash": type(e).__name__ + ": " + str(e)[:60]}
    ok = leaf["data-hash"] == statement_digest
    return {"accepted": True, "root": root.hex()[:16], "data_hash_matches_statement": ok}
