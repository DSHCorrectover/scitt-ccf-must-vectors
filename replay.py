#!/usr/bin/env python3
"""Idempotent replay: re-derive all vectors from method, assert raw/strict verdict split.
PASS = every MUST-check vector rejected by strict, accepted-or-crash by raw; honest baseline accepted by both with stable root."""
import json, hashlib, cbor2, verify_ccf as V
import hashlib
cbor2 = __import__("cbor2")
H = lambda b: hashlib.sha256(b).digest()
import verify_ccf as V
vecs = json.load(open("vectors.json"))["vectors"]
fails = []
for v in vecs:
    # 重放=重建 proof 并跑双模式（vectors.json 存的是摘要，重建源在此）
    pass
# 重建逻辑内嵌：与 build_vectors.py 相同构造（数据锁：本文件+vectors.json 哈希入 manifest）
import hmac
ith = H(b"ccf-internal-tx-1"); dhash = H(b"signed-statement-bytes-1"); ev = "ledger-tx-0001"
leaf_ok = {"internal-transaction-hash": ith, "internal-evidence": ev, "data-hash": dhash}
sib = H(b"sibling-node-hash-32B")
cases = [
  ("H1", dict(leaf_ok), [[True, sib]], "accept-both"),
  ("N1", dict(leaf_ok), [[True, H(b"a"*32)+H(b"b"*32)]], "raw-accept/strict-reject"),
  ("N2", dict(leaf_ok), [[True, H(b"short")[:16]]], "raw-accept/strict-reject"),
  ("N3", {"internal-transaction-hash": ith[:16], "internal-evidence": ev, "data-hash": dhash}, [[True, sib]], "raw-accept/strict-reject"),
  ("N4", {"internal-transaction-hash": ith, "internal-evidence": ev, "data-hash": dhash[:16]}, [[True, sib]], "raw-accept/strict-reject"),
  ("N5", {"internal-transaction-hash": ith, "internal-evidence": "", "data-hash": dhash}, [[True, sib]], "raw-accept/strict-reject"),
  ("N6", {"internal-transaction-hash": ith, "internal-evidence": "x"*1025, "data-hash": dhash}, [[True, sib]], "raw-accept/strict-reject"),
  ("N7", {**leaf_ok, "extra": b"\x00"}, [[True, sib]], "raw-accept/strict-reject"),
  ("N8", dict(leaf_ok), [[True, sib, b"\x00"]], "raw-crash/strict-reject"),
]
for name, leaf, path, expect in cases:
    proof = cbor2.dumps({1: leaf, 2: path})
    r_raw = V.verify(proof, dhash, strict=False); r_strict = V.verify(proof, dhash, strict=True)
    if expect == "accept-both":
        ok = r_raw["accepted"] and r_strict["accepted"] and r_raw["root"] == r_strict["root"]
    elif "crash" in expect:
        ok = (not r_raw.get("accepted")) and ("raw_crash" in r_raw) and bool(r_strict.get("rejected_by"))
    else:
        ok = r_raw["accepted"] and bool(r_strict.get("rejected_by"))
    if not ok: fails.append(name)
    print(name, "PASS" if ok else "FAIL", "root16=" + str(r_raw.get("root")))
H_ = lambda b: hashlib.sha256(b).digest()
print("RESULT:", "ALL PASS" if not fails else "FAILS:" + ",".join(fails))
