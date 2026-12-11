"""ML-DSA-44 test vectors under test/vectors/.

  python3 tools/gen_mldsa_vectors.py acvp <internalProjection.json>
      Extract the ML-DSA-44 groups of NIST ACVP ML-DSA-sigVer-FIPS204 (pure external with
      context, internal, external mu). The input file's sha256 is pinned.
  python3 tools/gen_mldsa_vectors.py diff
      Differential corpus. Expectations come from dilithium-py (pip install dilithium-py), an
      independent pure-Python FIPS 204 implementation that itself passes the ACVP groups above
      (checked here before anything is written).
"""
import hashlib, json, os, random, sys

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "test", "vectors")
ACVP_SHA256 = "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a"
ACVP_SRC = ("https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/"
            "gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json")


def h(b):
    return "0x" + b.hex()


def dump(name, obj):
    with open(os.path.join(VEC, name), "w") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")


def cmd_acvp(path):
    raw = open(path, "rb").read()
    assert hashlib.sha256(raw).hexdigest() == ACVP_SHA256, "ACVP file changed"
    d = json.loads(raw)
    pure, internal, mu = [], [], []
    for g in d["testGroups"]:
        if g["parameterSet"] != "ML-DSA-44":
            continue
        for t in g["tests"]:
            base = {"expect": t["testPassed"], "pk": h(bytes.fromhex(t["pk"])), "sig": h(bytes.fromhex(t["signature"])), "tcId": t["tcId"]}
            if g["signatureInterface"] == "external" and g["preHash"] == "pure":
                pure.append({"ctx": h(bytes.fromhex(t["context"])), **base, "msg": h(bytes.fromhex(t["message"]))})
            elif g["signatureInterface"] == "internal" and not g["externalMu"]:
                internal.append({**base, "mPrime": h(bytes.fromhex(t["message"]))})
            elif g["signatureInterface"] == "internal" and g["externalMu"]:
                internal_mu = {**base, "mu": h(bytes.fromhex(t["mu"]))}
                mu.append(internal_mu)
    # alphabetical key order for Foundry's struct decoding
    srt = lambda xs: [dict(sorted(x.items())) for x in xs]
    dump("mldsa44_acvp.json", {"source": ACVP_SRC, "sha256": ACVP_SHA256,
                               "note": "ML-DSA-44 groups only; HashML-DSA (preHash) groups are not used",
                               "pure": srt(pure), "internal": srt(internal), "mu": srt(mu)})
    print("acvp:", len(pure), len(internal), len(mu))


def cmd_diff():
    from dilithium_py.ml_dsa import ML_DSA_44 as D
    acvp = json.load(open(os.path.join(VEC, "mldsa44_acvp.json")))
    for t in acvp["pure"]:
        assert D.verify(bytes.fromhex(t["pk"][2:]), bytes.fromhex(t["msg"][2:]), bytes.fromhex(t["sig"][2:]), ctx=bytes.fromhex(t["ctx"][2:])) == t["expect"]
    for t in acvp["internal"]:
        assert D._verify_internal(bytes.fromhex(t["pk"][2:]), bytes.fromhex(t["mPrime"][2:]), bytes.fromhex(t["sig"][2:])) == t["expect"]
    rng = random.Random(4450)
    cases = []
    keys = [D.key_derive(bytes([i]) * 32) for i in (1, 2)]
    (pk, sk), (pk2, _) = keys
    msg32 = bytes(rng.randrange(256) for _ in range(32))
    good = D.sign(sk, msg32, b"", deterministic=True)
    cases.append(("fresh_msg32", pk, msg32, b"", good))
    for n, ctxl in ((0, 0), (1, 1), (100, 255), (1000, 7)):
        m = bytes(rng.randrange(256) for _ in range(n)); c = bytes(rng.randrange(256) for _ in range(ctxl))
        cases.append((f"fresh_len{n}_ctx{ctxl}", pk, m, c, D.sign(sk, m, c, deterministic=True)))
    def flip(b, i, bit=1):
        b = bytearray(b); b[i] ^= bit; return bytes(b)
    for i in range(6):
        cases.append((f"ctilde_flip{i}", pk, msg32, b"", flip(good, rng.randrange(0, 32), 1 << rng.randrange(8))))
        cases.append((f"z_flip{i}", pk, msg32, b"", flip(good, rng.randrange(32, 2336), 1 << rng.randrange(8))))
        cases.append((f"hint_flip{i}", pk, msg32, b"", flip(good, rng.randrange(2336, 2420), 1 << rng.randrange(8))))
        cases.append((f"pk_flip{i}", flip(pk, rng.randrange(0, 1312), 1 << rng.randrange(8)), msg32, b"", good))
    cases.append(("wrong_key", pk2, msg32, b"", good))
    cases.append(("ctx_added", pk, msg32, b"\x01", good))
    cases.append(("msg_extended", pk, msg32 + b"\x00", b"", good))
    cases.append(("sig_truncated", pk, msg32, b"", good[:-1]))
    cases.append(("sig_extended", pk, msg32, b"", good + b"\x00"))
    cases.append(("pk_truncated", pk[:-1], msg32, b"", good))
    # Hint encoding edge cases (Algorithm 21): build from the valid hint block.
    H0 = 32 + 2304
    hint = bytearray(good[H0:])
    k_end = list(hint[80:84])
    if k_end[0] >= 2:  # swap first two positions of row 0 -> not strictly increasing
        hh = bytearray(hint); hh[0], hh[1] = hh[1], hh[0]
        cases.append(("hint_unsorted", pk, msg32, b"", good[:H0] + bytes(hh)))
        hh = bytearray(hint); hh[1] = hh[0]
        cases.append(("hint_duplicate", pk, msg32, b"", good[:H0] + bytes(hh)))
    hh = bytearray(hint); hh[83] = 81
    cases.append(("hint_count_over_omega", pk, msg32, b"", good[:H0] + bytes(hh)))
    if k_end[3] < 80:
        hh = bytearray(hint); hh[79] = 1
        cases.append(("hint_nonzero_padding", pk, msg32, b"", good[:H0] + bytes(hh)))
    if k_end[0] >= 1:
        hh = bytearray(hint); hh[80] = 0  # row 0 claims no hints but later rows start after it
        cases.append(("hint_row_count_decreasing", pk, msg32, b"", good[:H0] + bytes(hh)))
    # z at the norm bound: re-encode z with one coefficient at gamma1 - beta (must reject)
    def zcoef_set(sig, idx, val):
        bits = int.from_bytes(sig[32:32 + 2304], "little")
        v = (1 << 17) - val  # BitPack stores gamma1 - z
        bits &= ~(((1 << 18) - 1) << (18 * idx)); bits |= v << (18 * idx)
        return sig[:32] + bits.to_bytes(2304, "little") + sig[32 + 2304:]
    cases.append(("z_at_bound_pos", pk, msg32, b"", zcoef_set(good, 7, (1 << 17) - 78)))
    cases.append(("z_at_bound_neg", pk, msg32, b"", zcoef_set(good, 300, -((1 << 17) - 78))))
    cases.append(("z_below_bound", pk, msg32, b"", zcoef_set(good, 7, (1 << 17) - 79)))
    out = []
    for name, p, m, c, s in cases:
        try:
            exp = D.verify(p, m, s, ctx=c) if len(p) == 1312 else False
        except Exception:
            exp = False
        out.append({"ctx": h(c), "expect": bool(exp), "msg": h(m), "name": name, "pk": h(p), "sig": h(s)})
    dump("mldsa44_diff.json", {"source": "dilithium-py ML_DSA_44.verify (independent FIPS 204 implementation)", "cases": out})
    print("diff:", len(out), "accept:", sum(c["expect"] for c in out))


if __name__ == "__main__":
    if sys.argv[1] == "acvp":
        cmd_acvp(sys.argv[2])
    else:
        cmd_diff()
