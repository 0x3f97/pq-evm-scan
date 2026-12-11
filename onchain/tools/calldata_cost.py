"""Calldata size/cost of keys and signatures, computed on the committed test vectors.

EIP-2028: 16 gas per non-zero byte, 4 per zero byte.
EIP-7623 floor (Prague): tokens = zero + 4*nonzero, floor = 10*tokens (i.e. 40 / 10 per byte),
which applies to the whole transaction when execution gas is small relative to calldata.
"""
import json, os, statistics

VEC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "test", "vectors")


def cost(b):
    nz = sum(1 for x in b if x)
    z = len(b) - nz
    return 16 * nz + 4 * z, 10 * (z + 4 * nz)


def row(name, sizes, blobs):
    std = statistics.mean(cost(b)[0] for b in blobs)
    flo = statistics.mean(cost(b)[1] for b in blobs)
    print(f"| {name} | {sizes} | {std:,.0f} | {flo:,.0f} |")


kat = json.load(open(os.path.join(VEC, "falcon512_kat.json")))["kat"]
fsig = [bytes.fromhex(c["sig"][2:]) for c in kat]
fpk = [bytes.fromhex(c["pk"][2:]) for c in kat]
ml = json.load(open(os.path.join(VEC, "mldsa44_acvp.json")))["pure"]
msig = [bytes.fromhex(c["sig"][2:]) for c in ml]
mpk = [bytes.fromhex(c["pk"][2:]) for c in ml]
lens = [len(s) for s in fsig]
print(f"Falcon-512 signature length over the 100 KATs: min {min(lens)}, mean {statistics.mean(lens):.1f}, max {max(lens)}")
print("| item | bytes | calldata gas (EIP-2028) | calldata floor (EIP-7623) |")
print("|---|---|---|---|")
import random
rnd = random.Random(1)
row("secp256k1 ECDSA signature (r,s,v)", 65, [bytes(rnd.randrange(1, 256) for _ in range(65))])
row("P-256 signature + public key", "64 + 64", [bytes(rnd.randrange(1, 256) for _ in range(128))])
row("Falcon-512 signature (KAT mean)", f"{statistics.mean(lens):.0f}", fsig)
row("Falcon-512 public key", 897, fpk)
row("Falcon-512 signature + public key", f"{statistics.mean(lens) + 897:.0f}", [s + p for s, p in zip(fsig, fpk)])
row("ML-DSA-44 signature", 2420, msig)
row("ML-DSA-44 public key", 1312, mpk)
row("ML-DSA-44 signature + public key", 3732, [s + p for s, p in zip(msig, mpk)])
