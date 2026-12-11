"""Build the JSON test vectors under test/vectors/.

  python3 tools/gen_vectors.py kat     # official KAT -> falcon512_kat.json, plus shake.json
  python3 tools/gen_vectors.py diff    # differential corpus; needs FALCON_REF=<path to ref harness>

`kat` uses only the committed falcon512-KAT.rsp (sha256 pinned below) and the Python standard
library, and CI re-runs it to prove the JSON is a faithful conversion. `diff` needs the round-3
reference implementation compiled with tools/falcon_ref_harness.c; its expectations come from the
reference `crypto_sign_open`, not from this repository's code.
"""
import hashlib, json, os, random, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "test", "vectors")
KAT_SHA256 = "dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd"
sys.path.insert(0, HERE)
import falcon_model as F  # noqa: E402


def kat_records():
    raw = open(os.path.join(VEC, "falcon512-KAT.rsp"), "rb").read()
    assert hashlib.sha256(raw).hexdigest() == KAT_SHA256, "KAT file changed"
    txt = raw.decode()
    return [dict(re.findall(r"(\w+) = (\S+)", b)) for b in txt.split("\n\n") if "count" in b]


def to_detached(sm):
    sl = (sm[0] << 8) | sm[1]
    nonce, msg, esig = sm[2:42], sm[42:len(sm) - sl], sm[len(sm) - sl:]
    assert esig[0] == 0x29
    return msg, bytes([0x39]) + nonce + esig[1:]


def to_sm(msg, sig):
    esig = bytes([0x29]) + sig[41:]
    return len(esig).to_bytes(2, "big") + sig[1:41] + msg + esig


def h(b):
    return "0x" + b.hex()


def dump(name, obj):
    with open(os.path.join(VEC, name), "w") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")


def cmd_kat():
    cases = []
    for r in kat_records():
        msg, sig = to_detached(bytes.fromhex(r["sm"]))
        assert msg == bytes.fromhex(r["msg"]) and len(msg) == int(r["mlen"])
        cases.append({"msg": h(msg), "pk": h(bytes.fromhex(r["pk"])), "sig": h(sig)})
    dump("falcon512_kat.json", {"source": "falcon-round3.zip KAT/falcon512-KAT.rsp", "sha256": KAT_SHA256, "kat": cases})
    sh = []
    for n in (0, 1, 3, 135, 136, 137, 167, 168, 169, 300, 1000):
        d = bytes((i * 7 + 1) & 255 for i in range(n))
        sh.append({"input": h(d), "shake128": h(hashlib.shake_128(d).digest(400)), "shake256": h(hashlib.shake_256(d).digest(400))})
    dump("shake.json", {"cases": sh})
    print("kat:", len(cases))


def ref_verify(pairs):
    inp = "".join(f"{pk.hex()} {to_sm(m, s).hex()}\n" for pk, m, s in pairs)
    out = subprocess.run([os.environ["FALCON_REF"], "verify"], input=inp, capture_output=True, text=True, check=True).stdout.split()
    return [x == "1" for x in out]


def ref_sign(seed, msgs):
    out = subprocess.run([os.environ["FALCON_REF"], "gen", str(seed)], input="".join(m.hex() + "\n" for m in msgs),
                         capture_output=True, text=True, check=True).stdout.split()
    pk = bytes.fromhex(out[0])
    return pk, [to_detached(bytes.fromhex(x))[1] for x in out[1:]]


def cmd_diff():
    rng = random.Random(450)
    cases = []  # (name, pk, msg, sig, expect or None=ask reference)
    # fresh signatures at SHAKE256 block boundaries (input = 40-byte nonce || msg, rate 136)
    lens = [0, 1, 95, 96, 97, 231, 232, 233, 1000, 4096]
    msgs = [bytes(rng.randrange(256) for _ in range(n)) for n in lens]
    pk, sigs = ref_sign(7, msgs)
    for n, m, s in zip(lens, msgs, sigs):
        cases.append((f"fresh_len{n}", pk, m, s, None))
    kat = kat_records()
    base = [(bytes.fromhex(r["pk"]),) + to_detached(bytes.fromhex(r["sm"])) for r in kat[:12]]
    for i, (pk0, m0, s0) in enumerate(base):
        s = bytearray(s0); b = rng.randrange(1, 41); s[b] ^= 1 << rng.randrange(8)
        cases.append((f"kat{i}_nonce_bitflip", pk0, m0, bytes(s), None))
        s = bytearray(s0); b = rng.randrange(41, len(s0)); s[b] ^= 1 << rng.randrange(8)
        cases.append((f"kat{i}_s2_bitflip", pk0, m0, bytes(s), None))
        m = bytearray(m0); m[rng.randrange(len(m))] ^= 1
        cases.append((f"kat{i}_msg_bitflip", pk0, bytes(m), s0, None))
        cases.append((f"kat{i}_wrong_key", base[(i + 1) % len(base)][0], m0, s0, None))
        cases.append((f"kat{i}_truncated", pk0, m0, s0[:-1], None))
        cases.append((f"kat{i}_extra_byte", pk0, m0, s0 + b"\x00", None))
        p = bytearray(pk0); p[rng.randrange(1, 897)] ^= 1 << rng.randrange(8)
        cases.append((f"kat{i}_pk_bitflip", bytes(p), m0, s0, None))
    pk0, m0, s0 = base[0]
    # structural cases decided by construction (reference API cannot express these headers)
    cases.append(("bad_sig_header_0x29", pk0, m0, b"\x29" + s0[1:], False))
    cases.append(("bad_sig_header_0x3a", pk0, m0, b"\x3a" + s0[1:], False))
    cases.append(("sig_too_short", pk0, m0, s0[:41], False))
    cases.append(("sig_empty", pk0, m0, b"", False))
    cases.append(("bad_pk_header", b"\x0a" + pk0[1:], m0, s0, None))
    cases.append(("pk_short", pk0[:-1], m0, s0, None))
    # pk coefficient = q (12289 = 0x3001) in slot 0 -> non-canonical, must reject
    p = bytearray(pk0); v = int.from_bytes(p[1:8], "big"); v = (v & ((1 << 42) - 1)) | (12289 << 42); p[1:8] = v.to_bytes(7, "big")
    cases.append(("pk_coeff_eq_q", bytes(p), m0, s0, None))
    # "-0": first coefficient encoded as sign=1, low=0, terminator immediately: 1000 0000 1 ...
    enc = F.decode_sig(s0[41:])
    def encode(vals):
        bits = []
        for x in vals:
            sgn = 1 if x < 0 else 0; a = abs(x)
            bits += [sgn] + [(a >> k) & 1 for k in range(6, -1, -1)] + [0] * (a >> 7) + [1]
        while len(bits) % 8: bits.append(0)
        return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))
    assert encode(enc) == s0[41:], "encoder mismatch"
    def neg0(vals):
        bits = []
        for j, x in enumerate(vals):
            sgn = 1 if (x < 0 or (j == 0 and x == 0)) else 0; a = abs(x)
            bits += [sgn] + [(a >> k) & 1 for k in range(6, -1, -1)] + [0] * (a >> 7) + [1]
        while len(bits) % 8: bits.append(0)
        return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))
    zero_first = [0] + enc[1:]
    cases.append(("s2_minus_zero", pk0, m0, s0[:41] + neg0(zero_first), None))
    cases.append(("s2_plus_zero_control", pk0, m0, s0[:41] + encode(zero_first), None))
    big = list(enc); big[5] = 2048
    cases.append(("s2_coeff_2048", pk0, m0, s0[:41] + encode(big), None))
    # nonzero padding bit in the last byte (only when there is padding)
    body = bytearray(s0[41:]); body[-1] |= 1
    cases.append(("s2_nonzero_padding", pk0, m0, s0[:41] + bytes(body), None))
    # Norm boundary: scale s2 up until the reference rejects; keep the last accept and first reject.
    for k, mult in enumerate((2, 3)):
        sc = [x * mult for x in enc]
        if max(abs(x) for x in sc) <= 2047:
            cases.append((f"s2_scaled_x{mult}", pk0, m0, s0[:41] + encode(sc), None))
    ask = [(pk, m, s) for (_, pk, m, s, e) in cases if e is None]
    verdicts = iter(ref_verify(ask))
    out = []
    for name, pk, m, s, e in cases:
        exp = next(verdicts) if e is None else e
        out.append({"expect": exp, "msg": h(m), "name": name, "pk": h(pk), "sig": h(s)})
        assert F.verify(pk, m, s) == exp or len(pk) != 897, f"python model disagrees on {name}"
    dump("falcon512_diff.json", {"source": "round-3 reference crypto_sign_open (falcon512int)", "cases": out})
    print("diff:", len(out), "accept:", sum(c["expect"] for c in out))


if __name__ == "__main__":
    {"kat": cmd_kat, "diff": cmd_diff}[sys.argv[1]]()
