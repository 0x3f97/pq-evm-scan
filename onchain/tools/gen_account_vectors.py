"""Pre-sign the Falcon-512 signatures used by test/HybridPQAccount.t.sol.

Falcon signing cannot run inside the EVM test, so the account is placed at a fixed address
(vm.etch) on chain id 31337 and every digest is recomputed here, mirroring the Solidity encoding.
The test asserts that its own digests equal the ones stored here, so drift is caught.

  FALCON_REF=<ref harness> python3 tools/gen_account_vectors.py
"""
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from keccak_model import shake  # noqa: E402
from gen_vectors import to_detached  # noqa: E402


def keccak(b):
    return shake(b, 136, 32, pad=0x01)


def u256(x):
    return x.to_bytes(32, "big")


def addr(x):
    return u256(x)


def enc_bytes_pair(a, b):
    def tail(x):
        return u256(len(x)) + x + b"\0" * ((32 - len(x) % 32) % 32)
    ta = tail(a)
    return u256(64) + u256(64 + len(ta)) + ta + tail(b)


CHAIN = 31337
ACCOUNT = 0xA11CE
TARGET = 0xBEEF
CALLDATA = bytes.fromhex("c0ffee")
DOMAIN = b"HybridPQAccount/v1/falcon512"
EXEC_T = keccak(b"HybridPQAccount.Execute(uint256 chainId,address account,uint256 nonce,address target,uint256 value,bytes32 dataHash)")
REG_T = keccak(b"HybridPQAccount.RegisterFalconKey(uint256 chainId,address account,bytes32 pkHash)")


def sel(sig):
    return keccak(sig.encode())[:4]


def exec_digest(nonce, target, value, data):
    return keccak(EXEC_T + u256(CHAIN) + addr(ACCOUNT) + u256(nonce) + addr(target) + u256(value) + keccak(data))


def reg_digest(pk):
    return keccak(REG_T + u256(CHAIN) + addr(ACCOUNT) + keccak(pk))


def falcon(seed, msgs):
    out = subprocess.run([os.environ["FALCON_REF"], "gen", str(seed)], input="".join((DOMAIN + m).hex() + "\n" for m in msgs),
                         capture_output=True, text=True, check=True).stdout.split()
    return bytes.fromhex(out[0]), [to_detached(bytes.fromhex(x))[1] for x in out[1:]]


def h(b):
    return "0x" + b.hex()


k1, _ = falcon(11, [])
k2, _ = falcon(22, [])
_, (pop1,) = falcon(11, [reg_digest(k1)])
_, (pop2,) = falcon(22, [reg_digest(k2)])

data_enable = sel("enableHybrid(bytes,bytes)") + enc_bytes_pair(k1, pop1)
data_final = sel("finalizePqOnly()")
data_rotate = sel("rotateFalconKey(bytes,bytes)") + enc_bytes_pair(k2, pop2)
d = {
    "n1": exec_digest(1, ACCOUNT, 0, data_enable),
    "n2": exec_digest(2, TARGET, 0, CALLDATA),
    "n3": exec_digest(3, ACCOUNT, 0, data_final),
    "n4": exec_digest(4, TARGET, 0, CALLDATA),
    "n5": exec_digest(5, ACCOUNT, 0, data_rotate),
    "n6": exec_digest(6, TARGET, 0, CALLDATA),
    "op": keccak(b"userop-1"),
}
_, s1 = falcon(11, [d["n2"], d["n3"], d["n4"], d["n5"], d["n6"], d["op"]])
_, s2 = falcon(22, [d["n6"], d["op"]])
vec = {
    "chainId": CHAIN, "account": ACCOUNT,
    "k1": h(k1), "k2": h(k2), "pop1": h(pop1), "pop2": h(pop2),
    "digestN1": h(d["n1"]), "digestN2": h(d["n2"]), "digestN3": h(d["n3"]), "digestN4": h(d["n4"]),
    "digestN5": h(d["n5"]), "digestN6": h(d["n6"]), "userOpHash": h(d["op"]),
    "k1N2": h(s1[0]), "k1N3": h(s1[1]), "k1N4": h(s1[2]), "k1N5": h(s1[3]), "k1N6": h(s1[4]), "k1Op": h(s1[5]),
    "k2N6": h(s2[0]), "k2Op": h(s2[1]),
}
with open(os.path.join(HERE, "..", "test", "vectors", "account.json"), "w") as f:
    json.dump(vec, f, indent=1)
    f.write("\n")
print("account vectors written")
