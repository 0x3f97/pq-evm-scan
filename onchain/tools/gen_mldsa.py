"""Fill tools/mldsa44.sol.in with the FIPS 204 NTT tables -> src/mldsa/MLDSA44.sol."""
import os
from ntt_model import tables

HERE = os.path.dirname(os.path.abspath(__file__))
Q, N = 8380417, 256
psi, z, zi = tables(Q, N, psi=1753)  # zeta = 1753, FIPS 204 Appendix B
assert z[1:4] == [4808194, 3765607, 3761513], "FIPS 204 zeta table mismatch"


def fly(pa, pb):
    return f"{{ let t := mulmod(z, mload({pb}), Q) let x := mload({pa}) mstore({pb}, sub(add(x, Q), t)) mstore({pa}, add(x, t)) }}"


def gs(pa, pb):
    return f"{{ let x := mload({pa}) let y := mload({pb}) mstore({pa}, add(x, y)) mstore({pb}, mulmod(add(x, sub(big, y)), z, Q)) }}"


def off(base, o):
    return f"add({base}, {o})" if o else base


ind = " " * 24
ind2 = " " * 16
rep = {
    "@FWD4@": "\n".join(ind + fly(off("pa", 32 * i), off("pb", 32 * i)) for i in range(4)),
    "@INV4@": "\n".join(ind + gs(off("pa", 32 * i), off("pb", 32 * i)) for i in range(4)),
    "@FWD_L2@": ind2 + fly("pa", "add(pa, 64)") + "\n" + ind2 + fly("add(pa, 32)", "add(pa, 96)"),
    "@FWD_L1@": ind2 + fly("pa", "add(pa, 32)"),
    "@INV_L2@": ind2 + gs("pa", "add(pa, 64)") + "\n" + ind2 + gs("add(pa, 32)", "add(pa, 96)"),
    "@INV_L1@": ind2 + gs("pa", "add(pa, 32)"),
    "@NINV@": str(pow(N, -1, Q)),
    "@ZETAS@": "".join(f"{x:08x}" for x in z),
    "@IZETAS@": "".join(f"{x:08x}" for x in zi),
}
src = open(os.path.join(HERE, "mldsa44.sol.in")).read()
for k, v in rep.items():
    src = src.replace(k, v)
open(os.path.join(HERE, "..", "src", "mldsa", "MLDSA44.sol"), "w").write(src)
print("wrote MLDSA44.sol")
