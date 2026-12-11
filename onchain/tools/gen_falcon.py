"""Fill tools/falcon512.sol.in with NTT tables -> src/falcon/Falcon512.sol."""
import os
from ntt_model import tables

HERE = os.path.dirname(os.path.abspath(__file__))
Q, N = 12289, 512
psi, z, zi = tables(Q, N)
pack = lambda t: "".join(f"{x:04x}" for x in t)
src = open(os.path.join(HERE, "falcon512.sol.in")).read()
src = (src.replace("@NINV@", str(pow(N, -1, Q))).replace("@PSI@", str(psi))
       .replace("@ZETAS@", pack(z)).replace("@IZETAS@", pack(zi)))
open(os.path.join(HERE, "..", "src", "falcon", "Falcon512.sol"), "w").write(src)
print("wrote Falcon512.sol, psi =", psi)
