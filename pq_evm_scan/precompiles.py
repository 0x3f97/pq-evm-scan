"""Catalogue of EVM precompiles, well-known curve constants and signature
selectors, tagged with a post-quantum *migration* class.

Migration classes (inventory labels, not security estimates)
------------------------------------------------------------
PQ-MIGRATE : elliptic-curve / pairing public-key primitive. NIST's PQC
             standards (FIPS 203/204/205) and the Ethereum post-quantum roadmap
             treat these as the primitives to be replaced.
SYMMETRIC  : hash function; not on the replacement list, listed for completeness.
REVIEW     : generic primitive (MODEXP); depends on what the contract uses it for.
HOOK       : not a primitive but an extension point where a different signature
             scheme can be plugged in (e.g. ERC-4337 validateUserOp).
NONE       : no cryptographic content.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Precompile:
    address: int
    name: str
    primitive: str
    spec: str
    pq_class: str  # PQ-MIGRATE | SYMMETRIC | REVIEW | NONE
    usage: str
    refs: tuple[str, ...] = field(default_factory=tuple)


PRECOMPILES: dict[int, Precompile] = {
    p.address: p
    for p in [
        Precompile(0x01, "ECRECOVER", "secp256k1 ECDSA public-key recovery", "Yellow Paper",
                   "PQ-MIGRATE", "EOA/permit/multisig/bridge-guardian signature checks",
                   ("yellowpaper", "fips204")),
        Precompile(0x02, "SHA256", "SHA-256 hash", "Yellow Paper", "SYMMETRIC",
                   "deposit contract, BTC SPV, Merkle proofs", ("fips180",)),
        Precompile(0x03, "RIPEMD160", "RIPEMD-160 hash", "Yellow Paper", "SYMMETRIC", "BTC address derivation", ()),
        Precompile(0x04, "IDENTITY", "memory copy", "Yellow Paper", "NONE", "memcpy", ()),
        Precompile(0x05, "MODEXP", "big-integer modular exponentiation", "EIP-198", "REVIEW",
                   "RSA verification or field inversion in pure-EVM curve code",
                   ("eip198",)),
        Precompile(0x06, "BN254_ADD", "alt_bn128 G1 addition", "EIP-196", "PQ-MIGRATE", "Groth16/PLONK/fflonk verifiers, BN254-BLS signatures",
                   ("eip196",)),
        Precompile(0x07, "BN254_MUL", "alt_bn128 G1 scalar multiplication", "EIP-196", "PQ-MIGRATE", "Groth16/PLONK/fflonk verifiers, BN254-BLS signatures",
                   ("eip196",)),
        Precompile(0x08, "BN254_PAIRING", "alt_bn128 optimal-ate pairing check", "EIP-197", "PQ-MIGRATE", "Groth16/PLONK/fflonk verifiers, BN254-BLS signatures",
                   ("eip197",)),
        Precompile(0x09, "BLAKE2F", "BLAKE2b compression function", "EIP-152", "SYMMETRIC",
                   "Zcash/Filecoin interop", ("eip152",)),
        Precompile(0x0A, "KZG_POINT_EVAL", "KZG point evaluation over BLS12-381", "EIP-4844", "PQ-MIGRATE", "blob (EIP-4844) data-availability proofs in rollups", ("eip4844",)),
        Precompile(0x0B, "BLS12_G1ADD", "BLS12-381 G1 addition", "EIP-2537", "PQ-MIGRATE",
                   "BLS signatures, BLS12-381 SNARK verifiers", ("eip2537",)),
        Precompile(0x0C, "BLS12_G1MSM", "BLS12-381 G1 multi-scalar mult.", "EIP-2537", "PQ-MIGRATE",
                   "BLS signatures, BLS12-381 SNARK verifiers", ("eip2537",)),
        Precompile(0x0D, "BLS12_G2ADD", "BLS12-381 G2 addition", "EIP-2537", "PQ-MIGRATE",
                   "BLS signatures, BLS12-381 SNARK verifiers", ("eip2537",)),
        Precompile(0x0E, "BLS12_G2MSM", "BLS12-381 G2 multi-scalar mult.", "EIP-2537", "PQ-MIGRATE",
                   "BLS signatures, BLS12-381 SNARK verifiers", ("eip2537",)),
        Precompile(0x0F, "BLS12_PAIRING", "BLS12-381 pairing check", "EIP-2537", "PQ-MIGRATE",
                   "BLS signatures, BLS12-381 SNARK verifiers", ("eip2537",)),
        Precompile(0x10, "BLS12_MAP_FP_TO_G1", "BLS12-381 map field element to G1", "EIP-2537", "PQ-MIGRATE", "hash-to-curve for BLS signatures", ("eip2537",)),
        Precompile(0x11, "BLS12_MAP_FP2_TO_G2", "BLS12-381 map Fp2 element to G2", "EIP-2537", "PQ-MIGRATE", "hash-to-curve for BLS signatures", ("eip2537",)),
        Precompile(0x100, "P256VERIFY", "secp256r1 (P-256) ECDSA verification", "RIP-7212 / EIP-7951",
                   "PQ-MIGRATE", "passkey/WebAuthn smart wallets", ("rip7212", "eip7951")),
    ]
}


@dataclass(frozen=True)
class CurveConstant:
    value: int
    label: str
    family: str  # matches a precompile family used for grouping
    pq_class: str


def _c(h: str) -> int:
    return int(h, 16)


# 32-byte constants that betray in-contract elliptic-curve arithmetic even when
# no precompile is called (e.g. pure-Solidity P-256 verifiers, BN254 input range
# checks in Groth16 verifiers, OpenZeppelin's ECDSA malleability bound).
CURVE_CONSTANTS: dict[int, CurveConstant] = {
    c.value: c
    for c in [
        CurveConstant(_c("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"),
                      "secp256k1 field prime p", "secp256k1", "PQ-MIGRATE"),
        CurveConstant(_c("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"),
                      "secp256k1 group order n", "secp256k1", "PQ-MIGRATE"),
        CurveConstant(_c("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0"),
                      "secp256k1 n/2 (ECDSA low-s malleability bound)", "secp256k1", "PQ-MIGRATE"),
        CurveConstant(_c("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
                      "P-256 field prime p", "secp256r1", "PQ-MIGRATE"),
        CurveConstant(_c("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
                      "P-256 group order n", "secp256r1", "PQ-MIGRATE"),
        CurveConstant(_c("7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8"),
                      "P-256 n/2 (low-s bound)", "secp256r1", "PQ-MIGRATE"),
        CurveConstant(_c("30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47"),
                      "BN254 base-field prime q", "bn254", "PQ-MIGRATE"),
        CurveConstant(_c("30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001"),
                      "BN254 scalar-field prime r", "bn254", "PQ-MIGRATE"),
        CurveConstant(_c("73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001"),
                      "BLS12-381 scalar-field prime r", "bls12-381", "PQ-MIGRATE"),
    ]
}

FAMILY_OF = {
    0x01: "secp256k1", 0x06: "bn254", 0x07: "bn254", 0x08: "bn254", 0x0A: "kzg-bls12-381",
    0x0B: "bls12-381", 0x0C: "bls12-381", 0x0D: "bls12-381", 0x0E: "bls12-381",
    0x0F: "bls12-381", 0x10: "bls12-381", 0x11: "bls12-381", 0x100: "secp256r1",
    0x02: "hash", 0x03: "hash", 0x09: "hash", 0x05: "modexp", 0x04: "none",
}


@dataclass(frozen=True)
class Selector:
    selector: int
    signature: str
    meaning: str
    family: str


# 4-byte selectors that indicate signature-based authorization flows.
SELECTORS: dict[int, Selector] = {
    s.selector: s
    for s in [
        Selector(0x1626BA7E, "isValidSignature(bytes32,bytes)", "ERC-1271 contract signature hook", "secp256k1"),
        Selector(0x20C13B0B, "isValidSignature(bytes,bytes)", "legacy ERC-1271 hook", "secp256k1"),
        Selector(0xD505ACCF, "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                 "EIP-2612 permit (ECDSA-authorized approval)", "secp256k1"),
        Selector(0x8FCBAF0C, "permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)",
                 "DAI-style permit", "secp256k1"),
        Selector(0xC3CDA520, "delegateBySig(address,uint256,uint256,uint8,bytes32,bytes32)",
                 "Compound-style vote delegation by signature", "secp256k1"),
        Selector(0xE3EE160E, "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)",
                 "EIP-3009 transfer with authorization", "secp256k1"),
        Selector(0x6A761202, "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
                 "Safe multisig execution (owner signatures)", "secp256k1"),
        Selector(0x3A871CDD, "validateUserOp((address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes),bytes32,uint256)",
                 "ERC-4337 v0.6 account validation hook", "aa"),
        Selector(0x19822F7C, "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)",
                 "ERC-4337 v0.7 account validation hook", "aa"),
        Selector(0x765E827F, "handleOps(PackedUserOperation[],address)",
                 "ERC-4337 v0.7/v0.8 EntryPoint (signature scheme lives in each account)", "aa"),
        Selector(0x1FAD948C, "handleOps(UserOperation[],address)",
                 "ERC-4337 v0.6 EntryPoint (signature scheme lives in each account)", "aa"),
        Selector(0xC0FD8BDE, "parseAndVerifyVM(bytes)",
                 "guardian-signed bridge message verification (Wormhole-style VAA)", "secp256k1"),
        Selector(0x2B67B570, "permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)",
                 "Permit2 single allowance permit", "secp256k1"),
        Selector(0x30F28B7A, "permitTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes)",
                 "Permit2 signature transfer", "secp256k1"),
    ]
}
