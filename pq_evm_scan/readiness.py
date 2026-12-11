"""Turn raw findings into a migration-readiness label and a generic recommendation.

Labels describe *how* a dependency can be changed, not how urgent it is:

UPGRADEABLE      logic sits behind a proxy with a live admin/owner: the verifier or
                 signature check can be swapped in place by governance.
REPOINTABLE      this contract is immutable, but it was reached from an upgradeable
                 parent (e.g. a rollup's verifier slot): deploy a new verifier and
                 re-point the parent.
HOOK             the contract delegates signature validation to accounts
                 (ERC-4337 EntryPoint, ERC-1271 callers); the scheme changes per
                 account, the hook itself does not need to.
IMMUTABLE        no upgrade path found: needs a new deployment and a user/state
                 migration (or an off-chain wrapper) to change the primitive.
NO-PQ-DEPENDENCY no elliptic-curve / pairing dependency detected.
"""

from __future__ import annotations

PQ_FAMILIES = {"secp256k1", "secp256r1", "bn254", "bls12-381", "kzg-bls12-381"}

RECOMMEND = {
    "secp256k1": "Route authorization through an account-validation hook (ERC-4337 validateUserOp / "
                 "ERC-1271) so the signer can move to a NIST PQ signature (ML-DSA, FIPS 204, or "
                 "hash-based SLH-DSA, FIPS 205) without a new address.",
    "secp256r1": "Same as ECDSA: keep passkey verification behind a swappable validator module and plan a "
                 "PQ (ML-DSA / SLH-DSA) or hash-based fallback signer.",
    "bn254": "Plan a proof-system change to a hash-based (FRI/STARK-style) verifier; keep the verifier "
             "address behind an upgradeable router so it can be replaced.",
    "bls12-381": "Plan a proof-system or aggregate-signature change (hash-based aggregation per the "
                 "Ethereum PQ roadmap); keep the verifier swappable.",
    "kzg-bls12-381": "Blob (EIP-4844) proofs follow the L1 data-availability commitment change in the "
                     "Ethereum PQ roadmap; keep blob-proof verification on an upgradeable path.",
}

CATEGORY_RULES = [
    # (category, predicate on (families, selectors-meaning set, source pattern ids))
    ("aa-entrypoint", lambda f, sel, src: any("EntryPoint" in s for s in sel)),
    ("multisig", lambda f, sel, src: any("Safe multisig" in s for s in sel)),
    ("bridge", lambda f, sel, src: any("bridge message" in s for s in sel)),
    ("zk-verifier", lambda f, sel, src: bool(f & {"bn254", "bls12-381", "kzg-bls12-381"})),
    ("signature-permit", lambda f, sel, src: any("permit" in s.lower() or "authorization" in s.lower() for s in sel)
     or "EIP-2612 permit" in src),
    ("signature-auth", lambda f, sel, src: "secp256k1" in f or "secp256r1" in f),
]


def app_category(families: set[str], selector_meanings: set[str], source_ids: set[str]) -> str:
    for cat, pred in CATEGORY_RULES:
        if pred(families, selector_meanings, source_ids):
            return cat
    return "other"


def label(families: set[str], upgradeable: bool, parent_upgradeable: bool, hook: bool) -> str:
    pq = families & PQ_FAMILIES
    if not pq:
        return "HOOK" if hook else "NO-PQ-DEPENDENCY"
    if upgradeable:
        return "UPGRADEABLE"
    if parent_upgradeable:
        return "REPOINTABLE"
    if hook and pq <= {"secp256k1"}:
        return "HOOK"
    return "IMMUTABLE"


def recommendations(families: set[str]) -> list[str]:
    return [RECOMMEND[f] for f in sorted(families & PQ_FAMILIES)]
