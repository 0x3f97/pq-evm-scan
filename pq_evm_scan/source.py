"""Verified-source pattern scan via Sourcify (keyless, read-only HTTP GET).

Bytecode tells us *which* primitives are reachable; verified source adds the
higher-level pattern names that auditors and maintainers search for.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

SOURCIFY = "https://sourcify.dev/server/v2/contract/{chain}/{addr}?fields=sources,compilation"

# (pattern id, regex, family, meaning)
PATTERNS: list[tuple[str, re.Pattern, str, str]] = [
    ("ecrecover", re.compile(r"\becrecover\s*\("), "secp256k1", "raw ecrecover call"),
    ("ECDSA.recover", re.compile(r"\bECDSA\s*\.\s*(try)?[rR]ecover\w*\s*\(|\.\s*(try)?[rR]ecover(Calldata)?\s*\("), "secp256k1",
     "OpenZeppelin/Solady ECDSA recover"),
    ("SignatureChecker", re.compile(r"\bSignatureChecker(Lib)?\s*\.\s*isValidSignatureNow"), "secp256k1",
     "EOA-or-ERC-1271 signature check"),
    ("ERC-1271", re.compile(r"\bisValidSignature\s*\("), "secp256k1", "ERC-1271 contract signature hook"),
    ("EIP-2612 permit", re.compile(r"\bfunction\s+permit\s*\("), "secp256k1", "signature-authorized approval"),
    ("EIP-712", re.compile(r"\bEIP712|_hashTypedDataV4|DOMAIN_SEPARATOR"), "secp256k1", "typed-data signing domain"),
    ("ERC-4337 validateUserOp", re.compile(r"\bvalidateUserOp\s*\("), "aa", "account validation hook (swappable signer)"),
    ("P-256 / WebAuthn", re.compile(r"\b(P256|p256|secp256r1|WebAuthn)\b"), "secp256r1", "passkey signatures"),
    ("BN254 pairing", re.compile(r"\b(ecPairing|ecpairing|PAIRING|pairing)\b|staticcall\([^)]*,\s*(0x0?8|8)\s*,"), "bn254",
     "pairing-based proof verification"),
    ("KZG point evaluation", re.compile(r"(?<!constant )\bPOINT_EVALUATION_PRECOMPILE_ADDR\w*\b(?!\s*=)"), "kzg-bls12-381",
     "EIP-4844 point-evaluation precompile used"),
    ("BLS12-381", re.compile(r"\bBLS12|bls12_?381|G1MSM|G2MSM"), "bls12-381", "BLS12-381 arithmetic"),
]

SKIP_PATH = re.compile(r"(^|/)(test|tests|mocks?|script)/|\.t\.sol$|/interfaces?/", re.I)


def fetch(chain_id: int, addr: str, timeout: float = 30.0) -> dict | None:
    url = SOURCIFY.format(chain=chain_id, addr=addr)
    req = urllib.request.Request(url, headers={"user-agent": "pq-evm-scan/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    if not data.get("sources"):
        return None
    return data


def scan_sources(sources: dict[str, str]) -> list[dict]:
    """``sources`` maps path -> solidity text. Returns one row per pattern hit."""
    hits: dict[str, dict] = {}
    for path, text in sources.items():
        if SKIP_PATH.search(path):
            continue
        code = _strip_comments(text)
        for pid, rx, fam, meaning in PATTERNS:
            n = len(rx.findall(code))
            if n:
                h = hits.setdefault(pid, {"pattern": pid, "family": fam, "meaning": meaning,
                                          "count": 0, "files": []})
                h["count"] += n
                short = path.rsplit("/", 1)[-1]
                if short not in h["files"]:
                    h["files"].append(short)
    return list(hits.values())


def source_summary(chain_id: int, addr: str) -> dict | None:
    data = fetch(chain_id, addr)
    if data is None:
        return None
    srcs = {k: v.get("content", "") for k, v in data["sources"].items()}
    comp = data.get("compilation") or {}
    return {"name": comp.get("name"), "compiler": comp.get("compilerVersion"),
            "files": len(srcs), "patterns": scan_sources(srcs)}


_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def _strip_comments(s: str) -> str:
    return _COMMENT.sub("", s)
