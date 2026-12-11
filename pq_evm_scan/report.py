"""Markdown rendering of scan results."""

from __future__ import annotations

SHORT = {"secp256k1": "ECDSA k1", "secp256r1": "P-256", "bn254": "BN254", "bls12-381": "BLS12-381",
         "kzg-bls12-381": "KZG", "aa": "4337 hook"}


def _fam(r: dict) -> str:
    own = [SHORT.get(f, f) for f in r.get("families", [])]
    dep = [SHORT.get(f, f) + " (dep)" for f in r.get("dependency_families", [])]
    return ", ".join(own + dep) or "-"


def _proxy(r: dict) -> str:
    p = r.get("proxy") or {}
    k = p.get("kind", "?")
    if k == "none":
        return "UUPS" if p.get("uups") else "none"
    adm = p.get("admin_source") or ("no admin" if not p.get("admin") else "")
    return f"{k} ({adm})" if adm else k


def table(results: list[dict]) -> str:
    rows = ["| Contract | Address | Category | Crypto dependencies | Proxy / admin | Readiness |",
            "|---|---|---|---|---|---|"]
    for r in results:
        a = r["address"]
        rows.append(f"| {r.get('label') or r.get('source_name') or '?'} | `{a[:8]}…{a[-4:]}` | "
                    f"{r.get('app_category', '-')} | {_fam(r)} | {_proxy(r)} | **{r.get('readiness')}** |")
        for d in r.get("dependencies", []):
            da = d["address"]
            rows.append(f"| ↳ {d.get('source_name') or 'dependency'} | `{da[:8]}…{da[-4:]}` | "
                        f"{d.get('app_category', '-')} | {_fam(d)} | {_proxy(d)} | **{d.get('readiness')}** |")
    return "\n".join(rows)
