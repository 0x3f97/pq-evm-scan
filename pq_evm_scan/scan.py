"""Per-address scan: bytecode + upgradeability + verified source + readiness."""

from __future__ import annotations

from . import proxy as proxymod
from . import readiness
from . import source as sourcemod
from .bytecode import analyze_bytecode
from .precompiles import SELECTORS

STRONG_SOURCE = {"ecrecover", "ECDSA.recover", "SignatureChecker", "P-256 / WebAuthn", "KZG point evaluation"}
MAX_FOLLOW = 8


def _logic_findings(a, where: str) -> list[dict]:
    out = []
    for e in a.evidence:
        out.append({"where": where, "kind": e.kind, "family": e.family, "class": e.pq_class,
                    "detail": e.detail, "pcs": e.pcs[:8]})
    return out


def scan(rpc, addr: str, *, chain_id: int | None = None, use_source: bool = True,
         follow_depth: int = 1, parent_upgradeable: bool = False, _seen: set | None = None) -> dict:
    addr = addr.lower()
    seen = _seen if _seen is not None else set()
    seen.add(addr)
    chain_id = chain_id if chain_id is not None else rpc.chain_id()
    code = rpc.code(addr)
    res: dict = {"address": addr, "chain_id": chain_id, "block": rpc.block}
    if not code or code == "0x":
        res.update(error="no code at address", readiness="N/A", families=[], findings=[])
        return res

    top = analyze_bytecode(code)
    px = proxymod.detect(rpc, addr, top)
    res["code_size"] = top.code_size
    res["proxy"] = px.to_dict()

    logic: list[tuple[str, str, object]] = [("self", addr, top)]
    for i, impl in enumerate(px.implementations):
        c = rpc.code(impl)
        if c and c != "0x":
            role = "facet" if px.kind == "diamond" else "implementation"
            logic.append((role, impl, analyze_bytecode(c)))
            seen.add(impl)

    # UUPS: the upgrade function lives in the implementation.
    if px.kind in ("eip1967", "zos") and px.admin is None:
        for role, la, an in logic[1:]:
            sels = set(an.selectors_pushed)
            if proxymod.UUPS_SELECTOR in sels:
                px.uups = True
            for sel, name in proxymod.UPGRADE_SELECTORS.items():
                if sel in sels and name not in px.upgrade_selectors:
                    px.upgrade_selectors.append(name)
        if px.uups or px.upgrade_selectors:
            px.admin_source = "upgrade function in implementation: " + ", ".join(
                px.upgrade_selectors or ["proxiableUUID (UUPS)"])
        res["proxy"] = px.to_dict()

    upgradeable = px.upgradeable
    findings: list[dict] = []
    selector_meanings: set[str] = set()
    families: set[str] = set()
    caveats = {"unresolved_call_sites": 0, "unresolved_jumps": 0, "truncated": False}
    for role, la, an in logic:
        for f in _logic_findings(an, f"{role}:{la}"):
            findings.append(f)
            if f["class"] in ("PQ-MIGRATE", "HOOK"):
                families.add(f["family"])
        for s in an.selectors_pushed:
            if s in SELECTORS:
                selector_meanings.add(SELECTORS[s].meaning)
        caveats["unresolved_call_sites"] += an.unresolved_call_sites
        caveats["unresolved_jumps"] += an.unresolved_jumps
        caveats["truncated"] |= an.analysis_truncated
    res["analysis_caveats"] = caveats

    src_ids: set[str] = set()
    if use_source:
        srcs = []
        for role, la, an in logic:
            if role == "self" and len(logic) > 1 and top.code_size < 2048:
                continue  # thin proxy shell: source is the proxy, not the logic
            s = sourcemod.source_summary(chain_id, la)
            if s:
                s["address"] = la
                srcs.append(s)
                for p in s["patterns"]:
                    src_ids.add(p["pattern"])
                    if p["pattern"] in STRONG_SOURCE:
                        families.add(p["family"])
        res["source"] = srcs
        names = [s["name"] for s in srcs if s.get("name")]
        res["source_name"] = names[-1] if names else None

    # External contracts hard-wired into the logic (immutables / constants).
    deps = []
    if follow_depth > 0:
        cands = []
        for role, la, an in logic:
            for c in an.address_constants:
                if c not in seen and c not in cands:
                    cands.append(c)
        for c in cands[:MAX_FOLLOW * 4]:
            if len(deps) >= MAX_FOLLOW:
                break
            cc = rpc.code(c)
            if not cc or cc == "0x":
                continue
            sub = scan(rpc, c, chain_id=chain_id, use_source=use_source, follow_depth=follow_depth - 1,
                       parent_upgradeable=upgradeable or parent_upgradeable, _seen=seen)
            if set(sub.get("families", [])) & readiness.PQ_FAMILIES:
                sub["via"] = "address constant / immutable in parent bytecode"
                deps.append(sub)
    res["dependencies"] = deps

    own_pq = families & readiness.PQ_FAMILIES
    dep_families = set()
    for d in deps:
        dep_families |= set(d.get("families", []))
    hook = "aa" in families
    res["families"] = sorted(families)
    res["dependency_families"] = sorted(dep_families - families)
    res["findings"] = findings
    res["source_patterns"] = sorted(src_ids)
    res["app_category"] = readiness.app_category(families | dep_families, selector_meanings, src_ids)
    res["readiness"] = readiness.label(families | dep_families, upgradeable, parent_upgradeable, hook)
    res["recommendations"] = readiness.recommendations(families | dep_families)
    res["pq_dependency"] = bool((own_pq | dep_families) & readiness.PQ_FAMILIES)
    return res
