"""Upgradeability detection (read-only).

Checks, in order: EIP-7702 delegation, EIP-1167 minimal proxy, EIP-1967
implementation / beacon slots, the legacy ZeppelinOS slot (used by e.g. USDC),
Safe proxies (``masterCopy()``), EIP-2535 diamonds (``facetAddresses()``).
For the logic contract it also looks for UUPS (``proxiableUUID``) and
``upgradeTo`` selectors, and reads ``owner()`` / ``admin()`` / ``getAdmin()``
plus the EIP-1967 admin slot to say whether anyone can still upgrade.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SLOTS = {
    "eip1967.implementation": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "eip1967.beacon": "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeee59ff6cb3582b35133d50",
    "zos.implementation": "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3",
}
ADMIN_SLOTS = {
    "eip1967.admin": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    "zos.admin": "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b",
}

SEL_MASTERCOPY = "0xa619486e"
SEL_FACET_ADDRESSES = "0x52ef6b2c"
SEL_BEACON_IMPL = "0x5c60da1b"  # implementation()
ADMIN_GETTERS = {"owner()": "0x8da5cb5b", "admin()": "0xf851a440", "getAdmin()": "0x6e9960c3"}

UUPS_SELECTOR = 0x52D1902D  # proxiableUUID()
UPGRADE_SELECTORS = {0x3659CFE6: "upgradeTo(address)", 0x4F1EF286: "upgradeToAndCall(address,bytes)",
                     0x5CB8CAE2: "submitContractUpgrade(bytes)"}  # last: signed-governance upgrade (Wormhole-style)

ZERO = "0x" + "0" * 40


def _addr_word(v: int | str | None) -> str | None:
    if v is None:
        return None
    if isinstance(v, str):
        h = v[2:] if v.startswith("0x") else v
        if len(h) < 64:
            return None
        v = int(h[:64], 16)
    if v == 0 or v >> 160:
        return None
    return "0x" + f"{v:040x}"


@dataclass
class ProxyInfo:
    kind: str  # none | eip1967 | eip1967-beacon | zos | safe | diamond | eip1167 | eip7702
    implementations: list[str] = field(default_factory=list)
    admin: str | None = None
    admin_source: str | None = None
    uups: bool = False
    upgrade_selectors: list[str] = field(default_factory=list)

    @property
    def upgradeable(self) -> bool:
        if self.kind in ("eip1167",):
            return False
        if self.kind == "eip7702":
            return True  # the EOA can re-delegate
        if self.kind != "none":
            # a proxy with nobody able to upgrade (admin renounced) is effectively frozen;
            # UUPS / governance-upgrade proxies keep the upgrade function in the logic.
            return self.admin is not None or self.kind == "safe" or self.uups or bool(self.upgrade_selectors)
        return (self.uups or bool(self.upgrade_selectors)) and self.admin is not None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["upgradeable"] = self.upgradeable
        return d


def read_admin(rpc, addr: str) -> tuple[str | None, str | None]:
    for name, slot in ADMIN_SLOTS.items():
        a = _addr_word(rpc.storage(addr, slot))
        if a:
            return a, name
    for name, sel in ADMIN_GETTERS.items():
        a = _addr_word(rpc.eth_call(addr, sel))
        if a:
            return a, name
    return None, None


def detect(rpc, addr: str, analysis) -> ProxyInfo:
    """``analysis`` is the BytecodeAnalysis of the code at ``addr``."""
    if analysis.eip7702_delegate:
        return ProxyInfo("eip7702", [analysis.eip7702_delegate])
    if analysis.minimal_proxy_target:
        return ProxyInfo("eip1167", [analysis.minimal_proxy_target])

    impl = _addr_word(rpc.storage(addr, SLOTS["eip1967.implementation"]))
    if impl:
        admin, src = read_admin(rpc, addr)
        return ProxyInfo("eip1967", [impl], admin, src)
    beacon = _addr_word(rpc.storage(addr, SLOTS["eip1967.beacon"]))
    if beacon:
        impl = _addr_word(rpc.eth_call(beacon, SEL_BEACON_IMPL))
        admin, src = read_admin(rpc, beacon)
        return ProxyInfo("eip1967-beacon", [impl] if impl else [], admin, src and f"beacon.{src}")
    impl = _addr_word(rpc.storage(addr, SLOTS["zos.implementation"]))
    if impl:
        admin, src = read_admin(rpc, addr)
        return ProxyInfo("zos", [impl], admin, src)

    # Safe proxies only answer masterCopy(); singletons do not have it.
    if analysis.delegatecall_sites and analysis.code_size < 1024:
        mc = _addr_word(rpc.eth_call(addr, SEL_MASTERCOPY))
        if mc:
            # The Safe's owners (signature threshold) can migrate the singleton via a delegatecall Safe tx.
            return ProxyInfo("safe", [mc], addr, "self (owner threshold)")

    if analysis.delegatecall_sites:
        raw = rpc.eth_call(addr, SEL_FACET_ADDRESSES)
        facets = _decode_address_array(raw)
        if facets:
            admin, src = read_admin(rpc, addr)
            return ProxyInfo("diamond", facets, admin, src)

    sels = {e for e in analysis.selectors_pushed}
    info = ProxyInfo("none")
    info.uups = UUPS_SELECTOR in sels
    info.upgrade_selectors = [UPGRADE_SELECTORS[s] for s in UPGRADE_SELECTORS if s in sels]
    if info.uups or info.upgrade_selectors:
        info.admin, info.admin_source = read_admin(rpc, addr)
    return info


def _decode_address_array(raw: str | None) -> list[str]:
    if not raw or len(raw) < 2 + 128:
        return []
    h = raw[2:]
    try:
        off = int(h[:64], 16) * 2
        n = int(h[off: off + 64], 16)
        if n > 256:
            return []
        out = []
        for i in range(n):
            w = h[off + 64 + 64 * i: off + 128 + 64 * i]
            a = _addr_word(int(w, 16))
            if a:
                out.append(a)
        return out
    except ValueError:
        return []
