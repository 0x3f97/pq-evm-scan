"""Bytecode-level detection of cryptographic dependencies."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

from .dataflow import analyze
from .evm import disassemble, parse_hex, strip_metadata
from .precompiles import CURVE_CONSTANTS, FAMILY_OF, PRECOMPILES, SELECTORS

EIP1167_RE = re.compile(rb"^\x36\x3d\x3d\x37\x3d\x3d\x3d\x36\x3d\x73(.{20})\x5a\xf4\x3d\x82\x80\x3e\x90\x3d\x91\x60\x2b\x57\xfd\x5b\xf3$", re.S)
EIP7702_PREFIX = b"\xef\x01\x00"


@dataclass
class Evidence:
    kind: str  # precompile-call | curve-constant | selector
    family: str
    pq_class: str
    detail: str
    pcs: list[int] = field(default_factory=list)
    precompile: str | None = None
    call_ops: list[str] = field(default_factory=list)


@dataclass
class BytecodeAnalysis:
    code_size: int
    code_hash: str
    evidence: list[Evidence]
    delegatecall_sites: int
    unresolved_call_sites: int
    unresolved_jumps: int
    analysis_truncated: bool
    minimal_proxy_target: str | None = None
    eip7702_delegate: str | None = None
    selectors_pushed: list[int] = field(default_factory=list)
    address_constants: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("selectors_pushed")
        return d

    @property
    def families(self) -> set[str]:
        return {e.family for e in self.evidence}


def analyze_bytecode(code_hex: str | bytes) -> BytecodeAnalysis:
    code = parse_hex(code_hex)
    sha = hashlib.sha256(code).hexdigest()

    if code.startswith(EIP7702_PREFIX) and len(code) == 23:
        return BytecodeAnalysis(len(code), sha, [], 0, 0, 0, False,
                                eip7702_delegate="0x" + code[3:].hex())
    m = EIP1167_RE.match(code)
    if m:
        return BytecodeAnalysis(len(code), sha, [], 1, 0, 0, False,
                                minimal_proxy_target="0x" + m.group(1).hex())

    body = strip_metadata(code)
    instrs = disassemble(body)
    df = analyze(instrs)

    by_pc: dict[int, Evidence] = {}
    ev: list[Evidence] = []
    unresolved = 0
    delegatecalls = 0
    for cs in df.calls:
        if cs.op == "DELEGATECALL":
            delegatecalls += 1
        if cs.targets is None:
            unresolved += 1
            continue
        for addr in sorted(cs.targets):
            p = PRECOMPILES.get(addr)
            if p is None:
                continue
            e = by_pc.get(addr)
            if e is None:
                e = Evidence("precompile-call", FAMILY_OF[addr], p.pq_class,
                             f"{cs.op} to {p.name} (0x{addr:02x}): {p.primitive}", precompile=p.name)
                by_pc[addr] = e
                ev.append(e)
            e.pcs.append(cs.pc)
            if cs.op not in e.call_ops:
                e.call_ops.append(cs.op)

    seen_const: dict[int, Evidence] = {}
    seen_sel: dict[int, Evidence] = {}
    for ins in df.pushes:
        if ins.op == 0x7F and ins.arg in CURVE_CONSTANTS:
            c = CURVE_CONSTANTS[ins.arg]
            e = seen_const.get(ins.arg)
            if e is None:
                e = Evidence("curve-constant", c.family, c.pq_class, f"PUSH32 {c.label}")
                seen_const[ins.arg] = e
                ev.append(e)
            e.pcs.append(ins.pc)
        elif ins.op == 0x63 and ins.arg in SELECTORS:
            s = SELECTORS[ins.arg]
            e = seen_sel.get(ins.arg)
            if e is None:
                e = Evidence("selector", s.family, "PQ-MIGRATE" if s.family != "aa" else "HOOK",
                             f"selector 0x{s.selector:08x} {s.signature.split('(')[0]}: {s.meaning}")
                seen_sel[ins.arg] = e
                ev.append(e)
            e.pcs.append(ins.pc)

    selectors = sorted({i.arg for i in df.pushes if i.op == 0x63})
    # Candidate addresses of other contracts: PUSH20 literals and solc immutables
    # (PUSH32 holding a 160-bit value). Small values are skipped (precompiles,
    # masks, sizes); callers check which ones actually have code.
    addrs = []
    for i in df.pushes:
        if i.op in (0x73, 0x7F) and (1 << 128) < i.arg < (1 << 160) and i.arg != (1 << 160) - 1:
            a = "0x" + f"{i.arg:040x}"
            if a not in addrs:
                addrs.append(a)

    return BytecodeAnalysis(
        selectors_pushed=selectors,
        address_constants=addrs,
        code_size=len(code),
        code_hash=sha,
        evidence=ev,
        delegatecall_sites=delegatecalls,
        unresolved_call_sites=unresolved,
        unresolved_jumps=df.unresolved_jumps,
        analysis_truncated=df.truncated,
    )
