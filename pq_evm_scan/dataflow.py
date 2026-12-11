"""Value-set dataflow over the EVM control-flow graph.

Goal: for every CALL / CALLCODE / DELEGATECALL / STATICCALL, compute the set of
constant values the *address* operand can take. A plain "PUSH1 0x08 ...
STATICCALL" peephole misses calls where the precompile address is pushed in
one basic block and consumed in another (internal helpers, the solc IR
pipeline). We therefore run a small abstract interpretation:

* abstract value  = frozenset of up to ``MAX_SET`` constants, or ``TOP`` (unknown)
* abstract stack  = list of values, top at the end, with an implicit infinite
                    sea of TOP below the known part
* join            = point-wise union aligned at the top of stack
* edges           = fall-through, JUMPI both ways, and JUMP/JUMPI to every
                    constant target in the value set that lands on a JUMPDEST

The analysis is sound only with respect to the paths it can see: targets
computed from memory/storage are not followed (reported as a limitation).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .evm import CALL_OPS, OPCODES, TERMINATORS, Instr

TOP = None
MAX_SET = 16
MAX_STACK = 64
MAX_VISITS = 400_000
U256 = (1 << 256) - 1

Value = "frozenset[int] | None"


def _join(a, b):
    if a is TOP or b is TOP:
        return TOP
    u = a | b
    return u if len(u) <= MAX_SET else TOP


def _join_stack(a: list, b: list) -> list:
    n = min(len(a), len(b))
    if n == 0:
        return []
    return [_join(x, y) for x, y in zip(a[-n:], b[-n:])]


_FOLD = {
    0x01: lambda a, b: (a + b) & U256,
    0x02: lambda a, b: (a * b) & U256,
    0x03: lambda a, b: (a - b) & U256,
    0x16: lambda a, b: a & b,
    0x17: lambda a, b: a | b,
    0x18: lambda a, b: a ^ b,
    0x1B: lambda shift, v: (v << shift) & U256 if shift < 256 else 0,
    0x1C: lambda shift, v: v >> shift if shift < 256 else 0,
}


@dataclass
class Block:
    start: int  # index into instruction list
    end: int  # exclusive
    entry_pc: int


@dataclass
class CallSite:
    pc: int
    op: str
    targets: frozenset | None  # None == unknown


@dataclass
class DataflowResult:
    calls: list[CallSite] = field(default_factory=list)
    pushes: list[Instr] = field(default_factory=list)
    unresolved_jumps: int = 0
    truncated: bool = False


def build_blocks(instrs: list[Instr]) -> list[Block]:
    blocks: list[Block] = []
    start = 0
    for i, ins in enumerate(instrs):
        if ins.op == 0x5B and i != start:
            blocks.append(Block(start, i, instrs[start].pc))
            start = i
        if ins.op in TERMINATORS or ins.op == 0x57:
            blocks.append(Block(start, i + 1, instrs[start].pc))
            start = i + 1
    if start < len(instrs):
        blocks.append(Block(start, len(instrs), instrs[start].pc))
    return [b for b in blocks if b.end > b.start]


def analyze(instrs: list[Instr]) -> DataflowResult:
    res = DataflowResult(pushes=[i for i in instrs if i.is_push])
    if not instrs:
        return res
    blocks = build_blocks(instrs)
    by_pc = {b.entry_pc: k for k, b in enumerate(blocks)}
    jumpdests = {instrs[b.start].pc for b in blocks if instrs[b.start].op == 0x5B}

    entry: dict[int, list] = {0: []}
    work = [0]
    queued = {0}
    call_targets: dict[int, tuple[str, frozenset | None, bool]] = {}
    visits = 0

    while work:
        k = work.pop()
        queued.discard(k)
        visits += 1
        if visits > MAX_VISITS:
            res.truncated = True
            break
        b = blocks[k]
        stack = list(entry[k])

        def pop():
            return stack.pop() if stack else TOP

        def peek(n):  # 1-based from top
            return stack[-n] if len(stack) >= n else TOP

        succ: list[tuple[int, list]] = []
        last = instrs[b.end - 1]
        for ins in instrs[b.start : b.end]:
            op = ins.op
            if ins.is_push:
                stack.append(frozenset({ins.arg}))
            elif 0x80 <= op <= 0x8F:
                stack.append(peek(op - 0x7F))
            elif 0x90 <= op <= 0x9F:
                n = op - 0x8F
                while len(stack) < n + 1:
                    stack.insert(0, TOP)
                stack[-1], stack[-1 - n] = stack[-1 - n], stack[-1]
            elif op in CALL_OPS:
                addr = peek(2)
                prev = call_targets.get(ins.pc)
                if prev is None:
                    call_targets[ins.pc] = (CALL_OPS[op], addr, True)
                else:
                    call_targets[ins.pc] = (prev[0], _join(prev[1], addr), True)
                nin = OPCODES[op][1]
                for _ in range(nin):
                    pop()
                stack.append(TOP)
            elif op in _FOLD:
                a, c = pop(), pop()
                if a is not TOP and c is not TOP and len(a) * len(c) <= MAX_SET:
                    stack.append(frozenset(_FOLD[op](x, y) for x in a for y in c))
                else:
                    stack.append(TOP)
            elif op == 0x19:  # NOT
                a = pop()
                stack.append(TOP if a is TOP else frozenset((~x) & U256 for x in a))
            elif op == 0x56:  # JUMP
                tgt = pop()
                if tgt is TOP:
                    res.unresolved_jumps += 1
                else:
                    for t in tgt:
                        if t in jumpdests:
                            succ.append((by_pc[t], stack))
            elif op == 0x57:  # JUMPI
                tgt = pop()
                pop()
                if tgt is TOP:
                    res.unresolved_jumps += 1
                else:
                    for t in tgt:
                        if t in jumpdests:
                            succ.append((by_pc[t], stack))
            else:
                name, nin, nout = OPCODES.get(op, ("?", 0, 0))
                for _ in range(nin):
                    pop()
                for _ in range(nout):
                    stack.append(TOP)
            if len(stack) > MAX_STACK:
                stack = stack[-MAX_STACK:]

        if last.op not in TERMINATORS and k + 1 < len(blocks):
            succ.append((k + 1, stack))

        for nk, st in succ:
            st = list(st)
            if nk not in entry:
                entry[nk] = st
            else:
                joined = _join_stack(entry[nk], st)
                if joined == entry[nk]:
                    continue
                entry[nk] = joined
            if nk not in queued:
                queued.add(nk)
                work.append(nk)

    # Call sites in blocks that were never reached (e.g. behind a dynamic jump
    # such as an internal-function return) fall back to a block-local pass that
    # starts from an unknown stack: if the address is pushed inside the same
    # block it is still resolved, otherwise it is reported as unknown so
    # nothing silently disappears.
    for b in blocks:
        local: list = []
        for ins in instrs[b.start : b.end]:
            if ins.op in CALL_OPS and ins.pc not in call_targets:
                addr = local[-2] if len(local) >= 2 else TOP
                call_targets[ins.pc] = (CALL_OPS[ins.op], addr, False)
            _local_step(local, ins)

    for pc in sorted(call_targets):
        op, tg, _ = call_targets[pc]
        res.calls.append(CallSite(pc, op, tg))
    return res


def _local_step(stack: list, ins: Instr) -> None:
    """Straight-line abstract step used by the unreached-block fallback."""
    op = ins.op
    if ins.is_push:
        stack.append(frozenset({ins.arg}))
    elif 0x80 <= op <= 0x8F:
        n = op - 0x7F
        stack.append(stack[-n] if len(stack) >= n else TOP)
    elif 0x90 <= op <= 0x9F:
        n = op - 0x8F
        while len(stack) < n + 1:
            stack.insert(0, TOP)
        stack[-1], stack[-1 - n] = stack[-1 - n], stack[-1]
    else:
        _, nin, nout = OPCODES.get(op, ("?", 0, 0))
        for _ in range(nin):
            if stack:
                stack.pop()
        stack.extend([TOP] * nout)
