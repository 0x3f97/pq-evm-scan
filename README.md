# pq-evm-scan

A read-only **post-quantum migration-readiness inventory** for EVM smart contracts.
It works like a dependency scanner. Give it an RPC and some contract addresses, and it lists:

1. **Which cryptographic primitives the contract depends on.** It covers the precompiles
   `ecrecover` (0x01), BN254 `ecAdd/ecMul/ecPairing` (0x06-0x08), KZG point evaluation (0x0a),
   BLS12-381 EIP-2537 (0x0b-0x11) and `P256VERIFY` (0x100). It also finds well-known curve
   constants and signature-flow selectors: ERC-1271, EIP-2612 / Permit2 permits, EIP-3009,
   Safe `execTransaction`, ERC-4337 `handleOps`, and guardian-signed bridge messages.
   When Sourcify has verified source, it adds pattern hits such as `ECDSA.recover`,
   `SignatureChecker`, `ecrecover`, `isValidSignature` and KZG point-evaluation calls.
2. **Whether that dependency can be changed.** It detects EIP-1967 (implementation, beacon and
   admin slots), the legacy ZeppelinOS slot, Safe proxies (`masterCopy`), EIP-2535 diamonds,
   UUPS / governance-upgrade functions, EIP-1167 clones and EIP-7702 delegations. It also checks
   whether an admin or owner is still present.
3. **A migration-readiness label and a generic recommendation for each contract.**

It is an inventory tool. It does not attack anything or produce its own attack-cost
estimates; the BN254 section below only summarizes published estimates. It only says *where* elliptic-curve and pairing cryptography sits, and
*how* each contract could swap it out.

## Why these primitives

> "Ethereum plans to replace the parts at risk with methods based on hash functions. [...] Some apps,
> such as DeFi protocols and bridges, may also need their own security updates."
> — ethereum.org, [Preparing Ethereum for quantum computers](https://ethereum.org/en/roadmap/security/quantum-resistance/)

> "ML-DSA is believed to be secure, even against adversaries in possession of a large-scale quantum computer."
> — NIST, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (see also [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final))

Primitive specs: [EIP-196](https://eips.ethereum.org/EIPS/eip-196) / [EIP-197](https://eips.ethereum.org/EIPS/eip-197) (BN254),
[EIP-4844](https://eips.ethereum.org/EIPS/eip-4844) (KZG), [EIP-2537](https://eips.ethereum.org/EIPS/eip-2537) (BLS12-381),
[EIP-7951](https://eips.ethereum.org/EIPS/eip-7951) (P-256), [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337), [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271).

## Readiness labels

| Label | Meaning | Typical path |
|---|---|---|
| `UPGRADEABLE` | The logic sits behind a proxy (or diamond, or governance upgrade) that can still be upgraded | Governance swaps the verifier or signature check in place |
| `REPOINTABLE` | The contract is immutable, but an upgradeable or owned parent points to it | Deploy a new verifier and re-point the parent |
| `HOOK` | Signature validation is delegated to accounts (ERC-4337 EntryPoint) | Each account changes its own scheme; the hook stays |
| `IMMUTABLE` | No upgrade path found | New deployment plus user/state migration (or a wrapper) |
| `NO-PQ-DEPENDENCY` | No elliptic-curve or pairing dependency found | None |

Generic recommendations attached to findings:
- **ECDSA (secp256k1) / P-256.** Route authorization through an account-validation hook
  (ERC-4337 `validateUserOp`, ERC-1271). The signer can then move to ML-DSA (FIPS 204) or
  hash-based SLH-DSA (FIPS 205) without changing address.
- **BN254 / BLS12-381 verifiers.** Plan a proof-system change to a hash-based (FRI/STARK-style)
  verifier, and keep the verifier address behind an upgradeable router.
- **KZG (EIP-4844).** Follow the L1 data-availability commitment change in the Ethereum PQ
  roadmap, and keep blob-proof checks on an upgradeable path.

## Results: 16 governed mainnet contracts (chain 1, block 26605495)

A `↳` row is a contract the scanner found automatically, because its address is hard-wired
(as an immutable or constant) into the row above. Rows listed with a `parent` in
[`targets/mainnet.json`](targets/mainnet.json) are verifiers that a rollup holds in storage.
Their families are copied up to the rollup row, shown as `(dep)`. The full evidence (program
counters, selectors, source pattern hits, proxy slots, admins) is in
[`reports/mainnet.json`](reports/mainnet.json).

| Contract | Address | Category | Crypto dependencies | Proxy / admin | Readiness |
|---|---|---|---|---|---|
| Safe v1.4.1 singleton | `0x41675c…461a` | multisig | ECDSA k1 | none | **IMMUTABLE** |
| Safe v1.3.0 singleton | `0xd9db27…9552` | multisig | ECDSA k1 | none | **IMMUTABLE** |
| Uniswap Permit2 | `0x000000…8ba3` | signature-permit | ECDSA k1 | none | **IMMUTABLE** |
| ERC-4337 EntryPoint v0.7 | `0x000000…a032` | aa-entrypoint | 4337 hook | none | **HOOK** |
| ERC-4337 EntryPoint v0.8 | `0x433708…f108` | aa-entrypoint | 4337 hook | none | **HOOK** |
| USDC (FiatTokenProxy) | `0xa0b869…eb48` | signature-permit | ECDSA k1 | zos (zos.admin) | **UPGRADEABLE** |
| ↳ SignatureChecker | `0x800c32…b172` | signature-auth | ECDSA k1 | none | **REPOINTABLE** |
| UNI token | `0x1f9840…f984` | signature-permit | ECDSA k1 | none | **IMMUTABLE** |
| Wormhole Core Bridge | `0x98f3c9…288b` | bridge | ECDSA k1 | eip1967 (upgrade function in implementation: submitContractUpgrade(bytes)) | **UPGRADEABLE** |
| zkSync Era Diamond | `0x324000…0324` | rollup | BN254 (dep) | diamond (getAdmin()) | **UPGRADEABLE** |
| zkSync Era DualVerifier | `0x5d5d33…4711` | zk-verifier | BN254 (dep) | none | **REPOINTABLE** |
| ↳ dependency | `0x71ef07…8001` | zk-verifier | BN254 | none | **REPOINTABLE** |
| ↳ EraVerifierFflonk | `0x870c0a…4128` | zk-verifier | BN254 | none | **REPOINTABLE** |
| Scroll ScrollChain | `0xa13baf…e556` | rollup | BN254 (dep) | eip1967 (eip1967.admin) | **UPGRADEABLE** |
| Scroll ZkEvmVerifierPostFeynman | `0xb15417…1e74` | zk-verifier | BN254 (dep) | none | **REPOINTABLE** |
| ↳ dependency | `0x0d2a59…01c6` | zk-verifier | BN254 | none | **REPOINTABLE** |
| Linea Rollup | `0xd19d4b…876f` | zk-verifier | BLS12-381, BN254, KZG | eip1967 (eip1967.admin) | **UPGRADEABLE** |
| Linea PlonkVerifierFull | `0x0b3943…414c` | zk-verifier | BN254 | none | **REPOINTABLE** |
| Polygon zkEVM FflonkVerifier | `0x1c3a3d…ebd8` | zk-verifier | BN254 | none | **REPOINTABLE** |
| Beacon Deposit Contract | `0x000000…05fa` | other | - | none | **NO-PQ-DEPENDENCY** |

What this shows, in three lines:
- **13 of 16** targets depend on elliptic-curve or pairing cryptography. All four zk-rollup
  proof paths (zkSync Era, Scroll, Linea, Polygon zkEVM) end in BN254 pairing verifiers, and
  Linea also calls the KZG point-evaluation precompile.
- **Most of the proof stack can migrate in place.** Every BN254 verifier is `REPOINTABLE` from
  an upgradeable rollup or owned router, and USDC and Wormhole are `UPGRADEABLE`. Wormhole
  upgrades through `submitContractUpgrade`, which is itself authorized by guardian ECDSA
  signatures.
- **The hardest cases are immutable signature consumers.** The Safe singletons, Permit2 and UNI
  all check ECDSA directly and have no upgrade path. Each Safe proxy can switch its singleton
  through an owner-signed delegatecall to a migration contract, but Permit2 and UNI permits would need new deployments.
  The ERC-4337 EntryPoints contain no curve code and are the natural swap point.

Notes:
- **Safe singletons are `IMMUTABLE` as logic.** A Safe *proxy* is detected as `safe` and can
  change its singleton (through an owner-signed delegatecall to a migration contract) or add a module or guard.
- **Linea Rollup is categorized as `zk-verifier`.** Its implementation reduces public inputs
  with the BN254 scalar field and checks the BLS12-381 modulus returned by the KZG precompile.
- **Bytecode analysis is a value-set dataflow over the CFG** (see
  [`pq_evm_scan/dataflow.py`](pq_evm_scan/dataflow.py)). Some call targets come from memory or
  storage, and those are counted in `analysis_caveats.unresolved_call_sites` instead of being
  hidden. Verified source fills some of these gaps. For example, the KZG call in Linea is
  unresolved in bytecode but found in source.

## BN254 classical security level (literature review)

In December 2026 two public posts claimed that BN254 is classically weak. One gives no number;
the other claims a ~68-bit one-time precomputation from an unreleased paper. The full review,
with citations, is in [`docs/bn254-security-level.md`](docs/bn254-security-level.md). In short:

- **~100 bits** is the best-supported published estimate (Barbulescu-Duquesne 2019).
- **80 bits** comes from a one-line statement in EIP-2537. A Dec 2026 preprint
  ([ePrint 2026/2831](https://eprint.iacr.org/2026/2831)) supports "below 80" only under one
  benchmark normalisation, so this figure is **uncertain**.
- **68 bits** is **not supported by public evidence yet**: the paper is unreleased and there is
  no independent review.
- Either way, BN254 is below its original ~128-bit target and is not post-quantum. The
  migration recommendations above apply regardless.

## On-chain PQ signature verification (`onchain/`)

The scanner shows where ECDSA sits. `onchain/` builds what could replace it: Solidity verifiers
for **Falcon-512** and **ML-DSA-44**, plus a smart account that migrates from ECDSA to PQ.
The design, security notes and open problems are in
[`docs/pq-onchain-verification.md`](docs/pq-onchain-verification.md).

- **Falcon-512** (round-3 spec): passes all **100/100** official `falcon512-KAT.rsp` vectors and a
  107-case differential corpus against the reference C `crypto_sign_open`.
- **ML-DSA-44** (FIPS 204, pure mode with context): passes the NIST **ACVP** ML-DSA-44 sigVer
  groups (pure, internal, external-mu; 45 cases) and a 43-case differential corpus against
  dilithium-py. HashML-DSA, ML-DSA-65/87 and FN-DSA (FIPS 206, still a draft) are **not** implemented.
- **Keccak-f[1600]/SHAKE** in Solidity (~54k gas per permutation), because the `KECCAK256` opcode cannot produce SHAKE output.
- **`HybridPQAccount`**: ECDSA_ONLY → HYBRID (ECDSA **and** Falcon) → PQ_ONLY, one-way, with
  Falcon key rotation, proof of possession and ERC-4337 `validateUserOp`. It is a prototype and has not been audited.

| Verification (execution gas, one CALL) | Gas | Calldata (sig + key) |
|---|---|---|
| ecrecover (precompile) | 3,386 | 65 B |
| P-256: RIP-7212 / EIP-7951 precompile | 3,450 / 6,900 (spec) | 128 B |
| Falcon-512, raw key | 1,674,687 | 655 + 897 B |
| Falcon-512, pre-expanded key | 1,441,710 | 655 B (key stored) |
| ML-DSA-44, raw key | 9,276,927 | 2,420 + 1,312 B |
| ML-DSA-44, pre-expanded key | 2,539,562 | 2,420 B (key stored) |
| Hybrid account execute (ECDSA + Falcon) | 1,501,039 | |
| Draft precompiles: EIP-8052 Falcon / EIP-8051 ML-DSA-65 | 3,000 / 17,000 (proposed) | |

```sh
cd onchain && forge test -vv      # KATs, ACVP, differential corpora, account stages, gas table
```

## Usage

Python 3.9+, standard library only.

```sh
pip install .        # or run in place: python3 -m pq_evm_scan ...
pq-evm-scan --rpc https://ethereum-rpc.publicnode.com 0x000000000022D473030F116dDEE9F6B43aC78BA3
pq-evm-scan --rpc https://ethereum-rpc.publicnode.com --rpc https://eth.drpc.org \
  --targets targets/mainnet.json --json reports/mainnet.json --md reports/mainnet.md
```

Options: `--block N` pins a block (by default the latest block at start is pinned for the whole
run), `--no-source` skips Sourcify, and `--follow N` sets how many levels of hard-wired contract
addresses to follow (default 1).

**Read-only by construction.** The RPC client refuses every method except `eth_getCode`,
`eth_getStorageAt`, `eth_call`, `eth_getTransactionCount`, `eth_chainId` and
`eth_blockNumber`. It needs no keys, sends no transactions and reads no `.env`. The only other
network call is an HTTP GET to the public Sourcify API.

## Tests

```sh
python3 -m unittest discover -s tests -t . -v       # scanner: fixtures, proxies, readiness, read-only RPC
cd fixtures && forge test && FOUNDRY_PROFILE=viair forge test   # fixtures really hit each precompile
```

`fixtures/src/Fixtures.sol` has one small contract per primitive: ecrecover, the ECDSA low-s
bound, SHA-256/RIPEMD-160, a BN254 verifier-like contract, KZG, all seven EIP-2537 precompiles,
P256VERIFY, an indirect call through an internal function, ERC-1271, and a no-crypto control.
The Foundry tests check that each fixture really reaches its precompile. The Python tests check
that the scanner reports exactly those precompiles, with zero unresolved call sites, in both the
legacy and `via_ir` builds.

## Layout

```
pq_evm_scan/
  evm.py         disassembler, opcode table, CBOR metadata strip
  dataflow.py    value-set abstract interpretation for CALL/STATICCALL targets
  bytecode.py    precompile calls, curve constants, selectors, EIP-1167 / EIP-7702
  precompiles.py catalogue of precompiles, constants, selectors and migration class
  proxy.py       EIP-1967 / beacon / ZeppelinOS / Safe / diamond / UUPS, admin lookup
  source.py      Sourcify verified-source pattern scan
  readiness.py   readiness label, app-layer category, generic recommendations
  scan.py cli.py report.py
docs/bn254-security-level.md  BN254 literature review
docs/pq-onchain-verification.md  on-chain Falcon/ML-DSA verification: design, gas, security
onchain/               Foundry project: Keccak/SHAKE, Falcon-512, ML-DSA-44, HybridPQAccount
targets/mainnet.json   scanned addresses (and how verifier addresses were resolved)
reports/               JSON + Markdown output
fixtures/              Foundry fixture project (prebuilt artifacts committed)
```

## 中文简介

pq-evm-scan 是一个只读的以太坊合约「后量子迁移就绪度」清单工具，类似依赖扫描器。它会列出合约依赖了哪些椭圆曲线和配对密码学：ecrecover、BN254、KZG、BLS12-381、P-256 预编译，以及 ERC-1271、permit、Safe 多签、4337 等签名模式。它还会判断合约能否通过代理升级或重新指向新验证器来替换这些原语，并给出迁移建议，例如 4337 账户验证替换、ML-DSA / SLH-DSA 签名、改用基于哈希的证明系统。我们对 16 个主网核心合约做了实测：13 个依赖椭圆曲线或配对，四大 zk rollup 的验证器都可以重新指向，Permit2、UNI 和 Safe 单例则只能重新部署。此外，`onchain/` 目录用 Solidity 实现了 Falcon-512 和 ML-DSA-44 的链上验签：Falcon-512 通过全部 100 个官方 KAT，ML-DSA-44 通过 NIST ACVP 测试向量。单次验签约 144 万 gas（Falcon，预展开公钥）和 254 万 gas（ML-DSA-44，预展开公钥）。目录里还有一个从 ECDSA 经混合签名迁移到纯后量子签名的智能账户原型。本工具不做任何攻击研究。

## License

MIT
