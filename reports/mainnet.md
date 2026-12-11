Chain 1, block 26605495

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
