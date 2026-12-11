# BN254 classical security level: what the sources say (literature review)

*Status: 2026-12-11. This page reviews public claims and published estimates. It contains no
new cryptanalysis, attack code or cost model, and it does not list attackable contracts.*

BN254 (alt_bn128) is the curve behind Ethereum's pairing precompiles 0x06-0x08
([EIP-196](https://eips.ethereum.org/EIPS/eip-196), [EIP-197](https://eips.ethereum.org/EIPS/eip-197)).
Like every elliptic-curve and pairing primitive, it offers no protection against a large quantum
computer. This page is about the separate question of its **classical** security level.

## What the two posts claim (December 2026)

| Source | Claim | Evidence offered |
|---|---|---|
| Justin Drake, [x.com/drakefjustin/status/2129579814008893844](https://x.com/drakefjustin/status/2129579814008893844), 2026-12-06 | "The BN254 curve can no longer be trusted. It should be considered cryptographically insecure even against a classical (non-quantum) attacker." It gives no bit figure. | Refers to cryptanalytic results it describes as "closely guarded secrets" that are not public. |
| Raullen Chai, [x.com/Raullen/status/2130522955893682391](https://x.com/Raullen/status/2130522955893682391), 2026-12-09 | A one-time STNFS precomputation for BN254 at "~68 bits". After that, a single target drops to "~52 bits". | A run on the reduced-size curve MNT4-126 (ecdlp.live leaderboard). "Not releasing the full paper publicly just yet." |

## Published estimates

| Year | Source | BN254 estimate | Notes |
|---|---|---|---|
| 2005-2016 | Original BN design target for a 256-bit prime | ~128 bits | This was the working assumption when EIP-196/197 shipped in 2017. |
| 2016 | Kim & Barbulescu, *Extended Tower Number Field Sieve: A New Complexity for the Medium Prime Case*, CRYPTO 2016, [ePrint 2015/1027](https://eprint.iacr.org/2015/1027) | Gives no single number | Its abstract says exTNFS "requires to updating the keysizes used for the associated pairing-based cryptosystems". This paper is why the 128-bit figure was abandoned. |
| 2016 | Menezes, Sarkar & Singh, *Challenges with Assessing the Impact of NFS Advances on the Security of Pairing-based Cryptography*, Mycrypt 2016, [ePrint 2016/1102](https://eprint.iacr.org/2016/1102) | Commonly cited as ~110 bits for 256-bit BN | The figure was not re-checked from the PDF for this page; the abstract stresses that the impact is hard to assess. |
| 2019 | Barbulescu & Duquesne, *Updating Key Size Estimations for Pairings*, J. Cryptology, [ePrint 2017/334](https://eprint.iacr.org/2017/334) | ~100 bits (commonly cited) | The standard reference. It is restated as "Ethereum's BN254 (≈100 bits)" in the 2026 preprint below. |
| 2020+ | [EIP-2537](https://eips.ethereum.org/EIPS/eip-2537) motivation | "only provides 80 bits of security" | This is a one-line statement in the EIP, with no derivation or citation. It is the usual source of the "80-bit" figure. |
| 2026 | Botrel, *Twisted Towers: Fully Costed Special Tower NFS Attacks on BLS12-381 and BN254*, preprint, [ePrint 2026/2831](https://eprint.iacr.org/2026/2831) (rev. 2026-12-02) | ≈2^95.4 scalar instructions; "below 80 bits on BN254 under 0.39-threshold benchmark normalisation"; 1.5-4.7 bits higher under stricter baselines | This is conditional on stated hypotheses, and no full-size run was done. The abstract concludes that "neither curve faces a practical break today; rather, their conservative security margins are tighter than commonly assumed." It is not yet peer-reviewed. |

## Verdict

- **~128 bits: no longer supported.** It has been obsolete since the 2016 NFS advances.
- **~100 bits: the best-supported figure.** This is the peer-reviewed mainstream estimate
  (Barbulescu-Duquesne 2019), and the 2026 preprint treats it as the standard baseline.
- **80 bits: plausible but uncertain.** EIP-2537 states it without a derivation. The only
  detailed public support is the 2026 Botrel preprint, and only under one specific benchmark
  normalisation; its headline count is about 2^95 instructions. The sources disagree here.
- **68 bits (precomputation) / 52 bits (per target): not supported by public evidence today.**
  The paper is unreleased. The only end-to-end run is on a much smaller curve. No independent
  review exists. It cannot be confirmed or ruled out, so treat it as an open claim.
- **"Cooked" (Drake): not independently verifiable.** By its own account it rests on
  non-public results.

**Practical reading.** The public record already supports "BN254 has a thinner classical
margin than its 2017 design target, and is not post-quantum." That is enough reason to
schedule migration, whichever bit figure turns out to be right. Upgradeable systems
(`UPGRADEABLE` / `REPOINTABLE` in this repo's scan) can swap verifiers. Immutable BN254
verifiers cannot, and that is where the uncertainty matters most. BLS12-381 (EIP-2537,
EIP-4844 KZG) is estimated at about 120-126 bits by the same 2026 preprint and is not the
subject of these claims.

This page will be updated if the 68-bit paper is published or peer review of 2026/2831 lands.
