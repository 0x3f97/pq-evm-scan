// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "../src/Fixtures.sol";

interface Vm {
    function sign(uint256 pk, bytes32 digest) external returns (uint8, bytes32, bytes32);
}

Vm constant VM = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

/// Minimal assertions without forge-std so the fixture project has no submodules.
contract PrecompilesTest {
    function _eq(uint256 a, uint256 b, string memory m) internal pure { require(a == b, m); }

    // Generator of BN254 G1.
    uint256 constant GX = 1;
    uint256 constant GY = 2;

    function test_ecrecover_recovers_known_signer() public {
        // Private key 1 -> address 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf.
        bytes32 h = keccak256("pq-evm-scan");
        (uint8 v, bytes32 r, bytes32 s) = _sign1(h);
        EcrecoverUser u = new EcrecoverUser();
        require(u.recover(h, v, r, s) == 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf, "signer");
    }

    function test_bn254_add_equals_mul_by_two() public {
        Bn254VerifierLike b = new Bn254VerifierLike();
        uint256[2] memory sum = b.add([GX, GY, GX, GY]);
        uint256[2] memory dbl = b.mul([GX, GY, 2]);
        _eq(sum[0], dbl[0], "x");
        _eq(sum[1], dbl[1], "y");
        // 2G on alt_bn128 (well-known test vector).
        _eq(sum[0], 0x030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3, "2G.x");
    }

    function test_bn254_empty_pairing_is_true() public {
        Bn254VerifierLike b = new Bn254VerifierLike();
        require(b.pairing(""), "empty pairing product must be 1");
    }

    function test_bn254_mul_rejects_out_of_range_scalar() public {
        Bn254VerifierLike b = new Bn254VerifierLike();
        try b.mul([GX, GY, type(uint256).max]) { revert("expected revert"); } catch {}
    }

    function test_bls12381_g1add_infinity() public {
        Bls12381User b = new Bls12381User();
        bytes memory out = b.g1add(new bytes(256));
        _eq(out.length, 128, "len");
        for (uint256 i = 0; i < 128; i++) require(out[i] == 0, "infinity");
    }

    function test_hashes_match_builtins() public {
        HashUser hu = new HashUser();
        (bytes32 a, bytes20 b) = hu.h("abc");
        _eq(uint256(a), 0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad, "sha256");
        require(b == bytes20(hex"8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"), "ripemd160");
    }

    function test_indirect_pairing_rejects_bad_length() public {
        IndirectPrecompile ip = new IndirectPrecompile();
        // ecPairing input must be a multiple of 192 bytes; 96 bytes makes 0x08 fail,
        // which proves the address reached the precompile through the internal call.
        (bool ok,) = address(ip).staticcall(abi.encodeCall(IndirectPrecompile.both, (abi.encode(GX, GY, uint256(1)))));
        require(!ok, "pairing with 96-byte input must fail");
    }

    function test_p256_invalid_input_returns_empty() public {
        P256User p = new P256User();
        require(!p.verify(bytes32(0), bytes32(0), bytes32(0), bytes32(0), bytes32(0)), "zero sig must not verify");
    }

    function _sign1(bytes32 h) internal returns (uint8 v, bytes32 r, bytes32 s) {
        // Private key 1 is the canonical public test key; never use it for funds.
        (v, r, s) = VM.sign(1, h);
    }
}
