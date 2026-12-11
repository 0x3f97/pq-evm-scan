// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.sol";
import {HybridPQAccount, PackedUserOperation} from "../src/account/HybridPQAccount.sol";

contract Sink {
    uint256 public calls;
    bytes public last;

    fallback() external {
        calls++;
        last = msg.data;
    }
}

/// Walks one account through ECDSA_ONLY -> HYBRID -> PQ_ONLY -> Falcon key rotation, with
/// negative checks at each stage. Falcon signatures are pre-computed by
/// tools/gen_account_vectors.py with the round-3 reference signer.
contract HybridPQAccountTest is Base {
    address constant ACCOUNT = address(uint160(0xA11CE));
    address constant TARGET = address(uint160(0xBEEF));
    address constant ENTRYPOINT = address(uint160(0xE4E4));
    uint256 constant ECDSA_KEY = 0xA11CE5EC2E7;
    uint256 constant ECDSA_KEY_2 = 0xB0B;
    bytes constant CALLDATA = hex"c0ffee";

    HybridPQAccount acct;
    string json;
    address signer;

    function setUp() public {
        vm.chainId(31337);
        HybridPQAccount impl = new HybridPQAccount();
        vm.etch(ACCOUNT, address(impl).code);
        vm.etch(TARGET, address(new Sink()).code);
        acct = HybridPQAccount(payable(ACCOUNT));
        signer = vm.addr(ECDSA_KEY);
        acct.initialize(signer, ENTRYPOINT);
        json = vm.readFile("test/vectors/account.json");
    }

    function _v(string memory key) internal view returns (bytes memory) {
        return vm.parseJsonBytes(json, string.concat(".", key));
    }

    function _ecdsa(uint256 key, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _bundle(bytes memory e, bytes memory f) internal pure returns (bytes memory) {
        return abi.encode(e, f);
    }

    function _enableData() internal view returns (bytes memory) {
        return abi.encodeCall(HybridPQAccount.enableHybrid, (_v("k1"), _v("pop1")));
    }

    function _rotateData() internal view returns (bytes memory) {
        return abi.encodeCall(HybridPQAccount.rotateFalconKey, (_v("k2"), _v("pop2")));
    }

    function _checkDigest(uint256 n, address target, bytes memory data, string memory key) internal view {
        assertEq(abi.encode(acct.executeDigest(n, target, 0, data)), _v(key), string.concat("digest drift ", key));
    }

    // ---------------------------------------------------------------- stage 1: ECDSA only

    function _stage1() internal {
        bytes32 d0 = acct.executeDigest(0, TARGET, 0, CALLDATA);
        acct.execute(TARGET, 0, CALLDATA, _bundle(_ecdsa(ECDSA_KEY, d0), ""));
        assertEq(acct.nonce(), 1, "nonce after n0");
    }

    function test_stage1_ecdsa_only() public {
        assertTrue(acct.mode() == HybridPQAccount.Mode.ECDSA_ONLY, "mode");
        bytes32 d0 = acct.executeDigest(0, TARGET, 0, CALLDATA);
        // wrong key
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(TARGET, 0, CALLDATA, _bundle(_ecdsa(ECDSA_KEY_2, d0), ""));
        // high-s twin of a valid signature is rejected
        bytes memory good = _ecdsa(ECDSA_KEY, d0);
        bytes memory twin = _highS(good);
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(TARGET, 0, CALLDATA, _bundle(twin, ""));
        acct.execute(TARGET, 0, CALLDATA, _bundle(good, ""));
        assertEq(Sink(TARGET).calls(), 1, "call delivered");
        // replay of the same signature fails (nonce moved)
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(TARGET, 0, CALLDATA, _bundle(good, ""));
        // migration functions are self-only
        vm.expectRevert(HybridPQAccount.NotSelf.selector);
        acct.enableHybrid(_v("k1"), _v("pop1"));
    }

    function _highS(bytes memory sig) internal pure returns (bytes memory) {
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        return abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
    }

    // ---------------------------------------------------------------- stage 2: hybrid

    function _stage2() internal {
        _stage1();
        bytes memory data = _enableData();
        _checkDigest(1, ACCOUNT, data, "digestN1");
        bytes32 d1 = acct.executeDigest(1, ACCOUNT, 0, data);
        acct.execute(ACCOUNT, 0, data, _bundle(_ecdsa(ECDSA_KEY, d1), ""));
        assertTrue(acct.mode() == HybridPQAccount.Mode.HYBRID, "hybrid");
        assertEq(abi.encode(acct.falconPkHash()), abi.encode(keccak256(_v("k1"))), "pk hash");
    }

    function test_stage2_enable_requires_valid_pop() public {
        _stage1();
        vm.prank(ACCOUNT);
        vm.expectRevert(HybridPQAccount.BadFalconKey.selector);
        acct.enableHybrid(_v("k1"), _v("pop2")); // proof of possession from a different key
        bytes memory badPk = _v("k1");
        badPk[0] = 0x0a;
        vm.prank(ACCOUNT);
        vm.expectRevert(HybridPQAccount.BadFalconKey.selector);
        acct.enableHybrid(badPk, _v("pop1"));
    }

    function test_stage2_hybrid_needs_both() public {
        _stage2();
        _checkDigest(2, TARGET, CALLDATA, "digestN2");
        bytes32 d2 = acct.executeDigest(2, TARGET, 0, CALLDATA);
        bytes memory e = _ecdsa(ECDSA_KEY, d2);
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(TARGET, 0, CALLDATA, _bundle(e, "")); // ECDSA alone
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(TARGET, 0, CALLDATA, _bundle("", _v("k1N2"))); // Falcon alone
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(TARGET, 0, CALLDATA, _bundle(e, _v("k1N4"))); // Falcon sig for another nonce
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(TARGET, 0, CALLDATA, _bundle(_ecdsa(ECDSA_KEY_2, d2), _v("k1N2"))); // wrong ECDSA key
        bytes memory both = _bundle(e, _v("k1N2"));
        uint256 g = gasleft();
        acct.execute(TARGET, 0, CALLDATA, both);
        log("hybrid execute gas (ECDSA + Falcon-512)", g - gasleft());
        assertEq(Sink(TARGET).calls(), 2, "calls");
    }

    // ---------------------------------------------------------------- stage 3: PQ only

    function _stage3() internal {
        _stage2();
        bytes32 d2 = acct.executeDigest(2, TARGET, 0, CALLDATA);
        acct.execute(TARGET, 0, CALLDATA, _bundle(_ecdsa(ECDSA_KEY, d2), _v("k1N2")));
        bytes memory data = abi.encodeCall(HybridPQAccount.finalizePqOnly, ());
        _checkDigest(3, ACCOUNT, data, "digestN3");
        bytes32 d3 = acct.executeDigest(3, ACCOUNT, 0, data);
        // dropping ECDSA itself needs both signatures
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(ACCOUNT, 0, data, _bundle(_ecdsa(ECDSA_KEY, d3), ""));
        acct.execute(ACCOUNT, 0, data, _bundle(_ecdsa(ECDSA_KEY, d3), _v("k1N3")));
        assertTrue(acct.mode() == HybridPQAccount.Mode.PQ_ONLY, "pq only");
        assertTrue(acct.ecdsaSigner() == address(0), "ecdsa cleared");
    }

    function test_stage3_pq_only() public {
        _stage3();
        _checkDigest(4, TARGET, CALLDATA, "digestN4");
        bytes32 d4 = acct.executeDigest(4, TARGET, 0, CALLDATA);
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(TARGET, 0, CALLDATA, _bundle(_ecdsa(ECDSA_KEY, d4), "")); // ECDSA no longer counts
        bytes memory pqOnly = _bundle("", _v("k1N4"));
        uint256 g = gasleft();
        acct.execute(TARGET, 0, CALLDATA, pqOnly);
        log("pq-only execute gas (Falcon-512)", g - gasleft());
        // no downgrade path
        vm.startPrank(ACCOUNT);
        vm.expectRevert(HybridPQAccount.BadMode.selector);
        acct.enableHybrid(_v("k1"), _v("pop1"));
        vm.expectRevert(HybridPQAccount.BadMode.selector);
        acct.rotateEcdsaSigner(vm.addr(ECDSA_KEY));
        vm.expectRevert(HybridPQAccount.BadMode.selector);
        acct.finalizePqOnly();
        vm.stopPrank();
    }

    // ---------------------------------------------------------------- rotation + 4337

    function _stage4() internal {
        _stage3();
        acct.execute(TARGET, 0, CALLDATA, _bundle("", _v("k1N4")));
        bytes memory data = _rotateData();
        _checkDigest(5, ACCOUNT, data, "digestN5");
        acct.execute(ACCOUNT, 0, data, _bundle("", _v("k1N5")));
        assertEq(abi.encode(acct.falconPkHash()), abi.encode(keccak256(_v("k2"))), "rotated");
    }

    function test_stage4_falcon_key_rotation() public {
        _stage4();
        _checkDigest(6, TARGET, CALLDATA, "digestN6");
        vm.expectRevert(HybridPQAccount.BadSignature.selector);
        acct.execute(TARGET, 0, CALLDATA, _bundle("", _v("k1N6"))); // old key is dead
        acct.execute(TARGET, 0, CALLDATA, _bundle("", _v("k2N6")));
        assertEq(acct.nonce(), 7, "nonce");
    }

    function test_erc4337_validateUserOp() public {
        // ECDSA-only stage via the 4337 hook
        PackedUserOperation memory op;
        bytes32 h = bytes32(_v("userOpHash"));
        op.signature = _bundle(_ecdsa(ECDSA_KEY, h), "");
        vm.expectRevert(HybridPQAccount.NotEntryPoint.selector);
        acct.validateUserOp(op, h, 0);
        vm.prank(ENTRYPOINT);
        assertEq(acct.validateUserOp(op, h, 0), 0, "ecdsa op valid");

        _stage4();
        vm.prank(ENTRYPOINT);
        assertEq(acct.validateUserOp(op, h, 0), 1, "ecdsa op rejected in pq-only");
        op.signature = _bundle("", _v("k1Op"));
        vm.prank(ENTRYPOINT);
        assertEq(acct.validateUserOp(op, h, 0), 1, "rotated-out key rejected");
        op.signature = _bundle("", _v("k2Op"));
        vm.prank(ENTRYPOINT);
        uint256 g = gasleft();
        uint256 r = acct.validateUserOp(op, h, 0);
        log("validateUserOp gas (PQ-only, Falcon-512)", g - gasleft());
        assertEq(r, 0, "pq op valid");
        vm.prank(ENTRYPOINT);
        acct.executeFromEntryPoint(TARGET, 0, CALLDATA);
    }
}
