// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.sol";
import {Falcon512, Falcon512Verifier} from "../src/falcon/Falcon512.sol";

contract Falcon512Test is Base {
    struct KatCase {
        bytes msg;
        bytes pk;
        bytes sig;
    }

    struct DiffCase {
        bool expect;
        bytes msg;
        string name;
        bytes pk;
        bytes sig;
    }

    Falcon512Verifier internal verifier;

    function setUp() public {
        verifier = new Falcon512Verifier();
    }

    function _kat() internal view returns (KatCase[] memory) {
        string memory json = vm.readFile("test/vectors/falcon512_kat.json");
        return abi.decode(vm.parseJson(json, ".kat"), (KatCase[]));
    }

    /// All 100 official round-3 KAT vectors (falcon512-KAT.rsp) must verify.
    function test_official_kat_all_100() public view {
        KatCase[] memory k = _kat();
        assertEq(k.length, 100, "kat count");
        for (uint256 i = 0; i < k.length; i++) {
            assertTrue(verifier.verify(k[i].pk, k[i].msg, k[i].sig), string.concat("KAT ", _u(i)));
        }
    }

    /// Same vectors through the pre-expanded NTT(h) path.
    function test_official_kat_expanded_key() public view {
        KatCase[] memory k = _kat();
        for (uint256 i = 0; i < k.length; i += 9) {
            (bool ok, bytes memory ex) = verifier.expandPublicKey(k[i].pk);
            assertTrue(ok, "expand");
            assertEq(ex.length, 1024, "expanded length");
            assertTrue(verifier.verifyExpanded(ex, k[i].msg, k[i].sig), string.concat("KAT exp ", _u(i)));
            // a key coefficient >= q in the expanded form is rejected
            ex[0] = 0xff;
            assertTrue(!verifier.verifyExpanded(ex, k[i].msg, k[i].sig), "expanded non-canonical");
        }
    }

    /// Differential corpus: verdict must equal the reference crypto_sign_open.
    function test_differential_vs_reference() public view {
        string memory json = vm.readFile("test/vectors/falcon512_diff.json");
        DiffCase[] memory d = abi.decode(vm.parseJson(json, ".cases"), (DiffCase[]));
        uint256 acc;
        for (uint256 i = 0; i < d.length; i++) {
            bool got = verifier.verify(d[i].pk, d[i].msg, d[i].sig);
            assertTrue(got == d[i].expect, string.concat("diff mismatch: ", d[i].name));
            if (got) acc++;
        }
        assertEq(d.length, 107, "diff count");
        assertEq(acc, 10, "accept count");
    }

    /// Negative tests written out explicitly (also covered by the corpus).
    function test_rejects_tampered_wrong_key_malformed() public view {
        KatCase[] memory k = _kat();
        KatCase memory c = k[3];
        assertTrue(verifier.verify(c.pk, c.msg, c.sig), "baseline");

        bytes memory s = bytes.concat(c.sig);
        s[60] = bytes1(uint8(s[60]) ^ 0x10);
        assertTrue(!verifier.verify(c.pk, c.msg, s), "tampered s2");

        s = bytes.concat(c.sig);
        s[5] = bytes1(uint8(s[5]) ^ 0x01);
        assertTrue(!verifier.verify(c.pk, c.msg, s), "tampered nonce");

        bytes memory m = bytes.concat(c.msg, hex"00");
        assertTrue(!verifier.verify(c.pk, m, c.sig), "extended message");

        assertTrue(!verifier.verify(k[4].pk, c.msg, c.sig), "wrong key");
        assertTrue(!verifier.verify(c.pk, c.msg, bytes.concat(c.sig, hex"00")), "trailing byte");
        assertTrue(!verifier.verify(c.pk, c.msg, hex""), "empty sig");

        s = bytes.concat(c.sig);
        s[0] = 0x29; // NIST-API inner header is not accepted as a detached signature header
        assertTrue(!verifier.verify(c.pk, c.msg, s), "header");

        bytes memory pk = bytes.concat(c.pk);
        pk[0] = 0x0a;
        assertTrue(!verifier.verify(pk, c.msg, c.sig), "pk header");
        assertTrue(!verifier.verify(bytes.concat(c.pk, hex"00"), c.msg, c.sig), "pk length");
    }

    /// Random tampering of any single byte of a valid signature must not verify.
    function testFuzz_single_byte_tamper(uint16 pos, uint8 x) public view {
        KatCase[] memory k = _kat();
        KatCase memory c = k[uint256(pos) % 7];
        uint256 p = uint256(pos) % c.sig.length;
        x = x == 0 ? 1 : x;
        bytes memory s = bytes.concat(c.sig);
        s[p] = bytes1(uint8(s[p]) ^ x);
        assertTrue(!verifier.verify(c.pk, c.msg, s), "tampered byte accepted");
    }
}
