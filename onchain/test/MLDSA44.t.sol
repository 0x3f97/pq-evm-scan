// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.sol";
import {MLDSA44Verifier} from "../src/mldsa/MLDSA44.sol";

contract MLDSA44Test is Base {
    struct PureCase {
        bytes ctx;
        bool expect;
        bytes msg;
        bytes pk;
        bytes sig;
        uint256 tcId;
    }

    struct InternalCase {
        bool expect;
        bytes mPrime;
        bytes pk;
        bytes sig;
        uint256 tcId;
    }

    struct MuCase {
        bool expect;
        bytes mu;
        bytes pk;
        bytes sig;
        uint256 tcId;
    }

    struct MlDiffCase {
        bytes ctx;
        bool expect;
        bytes msg;
        string name;
        bytes pk;
        bytes sig;
    }

    /// Explicit type: a 32-byte hex message would otherwise be inferred as bytes32.
    string internal constant DIFF_T = "MlDiffCase(bytes ctx,bool expect,bytes msg,string name,bytes pk,bytes sig)";

    MLDSA44Verifier internal v;
    string internal acvp;

    function setUp() public {
        v = new MLDSA44Verifier();
        acvp = vm.readFile("test/vectors/mldsa44_acvp.json");
    }

    /// NIST ACVP ML-DSA-sigVer-FIPS204, ML-DSA-44 "pure" external interface with context strings.
    function test_acvp_pure_external() public view {
        PureCase[] memory c = abi.decode(vm.parseJson(acvp, ".pure"), (PureCase[]));
        assertEq(c.length, 15, "count");
        uint256 acc;
        for (uint256 i = 0; i < c.length; i++) {
            bool got = v.verify(c[i].pk, c[i].msg, c[i].ctx, c[i].sig);
            assertTrue(got == c[i].expect, string.concat("ACVP tcId ", _u(c[i].tcId)));
            if (got) acc++;
        }
        assertEq(acc, 3, "accepted");
    }

    /// ACVP internal interface (Algorithm 8 on M').
    function test_acvp_internal() public view {
        InternalCase[] memory c = abi.decode(vm.parseJson(acvp, ".internal"), (InternalCase[]));
        assertEq(c.length, 15, "count");
        for (uint256 i = 0; i < c.length; i++) {
            assertTrue(v.verifyInternal(c[i].pk, c[i].mPrime, c[i].sig) == c[i].expect, string.concat("ACVP tcId ", _u(c[i].tcId)));
        }
    }

    /// ACVP external-mu interface.
    function test_acvp_external_mu() public view {
        MuCase[] memory c = abi.decode(vm.parseJson(acvp, ".mu"), (MuCase[]));
        assertEq(c.length, 15, "count");
        for (uint256 i = 0; i < c.length; i++) {
            assertTrue(v.verifyMu(c[i].pk, c[i].mu, c[i].sig) == c[i].expect, string.concat("ACVP tcId ", _u(c[i].tcId)));
        }
    }

    /// Expanded-key path gives the same verdicts on the ACVP pure group.
    function test_acvp_pure_expanded_key() public view {
        PureCase[] memory c = abi.decode(vm.parseJson(acvp, ".pure"), (PureCase[]));
        for (uint256 i = 0; i < c.length; i++) {
            (bool ok, bytes memory ex) = v.expandPublicKey(c[i].pk);
            assertTrue(ok, "expand");
            bool got = v.verifyExpanded(ex, c[i].msg, c[i].ctx, c[i].sig);
            assertTrue(got == c[i].expect, string.concat("ACVP expanded tcId ", _u(c[i].tcId)));
        }
    }

    /// Differential corpus against dilithium-py (mutations, hint canonicity, norm bound, lengths).
    function test_differential_vs_dilithium_py() public view {
        string memory json = vm.readFile("test/vectors/mldsa44_diff.json");
        MlDiffCase[] memory d = abi.decode(vm.parseJsonTypeArray(json, ".cases", DIFF_T), (MlDiffCase[]));
        uint256 acc;
        for (uint256 i = 0; i < d.length; i++) {
            bool got = v.verify(d[i].pk, d[i].msg, d[i].ctx, d[i].sig);
            assertTrue(got == d[i].expect, string.concat("diff mismatch: ", d[i].name));
            if (got) acc++;
        }
        assertEq(d.length, 43, "count");
        assertEq(acc, 5, "accepted");
    }

    function test_rejects_long_context() public view {
        string memory json = vm.readFile("test/vectors/mldsa44_diff.json");
        MlDiffCase[] memory d = abi.decode(vm.parseJsonTypeArray(json, ".cases", DIFF_T), (MlDiffCase[]));
        assertTrue(v.verify(d[0].pk, d[0].msg, d[0].ctx, d[0].sig), "baseline");
        assertTrue(!v.verify(d[0].pk, d[0].msg, new bytes(256), d[0].sig), "ctx > 255 bytes");
    }
}
