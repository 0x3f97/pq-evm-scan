// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.sol";
import {Falcon512Verifier} from "../src/falcon/Falcon512.sol";
import {MLDSA44Verifier} from "../src/mldsa/MLDSA44.sol";

/// Measures the gas of one CALL from a fresh frame (small memory), so the test contract's own
/// memory (JSON vectors) does not leak into the numbers. Calldata/intrinsic costs are separate:
/// see tools/calldata_cost.py and docs/pq-onchain-verification.md.
contract Probe {
    function run(address target, bytes calldata data) external returns (uint256 used, bool ok, bytes memory ret) {
        bytes memory d = data;
        uint256 g = gasleft();
        (ok, ret) = target.call(d);
        used = g - gasleft();
    }
}

contract GasTableTest is Base {
    struct KatCase {
        bytes msg;
        bytes pk;
        bytes sig;
    }

    struct GasMlCase {
        bytes ctx;
        bool expect;
        bytes msg;
        string name;
        bytes pk;
        bytes sig;
    }

    Probe probe;

    function setUp() public {
        probe = new Probe();
    }

    function _run(string memory label, address target, bytes memory data) internal returns (bytes memory ret) {
        (uint256 used, bool ok, bytes memory r) = probe.run(target, data);
        assertTrue(ok, label);
        log(label, used);
        return r;
    }

    function test_gas_table() public {
        // ecrecover baseline: precompile 0x01 with a real signature
        bytes32 digest = keccak256("gas-table");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0xA11CE, digest);
        bytes memory er = _run("ecrecover precompile call", address(1), abi.encode(digest, v, r, s));
        assertEq(abi.decode(er, (uint256)), uint256(uint160(vm.addr(0xA11CE))), "ecrecover");

        // Falcon-512, KAT #0 (33-byte message)
        Falcon512Verifier f = new Falcon512Verifier();
        KatCase[] memory k = abi.decode(vm.parseJson(vm.readFile("test/vectors/falcon512_kat.json"), ".kat"), (KatCase[]));
        bytes memory fr = _run("falcon512 verify (raw pk)", address(f), abi.encodeCall(f.verify, (k[0].pk, k[0].msg, k[0].sig)));
        assertTrue(abi.decode(fr, (bool)), "falcon raw");
        (, bytes memory fex) = f.expandPublicKey(k[0].pk);
        fr = _run("falcon512 verifyExpanded", address(f), abi.encodeCall(f.verifyExpanded, (fex, k[0].msg, k[0].sig)));
        assertTrue(abi.decode(fr, (bool)), "falcon expanded");
        _run("falcon512 expandPublicKey (one-time)", address(f), abi.encodeCall(f.expandPublicKey, (k[0].pk)));

        // ML-DSA-44, 32-byte message, empty context
        MLDSA44Verifier m = new MLDSA44Verifier();
        GasMlCase[] memory d = abi.decode(
            vm.parseJsonTypeArray(
                vm.readFile("test/vectors/mldsa44_diff.json"),
                ".cases",
                "GasMlCase(bytes ctx,bool expect,bytes msg,string name,bytes pk,bytes sig)"
            ),
            (GasMlCase[])
        );
        GasMlCase memory c = d[0];
        bytes memory mr = _run("mldsa44 verify (raw pk)", address(m), abi.encodeCall(m.verify, (c.pk, c.msg, c.ctx, c.sig)));
        assertTrue(abi.decode(mr, (bool)), "mldsa raw");
        (, bytes memory mex) = m.expandPublicKey(c.pk);
        mr = _run("mldsa44 verifyExpanded", address(m), abi.encodeCall(m.verifyExpanded, (mex, c.msg, c.ctx, c.sig)));
        assertTrue(abi.decode(mr, (bool)), "mldsa expanded");
        _run("mldsa44 expandPublicKey (one-time)", address(m), abi.encodeCall(m.expandPublicKey, (c.pk)));
        log("falcon512 sig bytes (KAT #0)", k[0].sig.length);
    }
}
