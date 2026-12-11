// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.sol";
import {Falcon512Verifier} from "../src/falcon/Falcon512.sol";

/// Gas of one external verify call (execution only; intrinsic/calldata is computed in the report).
contract GasTest is Base {
    struct KatCase {
        bytes msg;
        bytes pk;
        bytes sig;
    }

    function test_gas_falcon512() public {
        Falcon512Verifier v = new Falcon512Verifier();
        string memory json = vm.readFile("test/vectors/falcon512_kat.json");
        KatCase[] memory k = abi.decode(vm.parseJson(json, ".kat"), (KatCase[]));
        KatCase memory c = k[0]; // 33-byte message
        uint256 g = gasleft();
        bool ok = v.verify(c.pk, c.msg, c.sig);
        uint256 used = g - gasleft();
        assertTrue(ok, "verify");
        log("falcon512.verify (raw pk) gas", used);
        (, bytes memory ex) = v.expandPublicKey(c.pk);
        g = gasleft();
        ok = v.verifyExpanded(ex, c.msg, c.sig);
        used = g - gasleft();
        assertTrue(ok, "verifyExpanded");
        log("falcon512.verifyExpanded gas", used);
        log("sig bytes", c.sig.length);
    }
}
