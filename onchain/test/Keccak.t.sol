// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.sol";
import {Keccak} from "../src/lib/Keccak.sol";

/// SHAKE128/SHAKE256 against hashlib (FIPS 202) outputs, including multi-block absorb and squeeze.
contract KeccakTest is Base {
    struct ShakeCase {
        bytes input;
        bytes shake128;
        bytes shake256;
    }

    function test_shake_vectors() public view {
        string memory json = vm.readFile("test/vectors/shake.json");
        ShakeCase[] memory cs = abi.decode(vm.parseJson(json, ".cases"), (ShakeCase[]));
        assertTrue(cs.length == 11, "case count");
        for (uint256 i = 0; i < cs.length; i++) {
            assertEq(Keccak.shake(Keccak.SHAKE256_RATE, cs[i].input, 400), cs[i].shake256, "shake256");
            assertEq(Keccak.shake(Keccak.SHAKE128_RATE, cs[i].input, 400), cs[i].shake128, "shake128");
        }
    }

    function test_permutation_gas() public view {
        uint256 st = Keccak.init();
        uint256 g = gasleft();
        Keccak.permute(st);
        log("keccak-f1600 permutation gas", g - gasleft());
    }
}
