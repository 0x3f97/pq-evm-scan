// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.sol";
import {Falcon512} from "../src/falcon/Falcon512.sol";
import {Keccak} from "../src/lib/Keccak.sol";

/// Per-stage gas of Falcon-512 verification, measured in a fresh call frame (fresh memory).
contract FalconProfiler {
    function profile(bytes memory pk, bytes memory m, bytes memory sig) external view returns (uint256[7] memory r) {
        uint256 g = gasleft();
        uint256 h = Falcon512._alloc();
        uint256 s = Falcon512._alloc();
        uint256 st = Keccak.init();
        Keccak.permute(st); // touch memory
        r[6] = g - gasleft();
        g = gasleft(); Falcon512._decodePk(pk, h); r[0] = g - gasleft();
        g = gasleft(); Falcon512._ntt(h, Falcon512.ZETAS); r[1] = g - gasleft();
        g = gasleft(); Falcon512._decodeSig(sig, s); r[2] = g - gasleft();
        g = gasleft(); Falcon512._hashToPoint(sig, m); r[3] = g - gasleft();
        g = gasleft(); Falcon512._intt(s, Falcon512.IZETAS); r[4] = g - gasleft();
        g = gasleft(); Keccak.permute(st); r[5] = g - gasleft();
    }
}

contract ProfileTest is Base {
    struct KatCase { bytes msg; bytes pk; bytes sig; }
    function test_profile() public {
        string memory json = vm.readFile("test/vectors/falcon512_kat.json");
        KatCase[] memory k = abi.decode(vm.parseJson(json, ".kat"), (KatCase[]));
        KatCase memory c = k[0];
        uint256[7] memory r = new FalconProfiler().profile(c.pk, c.msg, c.sig);
        log("setup+first permute", r[6]);
        log("decodePk", r[0]);
        log("ntt", r[1]);
        log("decodeSig", r[2]);
        log("hashToPoint", r[3]);
        log("intt", r[4]);
        log("permute (warm)", r[5]);
    }
}
