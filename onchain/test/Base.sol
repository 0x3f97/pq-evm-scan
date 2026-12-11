// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Minimal cheatcode + assertion surface so the project needs no git submodules.
interface Vm {
    function readFile(string calldata path) external view returns (string memory);
    function parseJson(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonTypeArray(string calldata json, string calldata key, string calldata typeDescription)
        external
        pure
        returns (bytes memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function sign(uint256 pk, bytes32 digest) external returns (uint8, bytes32, bytes32);
    function addr(uint256 pk) external returns (address);
    function expectRevert(bytes4 sel) external;
    function expectRevert() external;
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function deal(address, uint256) external;
    function toString(uint256) external pure returns (string memory);
    function etch(address, bytes calldata) external;
    function chainId(uint256) external;
    function expectRevert(bytes calldata) external;
}

abstract contract Base {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address private constant CONSOLE = 0x000000000000000000636F6e736F6c652e6c6f67;

    function log(string memory s, uint256 v) internal view {
        (bool ok,) = CONSOLE.staticcall(abi.encodeWithSignature("log(string,uint256)", s, v));
        ok;
    }

    function log(string memory s) internal view {
        (bool ok,) = CONSOLE.staticcall(abi.encodeWithSignature("log(string)", s));
        ok;
    }

    function assertTrue(bool c, string memory m) internal pure {
        require(c, m);
    }

    function assertEq(bytes memory a, bytes memory b, string memory m) internal pure {
        require(keccak256(a) == keccak256(b), m);
    }

    function assertEq(uint256 a, uint256 b, string memory m) internal pure {
        require(a == b, string.concat(m, ": ", _u(a), " != ", _u(b)));
    }

    function _u(uint256 v) internal pure returns (string memory) {
        if (v == 0) return "0";
        bytes memory b;
        while (v > 0) {
            b = abi.encodePacked(bytes1(uint8(48 + (v % 10))), b);
            v /= 10;
        }
        return string(b);
    }
}
