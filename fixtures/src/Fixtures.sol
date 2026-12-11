// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Each fixture exercises exactly one cryptographic dependency, so the
/// scanner tests can assert precise findings per contract.

/// secp256k1 ECDSA via the high-level `ecrecover` builtin (precompile 0x01).
contract EcrecoverUser {
    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}

/// OpenZeppelin-style ECDSA: malleability bound (secp256k1 n/2) + ecrecover.
contract MalleabilityCheckedEcdsa {
    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "s");
        return ecrecover(h, v, r, s);
    }
}

/// SHA-256 (0x02) and RIPEMD-160 (0x03): hash precompiles, Grover-only exposure.
contract HashUser {
    function h(bytes calldata data) external pure returns (bytes32, bytes20) {
        return (sha256(data), ripemd160(data));
    }
}

/// Groth16-verifier shaped contract: BN254 ecAdd/ecMul/ecPairing via inline
/// assembly, plus the BN254 scalar-field modulus used for input range checks.
contract Bn254VerifierLike {
    uint256 constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function add(uint256[4] memory p) external view returns (uint256[2] memory out) {
        assembly {
            if iszero(staticcall(gas(), 0x06, p, 0x80, out, 0x40)) { revert(0, 0) }
        }
    }

    function mul(uint256[3] memory p) external view returns (uint256[2] memory out) {
        require(p[2] < R, "scalar");
        assembly {
            if iszero(staticcall(gas(), 0x07, p, 0x60, out, 0x40)) { revert(0, 0) }
        }
    }

    function pairing(bytes calldata input) external view returns (bool ok) {
        assembly {
            let ptr := mload(0x40)
            calldatacopy(ptr, input.offset, input.length)
            if iszero(staticcall(gas(), 0x08, ptr, input.length, ptr, 0x20)) { revert(0, 0) }
            ok := mload(ptr)
        }
    }
}

/// KZG point evaluation (EIP-4844, 0x0a).
contract KzgUser {
    function verify(bytes calldata input) external view returns (bool ok) {
        (ok,) = address(0x0a).staticcall(input);
    }
}

/// EIP-2537 BLS12-381 precompiles 0x0b..0x11 (Prague).
contract Bls12381User {
    function g1add(bytes calldata i) external view returns (bytes memory o) { o = _c(address(0x0b), i); }
    function g1msm(bytes calldata i) external view returns (bytes memory o) { o = _c(address(0x0c), i); }
    function g2add(bytes calldata i) external view returns (bytes memory o) { o = _c(address(0x0d), i); }
    function g2msm(bytes calldata i) external view returns (bytes memory o) { o = _c(address(0x0e), i); }
    function pairing(bytes calldata i) external view returns (bytes memory o) { o = _c(address(0x0f), i); }
    function mapFp(bytes calldata i) external view returns (bytes memory o) { o = _c(address(0x10), i); }
    function mapFp2(bytes calldata i) external view returns (bytes memory o) { o = _c(address(0x11), i); }

    function _c(address a, bytes calldata i) private view returns (bytes memory o) {
        bool ok;
        (ok, o) = a.staticcall(i);
        require(ok, "bls");
    }
}

/// secp256r1 / P-256 verification (RIP-7212 on L2s, EIP-7951 on L1 since Fusaka, 0x100).
contract P256User {
    address constant P256VERIFY = address(0x100);

    function verify(bytes32 h, bytes32 r, bytes32 s, bytes32 x, bytes32 y) external view returns (bool) {
        (bool ok, bytes memory ret) = P256VERIFY.staticcall(abi.encode(h, r, s, x, y));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }
}

/// The precompile address is passed through an internal function argument,
/// so at the STATICCALL the address is not a PUSH in the same basic block.
contract IndirectPrecompile {
    function both(bytes calldata i) external view returns (bytes32 a, bytes32 b) {
        a = _call(address(0x07), i);
        b = _call(address(0x08), i);
    }

    function _call(address target, bytes calldata i) internal view returns (bytes32 r) {
        assembly {
            let p := mload(0x40)
            calldatacopy(p, i.offset, i.length)
            if iszero(staticcall(gas(), target, p, i.length, p, 0x20)) { revert(0, 0) }
            r := mload(p)
        }
    }
}

/// ERC-1271 smart-contract signature hook (selector 0x1626ba7e).
contract Erc1271Wallet {
    address public immutable owner;
    constructor(address o) { owner = o; }

    function isValidSignature(bytes32 h, bytes calldata sig) external view returns (bytes4) {
        (bytes32 r, bytes32 s, uint8 v) = abi.decode(sig, (bytes32, bytes32, uint8));
        return ecrecover(h, v, r, s) == owner ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

/// Negative control: no cryptographic dependency other than KECCAK256.
contract NoCrypto {
    mapping(bytes32 => uint256) public m;
    function set(bytes32 k, uint256 v) external { m[keccak256(abi.encode(k))] = v; }
}
