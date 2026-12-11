// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Falcon512} from "../falcon/Falcon512.sol";

/// @dev ERC-4337 v0.7 PackedUserOperation (only `signature` is read here).
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// @title HybridPQAccount: a smart account that migrates from ECDSA to Falcon-512.
/// @notice Research prototype, not audited. Three one-way stages:
///   ECDSA_ONLY  -> every action needs a secp256k1 ECDSA signature (today's EOA-like wallet).
///   HYBRID      -> every action needs ECDSA AND Falcon-512 (secure if either scheme holds).
///   PQ_ONLY     -> every action needs Falcon-512 only; ECDSA is dropped and cannot come back.
/// Stage changes and key rotation are self-calls, so they are authorised by the CURRENT stage's
/// rule. A new Falcon key must come with a proof-of-possession signature from that key.
/// @dev Signatures are `abi.encode(bytes ecdsaSig, bytes falconSig)`; an unused half may be empty.
///      The Falcon public key is stored pre-expanded (NTT(h), 1024 bytes) as contract code
///      (SSTORE2 pattern), which is cheaper to read than 32 storage slots and skips one NTT per
///      verification.
contract HybridPQAccount {
    enum Mode {
        UNINITIALIZED,
        ECDSA_ONLY,
        HYBRID,
        PQ_ONLY
    }

    bytes32 public constant EXECUTE_TYPEHASH = keccak256(
        "HybridPQAccount.Execute(uint256 chainId,address account,uint256 nonce,address target,uint256 value,bytes32 dataHash)"
    );
    bytes32 public constant REGISTER_TYPEHASH =
        keccak256("HybridPQAccount.RegisterFalconKey(uint256 chainId,address account,bytes32 pkHash)");
    /// @dev Falcon signs `FALCON_DOMAIN || digest`, so a Falcon signature made for this account can
    ///      never be replayed as a signature over a bare 32-byte hash in some other protocol.
    bytes internal constant FALCON_DOMAIN = "HybridPQAccount/v1/falcon512";
    uint256 internal constant SECP256K1_N_DIV_2 = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    Mode public mode;
    address public ecdsaSigner;
    address public falconKeyPointer; // SSTORE2 contract holding the 1024-byte expanded key
    bytes32 public falconPkHash; // keccak256 of the encoded 897-byte public key
    address public entryPoint;
    uint256 public nonce;

    event ModeChanged(Mode mode);
    event FalconKeySet(bytes32 pkHash, address pointer);
    event EcdsaSignerSet(address signer);

    error AlreadyInitialized();
    error NotSelf();
    error NotEntryPoint();
    error BadMode();
    error BadSignature();
    error BadFalconKey();
    error CallFailed(bytes ret);

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    /// @notice One-time set-up (accounts are normally deployed as clones by a factory).
    function initialize(address signer, address entryPoint_) external {
        if (mode != Mode.UNINITIALIZED) revert AlreadyInitialized();
        if (signer == address(0)) revert BadSignature();
        ecdsaSigner = signer;
        entryPoint = entryPoint_;
        mode = Mode.ECDSA_ONLY;
        emit EcdsaSignerSet(signer);
        emit ModeChanged(Mode.ECDSA_ONLY);
    }

    // ------------------------------------------------------------------ execution

    function executeDigest(uint256 nonce_, address target, uint256 value, bytes calldata data)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(EXECUTE_TYPEHASH, block.chainid, address(this), nonce_, target, value, keccak256(data)));
    }

    /// @notice Direct (non-4337) execution, authorised by `sig` under the current mode.
    function execute(address target, uint256 value, bytes calldata data, bytes calldata sig)
        external
        returns (bytes memory ret)
    {
        bytes32 digest = executeDigest(nonce, target, value, data);
        if (!_checkSignature(digest, sig)) revert BadSignature();
        nonce++;
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
    }

    /// @notice ERC-4337 validation hook. The EntryPoint computes `userOpHash` (it already binds the
    ///         chain id, the EntryPoint and the op), so both schemes sign that hash.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        validationData = _checkSignature(userOpHash, userOp.signature) ? 0 : SIG_VALIDATION_FAILED;
        if (missingAccountFunds != 0) {
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            ok; // EntryPoint verifies the deposit itself
        }
    }

    /// @notice ERC-4337 execution entry (EntryPoint only; validation already happened).
    function executeFromEntryPoint(address target, uint256 value, bytes calldata data) external {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
    }

    // ------------------------------------------------------------------ migration (self-calls)

    function registerDigest(bytes32 pkHash) public view returns (bytes32) {
        return keccak256(abi.encode(REGISTER_TYPEHASH, block.chainid, address(this), pkHash));
    }

    /// @notice Stage 1 -> 2: add a Falcon-512 key; from now on both signatures are required.
    /// @param falconPk encoded public key (897 bytes)
    /// @param pop      Falcon signature by `falconPk` over the registration digest
    function enableHybrid(bytes calldata falconPk, bytes calldata pop) external onlySelf {
        if (mode != Mode.ECDSA_ONLY) revert BadMode();
        _setFalconKey(falconPk, pop);
        mode = Mode.HYBRID;
        emit ModeChanged(Mode.HYBRID);
    }

    /// @notice Stage 2 -> 3: drop ECDSA for good. Must itself be authorised by both schemes.
    function finalizePqOnly() external onlySelf {
        if (mode != Mode.HYBRID) revert BadMode();
        ecdsaSigner = address(0);
        mode = Mode.PQ_ONLY;
        emit EcdsaSignerSet(address(0));
        emit ModeChanged(Mode.PQ_ONLY);
    }

    /// @notice Replace the Falcon key (HYBRID or PQ_ONLY).
    function rotateFalconKey(bytes calldata falconPk, bytes calldata pop) external onlySelf {
        if (mode != Mode.HYBRID && mode != Mode.PQ_ONLY) revert BadMode();
        _setFalconKey(falconPk, pop);
    }

    /// @notice Replace the ECDSA key (ECDSA_ONLY or HYBRID). There is no way back from PQ_ONLY.
    function rotateEcdsaSigner(address signer) external onlySelf {
        if (mode != Mode.ECDSA_ONLY && mode != Mode.HYBRID) revert BadMode();
        if (signer == address(0)) revert BadSignature();
        ecdsaSigner = signer;
        emit EcdsaSignerSet(signer);
    }

    // ------------------------------------------------------------------ internals

    function _checkSignature(bytes32 digest, bytes calldata sig) internal view returns (bool) {
        Mode m = mode;
        if (m == Mode.UNINITIALIZED) return false;
        (bytes memory ecdsaSig, bytes memory falconSig) = abi.decode(sig, (bytes, bytes));
        if (m == Mode.ECDSA_ONLY) return _ecdsaOk(digest, ecdsaSig);
        if (m == Mode.HYBRID) return _ecdsaOk(digest, ecdsaSig) && _falconOk(digest, falconSig);
        return _falconOk(digest, falconSig); // PQ_ONLY
    }

    function _ecdsaOk(bytes32 digest, bytes memory sig) internal view returns (bool) {
        if (sig.length != 65) return false;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        if (uint256(s) > SECP256K1_N_DIV_2 || (v != 27 && v != 28)) return false; // no malleable twins
        address rec = ecrecover(digest, v, r, s);
        return rec != address(0) && rec == ecdsaSigner;
    }

    function _falconOk(bytes32 digest, bytes memory sig) internal view returns (bool) {
        address ptr = falconKeyPointer;
        if (ptr == address(0)) return false;
        bytes memory key = _readKey(ptr);
        return Falcon512.verifyExpanded(key, bytes.concat(FALCON_DOMAIN, digest), sig);
    }

    function _setFalconKey(bytes calldata falconPk, bytes calldata pop) internal {
        bytes32 pkHash = keccak256(falconPk);
        (bool ok, bytes memory expanded) = Falcon512.expandPublicKey(falconPk);
        if (!ok) revert BadFalconKey();
        if (!Falcon512.verifyExpanded(expanded, bytes.concat(FALCON_DOMAIN, registerDigest(pkHash)), pop)) {
            revert BadFalconKey();
        }
        address ptr = _writeKey(expanded);
        falconKeyPointer = ptr;
        falconPkHash = pkHash;
        emit FalconKeySet(pkHash, ptr);
    }

    /// @dev SSTORE2: deploy `0x00 || data` as code (the leading STOP makes it uncallable).
    function _writeKey(bytes memory data) internal returns (address ptr) {
        bytes memory init = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
        assembly ("memory-safe") {
            ptr := create(0, add(init, 32), mload(init))
        }
        if (ptr == address(0)) revert BadFalconKey();
    }

    function _readKey(address ptr) internal view returns (bytes memory out) {
        uint256 n = Falcon512.EXPANDED_PK_LEN;
        out = new bytes(n);
        assembly ("memory-safe") {
            extcodecopy(ptr, add(out, 32), 1, n)
        }
    }

    receive() external payable {}
}
