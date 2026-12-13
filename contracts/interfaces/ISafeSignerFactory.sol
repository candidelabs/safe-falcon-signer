// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {IFalconVerifier} from "./IFalconVerifier.sol";

/**
 * @title Signer Factory for Falcon Signers
 * @dev Interface for a factory contract that can create ERC-1271 compatible signers, and verify signatures for
 * Falcon public keys.
 */
interface ISafeSignerFactory {
    /**
     * @notice Emitted when a new signer is created.
     * @param signer The signer address.
     * @param publicKeyHash The Keccak-256 hash of the 1024 bytes of the public key.
     * @param verifier The ETHFALCON verifier to use.
     */
    event Created(address indexed signer, bytes32 publicKeyHash, IFalconVerifier verifier);

    /**
     * @notice Gets the unique signer address for the specified data.
     * @dev The unique signer address must be unique for some given data. The signer is not guaranteed to be created
     * yet.
     * @param publicKeyHash The Keccak-256 hash of the 1024 bytes of the public key.
     * @param verifier The ETHFALCON verifier to use.
     * @return signer The signer address.
     */
    function getSigner(bytes32 publicKeyHash, IFalconVerifier verifier) external view returns (address signer);

    /**
     * @notice Create a new unique signer for the specified data.
     * @dev The unique signer address must be unique for some given data. This must not revert if the unique owner
     * already exists.
     * @param publicKeyHash The Keccak-256 hash of the 1024 bytes of the public key.
     * @param verifier The ETHFALCON verifier to use.
     * @return signer The signer address.
     */
    function createSigner(bytes32 publicKeyHash, IFalconVerifier verifier) external returns (address signer);

    /**
     * @notice Verifies a signature for the specified address without deploying it.
     * @dev This must be equivalent to first deploying the signer with the factory, and then verifying the signature
     * with it directly: `factory.createSigner(signerData).isValidSignature(message, signature)`
     * @param message The signed message.
     * @param signature The signature bytes.
     * @param publicKeyHash The Keccak-256 hash of the 1024 bytes of the public key.
     * @param verifier The ETHFALCON verifier to use.
     * @return magicValue Returns the ERC-1271 magic value when the signature is valid. Reverting or returning any
     * other value implies an invalid signature.
     */
    function isValidSignatureForSigner(bytes32 message, bytes calldata signature, bytes32 publicKeyHash, IFalconVerifier verifier)
        external
        view
        returns (bytes4 magicValue);
}
