// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {SignatureValidator} from "./base/SignatureValidator.sol";
import {IFalconVerifier} from "./interfaces/IFalconVerifier.sol";
import {FalconLib} from "./libraries/FalconLib.sol";

/**
 * @title Safe Falcon Signer Singleton
 * @dev A singleton contract that implements ETHFALCON (post-quantum, lattice-based) signature verification. This
 * singleton contract must be used with the specialized proxy {SafeFalconSignerProxy}, as it encodes the signer
 * configuration (the hash of the public key and the verifier to use) in calldata, which is required by this
 * implementation.
 */
contract SafeFalconSignerSingleton is SignatureValidator {
    /**
     * @inheritdoc SignatureValidator
     */
    function _verifySignature(bytes32 message, bytes calldata signature) internal view virtual override returns (bool success) {
        (bytes32 publicKeyHash, IFalconVerifier verifier) = getConfiguration();
        success = FalconLib.verifySignature(verifier, publicKeyHash, message, signature);
    }

    /**
     * @notice Returns the hash of the public key and the verifier used for signature validation. The values are
     * expected to appended to calldata by the caller. See the {SafeFalconSignerProxy} contract implementation.
     * @return publicKeyHash The Keccak-256 hash of the 1024 bytes of the Falcon public key.
     * @return verifier The ETHFALCON verifier.
     */
    function getConfiguration() public pure returns (bytes32 publicKeyHash, IFalconVerifier verifier) {
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // The configuration is `abi.encodePacked(publicKeyHash, verifier)`: 32 + 20 bytes.
            publicKeyHash := calldataload(sub(calldatasize(), 52))
            verifier := shr(96, calldataload(sub(calldatasize(), 20)))
        }
    }
}
