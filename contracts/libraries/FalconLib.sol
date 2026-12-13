// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {IFalconVerifier} from "../interfaces/IFalconVerifier.sol";

/**
 * @title ETHFALCON Signature Verification Library
 * @dev Library for verifying ETHFALCON signatures (Falcon-512 with a Keccak-based hash-to-point, as verified by
 * ZKNOX's `ZKNOX_ethfalcon`) over 32-byte message hashes, for a public key that is known by its hash.
 */
library FalconLib {
    /**
     * @notice The length in bytes of a signature: the 40-byte salt, the 32 words of `s2`, and the 32 words of the
     * public key.
     * @dev `salt || s2` is the ETHFALCON signature in the encoding of ZKNOX (16 coefficients of 16 bits a word), and
     * the public key is the key in the NTT domain in the same encoding. A signer keeps the Keccak-256 hash of the
     * 1024 bytes of its key, and not the key: 32 words of code or of storage cost more to create, and several
     * times that where new state is priced higher (EIP-8037), than 1024 bytes of calldata cost a signature.
     */
    uint256 internal constant SIGNATURE_LENGTH = 2088;

    /**
     * @notice The domain tag of the messages that a key signs: `signedMessage = MESSAGE_DOMAIN || message`.
     * @dev The verifier binds no domain. With the tag, a signature made for a Safe signer is never a valid
     * signature of the same key for another protocol that signs 32-byte hashes with ETHFALCON.
     *
     * Value is `keccak256("SafeFalconSigner")`.
     */
    bytes32 internal constant MESSAGE_DOMAIN = 0x9873904f91a396cf6fd8c021ccf17328d39f24db4a2ce4d72c94ee41d74cd5ad;

    uint256 private constant _SALT_LENGTH = 40;
    /// @dev The words of `s2`, and of a public key.
    uint256 private constant _WORDS = 32;
    /// @dev Where the public key starts in a signature.
    uint256 private constant _KEY_OFFSET = 1064;

    /**
     * @notice Verifies an ETHFALCON signature over a 32-byte message hash.
     * @dev This never reverts for a bad signature or a misbehaving verifier: a signature of another length or with
     * another public key, and a verifier that reverts, has no code, or returns anything but the 32-byte word `1`
     * (an ABI-encoded `true`), do not verify.
     * @param verifier The ETHFALCON verifier contract.
     * @param publicKeyHash The Keccak-256 hash of the 1024 bytes of the public key.
     * @param message The signed 32-byte message hash.
     * @param signature The signature bytes: `salt (40) || s2 (32 words) || public key (32 words)`.
     * @return success Whether the signature is valid.
     */
    function verifySignature(IFalconVerifier verifier, bytes32 publicKeyHash, bytes32 message, bytes calldata signature)
        internal
        view
        returns (bool success)
    {
        if (signature.length != SIGNATURE_LENGTH || keccak256(signature[_KEY_OFFSET:]) != publicKeyHash) {
            return false;
        }
        uint256[] memory s2 = new uint256[](_WORDS);
        uint256[] memory key = new uint256[](_WORDS);
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            calldatacopy(add(s2, 0x20), add(signature.offset, _SALT_LENGTH), mul(_WORDS, 0x20))
            calldatacopy(add(key, 0x20), add(signature.offset, _KEY_OFFSET), mul(_WORDS, 0x20))
        }
        bytes memory input =
            abi.encodeCall(IFalconVerifier.verify, (bytes.concat(MESSAGE_DOMAIN, message), signature[:_SALT_LENGTH], s2, key));

        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // staticcall to the verifier with the return size given as 32 bytes. Note that an account without code
            // returns no data, so the return data size must be checked: the scratch space is otherwise left as it
            // was. Yul evaluates the arguments of a call right to left, hence the separate statements.
            if staticcall(gas(), verifier, add(input, 0x20), mload(input), 0, 32) {
                success := and(eq(returndatasize(), 32), eq(mload(0), 1))
            }
        }
    }
}
