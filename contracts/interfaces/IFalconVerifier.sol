// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.25;

/**
 * @title ETHFALCON Verifier Interface
 * @dev The verification function of `ZKNOX_ethfalcon` (https://github.com/ZKNoxHQ/ETHFALCON): Falcon-512 with a
 * Keccak-based hash-to-point in place of SHAKE256, which makes it cheaper in the EVM, and not the Falcon of NIST.
 */
interface IFalconVerifier {
    /**
     * @notice Verifies an ETHFALCON signature.
     * @dev Reverts if the salt is not 40 bytes, or `s2` or `ntth` not 32 words; returns `false` for an invalid
     * signature and for a public key with a coefficient that is not below `q`.
     * @param h The message, of any length.
     * @param salt The 40-byte salt of the signature.
     * @param s2 The signature, 32 words of 16 coefficients of 16 bits.
     * @param ntth The public key in the NTT domain, 32 words of 16 coefficients of 16 bits.
     * @return result Whether the signature is valid.
     */
    function verify(bytes memory h, bytes memory salt, uint256[] memory s2, uint256[] memory ntth) external pure returns (bool result);
}
