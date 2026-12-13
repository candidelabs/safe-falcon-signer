// SPDX-License-Identifier: LGPL-3.0-only
/* solhint-disable no-complex-fallback */
pragma solidity ^0.8.20;

import {IFalconVerifier} from "./interfaces/IFalconVerifier.sol";

/**
 * @title Safe Falcon Signer Proxy
 * @dev A specialized proxy to a {SafeFalconSignerSingleton} signature validator implementation for Safe accounts.
 * Using a proxy pattern for the signature validator greatly reduces deployment gas costs.
 */
contract SafeFalconSignerProxy {
    /**
     * @notice The {SafeFalconSignerSingleton} implementation to proxy to.
     */
    address internal immutable _SINGLETON;

    /**
     * @notice The Keccak-256 hash of the 1024 bytes of the Falcon public key.
     */
    bytes32 internal immutable _PUBLIC_KEY_HASH;

    /**
     * @notice The ETHFALCON verifier used for signature verification.
     */
    IFalconVerifier internal immutable _VERIFIER;

    /**
     * @notice Creates a new Falcon Safe Signer Proxy.
     * @param singleton The {SafeFalconSignerSingleton} implementation to proxy to.
     * @param publicKeyHash The Keccak-256 hash of the 1024 bytes of the Falcon public key.
     * @param verifier The ETHFALCON verifier used for signature verification.
     */
    constructor(address singleton, bytes32 publicKeyHash, IFalconVerifier verifier) {
        // The factory passes the singleton that it created. The check is in the constructor only: it adds nothing
        // to the code of a signer.
        require(singleton != address(0), "singleton is the zero address");
        _SINGLETON = singleton;
        _PUBLIC_KEY_HASH = publicKeyHash;
        _VERIFIER = verifier;
    }

    /**
     * @dev Fallback function forwards all transactions and returns all received return data.
     */
    fallback() external payable {
        address singleton = _SINGLETON;
        bytes32 publicKeyHash = _PUBLIC_KEY_HASH;
        IFalconVerifier verifier = _VERIFIER;

        // Note that we **intentionally** do not mark this assembly block as "memory-safe" even if it is, as doing
        // so causes the optimizer to behave sub-optimally. The proxy is compiled in its own compilation unit
        // anyway, so it does not affect optimizations to the rest of the contracts (in particular,
        // {SafeFalconSignerFactory}).
        // solhint-disable-next-line no-inline-assembly
        assembly {
            // Forward the call to the singleton implementation. We append the configuration to the calldata instead
            // of having the singleton implementation read it from storage. This is both more gas efficient and
            // required for ERC-4337 compatibility. This computes `data` to be
            // `abi.encodePacked(msg.data, publicKeyHash, verifier)`.
            let ptr := mload(0x40)
            calldatacopy(ptr, 0x00, calldatasize())
            mstore(add(ptr, calldatasize()), publicKeyHash)
            mstore(add(ptr, add(calldatasize(), 0x20)), shl(96, verifier))

            let success := delegatecall(gas(), singleton, ptr, add(calldatasize(), 0x34), 0, 0)
            returndatacopy(ptr, 0x00, returndatasize())
            if success {
                return(ptr, returndatasize())
            }
            revert(ptr, returndatasize())
        }
    }
}
