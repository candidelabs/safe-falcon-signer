// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {SafeTest} from "../utils/SafeTest.sol";

/// Deploys what the tests against a local bundler need (see run.sh), and writes the addresses to
/// build/bundler/deployment.json.
contract Deploy is SafeTest {
    address internal constant ENTRY_POINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    /// Nothing to set up: a script works with what is on the chain.
    function setUp() public override {}

    function run() external {
        vm.startBroadcast();
        _deployAll();
        vm.stopBroadcast();

        string memory json = "deployment";
        vm.serializeAddress(json, "safeSingleton", safeSingleton);
        vm.serializeAddress(json, "proxyFactory", address(proxyFactory));
        vm.serializeAddress(json, "multiSend", address(multiSend));
        vm.serializeAddress(json, "entryPoint", address(entryPoint));
        vm.serializeAddress(json, "module", address(module));
        vm.serializeAddress(json, "moduleSetup", address(moduleSetup));
        vm.serializeAddress(json, "verifier", address(verifier));
        vm.serializeAddress(json, "signerFactory", address(signerFactory));
        json = vm.serializeAddress(json, "sharedSigner", address(sharedSigner));
        vm.writeJson(json, "build/bundler/deployment.json");
    }

    /// The canonical EntryPoint v0.7, which run.sh deploys (with CREATE2, by the deterministic deployment proxy).
    function _deployEntryPoint() internal view override returns (address) {
        require(ENTRY_POINT.code.length > 0, "the EntryPoint is not deployed");
        return ENTRY_POINT;
    }
}
