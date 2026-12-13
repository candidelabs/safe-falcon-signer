// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {ISafe} from "./utils/ISafe.sol";
import {PackedUserOperation, SafeTest} from "./utils/SafeTest.sol";

/// The gas of what a user of the signers pays for: `forge test --match-contract GasBenchmarking -vv`.
/// The figures of the calls are of their execution, the accounts warm. The ones of the user operations are what the
/// EntryPoint charges, which includes the calldata of the operation: at this EntryPoint's (v0.7) own accounting
/// (`preVerificationGas`, set here to 200,000), not at the calldata floor price of a real transaction.
contract GasBenchmarkingTest is SafeTest {
    Key internal key;

    function setUp() public override {
        super.setUp();
        key = _key("user");
    }

    /// The gas of a call, the accounts it touches warmed by a first one.
    function _gasOf(address target, bytes memory data) internal returns (uint256 used) {
        (bool success,) = target.call(data);
        assertTrue(success);
        uint256 snapshot = vm.snapshotState();
        used = gasleft();
        (success,) = target.call(data);
        used -= gasleft();
        assertTrue(success);
        vm.revertToState(snapshot);
    }

    function test_Benchmark_SignerDeployment() public {
        uint256 used = gasleft();
        signerFactory.createSigner(key.hash, verifier);
        emit log_named_uint("createSigner (a signer proxy)", used - gasleft());
    }

    function test_Benchmark_SignerVerification() public {
        bytes32 hash = keccak256("a message");
        bytes memory signature = _signHash(key, hash);
        bytes memory data = abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, signature);

        emit log_named_uint("signature bytes", signature.length);
        emit log_named_uint("isValidSignature: signer proxy", _gasOf(_createSigner(key), data));

        ISafe safe = _deploySafe(_sharedSignerSetupData(key), 0);
        vm.startPrank(address(safe));
        emit log_named_uint("isValidSignature: shared signer", _gasOf(address(sharedSigner), data));
        vm.stopPrank();
    }

    function test_Benchmark_SafeTransaction() public {
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);
        bytes memory signatures = _sign(key, signer, _transactionHash(safe, RECIPIENT, 0.1 ether, "", ISafe.Operation.Call));

        uint256 used = gasleft();
        _execTransaction(safe, RECIPIENT, 0.1 ether, "", ISafe.Operation.Call, signatures);
        emit log_named_uint("Safe.execTransaction: ETH transfer, signer proxy", used - gasleft());
    }

    function test_Benchmark_UserOperations() public {
        // an existing Safe, owned by a signer proxy
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);
        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, key, signer);
        assertTrue(_handleOp(userOp));
        emit log_named_uint("user operation: ETH transfer, existing Safe, signer proxy", lastUserOpGasUsed);

        // a Safe created by the user operation, owned by the shared signer
        Key memory other = _key("another user");
        bytes memory setupData = _sharedSignerSetupData(other);
        address newSafe = _safeAddress(setupData, 0);
        vm.deal(newSafe, 1 ether);
        userOp = _userOp(newSafe, _initCode(setupData, 0), RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, other, address(sharedSigner));
        assertTrue(_handleOp(userOp));
        emit log_named_uint("user operation: ETH transfer, new Safe, shared signer", lastUserOpGasUsed);

        // and its second user operation
        userOp = _userOp(newSafe, "", RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, other, address(sharedSigner));
        assertTrue(_handleOp(userOp));
        emit log_named_uint("user operation: ETH transfer, existing Safe, shared signer", lastUserOpGasUsed);
    }
}
