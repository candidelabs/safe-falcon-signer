// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {ISafe} from "../utils/ISafe.sol";
import {PackedUserOperation, SafeTest} from "../utils/SafeTest.sol";

/// User operations of Safes owned by Falcon signers, through the EntryPoint v0.7 and the Safe4337Module v0.3.0.
contract Safe4337ModuleTest is SafeTest {
    Key internal key;

    function setUp() public override {
        super.setUp();
        key = _key("owner");
    }

    // ---------------------------------------------------------------- SafeFalconSigner: new account

    function test_Signer_NewAccount_ExecutesUserOpWithPreDeployedSigner() public {
        address signer = _createSigner(key);
        bytes memory setupData = _setupData(_owners(signer), 1);
        address safe = _safeAddress(setupData, 0);
        vm.deal(safe, 1 ether);
        assertEq(safe.code.length, 0);

        PackedUserOperation memory userOp = _userOp(safe, _initCode(setupData, 0), RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, key, signer);
        assertTrue(_handleOp(userOp));

        assertGt(safe.code.length, 0);
        assertEq(RECIPIENT.balance, 0.1 ether);
        assertTrue(ISafe(safe).isOwner(signer));
    }

    /// The signer of the factory does not exist yet: the first user operation cannot be signed with its key (see
    /// SafeFalconSharedSigner for that), but another owner can sign it, and have it create the signer.
    function test_Signer_NewAccount_ExecutesUserOpFromOneOfTwoSafe() public {
        (address eoa, uint256 eoaKey) = makeAddrAndKey("an owner with an ECDSA key");
        address signer = _signerOf(key);
        assertEq(signer.code.length, 0);
        bytes memory setupData = _setupData(_owners(eoa, signer), 1);
        address safe = _safeAddress(setupData, 0);
        vm.deal(safe, 1 ether);

        // the first user operation, signed with the ECDSA key, creates the signer
        PackedUserOperation memory userOp = _userOp(
            safe, _initCode(setupData, 0), address(signerFactory), 0, abi.encodeCall(signerFactory.createSigner, (key.hash, verifier))
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(eoaKey, _operationHash(userOp));
        userOp.signature = abi.encodePacked(uint48(0), uint48(0), r, s, v);
        assertTrue(_handleOp(userOp));
        assertGt(signer.code.length, 0);

        // and the second is signed with the Falcon key
        userOp = _userOp(safe, "", RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, key, signer);
        assertTrue(_handleOp(userOp));
        assertEq(RECIPIENT.balance, 0.1 ether);
    }

    /// With a signer that does not exist, the signature of the first user operation cannot be verified.
    function test_Signer_NewAccount_RefusesUserOpIfSignerIsNotDeployed() public {
        address signer = _signerOf(key);
        bytes memory setupData = _setupData(_owners(signer), 1);
        address safe = _safeAddress(setupData, 0);
        vm.deal(safe, 1 ether);

        PackedUserOperation memory userOp = _userOp(safe, _initCode(setupData, 0), RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, key, signer);
        _expectRefused(userOp, "AA24 signature error");
    }

    // ---------------------------------------------------------------- SafeFalconSigner: existing account

    function test_Signer_ExistingAccount_ExecutesUserOp() public {
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);

        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, key, signer);
        assertTrue(_handleOp(userOp));
        assertEq(RECIPIENT.balance, 0.1 ether);

        // not a second time: the nonce of the user operation is spent
        _expectRefused(userOp, "AA25 invalid account nonce");
    }

    function test_Signer_ExistingAccount_RefusesUserOpSignedWithOtherKey() public {
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);

        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, _key("not the owner"), signer);
        _expectRefused(userOp, "AA24 signature error");
    }

    /// The signature is of the user operation: of its call, its gas limits and its fees.
    function test_Signer_ExistingAccount_RefusesUserOpChangedAfterSigning() public {
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);

        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, key, signer);

        bytes memory callData = userOp.callData;
        userOp.callData = abi.encodeCall(module.executeUserOp, (RECIPIENT, 1 ether, "", 0));
        _expectRefused(userOp, "AA24 signature error");
        userOp.callData = callData;

        bytes32 gasFees = userOp.gasFees;
        userOp.gasFees = bytes32(uint256(gasFees) + 1);
        _expectRefused(userOp, "AA24 signature error");
        userOp.gasFees = gasFees;

        assertTrue(_handleOp(userOp));
    }

    /// A bundler can add bytes to a contract signature and declare them in its length, to make the Safe pay for
    /// more gas: the Safe and the module do not see it, it is for the signer to refuse. It does, a signature
    /// has one length. (Bytes added after the signatures are for the module to refuse: its version 0.3.0,
    /// used here, does not.)
    function test_Signer_ExistingAccount_RefusesPaddedSignature() public {
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);

        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0.1 ether, "");
        bytes memory signature = _signHash(key, _operationHash(userOp));

        userOp.signature = abi.encodePacked(uint48(0), uint48(0), _contractSignature(signer, bytes.concat(signature, hex"00")));
        _expectRefused(userOp, "AA24 signature error");

        userOp.signature = abi.encodePacked(uint48(0), uint48(0), _contractSignature(signer, signature));
        assertTrue(_handleOp(userOp));
    }

    // ---------------------------------------------------------------- SafeFalconSharedSigner: new account

    /// The Safe is created by its first user operation, signed with the Falcon key of its only owner: no
    /// contract is created but the Safe.
    function test_SharedSigner_NewAccount_ExecutesUserOp() public {
        bytes memory setupData = _sharedSignerSetupData(key);
        address safe = _safeAddress(setupData, 0);
        vm.deal(safe, 1 ether);
        assertEq(safe.code.length, 0);

        PackedUserOperation memory userOp = _userOp(safe, _initCode(setupData, 0), RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, key, address(sharedSigner));
        assertTrue(_handleOp(userOp));

        assertGt(safe.code.length, 0);
        assertEq(RECIPIENT.balance, 0.1 ether);
        assertTrue(ISafe(safe).isOwner(address(sharedSigner)));
        assertEq(sharedSigner.getConfiguration(safe).publicKeyHash, key.hash);
    }

    function test_SharedSigner_NewAccount_RefusesUserOpSignedWithOtherKey() public {
        bytes memory setupData = _sharedSignerSetupData(key);
        address safe = _safeAddress(setupData, 0);
        vm.deal(safe, 1 ether);

        PackedUserOperation memory userOp = _userOp(safe, _initCode(setupData, 0), RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, _key("not the owner"), address(sharedSigner));
        _expectRefused(userOp, "AA24 signature error");
    }

    // ---------------------------------------------------------------- SafeFalconSharedSigner: existing account

    function test_SharedSigner_ExistingAccount_ExecutesUserOp() public {
        ISafe safe = _deploySafe(_sharedSignerSetupData(key), 0);
        vm.deal(address(safe), 1 ether);

        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, key, address(sharedSigner));
        assertTrue(_handleOp(userOp));
        assertEq(RECIPIENT.balance, 0.1 ether);
    }

    /// Two Safes share the signer, each with its key: the key of one does not sign for the other.
    function test_SharedSigner_ExistingAccount_KeysAreOfTheirSafe() public {
        Key memory other = _key("the owner of another Safe");
        ISafe safe = _deploySafe(_sharedSignerSetupData(key), 0);
        ISafe otherSafe = _deploySafe(_sharedSignerSetupData(other), 0);
        vm.deal(address(safe), 1 ether);
        vm.deal(address(otherSafe), 1 ether);

        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, other, address(sharedSigner));
        _expectRefused(userOp, "AA24 signature error");

        userOp = _userOp(address(otherSafe), "", RECIPIENT, 0.1 ether, "");
        _signUserOp(userOp, other, address(sharedSigner));
        assertTrue(_handleOp(userOp));
        assertEq(RECIPIENT.balance, 0.1 ether);
    }
}
