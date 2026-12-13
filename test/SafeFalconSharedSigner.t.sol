// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {SafeFalconSharedSigner} from "../contracts/4337/SafeFalconSharedSigner.sol";
import {IFalconVerifier} from "../contracts/interfaces/IFalconVerifier.sol";
import {ERC1271} from "../contracts/libraries/ERC1271.sol";
import {ISafe} from "./utils/ISafe.sol";
import {SafeTest} from "./utils/SafeTest.sol";

/// An account that is not a Safe: it answers `getStorageAt` with what it is told to, or reverts.
contract MockAccount {
    bytes internal _answer;
    bool internal _reverts;

    function setAnswer(bytes memory answer, bool reverts) external {
        _answer = answer;
        _reverts = reverts;
    }

    function getStorageAt(uint256, uint256) external view returns (bytes memory) {
        bytes memory answer = _answer;
        bool reverts = _reverts;
        assembly {
            if reverts { revert(0, 0) }
            return(add(answer, 0x20), mload(answer))
        }
    }
}

contract SafeFalconSharedSignerTest is SafeTest {
    bytes32 internal constant MESSAGE = keccak256("Safe Falcon shared signer test message");

    Key internal key;
    ISafe internal safe;

    function setUp() public override {
        super.setUp();
        key = _key("owner");
        safe = _deploySafe(_sharedSignerSetupData(key), 0);
        vm.deal(address(safe), 1 ether);
    }

    /// A Safe that an ECDSA key owns, to have it make any `DELEGATECALL`.
    function _safeOf(uint256 ownerKey) internal returns (ISafe) {
        ISafe created = ISafe(_create(_safeCode("SafeProxy"), abi.encode(safeSingleton)));
        created.setup(_owners(vm.addr(ownerKey)), 1, address(0), "", address(0), address(0), 0, payable(address(0)));
        return created;
    }

    function _delegateCallFrom(ISafe from, uint256 ownerKey, address to, bytes memory data) internal returns (bool) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerKey, _transactionHash(from, to, 0, data, ISafe.Operation.DelegateCall));
        return _execTransaction(from, to, 0, data, ISafe.Operation.DelegateCall, abi.encodePacked(r, s, v));
    }

    // ---------------------------------------------------------------- the configuration

    function test_GetConfiguration_ReturnsConfigurationOfAccount() public view {
        SafeFalconSharedSigner.Signer memory signer = sharedSigner.getConfiguration(address(safe));
        assertEq(signer.publicKeyHash, key.hash);
        assertEq(address(signer.verifier), address(verifier));
    }

    function testFuzz_GetConfiguration_ReturnsWhatIsConfigured(bytes32 publicKeyHash, address anyVerifier) public {
        ISafe other = _safeOf(1);
        SafeFalconSharedSigner.Signer memory signer =
            SafeFalconSharedSigner.Signer({publicKeyHash: publicKeyHash, verifier: IFalconVerifier(anyVerifier)});
        assertTrue(_delegateCallFrom(other, 1, address(sharedSigner), abi.encodeCall(sharedSigner.configure, (signer))));

        SafeFalconSharedSigner.Signer memory configured = sharedSigner.getConfiguration(address(other));
        assertEq(configured.publicKeyHash, publicKeyHash);
        assertEq(address(configured.verifier), anyVerifier);
    }

    function test_GetConfiguration_IsEmptyForAccountNotConfigured() public {
        SafeFalconSharedSigner.Signer memory signer = sharedSigner.getConfiguration(address(_safeOf(1)));
        assertEq(signer.publicKeyHash, bytes32(0));
        assertEq(address(signer.verifier), address(0));

        // and for an account without code
        signer = sharedSigner.getConfiguration(makeAddr("not a Safe"));
        assertEq(signer.publicKeyHash, bytes32(0));
        assertEq(address(signer.verifier), address(0));
    }

    function test_GetConfiguration_IsEmptyIfReadingStorageReverts() public {
        MockAccount account = new MockAccount();
        account.setAnswer("", true);
        assertEq(address(sharedSigner.getConfiguration(address(account)).verifier), address(0));
    }

    function test_GetConfiguration_IsEmptyForNonStandardEncoding() public {
        MockAccount account = new MockAccount();
        bytes32 hash = keccak256("a key");
        address aVerifier = address(0xabcd);

        // what a Safe answers
        account.setAnswer(abi.encode(abi.encode(hash, aVerifier)), false);
        assertEq(sharedSigner.getConfiguration(address(account)).publicKeyHash, hash);
        assertEq(address(sharedSigner.getConfiguration(address(account)).verifier), aVerifier);

        // another offset, another length, and more data than the two words
        account.setAnswer(abi.encodePacked(uint256(0x40), uint256(0x40), hash, uint256(uint160(aVerifier))), false);
        assertEq(address(sharedSigner.getConfiguration(address(account)).verifier), address(0));
        account.setAnswer(abi.encodePacked(uint256(0x20), uint256(0x60), hash, uint256(uint160(aVerifier))), false);
        assertEq(address(sharedSigner.getConfiguration(address(account)).verifier), address(0));
        account.setAnswer(abi.encodePacked(uint256(0x20), uint256(0x40), hash, uint256(uint160(aVerifier)), uint256(0)), false);
        assertEq(address(sharedSigner.getConfiguration(address(account)).verifier), address(0));
    }

    function test_GetConfiguration_KeepsOnlyTheBytesOfTheVerifier() public {
        MockAccount account = new MockAccount();
        account.setAnswer(abi.encode(abi.encode(keccak256("a key"), type(uint256).max)), false);
        assertEq(address(sharedSigner.getConfiguration(address(account)).verifier), address(type(uint160).max));
    }

    function test_GetConfiguration_IsStoredInMappingKeyedBySharedSigner() public view {
        uint256 slot = uint256(keccak256(abi.encode(address(sharedSigner), uint256(keccak256("SafeFalconSharedSigner.signer")) - 1)));
        assertEq(sharedSigner.SIGNER_SLOT(), slot);
        assertEq(vm.load(address(safe), bytes32(slot)), key.hash);
        assertEq(vm.load(address(safe), bytes32(slot + 1)), bytes32(uint256(uint160(address(verifier)))));
    }

    function test_GetConfiguration_TwoSharedSignersCoexistInAnAccount() public {
        SafeFalconSharedSigner second = new SafeFalconSharedSigner();
        ISafe other = _safeOf(1);
        Key memory secondKey = _key("another owner");
        assertTrue(
            _delegateCallFrom(other, 1, address(sharedSigner), abi.encodeCall(sharedSigner.configure, (_sharedSignerConfiguration(key))))
        );
        assertTrue(_delegateCallFrom(other, 1, address(second), abi.encodeCall(second.configure, (_sharedSignerConfiguration(secondKey)))));
        assertEq(sharedSigner.getConfiguration(address(other)).publicKeyHash, key.hash);
        assertEq(second.getConfiguration(address(other)).publicKeyHash, secondKey.hash);
    }

    function test_Configure_EmitsEventFromAccount() public {
        ISafe other = _safeOf(1);
        vm.expectEmit(address(other));
        emit SafeFalconSharedSigner.SafeFalconSharedSignerConfigured(key.hash, verifier);
        assertTrue(
            _delegateCallFrom(other, 1, address(sharedSigner), abi.encodeCall(sharedSigner.configure, (_sharedSignerConfiguration(key))))
        );
    }

    function test_Configure_RevertsIfNotDelegateCalled() public {
        vm.expectRevert(SafeFalconSharedSigner.NotDelegateCalled.selector);
        sharedSigner.configure(_sharedSignerConfiguration(key));
    }

    // ---------------------------------------------------------------- signatures

    function test_IsValidSignature_ForConfiguredAccount() public {
        bytes memory signature = _signHash(key, MESSAGE);
        vm.startPrank(address(safe));
        assertEq(sharedSigner.isValidSignature(MESSAGE, signature), ERC1271.MAGIC_VALUE);
        assertEq(sharedSigner.isValidSignature(bytes("Safe Falcon shared signer test message"), signature), ERC1271.LEGACY_MAGIC_VALUE);
    }

    function test_IsValidSignature_RejectsInvalidSignature() public {
        bytes memory signature = _signHash(key, MESSAGE);
        vm.startPrank(address(safe));
        assertEq(sharedSigner.isValidSignature(~MESSAGE, signature), bytes4(0));
        assertEq(sharedSigner.isValidSignature(MESSAGE, bytes.concat(signature, hex"00")), bytes4(0));
        signature[100] ^= 0x01;
        assertEq(sharedSigner.isValidSignature(MESSAGE, signature), bytes4(0));
    }

    /// The configuration is the caller's: the signature of a key is valid for the accounts that have that key.
    function test_IsValidSignature_RejectsForAccountNotConfigured() public {
        bytes memory signature = _signHash(key, MESSAGE);
        assertEq(sharedSigner.isValidSignature(MESSAGE, signature), bytes4(0));
        vm.prank(address(_safeOf(1)));
        assertEq(sharedSigner.isValidSignature(MESSAGE, signature), bytes4(0));
    }

    function test_IsValidSignature_RejectsForOtherKey() public {
        Key memory other = _key("another owner");
        bytes memory signature = _signHash(other, MESSAGE);
        vm.prank(address(safe));
        assertEq(sharedSigner.isValidSignature(MESSAGE, signature), bytes4(0));
    }

    // ---------------------------------------------------------------- a Safe

    function test_Safe_ExecutesTransactionSignedWithFalcon() public {
        bytes32 safeTxHash = _transactionHash(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call);
        bytes memory signatures = _sign(key, address(sharedSigner), safeTxHash);

        vm.expectRevert("GS024");
        _execTransaction(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call, signatures);

        assertTrue(_execTransaction(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call, signatures));
        assertEq(RECIPIENT.balance, 0.25 ether);
    }

    /// The key of a Safe is replaced by a transaction of the Safe that configures the shared signer again.
    function test_Safe_ReplacesItsKey() public {
        Key memory newKey = _key("new key");
        bytes memory configure = abi.encodeCall(sharedSigner.configure, (_sharedSignerConfiguration(newKey)));
        bytes32 safeTxHash = _transactionHash(safe, address(sharedSigner), 0, configure, ISafe.Operation.DelegateCall);
        assertTrue(
            _execTransaction(
                safe, address(sharedSigner), 0, configure, ISafe.Operation.DelegateCall, _sign(key, address(sharedSigner), safeTxHash)
            )
        );
        assertEq(sharedSigner.getConfiguration(address(safe)).publicKeyHash, newKey.hash);

        // the key before signs no more, the new one does
        safeTxHash = _transactionHash(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call);
        vm.expectRevert("GS024");
        _execTransaction(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call, _sign(key, address(sharedSigner), safeTxHash));
        assertTrue(
            _execTransaction(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call, _sign(newKey, address(sharedSigner), safeTxHash))
        );
    }
}
