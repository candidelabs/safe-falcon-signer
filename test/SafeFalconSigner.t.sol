// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {IFalconVerifier} from "../contracts/interfaces/IFalconVerifier.sol";
import {ISafeSignerFactory} from "../contracts/interfaces/ISafeSignerFactory.sol";
import {ERC1271} from "../contracts/libraries/ERC1271.sol";
import {FalconLib} from "../contracts/libraries/FalconLib.sol";
import {SafeFalconSignerProxy} from "../contracts/SafeFalconSignerProxy.sol";
import {SafeFalconSignerSingleton} from "../contracts/SafeFalconSignerSingleton.sol";
import {ISafe} from "./utils/ISafe.sol";
import {SafeTest} from "./utils/SafeTest.sol";

interface ISigner {
    function isValidSignature(bytes32 message, bytes calldata signature) external view returns (bytes4 magicValue);

    function isValidSignature(bytes memory data, bytes calldata signature) external view returns (bytes4 magicValue);

    function getConfiguration() external view returns (bytes32 publicKeyHash, IFalconVerifier verifier);
}

contract RevertingVerifier {
    fallback() external {
        revert("nope");
    }
}

/// Accepts everything, with a return value that is a 32-byte `true` or is not.
contract AnsweringVerifier {
    uint256 internal immutable _SIZE;
    uint256 internal immutable _VALUE;

    constructor(uint256 size, uint256 value) {
        _SIZE = size;
        _VALUE = value;
    }

    fallback() external {
        uint256 size = _SIZE;
        uint256 value = _VALUE;
        assembly {
            mstore(0, value)
            mstore(32, value)
            return(0, size)
        }
    }
}

/// What a singleton sees of a call through a proxy.
contract EchoSingleton {
    fallback() external {
        assembly {
            calldatacopy(0, 0, calldatasize())
            return(0, calldatasize())
        }
    }
}

contract SafeFalconSignerTest is SafeTest {
    bytes internal constant MESSAGE_DATA = "Safe Falcon signer test message";
    bytes32 internal constant MESSAGE = keccak256(MESSAGE_DATA);

    Key internal key;
    ISigner internal signer;
    bytes internal signature;

    function setUp() public override {
        super.setUp();
        key = _key("owner");
        signer = ISigner(_createSigner(key));
        signature = _signHash(key, MESSAGE);
    }

    // ---------------------------------------------------------------- the factory

    function test_Factory_DeploysSingleton() public view {
        assertGt(address(signerFactory.SINGLETON()).code.length, 0);
    }

    function test_Factory_CreatesSignerAtPredictedAddress() public {
        Key memory other = _key("another owner");
        address predicted = signerFactory.getSigner(other.hash, verifier);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(address(signerFactory));
        emit ISafeSignerFactory.Created(predicted, other.hash, verifier);
        address created = signerFactory.createSigner(other.hash, verifier);

        assertEq(created, predicted);
        assertGt(created.code.length, 0);
    }

    function test_Factory_CreateSignerIsIdempotent() public {
        vm.recordLogs();
        assertEq(signerFactory.createSigner(key.hash, verifier), address(signer));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function test_Factory_SignerAddressDependsOnEveryField() public view {
        assertNotEq(signerFactory.getSigner(~key.hash, verifier), address(signer));
        assertNotEq(signerFactory.getSigner(key.hash, IFalconVerifier(address(1))), address(signer));
    }

    function testFuzz_Factory_GetSignerMatchesCreateSigner(bytes32 publicKeyHash, address anyVerifier) public {
        address predicted = signerFactory.getSigner(publicKeyHash, IFalconVerifier(anyVerifier));
        assertEq(signerFactory.createSigner(publicKeyHash, IFalconVerifier(anyVerifier)), predicted);
        (bytes32 hash, IFalconVerifier configured) = ISigner(predicted).getConfiguration();
        assertEq(hash, publicKeyHash);
        assertEq(address(configured), anyVerifier);
    }

    function test_Factory_VerifiesWithoutDeployingSigner() public {
        Key memory other = _key("another owner");
        bytes memory otherSignature = _signHash(other, MESSAGE);
        assertEq(signerFactory.getSigner(other.hash, verifier).code.length, 0);

        assertEq(signerFactory.isValidSignatureForSigner(MESSAGE, otherSignature, other.hash, verifier), ERC1271.MAGIC_VALUE);
        assertEq(signerFactory.isValidSignatureForSigner(~MESSAGE, otherSignature, other.hash, verifier), bytes4(0));
        assertEq(signerFactory.isValidSignatureForSigner(MESSAGE, otherSignature, key.hash, verifier), bytes4(0));
        assertEq(signerFactory.isValidSignatureForSigner(MESSAGE, otherSignature, other.hash, IFalconVerifier(address(1))), bytes4(0));

        // as the signer answers, once it is created
        ISigner created = ISigner(signerFactory.createSigner(other.hash, verifier));
        assertEq(created.isValidSignature(MESSAGE, otherSignature), ERC1271.MAGIC_VALUE);
    }

    // ---------------------------------------------------------------- the proxy and the singleton

    function test_Proxy_ForwardsConfiguration() public view {
        (bytes32 publicKeyHash, IFalconVerifier configured) = signer.getConfiguration();
        assertEq(publicKeyHash, key.hash);
        assertEq(address(configured), address(verifier));
    }

    function testFuzz_Proxy_AppendsConfigurationToCalldata(bytes32 publicKeyHash, address anyVerifier, bytes calldata data) public {
        address proxy = address(new SafeFalconSignerProxy(address(new EchoSingleton()), publicKeyHash, IFalconVerifier(anyVerifier)));
        (bool success, bytes memory seen) = proxy.call(data);
        assertTrue(success);
        assertEq(seen, abi.encodePacked(data, publicKeyHash, anyVerifier));
    }

    function test_Proxy_RejectsZeroSingleton() public {
        vm.expectRevert("singleton is the zero address");
        new SafeFalconSignerProxy(address(0), key.hash, verifier);
    }

    function test_Singleton_ReadsConfigurationFromCalldata() public view {
        SafeFalconSignerSingleton singleton = signerFactory.SINGLETON();
        (bool success, bytes memory result) =
            address(singleton).staticcall(abi.encodePacked(singleton.getConfiguration.selector, bytes32(uint256(0x1234)), address(0xabcd)));
        assertTrue(success);
        (bytes32 publicKeyHash, address configured) = abi.decode(result, (bytes32, address));
        assertEq(publicKeyHash, bytes32(uint256(0x1234)));
        assertEq(configured, address(0xabcd));
    }

    function test_Proxy_BubblesReverts() public {
        (bool success,) = address(signer).call(abi.encodeWithSignature("notAFunction()"));
        assertFalse(success);
    }

    // ---------------------------------------------------------------- signatures

    function test_IsValidSignature() public view {
        assertEq(signature.length, FalconLib.SIGNATURE_LENGTH);
        assertEq(signer.isValidSignature(MESSAGE, signature), ERC1271.MAGIC_VALUE);
    }

    function test_IsValidSignature_Legacy() public view {
        assertEq(signer.isValidSignature(MESSAGE_DATA, signature), ERC1271.LEGACY_MAGIC_VALUE);
        assertEq(signer.isValidSignature(bytes("another message"), signature), bytes4(0));
    }

    function testFuzz_IsValidSignature_RejectsOtherMessage(bytes32 message) public view {
        vm.assume(message != MESSAGE);
        assertEq(signer.isValidSignature(message, signature), bytes4(0));
    }

    function testFuzz_IsValidSignature_RejectsTamperedSignature(uint256 position, uint8 bit) public view {
        bytes memory tampered = signature;
        position = bound(position, 0, tampered.length - 1);
        tampered[position] ^= bytes1(uint8(2 ** (bit % 8)));
        assertEq(signer.isValidSignature(MESSAGE, tampered), bytes4(0));
    }

    function test_IsValidSignature_RejectsOtherLengths() public view {
        assertEq(signer.isValidSignature(MESSAGE, ""), bytes4(0));
        assertEq(signer.isValidSignature(MESSAGE, bytes.concat(signature, hex"00")), bytes4(0));
        bytes memory shorter = signature;
        assembly {
            mstore(shorter, sub(mload(shorter), 1))
        }
        assertEq(signer.isValidSignature(MESSAGE, shorter), bytes4(0));
    }

    function test_IsValidSignature_RejectsOtherKey() public {
        Key memory other = _key("another owner");
        bytes memory otherSignature = _signMessage(other, bytes.concat(FalconLib.MESSAGE_DOMAIN, MESSAGE));
        // with its own key, which is not the one of the signer
        assertEq(signer.isValidSignature(MESSAGE, _withKey(other, otherSignature)), bytes4(0));
        // and with the key of the signer, which did not sign
        assertEq(signer.isValidSignature(MESSAGE, _withKey(key, otherSignature)), bytes4(0));
    }

    /// What the key signs is the tag and the hash: its signature of the hash alone, or with another tag, is not
    /// a signature for a signer.
    function test_SignedMessageIsDomainTagged() public {
        assertEq(FalconLib.MESSAGE_DOMAIN, keccak256("SafeFalconSigner"));
        assertEq(signer.isValidSignature(MESSAGE, _withKey(key, _signMessage(key, abi.encodePacked(MESSAGE)))), bytes4(0));
        bytes memory otherTag = bytes.concat(keccak256("FalconSimpleAccount"), MESSAGE);
        assertEq(signer.isValidSignature(MESSAGE, _withKey(key, _signMessage(key, otherTag))), bytes4(0));
    }

    /// The verifier accepts the same signature, taken apart.
    function test_Verifier_AcceptsTheSignature() public view {
        bytes memory sig = signature;
        bytes memory salt = new bytes(40);
        uint256[] memory s2 = new uint256[](32);
        uint256[] memory ntth = new uint256[](32);
        for (uint256 i = 0; i < 40; i++) {
            salt[i] = sig[i];
        }
        for (uint256 i = 0; i < 32; i++) {
            uint256 word;
            assembly {
                word := mload(add(add(sig, 0x48), mul(i, 0x20)))
            }
            s2[i] = word;
            ntth[i] = key.publicKey[i];
        }
        assertTrue(verifier.verify(bytes.concat(FalconLib.MESSAGE_DOMAIN, MESSAGE), salt, s2, ntth));
        assertFalse(verifier.verify(abi.encodePacked(MESSAGE), salt, s2, ntth));
    }

    // ---------------------------------------------------------------- verifiers that misbehave

    function _answerWith(address aVerifier) internal returns (bytes4) {
        return ISigner(signerFactory.createSigner(key.hash, IFalconVerifier(aVerifier))).isValidSignature(MESSAGE, signature);
    }

    function test_Verifier_WithoutCodeIsRejected() public {
        assertEq(_answerWith(makeAddr("no code")), bytes4(0));
        assertEq(_answerWith(address(0)), bytes4(0));
    }

    function test_Verifier_RevertingIsRejected() public {
        assertEq(_answerWith(address(new RevertingVerifier())), bytes4(0));
    }

    function test_Verifier_MalformedResultIsRejected() public {
        assertEq(_answerWith(address(new AnsweringVerifier(32, 1))), ERC1271.MAGIC_VALUE, "true");
        assertEq(_answerWith(address(new AnsweringVerifier(32, 0))), bytes4(0), "false");
        assertEq(_answerWith(address(new AnsweringVerifier(32, 2))), bytes4(0), "2");
        assertEq(_answerWith(address(new AnsweringVerifier(64, 1))), bytes4(0), "two words");
        assertEq(_answerWith(address(new AnsweringVerifier(31, 1))), bytes4(0), "31 bytes");
        assertEq(_answerWith(address(new AnsweringVerifier(0, 1))), bytes4(0), "nothing");
    }

    // ---------------------------------------------------------------- a Safe

    /// A Safe 1.5.0 owned by the Falcon signer alone executes a transaction signed with the key.
    function test_Safe_ExecutesTransactionSignedWithFalcon() public {
        ISafe safe = ISafe(_create(_safeCode("SafeProxy"), abi.encode(safeSingleton)));
        safe.setup(_owners(address(signer)), 1, address(0), "", address(0), address(0), 0, payable(address(0)));
        vm.deal(address(safe), 1 ether);

        bytes32 safeTxHash = _transactionHash(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call);
        bytes memory signatures = _sign(key, address(signer), safeTxHash);

        // the signature of another hash is refused by the Safe
        vm.expectRevert("GS024");
        _execTransaction(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call, _contractSignature(address(signer), signature));

        assertTrue(_execTransaction(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call, signatures));
        assertEq(RECIPIENT.balance, 0.25 ether);
        assertEq(safe.nonce(), 1);

        // and not a second time
        vm.expectRevert("GS024");
        _execTransaction(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call, signatures);
    }

    /// A 2-of-2 Safe with an ECDSA owner: the two signatures, sorted by owner, the bytes of the contract signature
    /// after them.
    function test_Safe_ExecutesTransactionOfTwoOfTwoWithEcdsaOwner() public {
        (address eoa, uint256 eoaKey) = makeAddrAndKey("an owner with an ECDSA key");
        ISafe safe = ISafe(_create(_safeCode("SafeProxy"), abi.encode(safeSingleton)));
        safe.setup(_owners(eoa, address(signer)), 2, address(0), "", address(0), address(0), 0, payable(address(0)));
        vm.deal(address(safe), 1 ether);

        bytes32 safeTxHash = _transactionHash(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(eoaKey, safeTxHash);
        bytes memory falcon = _signHash(key, safeTxHash);
        bytes memory contractPart = abi.encodePacked(uint256(uint160(address(signer))), uint256(130), uint8(0));
        bytes memory ecdsaPart = abi.encodePacked(r, s, v);
        bytes memory signatures = eoa < address(signer)
            ? abi.encodePacked(ecdsaPart, contractPart, falcon.length, falcon)
            : abi.encodePacked(contractPart, ecdsaPart, falcon.length, falcon);

        assertTrue(_execTransaction(safe, RECIPIENT, 0.25 ether, "", ISafe.Operation.Call, signatures));
        assertEq(RECIPIENT.balance, 0.25 ether);
    }
}
