# Safe Falcon Signer

A post-quantum, lattice-based owner for [Safe](https://safe.global) accounts: a signature validator that verifies
Falcon-512 signatures, in the style of the
[Safe passkey module](https://github.com/safe-fndn/safe-modules/tree/main/modules/passkey). Signatures are verified
by [ZKNOX's ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) verifier, the one that the Ethereum Foundation's
[Kohaku](https://github.com/ethereum/kohaku/tree/master/packages/pq-account) account uses.

> **Experimental. Not audited. Do not use in production.** The verifier is not audited either.

**ETHFALCON is not the Falcon of NIST.** It is Falcon-512 with a Keccak-based hash-to-point in place of SHAKE256,
which makes it cheaper in the EVM. Standard Falcon signers, hardware keys and passkeys do not produce its signatures.

## Contracts

| Contract | |
| --- | --- |
| `SafeFalconSignerFactory` | Creates a signer for a public key, at an address that follows from the key (CREATE2), and verifies for a signer that is not created yet |
| `SafeFalconSignerProxy` | A signer: an owner of a Safe, with the hash of its key and its verifier in its code |
| `SafeFalconSignerSingleton` | What the signers delegate to: ERC-1271, both forms of `isValidSignature` |
| `4337/SafeFalconSharedSigner` | One signer for all Safes, which keeps the key of each Safe in the Safe's storage: for the first user operation of a Safe (ERC-4337), where a signer of the factory would have to exist before |
| `libraries/FalconLib` | The verification |
| `lib/ETHFALCON/src/ZKNOX_ethfalcon.sol` | The verifier, a submodule at commit `16df086`, unchanged |

A Safe (tested with 1.5.0) has a signer as an owner. It calls the signer's `isValidSignature` with the hash of what
it executes, as it does for any contract owner.

### What is signed, and what a signature is

The key signs the 64 bytes

    MESSAGE_DOMAIN (32 bytes) || hash (32 bytes)

where `hash` is what the Safe has its owners sign (a Safe transaction hash, or the operation hash of the
Safe4337Module), and `MESSAGE_DOMAIN` is `keccak256("SafeFalconSigner")`. The verifier binds no domain: the tag keeps
a signature for a signer from being one for another protocol that signs 32-byte hashes with the same key.

The signature that a signer takes is 2,088 bytes:

    salt (40 bytes) || s2 (32 words) || public key (32 words)

`salt || s2` is the ETHFALCON signature in the encoding of ZKNOX (16 coefficients of 16 bits a word), and the public
key is the key in the NTT domain in the same encoding. A signer keeps the Keccak-256 hash of these 1,024 bytes
(`publicKeyHash`), not the key: 32 words of code or storage cost more to create than the calldata of the key costs a
signature, and several times that on a chain that prices new state higher (EIP-8037). An invalid signature is never
a revert: `isValidSignature` returns zero.

A signer names its verifier. The verifier of a signer cannot change: a Safe moves to another one (the precompiles of
[EIP-8052](https://eips.ethereum.org/EIPS/eip-8052), behind a contract with this interface, once they exist) by
replacing its owner with a signer of the same key that names it, or by configuring the shared signer again.

### Gas

Measured by `make bench`. The calls are their execution, the accounts warm; the user operations are what the
EntryPoint v0.7 charges, with a `preVerificationGas` of 200,000.

| | Gas |
| --- | --- |
| `createSigner` | 90,469 |
| `isValidSignature`, signer | 1,346,003 |
| `isValidSignature`, shared signer | 1,347,474 |
| `Safe.execTransaction`, ETH transfer | 1,424,546 |
| User operation, existing Safe, signer | 1,715,239 |
| User operation, existing Safe, shared signer | 1,644,761 |
| User operation that creates the Safe, shared signer | 1,997,722 |

Nearly all of it is the verifier: it is what a precompile would remove.

## Limits

- The verifier is 1.35 million gas a signature, some 16 times a leanSPHINCS verification. These signers are worth
  their cost only if a Falcon precompile arrives.
- A hash of 32 bytes is what a Safe gives its owners to sign, so collisions are bound by 128 bits whatever the
  signature scheme.
- Bundlers trace the validation of every operation. Tracing this one with geth's JavaScript tracer takes about 5
  seconds, which is geth's default timeout for a trace (see the bundler tests).
- The contracts must not be built with the compiler's IR pipeline (`via_ir`): the GAS opcode of the call to the
  verifier is then no longer the instruction before the call, and bundlers refuse the user operations (ERC-7562,
  OP-012). The bundler tests check the build.
- Signing Falcon safely is hard (it samples Gaussians in floating point). The signer here is a reference in Python,
  for tests.

## Build and test

    git submodule update --init --recursive
    make install-signer      # the Python environment of the ETHFALCON reference, which signs in the tests
    forge build
    forge test

The tests run against the official builds of Safe 1.5.0, the EntryPoint v0.7 and the Safe4337Module v0.3.0
(`test/fixtures`), and sign with the Python reference of ETHFALCON through `script/falcon.py` (`vm.ffi`). Another
Python than the one `make install-signer` installs can be named with `FALCON_PYTHON`.

### Against a bundler

    test/bundler/run.sh      # needs Docker, Foundry, curl, python3 and the Python signer

sends user operations of Safes to the [Voltaire](https://github.com/candidelabs/voltaire) bundler v3.1.3 on a local
geth chain. The bundler is not in its `--unsafe` mode: it checks the validation rules of ERC-7562 on every
operation. It includes the operation that creates a Safe owned by a signer that exists, the one that follows, and
the one that creates a Safe owned by the shared signer; it refuses the one of a Safe whose signer does not exist yet.

`run.sh` changes one line of Voltaire v3.1.3 in the container before the tests: it names no timeout for its trace of
the validation, so geth stops it after 5 seconds, which a Falcon verification sometimes takes. The trace is given 60
seconds.

## Signing

    python script/falcon.py key <seed> --json              # the public key and its hash
    python script/falcon.py sign <seed> <message> --json   # and the signature of a message

with the Python of `make install-signer` (`lib/ETHFALCON/pythonref/myenv/bin/python`). The seed and the message are
hex; the message is `MESSAGE_DOMAIN || hash`, and `signerSignature` in the output is what a signer takes. For a Safe,
it goes in a contract signature. It is for tests: it takes the secret seed on the command line and keeps generated
keys in `build/falcon-keys`.

## Deployment

The contracts are deployed through the deterministic deployment proxy, at the same addresses on every chain, and
those that are deployed already are skipped. Copy `.env.example` to `.env`, fill it in, and:

    source .env
    forge script script/Deploy.s.sol --rpc-url $RPC_URL                                         # a dry run
    forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast  # the deployment

`VERIFIER` names a verifier that is deployed already, such as Kohaku's on Sepolia
(`0x328C56D41FeEA925c718D1ebBEDd5481E363de9C`), in place of deploying the one of this build.

## Acknowledgements

- **[ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON)**, of ZKNOX: the Falcon-512 verifier with a Keccak-based hash-to-point, and its reference signer.
- **The [Safe passkey module](https://github.com/safe-fndn/safe-modules/tree/main/modules/passkey)**, of Safe: the signer proxy, singleton, factory and shared signer that these contracts follow.

## License

LGPL-3.0, as the Safe passkey module that the contracts follow. The ETHFALCON verifier is under the MIT license.
