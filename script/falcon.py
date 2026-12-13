#!/usr/bin/env python3
"""An ETHFALCON signer for the tests, with the Python reference of ZKNOX (lib/ETHFALCON/pythonref): Falcon-512 with
the Keccak-based hash-to-point, the variant that `ZKNOX_ethfalcon` verifies.

    falcon.py key <seed>                 # the public key of a seed
    falcon.py sign <seed> <message>      # the public key, and the signature of a message
    (add --json for readable output; the default is ABI-encoded hex, for the tests)

The seed and the message are hex. The public key is the key in the NTT domain that the verifier takes, 32 words of
16 coefficients of 16 bits: a signer keeps the Keccak-256 hash of these 1024 bytes (`publicKeyHash` with --json).
The signature is 1064 bytes: the 40-byte salt, then the 32 words of `s2`. A signer takes
`signature || public key` (`signerSignature` with --json), where the message signed is `MESSAGE_DOMAIN || hash`
(64 bytes, see contracts/libraries/FalconLib.sol), the hash being the one the Safe has its owners sign.

It needs the Python environment of the reference (`make install-signer`).

THIS IS A SIGNER FOR TESTS: it is not constant time, takes the secret seed on the command line, and keeps the keys
it generates, secret part included, in build/falcon-keys (generating a key takes seconds).
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib", "ETHFALCON", "pythonref"))

from Crypto.Hash import keccak                                    # noqa: E402
from eth_abi import encode                                        # noqa: E402
from common import falcon_compact, q                              # noqa: E402
from falcon import HEAD_LEN, SALT_LEN, PublicKey, SecretKey, decompress   # noqa: E402
from keccak_prng import KeccakPRNG                                # noqa: E402
from ntrugen import ntru_gen                                      # noqa: E402
from polyntt.poly import Poly                                     # noqa: E402
from shake import SHAKE                                           # noqa: E402

N = 512
CACHE = os.path.join(ROOT, "build", "falcon-keys")


def prng(seed):
    xof = SHAKE.new(seed)
    xof.flip()
    return xof.read


def secret_key(seed):
    """The key of a seed: generated as lib/ETHFALCON/pythonref/sig_sol.py does, and kept for the next call."""
    path = os.path.join(CACHE, seed.hex() + ".json")
    if os.path.exists(path):
        with open(path) as f:
            polys = json.load(f)
    else:
        polys = [list(p) for p in ntru_gen(N, randombytes=prng(seed))]
        os.makedirs(CACHE, exist_ok=True)
        with open(path + f".{os.getpid()}", "w") as f:   # tests run in parallel: the file appears whole
            json.dump(polys, f)
        os.replace(path + f".{os.getpid()}", path)
    return SecretKey(N, polys)


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    as_json = len(args) != len(sys.argv) - 1
    if len(args) < 2 or args[0] not in ("key", "sign") or (args[0] == "sign") != (len(args) == 3):
        sys.exit(__doc__)
    seed = bytes.fromhex(args[1].removeprefix("0x"))
    sk = secret_key(seed)
    public_key = falcon_compact(Poly(sk.h, q).ntt())
    key_bytes = b"".join(w.to_bytes(32, "big") for w in public_key)
    key_hash = "0x" + keccak.new(digest_bits=256, data=key_bytes).hexdigest()
    if args[0] == "key":
        if as_json:
            print(json.dumps({"publicKeyHash": key_hash, "publicKey": "0x" + key_bytes.hex()}, indent=2))
        else:
            print(encode(["uint256[32]"], [public_key]).hex())
        return

    message = bytes.fromhex(args[2].removeprefix("0x"))
    # the randomness of the signature is derived from the seed and the message: the tests are reproducible
    sig = sk.sign(message, randombytes=prng(seed + b"_sign" + message), xof=KeccakPRNG)
    assert PublicKey(N, sk.h).verify(message, sig, xof=KeccakPRNG)
    salt = sig[HEAD_LEN:HEAD_LEN + SALT_LEN]
    s2 = decompress(sig[HEAD_LEN + SALT_LEN:], sk.sig_bytelen - HEAD_LEN - SALT_LEN, sk.n)
    s2_compact = falcon_compact([c % q for c in s2])
    signature = salt + b"".join(w.to_bytes(32, "big") for w in s2_compact)
    assert len(signature) == 1064
    if as_json:
        print(json.dumps({"publicKeyHash": key_hash, "publicKey": "0x" + key_bytes.hex(), "signature": "0x" + signature.hex(),
                          "signerSignature": "0x" + (signature + key_bytes).hex()}, indent=2))
    else:
        print(encode(["uint256[32]", "bytes"], [public_key, signature]).hex())


if __name__ == "__main__":
    main()
