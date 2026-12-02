# Virtual extensions

The virtual YubiHSM implements the published YubiHSM 2 protocol and also adds
the narrowly scoped extensions below. These additions exist for software-token
use cases and interoperability experiments. They do not imply that a physical
YubiHSM implements the same values or command forms.

| Extension | Discovery | Wire operation | Authorization |
| --- | --- | --- | --- |
| Authentication Key public projection | Support is learned by attempting the operation | `GetPublicKey` with object type `AuthenticationKey` | The Authentication Key must be visible in the session domain |
| X25519 | algorithm 56 | Existing asymmetric-key generate/import/public-key/`DeriveEcdh` commands | Existing generate, put, get-public-key and ECDH capabilities |
| Atomic prefixed ECDH with X9.63 KDF | Capability `derive-ecdh-kdf` (`0x38`) on the active Authentication Key and source key | `DeriveEcdhKdf` (`0x0c`), described in [prefixed ECDH derivation](prefixed-ecdh-derive.md) | `derive-ecdh-kdf` on both the session and source key, plus normal domain visibility |
| Direct RSAES-PKCS1-v1_5 secret-key wrapping | Presence of RSA and any actual virtual key algorithm | `GetRsaWrappedKey` and `PutRsaWrappedKey` with their normally nonzero hybrid-wrap selector fields set to zero | Existing `export-wrapped`/`import-wrapped` permissions; the source key also needs `exportable-under-wrap`, and delegated-capability/domain rules remain in force |
| X448 | algorithm 57 | Existing asymmetric-key generate/import/public-key/`DeriveEcdh` commands | Existing generate, put, get-public-key and ECDH capabilities |
| Ed448 | algorithm 58 | Existing asymmetric-key generate/import/public-key/`SignEddsa` commands | Existing generate, put, get-public-key and EdDSA-sign capabilities |
| Protected volatile derivation objects | Capability `session-objects` (`0x39`) on the active Authentication Key | `SessionObject` (`0x0b`), one envelope containing generation, ECDH, composition, derivation, controlled reads, AES-CMAC verification, and deletion | `session-objects` on the authenticated session; persistent ECDH and AES sources additionally require their ordinary operation capability and domain visibility |
| ML-DSA and ML-KEM | ML-DSA algorithms 59–61 and ML-KEM algorithms 62–64 | Existing asymmetric-key generation, seed import, public-key and object commands; `SignMlDsa` (`0x0d`), `EncapsulateMlKem` (`0x0e`), and `DecapsulateMlKem` (`0x0f`) | Existing generate/put/delete permissions plus `sign-ml-dsa` (`0x3a`), `encapsulate-ml-kem` (`0x3b`), or `decapsulate-ml-kem` (`0x3c`) on both the session and private-key object |
| RFC 10073 composite signatures | algorithms 68–70 | Asymmetric generation, full composite private import and public retrieval; `SignCompositeMlDsa` (`0x12`) | `sign-composite-ml-dsa` (`0x3f`) on both session and private object |
| Concrete hybrid PQ/T KEMs | algorithms 65–67 | Existing asymmetric-key generation, 32-byte seed import, public-key and object commands; `EncapsulateHybridKem` (`0x10`) and `DecapsulateHybridKem` (`0x11`) | Existing generate/put/delete permissions plus `encapsulate-hybrid-kem` (`0x3d`) or `decapsulate-hybrid-kem` (`0x3e`) on both the session and private-key object |

## Command hierarchy

The wire protocol has two levels. The ordinary top-level registry contains the
published YubiHSM commands plus eight virtual commands in the
`0x0b`–`0x12` range:

| Code | Command | Role |
| --- | --- | --- |
| `0x0b` | `SessionObject` | Namespace for operations on volatile protected objects |
| `0x0c` | `DeriveEcdhKdf` | One-shot prefixed ECDH and X9.63 derivation |
| `0x0d` | `SignMlDsa` | ML-DSA signing |
| `0x0e` | `EncapsulateMlKem` | ML-KEM encapsulation |
| `0x0f` | `DecapsulateMlKem` | ML-KEM decapsulation |
| `0x10` | `EncapsulateHybridKem` | Concrete hybrid PQ/T KEM encapsulation |
| `0x11` | `DecapsulateHybridKem` | Concrete hybrid PQ/T KEM decapsulation |
| `0x12` | `SignCompositeMlDsa` | RFC 10073 composite ML-DSA/ECDSA signing |

There is no generic extension dispatcher and no command-code negotiation.
Clients learn algorithms through the algorithm list and authorization through
object capabilities. Unsupported top-level codes receive the ordinary invalid
command response.

`SessionObject` is the only nested namespace. Its first payload byte selects
the operation and the remainder uses that operation's own request format. It
is an explicit family of commands rather than a modifier that can be placed in
front of any ordinary command. Volatile handles, output policy, and atomic
object creation require different payloads and responses from persistent
objects.

A nested operation reuses an ordinary command number only when the action has
the same meaning: generate an asymmetric key (`0x46`), derive ECDH (`0x57`),
or delete an object (`0x58`). Session-only transforms use their own nested
values `0x01`–`0x07`. Future operations that produce or consume volatile
handles belong in this namespace; operations that return ordinary wire data
and have independent authorization remain top-level commands. Reusing a number
does not imply that the nested payload equals the ordinary command payload.

Capabilities follow the same boundary. `session-objects` authorizes entry to
the namespace, while a persistent source must also permit its ordinary
operation. ML-DSA signing, ML-KEM encapsulation and decapsulation, concrete
hybrid KEM encapsulation and decapsulation, and prefixed ECDH retain separate
capabilities because they are independently grantable sensitive operations.

## Firmware profiles

The compiled firmware profile defines what the virtual device itself exposes
over the YubiHSM protocol. It does not describe PKCS #11 mechanisms assembled
by a client module or software session objects held outside the device.
The complementary
[firmware and provider capability model](https://github.com/qpernil/pkcs11rs/blob/master/docs/yubihsm-capability-layers.md)
documents those separate layers.

There are three deployment profiles:

| Cargo feature | Algorithms and commands | Purpose |
| --- | --- | --- |
| `firmware-yubihsm2` | Algorithms 1–55 and the YubiHSM 2-compatible command surface | Exercise physical-device compatibility without virtual extension commands |
| `firmware-protected-derivation` | Baseline plus `SessionObject` and `DeriveEcdhKdf` | Keep client-side SCP11 ephemeral keys and intermediate agreements inside the device |
| `firmware-full` | Protected-derivation profile plus X25519, X448, Ed448, ML-DSA, ML-KEM, concrete hybrid PQ/T KEMs, RFC 10073 composite signatures, and direct RSA wrapping | Fully featured virtual deployments and interoperability experiments |

`firmware-full` is the default. Every profile includes the ordinary authenticated,
encrypted YubiHSM session protocol. `firmware-protected-derivation` names
additional device-side derivation commands and protected volatile objects,
not a choice between SCP03 and SCP11. These extensions can protect the
ephemeral keys and intermediate agreements used by an SCP11 client.

Build either restricted profile explicitly:

```sh
cargo build --no-default-features --features firmware-yubihsm2
cargo build --no-default-features --features firmware-protected-derivation
```

The USB worker, I2C frontend, qualification binary, core, and embedded
connector all forward these same profile names. A connector firmware feature
also enables its embedded persistent runtime.

Two core and connector features are reserved for tests:
`test-firmware-prefixed-ecdh` and `test-firmware-session-objects`. Each exposes
only one protected-derivation extension so CI can verify the client's strongest-to-
weakest path selection. They are not deployment profiles.

This configurability has three purposes. The baseline catches accidental use
of virtual commands when testing physical compatibility. The protected-derivation
profile provides the smallest extension that improves protection of client
credentials. The full profile keeps post-quantum and other experimental
algorithms available without implying that physical firmware implements them.

Device information, command-audit option `0x03`, algorithm-toggle option
`0x04`, and extension capability bits returned by `GetObjectInfo` are filtered
to the compiled firmware profile, including after a state file created by a
different profile is restored. Clients select extensions from active
Authentication Key and source-object capabilities without algorithm marker
values or trial commands.

Extension response codes are the normal request code with bit 7 set. No legacy
aliases or alternate dispatch command exist.

## Post-quantum commands

ML-DSA-44, ML-DSA-65, and ML-DSA-87 use algorithm identifiers 59, 60, and
61. ML-KEM-512, ML-KEM-768, and ML-KEM-1024 use identifiers 62, 63, and 64.
The algorithm identifiers and commands are virtual extensions. Clients expose
the corresponding mechanisms only when the device advertises one or more of
algorithms 59–64. Physical YubiHSM firmware does not advertise those algorithms.

The existing `GenerateAsymmetricKey`, `PutAsymmetricKey`, `GetPublicKey`,
`GetObjectInfo`, listing, deletion, and persistence paths apply unchanged.
Standalone private-key imports carry a raw seed, expanded FIPS 204/203 key,
or seed followed by the expanded key. The algorithm and exact payload length
select the representation: ML-DSA seeds have 32 bytes and expanded keys have
2,560/4,032/4,896 bytes; ML-KEM seeds have 64 bytes and expanded keys have
1,632/2,400/3,168 bytes. Combined payload lengths are their sums.
The shared software-key-core constructors validate encoding, key-pair
consistency, and an exact seed/expanded match before object-store mutation.
Concrete hybrid imports retain one inseparable 32-byte seed for both components.

Persistence keeps the original seed when known, otherwise the expanded key,
in the existing protected private-material record. Restoration uses the same
shared constructors. Existing seed records remain readable. Runtime equality
compares complete ML-KEM private encodings, including the rejection secret,
so distinct seedless keys cannot compare equal merely because both lack seeds.
`GetPublicKey` returns the algorithm byte followed by the raw FIPS public-key
encoding. Object metadata records the logical seed length regardless of the
stored representation, while private material stays
inside the HSM object and secure session.

`SignMlDsa` (`0x0d`) has this request body:

```text
key id          u16, big endian
hedge mode      u8   (0 deterministic, 1 randomized required, 2 randomized preferred)
prehash         u8   (0 pure; otherwise NIST hash OID final arc)
context length  u8
context         context length bytes
input           remaining bytes (message for pure; digest for prehash)
```

`0` selects pure ML-DSA. Prehash identifiers use the final arc of the NIST hash OID: `1` SHA-256, `2` SHA-384, `3` SHA-512, `4` SHA-224, `7` SHA3-224, `8` SHA3-256, `9` SHA3-384, `10` SHA3-512, `11` SHAKE128 (32 bytes), and `12` SHAKE256 (64 bytes). Other values are rejected.

Hashing is performed by the caller. The device validates the digest length and constructs the FIPS 204 HashML-DSA domain separator, context, and hash OID before signing. Input length is implicit in the request remainder. All clients must use the explicit prehash field, including pure requests.

The PKCS #11 module supports both client-prehashed generic `CKM_HASH_ML_DSA`
and hash-specific mechanisms which hash message parts on the host. They share
this request format. The shared-core [published KAT suite](https://github.com/qpernil/software-key-core/blob/main/docs/known-answer-tests.md)
checks FIPS 203/204 across all parameter sets; pkcs11rs provider tests cover
single-part/multipart calls through the virtual YubiHSM secure channel.

Its response is the raw FIPS 204 signature. The context is limited to 255
bytes by the one-byte length and FIPS 204. ML-DSA-87 signatures are 4,627 bytes,
so a secure response crosses the former 3,136-byte transport ceiling.

`EncapsulateMlKem` (`0x0e`) takes exactly the big-endian key ID. Its response is
the parameter-set ciphertext followed by the 32-byte shared secret.
`DecapsulateMlKem` (`0x0f`) takes the big-endian key ID followed immediately by
exactly one parameter-set ciphertext and returns the 32-byte shared secret.
Both results travel inside the authenticated and encrypted YubiHSM session.

### Concrete hybrid PQ/T KEMs

The provisional implementation is pinned to
`draft-irtf-cfrg-concrete-hybrid-kems-04` (6 July 2026), with the CG framework
from `draft-irtf-cfrg-hybrid-kems-12`. It uses FIPS 203 ML-KEM, FIPS 202
SHAKE256 and SHA3-256, SEC 1 version 2.0 uncompressed P-256/P-384 points, and
RFC 7748 X25519. `MLKEM768-X25519` is the X-Wing construction specified by
`draft-connolly-cfrg-xwing-kem-10`. Algorithm `65` is
`MLKEM768-P256`, `66` is `MLKEM768-X25519` (X-Wing), and `67` is
`MLKEM1024-P384`. Their combined public-key lengths are respectively 1249,
1216, and 1665 bytes; ciphertext lengths are 1153, 1120, and 1665 bytes. All
public encodings are `ek_PQ || ek_T`, all ciphertexts are `ct_PQ || ct_T`, and
all command results are the draft's 32-byte SHA3-256 combined secret.

The private object contains only the draft's 32-byte decapsulation seed. Both
component keys are derived inside the object, so neither can be addressed or
used independently. `PutAsymmetricKey` imports exactly this seed;
`GenerateAsymmetricKey` creates it atomically; `GetPublicKey` returns
`algorithm || ek_PQ || ek_T`. Cross-use through ML-KEM, ECDH, or a different
hybrid algorithm is rejected as invalid data.

`EncapsulateHybridKem` (`0x10`) takes a two-byte big-endian object ID and
returns `ct_PQ || ct_T || ss`. `DecapsulateHybridKem` (`0x11`) takes the object
ID followed by the construction-specific ciphertext and returns the 32-byte
secret. Wrong request or ciphertext lengths return `WRONG_LENGTH`; wrong
object algorithms, malformed traditional points, and non-contributory X25519
inputs return `INVALID_DATA`.

Generated hybrid objects can be attested through the existing
`SignAttestationCertificate` command. The provisional SubjectPublicKeyInfo
algorithm OIDs are `1.3.6.1.4.1.41482.12.1`, `.12.2`, and `.12.3` in the same
algorithm order, with absent parameters and the raw combined public encoding
in the BIT STRING. These private OIDs make no compatibility claim for physical
YubiHSM firmware.

### RFC 10073 composite ML-DSA signatures

Algorithms 68, 69 and 70 identify `id-MLDSA44-ECDSA-P256-SHA256`,
`id-MLDSA65-ECDSA-P384-SHA512` and `id-MLDSA87-ECDSA-P384-SHA512` respectively.
They are available only in `firmware-full`. The shared software-key-core
implementation owns both independently generated private components; callers
cannot select either component as a standalone key.

Generation and import reuse the asymmetric-object commands. Import and
persistence use the complete RFC private encoding: 32-byte ML-DSA seed followed
by DER ECPrivateKey with its named curve present and its publicKey absent.
These values and the reported object lengths are 83, 96 and 96 bytes. Public
retrieval returns the algorithm byte followed by the combined public value,
with lengths 1377, 2049 and 2689 bytes. Generated-key attestation uses standard
composite SPKI OIDs `1.3.6.1.5.5.7.6.40`, `.46` and `.49`, with absent parameters.

`SignCompositeMlDsa` (`0x12`) requires capability `0x3f`. Its request layout is
`key-id (u16 BE) | hedge-mode | prehash-id | context-length | context | PH(M)`.
Hedging has the same 0/1/2 meanings as `SignMlDsa`. Algorithm 68 requires
prehash `1` (SHA-256, 32 bytes); algorithms 69 and 70 require prehash `3`
(SHA-512, 64 bytes). Other prehash selections are rejected, even when their
output length matches. Contexts are limited to 255 bytes. Malformed digest
lengths return WrongLength; mismatched algorithms or suite hash selections
return InvalidData. Session/object authorization is checked before signing.

The device builds the RFC prefix/label/context message representative and
performs both private signatures inside the HSM. The response concatenates the
fixed-width ML-DSA signature and DER ECDSA signature. Maximum lengths are 2492,
3413 and 4731 bytes; actual ECDSA lengths vary. ML-DSA uses pure signing with
the suite label as its FIPS context; this is distinct from HashML-DSA.
ECDSA signing is deterministic. Verification requires both components and is
performed by the consumer using the combined public value.

Offline device tests cover generation, private import, public retrieval,
combined signing, authorization, suite hash rejection, persistence and generated
key attestation. Shared-core tests verify the RFC Appendix E signatures,
encodings and self-signed certificates. PKCS11RS maps these algorithms to its
[composite PKCS #11 mechanisms](https://github.com/qpernil/pkcs11rs/blob/master/docs/post-quantum-hybrid-signatures.md).

## Protected volatile derivation objects

The `SessionObject` command lets a client run a chainable derivation graph while
keeping long-term credentials and raw agreements behind the device boundary.
Final working keys may be read once for local message encryption and MAC.

Every request begins with a nested operation byte. Operations that have an
ordinary object equivalent reuse its command code: `GenerateAsymmetricKey`
(`0x46`) generates a P-256 private object, `DeriveEcdh` (`0x57`) creates an
agreement object, and `DeleteObject` (`0x58`) deletes a handle. Session-only
operations use `0x01` read, `0x02` verify AES-CMAC, `0x03` concatenate key,
`0x04` concatenate data, `0x05` extract bits, `0x06` SHA-256, and `0x07`
SP 800-108 counter KDF using AES-CMAC. These values are nested operations,
not independently advertised top-level commands.

Creation operations carry output flags after the nested operation. Bit 0
permits reading, bit 1 permits use as a derivation source, and bit 2 permits
AES-CMAC verification. Derived output then specifies kind (generic secret 1 or
AES 2) and a big-endian `u16` length. P-256 generation instead specifies
algorithm 12 after the flags. Sources are a volatile 64-bit handle (tag 0), a
persistent asymmetric-object ID (tag 1), or a persistent symmetric-object ID
(tag 2). Generated or derived outputs are inserted atomically.

Every envelope request requires `session-objects` in the secure session. A
persistent asymmetric ECDH source also requires `derive-ecdh` on the session
and object, plus normal domain visibility. A persistent symmetric counter-KDF
source similarly requires `encrypt-ecb`; a volatile source requires its derive
flag. Reads require the readable flag. Verification requires an AES object with
the verify flag and accepts CMAC lengths from 1 through 16 bytes.

Each secure session holds at most 64 objects. Handles are random, nonzero
64-bit values and are never persisted or valid in another secure session.
Session close, timeout, authentication replacement or failure, reset, and
protocol invalidation destroy the objects and zeroize secret values. Explicit
deletion requires only a valid owning session and handle.

## Direct PKCS #1 key wrapping

The direct RSA extension wraps only symmetric key material. The wrapping
object is an RSA Public Wrap Key and the unwrapping object is the corresponding
RSA Wrap Key. It does not serialize an asymmetric private key or a complete
YubiHSM object.

No new command or capability is introduced. The reserved zero selector values
distinguish direct RSAES-PKCS1-v1_5 from the physical protocol's RSA-OAEP plus
AES-KWP hybrid format. Clients expose this form only when RSA and at least one
actual virtual key algorithm are present. The direct operation is rejected
while the virtual device's FIPS-mode option is enabled.
