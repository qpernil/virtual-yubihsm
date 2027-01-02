# Virtual YubiHSM

[![CI](https://github.com/qpernil/virtual-yubihsm/actions/workflows/ci.yml/badge.svg)](https://github.com/qpernil/virtual-yubihsm/actions/workflows/ci.yml)

`virtual-yubihsm` is a software implementation of the YubiHSM 2 device
protocol. It can run behind the USB gadget worker, the experimental I2C target,
or the persistent devices built into `pkcs11rs-connector`, and its core can be
used directly by tests.

It is a software compatibility test double, not a security device. Keys on a
general-purpose computer or Raspberry Pi do not have the tamper, extraction, or
side-channel protections of a physical YubiHSM. The protocol/device core is
deliberately independent of USB, FunctionFS, HTTP connector, and
process-supervision concerns.

The [documentation index](docs/README.md) links the deployment,
qualification, persistence, wire-format, and virtual-extension references.
Implementation provenance and the independent compatibility boundary are
recorded in [PROVENANCE.md](PROVENANCE.md).

Rust 1.95 or newer is required for the core, USB worker, I2C frontend, and
qualification tools. CI checks this minimum alongside stable Rust.

## Architecture

```text
host connector
    |
    | YubiHSM frames
    v
transport adapter (FunctionFS / I2C / HTTP / tests)
    |
    v
virtual-yubihsm-core
    |-- SCP03-style symmetric authentication
    |-- SCP11-style P-256 authentication
    |-- shared SCP03-style secure message channel
    |-- session authorization snapshot
    |-- object store, options, and chained audit log
    |-- versioned durable CBOR state (sessions stay volatile)
    |-- optional shared persistent runtime for deployed frontends
    v
software-key-core (path dependency)
```

`software-key-core` owns reusable software keys and cryptographic
computations: asymmetric generation/signing/agreement, RSA encodings,
standard X.509 signing/SPKI adapters, AES/CMAC/CCM/KWP, SCP03-style primitives,
X9.63 derivation, and the Yubico password KDF. `virtual-yubihsm-core` owns
command decoding, capabilities, delegated capabilities, domains, object
lifecycle and persistence, sessions, counters, audit policy, and device error
mapping. This keeps the cryptography shared without making either the HSM
protocol or its authorization model a dependency of other consumers.

Commands with the same wire layout share a typed request structure and a
borrowing `Decode` implementation. Command-specific authorization and validation
remain separate. The shared reader performs bounds checks, big-endian
integer reads, fixed-array reads, length-delimited slices, and final trailing
data rejection. Request implementations therefore mirror the published field
order while command handlers operate on named fields. Serde remains reserved
for durable CBOR state, whose self-describing data model fits it better than
the positional command protocol.

RSA generation and private import use the shared
[`software-key-core` RSA boundary](https://github.com/qpernil/software-key-core/blob/main/docs/rsa-key-validation.md).
It validates factor primality, ranges, separation and exponent consistency,
recalculates CRT parameters, and performs a pairwise test. Public-only imports
retain SP 800-89 partial validation. Supported algorithms and the fixed RSA
exponent 65537 remain protocol policy. Wrapped private imports normalize their
prime-factor representation; supplied CRT values are discarded. Trusted
persistence restoration does not repeat import validation.

Ed25519 and Ed448 private imports accept 32-byte and 57-byte seeds respectively.
Public-point validation and signature verification use the shared
[Edwards validation policy](https://github.com/qpernil/software-key-core/blob/main/docs/edwards-key-validation.md),
including weak-key rejection and canonical encodings. Seed bytes are expanded
to private scalars and public keys internally.

Standalone ML-DSA/ML-KEM imports accept seeds, expanded private keys, and
consistent seed-plus-expanded pairs through shared software-key-core validation.
Persistence retains the seed when available and the expanded key otherwise;
existing seed records remain readable. Standalone ML-DSA signs a 64-byte
external μ. Composite signatures take the suite digest and context. Both
allow clients to stream the message locally. See [PQC wire formats](docs/virtual-extensions.md#post-quantum-commands).

The in-memory object store keeps private asymmetric keys in their typed
runtime form. Generation and import parse once; RSA CRT precomputation,
Ed25519/Ed448 expansion, EC validation, and X25519/X448 construction are therefore not
repeated by each command. Signing and agreement borrow the stored key directly.
The static P-256 device identity follows the same rule.

Runtime objects are deliberately distinct from persistence and wrapped-object
DTOs. A snapshot converts typed keys to the established compact material
(RSA `p || q`, EC scalar, Ed25519/Ed448 seed, or X25519/X448 scalar), while wrapped
asymmetric objects use PKCS#8. Restore decodes every DTO into a typed key and
rejects the entire image if any key is invalid, before accepting commands.
Private runtime keys use zeroizing storage. The core wipes its snapshot buffers,
wrapped-object plaintext and decrypted session frames on drop. Callers own
any copies they make.

The default core is a synchronous in-memory device. Its optional
`persistent-runtime` feature owns the state-file lock, restoration or factory
bootstrap, mutation accounting, immediate or batched persistence, session
cleanup, and final flush used by the USB, I2C, and embedded-connector
frontends. Generic locking and durable-write scheduling come from
[`durable-state`](https://github.com/qpernil/software-key-core/tree/main/crates/durable-state); state format and lifecycle remain here.
Those frontends retain their distinct transport loops and do not carry
independent copies of the durable device lifecycle.

The core also runs directly inside `pkcs11rs-connector` as an embedded virtual
device, using this same persistent runtime as the USB and I2C frontends.
See the [built-in connector integration](docs/pkcs11rs-connector-integration.md).
The deliberate differences from physical firmware are catalogued in
[virtual extensions](docs/virtual-extensions.md).
Three compile-time firmware profiles keep the device identity explicit. The
default `firmware-full` profile enables every virtual extension;
`firmware-protected-derivation` enables only the protected client-authentication
extensions, and `firmware-yubihsm2` provides the physical-compatible baseline.
See [virtual extensions](docs/virtual-extensions.md#firmware-profiles) for the
motivation and exact surfaces.
The [object-info length contract](docs/object-info-lengths.md) records the
compatibility rules for reported object sizes.
The virtual `derive-ecdh-kdf` command maps to
`CKM_PKCS11RS_PREFIXED_ECDH_DERIVE` as documented in
[prefixed ECDH derivation](docs/prefixed-ecdh-derive.md).

The [experimental I2C transport](docs/i2c.md) exposes the same core through the Raspberry Pi
BSC target driver. It requires an active-low READY GPIO and supports staged header/payload reads, unprivileged target
operation, and a network-less systemd deployment.

An authenticated session receives exactly the Authentication Key object's:

- capabilities — operations that the session may request;
- delegated capabilities — the maximum capabilities that objects created or
  imported by the session may receive; and
- domains — the maximum domain set for newly created objects and the domain
  intersection used to find existing objects.

Using an existing object requires the command capability on the session, the
operation capability on the object, and at least one shared domain. Creating an
object additionally requires all requested domains and capabilities to be
within the session's domain and delegated-capability ceilings. Deletion is the
exception: it requires the type-specific delete capability on the session and a
shared domain, but does not require the target object to authorize its own
deletion.

## Native protected derivation for SCP03/SCP11

The [cross-repository plan](https://github.com/qpernil/pkcs11rs/blob/master/docs/scp-key-provider/README.md)
uses this device to protect long-term credentials and agreement inputs during
client-side SCP derivation. The client reads the final channel working keys
once, then performs encryption, decryption, and MAC locally. There is no
message-crypto placement option or per-message provider round trip.

The actor is the SCP client in pkcs11rs; its derivation provider is independent
of the target receiving protected commands. The target performs its own end of
secure messaging. YubiHSM has no DEK: key imports travel inside the channel.
The [operation matrix](https://github.com/qpernil/pkcs11rs/blob/master/docs/scp-key-provider/operation-matrix.md)
records the YubiHSM and separate GlobalPlatform card profiles.

The client implements symmetric/asymmetric derivation through the ergonomic
`Pkcs11Auth` Rust session API, sharing handlers with the public C exports.
Preparation supplies either a temporary software slot for direct credentials
or a view of an existing PKCS #11 slot with its backend, objects, and authorization
shared. The derivation code uses the same session API in both cases, followed
by local working-key storage and crypto. Configured provider selection uses the
[named credential resolver](https://github.com/qpernil/pkcs11rs/blob/master/docs/scp-key-provider/credential-lookup.md).
A symmetric credential consists of two protected AES-128
objects labelled `<name>.enc` and `<name>.mac`; an asymmetric credential is a
P-256 private key. The same AES-pair binding is used for software and native
sources. Counter KDF operates directly on each AES handle, including physical
YubiHSM keys, without exporting or splitting long-term values. The prepared-session
pair resolver uses the short label suffixes to distinguish roles.

Capability `session-objects` provides bounded volatile P-256,
generic-secret, and AES objects. A single `SessionObject` envelope supports P-256
generation and ECDH, key/data concatenation, bit extraction, SHA-256, SP
800-108 counter KDF, AES-CMAC verification, explicit reads, and deletion.
Long-term credentials remain ordinary persistent P-256 or AES objects; raw ECDH
results and other intermediates can remain non-readable. Final outputs must
explicitly permit value reads from creation. The commands reuse
software-key-core with the same capability and domain checks as persistent
objects and create each output atomically.

Volatile objects have random 64-bit handles, a limit of 64 objects per secure
session, and no durable representation. Closing, expiring, replacing, or
invalidating that secure session destroys them. A handle is meaningful only in
its owning secure session. Native traces can therefore distinguish protected
agreement and derivation from a policy-permitted final working-key read without
writing channel intermediates to NVM.
After those reads, provider removal cannot revoke the client's working bytes;
the target channel owns their lifetime and zeroizes them on close or failure.

The pkcs11rs public PKCS #11 tests exercise the native operation graph,
including cross-session visibility inside one slot, policy denial,
secure-session recreation, stale-handle invalidation, cleanup, and
readable-output fallback for software-only operations. Cross-HSM authentication
tests cover session-object, prefixed-ECDH, basic-ECDH, and rejected-policy
selection. A virtual device exercises a real protocol and
authorization boundary without claiming physical tamper resistance. See
[protected-key composition](docs/prefixed-ecdh-derive.md#native-protected-key-derivation).

## Supported protocol

`SIGN ECDSA` accepts 20, 28, 32, 48, 64 or 66 bytes, limited by the key's
field width. Send SHA-512 as 64 bytes without left padding. For keys in
`STATE_DIRECTORY/yubihsm-<serial>.cbor`, check every signer and replica
against [RUSTSEC-2026-0662](https://rustsec.org/advisories/RUSTSEC-2026-0662.html).
If an affected build may have signed a prehash of at least 66 bytes
deterministically with a P-521 key, stop all signers using that key. Upgrade,
generate a replacement and revoke the old credential before resuming.

- wire frame parsing and documented device errors;
- device information, storage information, pseudo-random, reset, close and
  session management;
- symmetric SCP03-compatible handshake and encrypted message exchange;
- asymmetric P-256 ECDH authentication with receipt and the common encrypted
  message exchange;
- 16 concurrent secure sessions with the physical device's 30-second
  inactivity timeout; every valid session command refreshes its deadline after
  command execution and response encryption, so processing time is not idle time;
- public-key retrieval for asymmetric P-256 Authentication Keys, a deliberate
  virtual extension over firmware that rejects `GET PUBLIC KEY` for that object
  type;
- capability, delegated-capability and domain authorization;
- Authentication Key create/change and Opaque object lifecycle;
- list/get-info/delete object behavior with cross-domain hiding;
- RSA-2048/3072/4096 import and generation, public projection, PKCS #1 v1.5
  and PSS signing, and PKCS #1 v1.5 and OAEP decryption;
- P-224/P-256/P-384/P-521, secp256k1, Brainpool P-256/P-384/P-512 and
  Ed25519 import/generation, public projection, ECDSA, EdDSA and raw ECDH;
- X25519 and X448 key import/generation, public projection and contributory key
  agreement as virtual extension algorithms;
- Ed448 key import/generation, public projection, and EdDSA signing as a
  virtual extension algorithm;
- atomic prefixed ECDH plus mandatory X9.63 derivation under a separate
  `derive-ecdh-kdf` capability, allowing a static authentication key to derive
  session-specific material without exposing its reusable raw ECDH secret;
- bounded protected session objects for P-256 ECDH, key/data composition,
  extraction, SHA-256 and SP 800-108 counter derivation, AES-CMAC verification,
  policy-controlled reads, and explicit deletion;
- HMAC SHA-1/SHA-256/SHA-384/SHA-512 import/generation/sign/verify;
- AES-128/192/256 symmetric keys and ECB/CBC commands;
- AES-CCM wrap keys, authenticated arbitrary-data wrapping, policy-preserving
  wrapped-object export/import, RSA-OAEP plus AES-KWP hybrid wrapping, and the
  PKCS#8 key-only RSA wrap/import format, plus direct PKCS #1 v1.5 wrapping of
  symmetric key material as a virtual extension;
- Yubico OTP AES-128/192/256 AEAD keys, credential creation/randomization,
  rewrapping and OTP decryption with private-ID and CRC validation;
- [generated-key attestation](#key-attestation) signed by the shared RSA-2048
  test identity or a domain-authorized user signing key;
- force-audit, per-command audit, algorithm-toggle and FIPS-mode options,
  chained log entries and log-index reclamation;
- versioned CBOR persistence of objects, device identity, sequence metadata,
  options and audit state, with sessions and message counters kept volatile;
- a complete unprivileged `usb-gadget-supervisor` worker exposing the official
  `1050:0030` full-speed bulk endpoint pair over FunctionFS, with the configured
  device serial published as the USB serial-number string descriptor and the
  physical YubiHSM 2 Microsoft OS 1.0 declaration (`MSFT100`, vendor request
  `0x27`, interface 0 compatible ID `WINUSB`);
- native display images for either the 240x240 ST7789 color panel or the
  128x64 SH1106 one-bit OLED, with a strap-hole LED driven by the shared
  `display-backends::indicator` scheduler: stopped with the LED off while USB is
  inactive, a 0.333 Hz three-second cycle while idle, and a measured 100 ms
  fast cycle throughout command execution with 67 ms on and 33 ms off.
  Authenticated `Blink Device` requests extend the fast cadence for their
  requested duration.

All officially registered cryptographic algorithms are represented and
their general-purpose cryptographic command families are implemented. SSH
certificate signing is intentionally out of scope; template storage remains
available for protocol compatibility, while `Sign SSH Certificate` returns the
documented `INVALID COMMAND` response. The wrapped-object plaintext
representation is the strict canonical CBOR format described in the
[wrapped-object format](docs/wrapped-object-format.md). It is versioned only for
virtual-device round-trips and is intentionally separate from physical
YubiHSM internal object serialization.

RFC 10073 Composite ML-DSA signatures are available in `firmware-full`
through the [virtual extension protocol](docs/virtual-extensions.md), with
combined keys, standard encodings, signing, persistence and attestation.

### Key attestation

The two IDs in `SignAttestationCertificate` have independent roles. The
target ID identifies a generated asymmetric key. Target ID zero selects the
P-256 secure-channel public key returned by `GetDevicePublicKey`. The
attesting ID selects the signer. The session needs
`sign-attestation-certificate`.

**Attesting ID zero** uses a shared RSA-2048 test key. `GetOpaque` with ID
zero and the session's `get-opaque` capability returns its DER CA certificate.
It has no device serial number. It is absent from `ListObjects`, and
`GetObjectInfo` returns `OBJECT_NOT_FOUND`. The key and certificate are built
into the emulator, outside the object store and snapshots. A factory reset
preserves them while rotating the secure-channel key.

The [test root](crates/virtual-yubihsm-core/attestation/test-root.pem)
signs the [factory certificate](crates/virtual-yubihsm-core/attestation/test-attester.der).
The root private key was discarded. The [attestation private key](crates/virtual-yubihsm-core/attestation/test-attester.pk8)
is **public test material**. Anyone can issue certificates with it. Use the
chain only for interoperability tests. It provides no evidence of hardware
origin or device identity and has no connection to a Yubico CA.

**Nonzero attesting IDs** require a visible asymmetric key with
`sign-attestation-certificate` and a visible opaque X.509 certificate at the
same ID. A missing or hidden template returns `OBJECT_NOT_FOUND`. An opaque
object of the wrong type or a malformed certificate returns `INVALID_DATA`.
The template supplies the issuer name from its subject and the validity
period. The device does not verify the template's signature or require its
public key to match the signer. To verify the result with the template,
provision a certificate for the actual signing key.

The attesting key determines the signature independently of the target and
the template's own signature. The command has no digest or padding selector.

| Attesting key | Certificate signature |
| --- | --- |
| RSA-2048, RSA-3072, RSA-4096 | PKCS #1 v1.5 with SHA-256 |
| NIST P-224, P-256, P-384, P-521, secp256k1 and supported Brainpool curves | ECDSA with SHA-256 |
| Ed25519, Ed448 | Pure EdDSA for the selected curve |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | Pure ML-DSA, empty context |
| Composite ML-DSA | RFC 10073 suite signature, empty context |

Ed25519 attestation is a virtual extension even in the baseline profile.
Ed448, ML-DSA and composite keys require `firmware-full`. Agreement-only
and KEM keys cannot sign. The complete response must fit the secure frame.

The subject identifies the target key, for example
`CN=YubiHSM Attestation id:0x560d`, following
[Yubico's sample certificate](https://github.com/Yubico/yubihsm-shell/blob/d4e2d5cc214d933744138e3c3a3c521fa7e36172/resources/tests/bash/test_x509template.pem).
The emulator formats the ID as four lowercase hexadecimal digits. Each
certificate has a fresh random 16-byte serial number. The public key and
key metadata come from the target. The [YubiHSM extensions](https://docs.yubico.com/hardware/oid/oid-product-arc.html)
use DER-encoded values. Binary labels that cannot be encoded as UTF-8 use
an OCTET STRING.

The device serial number and firmware version in the issued certificate
come from the running device. The signer's certificate extensions are never
copied. Both built-in and user signers supply the issuer and validity period.

## Persistence

The worker follows the same storage pattern as `virtual-yubikey`. It reads and
writes `STATE_DIRECTORY/yubihsm-<serial>.cbor`, creates the initial image before
serving USB, and atomically replaces it after persistent changes. Temporary and
final files are created with mode `0600`, synced before replacement, and the
containing directory is synced after replacement. A corrupt, unsupported, or
wrong-serial image fails closed rather than silently factory-resetting.
Before reading or creating that image, the worker exclusively locks the
persistent sidecar `STATE_DIRECTORY/yubihsm-<serial>.lock` and retains the lock
through its final persistence flush. The sidecar remains present when unlocked;
the kernel lock, rather than file existence, records ownership. A concurrent
owner is a startup error.

The persistent runtime checks writer health before command processing and
checks the mutation receipt or writer health before replying. Read-only
commands also fail after a write failure. USB quiescence flushes pending
changes before the worker acknowledges the supervisor. Shutdown waits for an
active transaction to register its mutations, closes the runtime to new
commands, flushes pending writes and joins the writer before releasing the
state lock. After shutdown or owner drop, old handles reject commands and
session clearing with `BrokenPipe`, even if the same serial is reopened.
A recorded writer failure takes precedence.

The CBOR image is deliberately not encrypted. It contains private key material
and Authentication Keys, so `STATE_DIRECTORY` is part of the trusted boundary
and must only be accessible to the worker identity and the administrator.
Secure sessions and secure-message counters are never serialized. `ResetDevice`
clears objects, options, audit state and sessions, then reinstalls the factory
Authentication Key and generates a new static P-256 device identity.

`Device::persistent_state()` returns `Zeroizing<Vec<u8>>`. The writer borrows
the bytes through publication and drops the buffer on success or failure.
The runtime also guards the file contents during restore. Callers passing
a slice to `Device::from_persistent_state` retain responsibility for clearing
their own input. These memory safeguards leave the on-disk format unchanged.

Persistent state retains the latest generation for every numeric object ID seen
since the last device reset, including deleted objects. The mapping is shared
by every object type: creation, including recreation after deletion, successful
in-place opaque replacement, and Authentication Key changes advance the ID's
counter. Read-only object use and deletion do not affect the generation. Object
information and listings expose the generation's low byte as the protocol
sequence. A never-before-seen ID starts at generation zero. Trusted fixture
provisioning instead preserves its explicitly supplied sequence.

Every durable transaction recorded by the worker also advances a persisted
64-bit state epoch. The epoch survives restart and `ResetDevice`. Batched
storage may omit intermediate images, but every stored snapshot still carries
an ordering key that can support retained history later.

The asymmetric YubiHSM Auth persistence path has also been exercised against a
physical YubiKey. See the
[advanced YubiHSM Auth qualification record](docs/advanced-yubihsm-auth-qualification.md).

## Compatibility behavior

### Storage capacity

The [storage model](docs/storage-capacity.md) enforces 256 persistent objects
and 1,024 pages of 126 bytes by default. The factory Authentication Key uses
one object slot and one page. Creation or growth beyond either limit returns
`STORAGE_FAILED` and preserves existing objects. USB and I2C workers accept
`--unlimited-storage` to disable both limits explicitly.

### Audit log

Force-audit mode rejects ordinary authenticated commands when the audit log is
full. Per-command settings determine which commands generate audit records.
`Create Session` and `Authenticate Session` may be configured for audit, but are never rejected
because the log is full, avoiding an authentication deadlock. Successful
authentication that cannot be logged is reflected in the unlogged-authentication
counter. The core evaluates the decrypted command for auditing and excludes
the `Session Message` envelope. When auditing is enabled for
a command and space is available, the core records session capability denials
with the same result code and session key ID for direct and encrypted requests.
A missing session capability prevents a transport override from running.

Audit entry numbers wrap from 65,535 to 1. `Set Log Index` acknowledges the
matching entry and everything before it in log order, including across
rollover and restart. An index absent from the retained log acknowledges
nothing. For example, acknowledging 65,535 in `[65535, 1, 2]` leaves `[1, 2]`.

### Frame size

Successful command responses must fit the implementation's 8,192-byte maximum
encrypted return frame. This permits an 8,189-byte unencrypted frame payload
or up to 8,172 bytes of clear authenticated response data after framing,
padding, session ID, and MAC overhead. The wire format retains its two-byte
payload length. The 8,192-byte implementation bound is semi-arbitrary: it is
believed to be large enough for all anticipated post-quantum key and signature
payloads while keeping per-command memory bounded.
Inconsistently encoded requests are rejected as `WRONG LENGTH` before command
dispatch. An otherwise successful operation that produces too much return data
is also reported as `WRONG LENGTH`. The USB worker reads one additional packet
so a full-size frame with trailing data reaches this validation.

## Worker lifecycle

`virtual-yubihsm-worker` is the project worker, not a second adapter process.
The shared `usb_gadget_worker::control` receiver owns all incoming descriptors
before validating the record, so rejection closes them even on truncation.
The worker receives the supervisor control channel on file descriptor 3, publishes its
USB personality, receives the FunctionFS bulk endpoint descriptors, and passes
each complete YubiHSM transfer to `virtual-yubihsm-core`. It clears volatile
sessions on bind, unbind and disable events, stalls unsupported control
requests, and participates in the supervisor's quiesce handshake. The
supervisor turns the worker's Microsoft OS declaration into the special string
descriptor and compatible-ID vendor response that make Windows bind WinUSB
without a separate INF. The display follows the published USB personality.

The `usb_gadget_worker::runtime` control loop handles endpoint validation,
configuration and quiescence for both virtual devices. It polls KEY3 with the
supervisor channel and samples the current button level after draining edges.
Holding KEY3 keeps USB absent. A release during endpoint teardown is observed
before waiting for another edge. SIGINT and SIGTERM remain effective while
ejected. The USB workers share display, serial and persistence option parsing
through `usb_gadget_worker_io`. The HSM requires a nonzero serial.

Bulk command reception starts only after the supervisor reports `Enable`.
If FunctionFS cancels OUT I/O on disable or unbind, reception parks until a newer
endpoint activation arrives. Quiescence wakes it to exit, so the worker never
re-enters a disabled endpoint while the supervisor is waiting for
`Quiesced`.
Worker shutdown also powers the display off. The worker refuses to run as root.

YubiHSM USB uses its native three-byte command/length header over 64-byte bulk
endpoints. The official Yubico connector and direct USB library send a
zero-length packet (ZLP) after packet-aligned commands; the worker's bounded
transfer read consumes that terminator. Every packet-aligned response, including
the header in its length, also ends with a ZLP. One ordered response writer with
a bounded queue keeps OUT reception independent of a pending IN terminator.
Clients must read beyond the response length to consume that terminator; the
shared pkcs11rs transport reads one packet beyond the 8192-byte frame limit.
The upstream Yubico connector's fixed 8192-byte read cannot consume a trailing
ZLP on an exact 8192-byte unencrypted response in the same read. Use the
pkcs11rs client for that maximum-size virtual extension boundary.

### Display and blink lifecycle

The display uses the device-neutral `display-backends::indicator` scheduler and
a worker-supplied renderer that maps its one logical bit to the appropriate
complete color or monochrome image. Its selected cadence is a direct
consequence of the current USB and command state:

| State | Display and LED behavior |
| --- | --- |
| No USB personality | Power the complete display off. |
| Personality present, but USB suspended or unbound | Keep the YubiHSM image visible, stop the periodic scheduler, and force the LED off. |
| USB bound and awake, with no command running | Invert every 1.5 seconds: a symmetric three-second, 0.333 Hz idle cycle. |
| A command is running | Use the measured 100 ms fast cycle: hold on for 67 ms and off for 33 ms. |
| An authenticated `Blink Device` duration remains | Continue using the same fast cycle after returning the command response. |

Command activity immediately interrupts slow idle or `Blink Device` blinking.
Before its on phase, activity ensures at least 20 ms of off time. A lit LED
turns off for that interval; an already-dark LED waits only for any remaining
time since its last off edge, or turns on immediately if 20 ms has elapsed.
Completed short commands get a 33.5 ms minimum on pulse; sustained work keeps
the measured 67/33 ms cadence. Completion ends the activity indication as soon as its minimum on time
is met. After a final 8 ms off boundary, slow idle blinking restarts with its
full 1.5-second off phase, keeping its long on phase distinct from command
activity. An active `Blink Device` pattern resumes its fast on phase after the
boundary. The stopped state always forces the LED off.

A monotonic command epoch preserves a command that starts and finishes during a
synchronous frame write. Commands coalesce into the current indication without
extending its minimum on time or queuing replay pulses. Command execution never
waits for rendering. Renderer time counts toward each interval, and a slower
display limits the cadence without replaying missed transitions.

`Blink Device` is asynchronous from the caller's perspective: its response is
returned before the requested blinking ends. A small worker-side timer retains
the shared scheduler's scoped fast-cadence override for the requested duration.
A later successful request replaces the remaining deadline; durations are
neither stacked nor added.

When a protocol command fails, the worker writes a diagnostic to the service
journal containing the command name and byte, the returned device error, and,
for an authenticated command, its session and Authentication Key identifiers.
It never logs command payloads or cryptographic material. These diagnostics are
separate from the device audit log. The `Session Message` envelope itself is
never audited. Configured `Create Session` and `Authenticate Session` operations
can be audited, while decrypted commands are audited individually.

[`profiles/virtual-yubihsm.toml`](profiles/virtual-yubihsm.toml) is the
installation template for the 240x240 ST7789 color display;
[`profiles/virtual-yubihsm-sh1106-spi.toml`](profiles/virtual-yubihsm-sh1106-spi.toml)
selects the 128x64 SH1106 monochrome OLED over SPI, and
[`profiles/virtual-yubihsm-sh1106-i2c.toml`](profiles/virtual-yubihsm-sh1106-i2c.toml)
drives the same image over `/dev/i2c-1`. The I2C profile works with an
I2C-native SH1106 or the Pi 3B `virtual-display --display=sh1106` SDL target;
the target's GPIO26 output controls USB eject/reinsertion. Replace the worker
command with the installed path, for example
`/opt/usb-gadget-supervisor/virtual-yubihsm-worker`, and select the local
unprivileged account. The service hides home directories. Profile and worker
parents must be root-owned without symlinks or group/other write access. The worker includes both native asset sets and selects one with
`--display`; it performs no image conversion at runtime. The profiles' named
display and KEY3 resources intentionally match the corresponding
`virtual-yubikey` profiles so either worker can use the same wiring.

## Worker process tests on macOS and Linux

With the documented sibling dependencies checked out, run:

```sh
cargo test --locked --features worker-harness --test worker_harness
```

These tests launch the real worker executable through the separate
[`usb-gadget-harness`](../usb-gadget-supervisor/crates/usb-gadget-harness)
crate in `usb-gadget-supervisor`. The harness supplies FD 3 control messages,
named local resources, and fresh endpoint handles. Production Linux builds use
the real file, GPIO, and display APIs. The `worker-harness` build feature links
compatible fake implementations on Linux; macOS uses the compatible APIs.
There is no runtime backend detection or worker-mode flag. Worker I/O calls,
protocol handlers, and lifecycle flow remain the same; source adaptations are
platform gates, imports, and dependencies. Display output is inert, and button
inputs require explicit test actions. Authentication, presence, state, and
persistence use the production paths.

Deployment builds omit `worker-harness`; `--all-features` includes the fake APIs.

Coverage includes bulk frame dispatch, packet-aligned response ZLPs, malformed
requests, session cleanup on disable/unbind, suspend/resume, rejection, stale
generations, reinsertion, and persistent device identity across process restart.

CI runs these process tests on macOS and Linux. Physical USB gadget operation
still requires Linux; kernel, GPIO/display, browser, and host-driver qualification
remain separate. Embedded integrations keep using the transport-independent
core directly. The harness adds no requirement to that API.

The [native USB emulation proposal](https://github.com/qpernil/usb-gadget-supervisor/blob/main/docs/macos-usb-supervisor.md)
describes how YubiHSM Connector could reach a virtual USB HSM on the same Mac.
The process harness does not expose a USB device to macOS.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The workspace also contains a transport-independent qualification runner. It
uses complete encoded YubiHSM frames and can run the same scenarios directly
against `virtual-yubihsm-core` or through a `pkcs11rs-connector` serving an
embedded core, the USB gadget, or physical hardware:

```sh
cargo run -p yubihsm-qualification -- core
cargo run -p yubihsm-qualification -- \
  connector http://127.0.0.1:12345 SERIAL smoke
```

See [YubiHSM qualification](docs/qualification.md) for the target matrix,
YubiHSM Auth and platform credential adapters, managed cleanup, safety
boundaries, and extension rules.

The factory Authentication Key is object ID 1, all capabilities, all delegated
capabilities and all domains. Its compatibility password is `password`; change
or delete it before connecting the core to any persistent deployment.

## Independence and trademarks

This is an independent compatibility project. It is not affiliated with,
sponsored by, or endorsed by Yubico. Yubico and YubiHSM are registered
trademarks of Yubico AB. Their names are used descriptively to identify the
protocols and products with which this test implementation interoperates.

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option.
