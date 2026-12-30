# YubiHSM qualification

`yubihsm-qualification` is the common behavioral test boundary for the virtual
device and reference hardware. A scenario sends and receives complete encoded
YubiHSM frames through `FrameTransport`; it does not call decrypted command
handlers or inspect device objects. The secure-session client independently
constructs and verifies the SCP03-compatible wire exchange. Symmetric
authentication derives its static keys locally. Asymmetric authentication
delegates the static private-key operation to a credential provider and retains
only the resulting per-session keys.

The virtual YubiHSM workspace requires Rust 1.95, matching the optional qualification
dependencies `platform-credential` and `yubihsm-auth-client`
from `pkcs11rs`. The same minimum applies to the core, USB worker, I2C frontend,
and qualification binary.

## Target matrix

| Target | Adapter | What it qualifies |
| --- | --- | --- |
| Fresh `virtual-yubihsm-core` | `InProcessTransport` | Protocol core, sessions, authorization, objects, audit semantics. |
| Connector-hosted virtual HSM | `ConnectorHttpTransport` | Core plus actor, registry, persistence boundary, and HTTP command route. |
| Experimental I2C virtual HSM | `ConnectorHttpTransport` through a connector built with `experimental-i2c` | Core plus connector I2C transport, target-driver framing, persistence boundary, and READY GPIO handshake. |
| USB-gadget virtual HSM | `ConnectorHttpTransport` through a connector that claimed the gadget | FunctionFS framing, USB lifecycle, connector USB transport, and the core. |
| Physical YubiHSM | `ConnectorHttpTransport` through a connector that claimed the HSM | Reference behavior over the same public command path. |

Connector-backed targets share one adapter. Their difference is the device
served by the connector, not the frame contract. Connector status should be
recorded beside a qualification run so an embedded target (`kind: embedded`)
cannot be mistaken for a USB target (`kind: usb`) or an experimental I2C
target (`kind: i2c`). For USB targets, record the
physical setup separately: a virtual gadget and a real HSM intentionally have
the same transport kind.

## Profiles

`smoke` is read-only and needs no Authentication Key. It checks malformed and
unknown frame errors, plain Echo, device identity, the device authentication
public key, and rejection of a session-only command sent in the clear. A
malformed frame may be rejected explicitly by the connector boundary or by the
device with `WrongLength`; the suite distinguishes these two layers. This is
the default connector profile and is safe when the target's provisioning is
unknown.

`managed` opens an SCP03-compatible session and requires an Authentication Key
with the capabilities used by the scenarios. It checks encrypted commands,
temporary opaque-object lifecycle, and the complete Authentication Key policy:

- session capabilities authorize commands;
- delegated capabilities are the maximum capabilities of newly created
  objects; and
- session domains are the maximum domains of newly created objects.

It chooses unused IDs in the `0x7e00` range and deletes every successfully
created object. It does not reset the device or change options. A failed or
interrupted run can leave temporary objects behind, so use it only on a managed
qualification target.

The managed crypto scenarios additionally cover:

- the FIPS-197 AES-128, AES-192, and AES-256 ECB known-answer vectors, plus CBC
  encrypt/decrypt round trips;
- the RFC 4231 HMAC-SHA-256 known answer, positive verification, and tamper
  rejection;
- authenticated `Wrap Data`/`Unwrap Data` and wrapped-object export/delete/
  import recovery;
- RSA-AES object export/import and PKCS #8 key-material recovery through public
  and private RSA wrap keys;
- generation, public-key encoding, DER-signature decoding, and independent
  verification for every official Weierstrass curve;
- RSA-2048 PKCS #1 and PSS signatures, PKCS #1 decryption, and OAEP decryption;
- Ed25519 signing and two-party P-256 ECDH agreement;
- the official Yubico OTP credential vector, AEAD creation, decryption, and
  randomization;
- attestation-certificate DER parsing and binding to the generated target key;
- asymmetric P-256 session authentication, receipt verification, and the
  authorization snapshot retained by an established session;
- non-mutating reads of every standard option and rejection of invalid options;
  and
- a negative matrix for malformed authenticated commands.

Expected signatures and shared secrets are verified by the independent client
side using public keys returned over the protocol. AES and HMAC use fixed
published vectors rather than values produced by the device implementation.

`extensions` covers the additions catalogued in
[virtual extensions](virtual-extensions.md), including X25519 agreement against
an independently implemented peer, X448 agreement, Ed448 signing, and prefixed
ECDH with an independently calculated X9.63 KDF result. It also round-trips a
symmetric key through the direct PKCS #1 wrapping extension and proves the
imported key by comparing an AES operation with the source key. It includes
the complete `managed` profile first, keeps project additions visibly separate,
and reports an unavailable addition as `UNSUPPORTED` rather than weakening the
common qualification result.

Protected volatile derivation has device-core coverage for session isolation,
right-truncated ECDH, capability enforcement, counter KDF, CMAC verification,
algorithm disablement, deletion, and cleanup. pkcs11rs adds a public C API graph
covering native placement, cross-PKCS-session visibility, protected values,
software materialization of readable outputs, secure-session recreation, stale
handles, and owner-session cleanup. The command-line `extensions` profile does
not yet run that multi-operation graph against an external device transport.

`ephemeral` adds persistent audit configuration and audit-log assertions. It
proves that Create Session and Authenticate Session can be audited while the
Session Message meta-command cannot. Because audit entries cannot be removed
without also advancing the device log index, the command-line runner only
allows this profile on a fresh in-process core. Future destructive hardware
profiles must remain explicit and must never silently reset a device.

The local qualification test `denied_secure_command_has_the_same_audit_entry_as_direct_execution`
compares the entire log response for a denied `Get Pseudo Random` command
through a secure session and through direct execution from identical state.
Core tests cover log reclamation across rollover and restart. These checks
use disposable in-memory devices and do not change the connector profiles.

## Running

The complete fresh-core profile uses factory Authentication Key 1 and its
factory password:

```sh
cargo run -p yubihsm-qualification -- core
```

Run read-only checks against any connector target:

```sh
cargo run -p yubihsm-qualification -- \
  connector http://127.0.0.1:12345 12345678 smoke
```

For experimental I2C targets, configure the Linux connector with its
`experimental-i2c` build feature and `--i2c-yubihsm`, then use the same
`connector` qualification command. See [I2C setup](i2c.md#qualification-through-the-connector).

For a dedicated target whose symmetric Authentication Key is derived from a
password, keep the password out of the process arguments:

```sh
YUBIHSM_QUALIFICATION_PASSWORD='password' \
YUBIHSM_QUALIFICATION_AUTH_KEY_ID=1 \
cargo run -p yubihsm-qualification -- \
  connector http://127.0.0.1:12345 12345678 managed
```

The native YubiHSM Auth adapter keeps the Authentication Key material inside
the YubiKey and obtains only the session keys:

```sh
YUBIHSM_QUALIFICATION_HSMAUTH_LABEL='credential-label' \
YUBIHSM_QUALIFICATION_HSMAUTH_PASSWORD='credential-password' \
YUBIHSM_QUALIFICATION_AUTH_KEY_ID=4098 \
cargo run -p yubihsm-qualification --features native-hsmauth -- \
  connector http://127.0.0.1:12345 12345678 managed
```

With the `platform-credential` feature, an asymmetric platform credential can
be selected through `YUBIHSM_QUALIFICATION_PLATFORM_CREDENTIAL`. Its static
P-256 private key remains in the platform key store while the provider performs
the prefixed X9.63 derivation. Platforms that protect Keychain access with code
signing must run the qualification executable from an appropriately entitled
host; an unsigned `cargo run` process intentionally cannot see that key.

If a process is interrupted, remove only objects carrying the qualification
label prefix before rerunning:

```sh
cargo run -p yubihsm-qualification --all-features -- \
  cleanup http://127.0.0.1:12345 12345678
```

`provision-discovery` replaces Authentication Key 1 with the deliberately
restricted public discovery credential. Both provisioning and cleanup use the
same credential-source environment variables as the managed profile.

Use `extensions` instead of `managed` to include the additional command and
algorithm checks.

The current HTTP adapter intentionally accepts only plain `http://`. Run it on
loopback or a private test network. TLS and mutual-TLS policy are connector
tests, while this suite qualifies the YubiHSM frame behavior behind the HTTP
boundary.

## USB packet-boundary qualification

The read-only native USB Echo matrix lives in the shared `pkcs11rs-local-hardware`
transport tests. It selects an explicit virtual-device serial and also requires
manufacturer `Virtual USB Gadget`, so it cannot silently target a physical HSM.
Run the [USB Echo workflow](https://github.com/qpernil/pkcs11rs/blob/master/docs/connector.md#usb-echo-qualification)
from a `pkcs11rs` checkout with only the intended virtual HSM exposed.

The verified matrix performs 80 exchanges through blocking/asynchronous and
borrowed/owned-buffer APIs. Total frame lengths include 63/64/65, 127/128/129,
191/192/193, 319/320/321, 3135/3136/3137, and 8191/8192 bytes, followed by a
short command. Exact-fit caller buffers check that packet-aligned responses do
not leave a terminator for the next exchange. The requests are unencrypted Echo
commands; no authentication, key changes, or resets are required. Official
`yubihsm-shell` direct USB Echo was also verified through 3136-byte frames, within
that client's native size limit.

These checks qualify native YubiHSM bulk framing, not CCID. The worker sends
aligned IN replies with a ZLP, and clients send aligned OUT commands with a ZLP.
Its ordered IN writer keeps command reception independent of a pending response
terminator. USB framing is outside the core and does not apply to embedded or
I2C frame adapters.

## RSA validation performance

RSA generation and imports include key validation in the virtual device.
Private key creation includes primality checks and a pairwise test, while
public-only imports use partial public-key validation. Ordinary signing,
decryption, and trusted state restoration do not repeat those checks. The
[shared RSA validation design](https://github.com/qpernil/software-key-core/blob/main/docs/rsa-key-validation.md)
describes the checks and their assurance limits.

The [RSA benchmark report](https://github.com/qpernil/pkcs11rs/blob/master/docs/rsa-validation-performance.md)
records RSA-2048, RSA-3072, and RSA-4096 command timings on virtual targets,
with separate in-process measurements that isolate validation costs. The
report includes the benchmark procedures and raw samples. End-to-end timings
include session, transport, and storage costs and depend on the target.

## Adding scenarios

Each expectation belongs in the common runner unless it is inherently tied to
a transport lifecycle. Build requests from public protocol fields, send them
through `FrameTransport`, and validate only public response frames. Do not use
`Device::execute_inner`, object accessors, or device-side session code as an
oracle: doing so could make the test reproduce the implementation bug it is
meant to find.

Transport lifecycle tests wrap the same scenarios rather than copying them.
For example, a USB disconnect test should interrupt a normal command exchange,
wait for the connector to rediscover the target, and then rerun the common
read-only or managed scenario set.

X25519, X448, Ed448, prefixed ECDH, and direct PKCS #1 secret-key wrapping
belong to the explicit extension profile. Project extension behavior is
documented from the virtual implementation's public contract. Qualification
output may state that an extension is unavailable on a target, but
hardware-specific experimental commands and firmware details are not recorded.

## Ownership of tests

Public wire behavior belongs here so the same assertion can run through every
transport. Once an equivalent qualification scenario is established, the old
device-side wire test is removed. Unit tests in `virtual-yubihsm-core` remain
for internal invariants such as authorization helper behavior, global object
generation history, persistence migrations, canonical wrapped-object CBOR,
key-material promotion, and size limits that cannot be observed precisely from
the public protocol.
