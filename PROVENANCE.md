# Source and compatibility boundary

Virtual YubiHSM is an independent compatibility implementation. Its
implementation sources are public standards, public vendor documentation,
ordinary host APIs, and black-box interoperability tests.

The project excludes proprietary firmware source code, internal documentation,
vendor keys, vendor attestation certificates and other confidential material
from its sources and build inputs.

The [attestation fixtures](crates/virtual-yubihsm-core/attestation) were
generated independently with OpenSSL for this emulator. The shared RSA-2048
key is intentionally public. Its certificate chains to a dedicated RSA-3072
test root whose private key was discarded. These fixtures are suitable only
for testing.

Compatibility validation uses normal documented clients and independently
observed protocol exchanges. Protocol facts and test transcripts become
independently written Rust code and regression tests; vendor source code is not
copied.

This policy describes the project's source boundary and does not claim a
formally supervised two-team clean-room process.
