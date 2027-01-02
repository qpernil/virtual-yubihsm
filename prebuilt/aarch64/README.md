# ARM64 I2C service binary

Hostnames and device/account identifiers below are illustrative; replace them with your own configured values.

`virtual-yubihsm-i2c` is prebuilt only for `i2c-target-1` and `i2c-target-2`.
Every other lab host builds its worker locally. This release build
supports `--inherited-device` for supervisor profiles and `--device` for direct
opening. The default `firmware-full` profile and shared persistent runtime are
included. The frontend supports explicit response recovery with the driver
recovery ioctl. Hardware-like storage limits apply by default;
`--unlimited-storage` explicitly disables them. See the
[storage model](../../docs/storage-capacity.md).
The kernel module remains a separate target-local C build from
`raspberry-pi-i2c-target`.

Cross-compiled on macOS for `aarch64-unknown-linux-gnu` with Rust and Cargo
1.101.0, Zig 0.15.2, a Debian 13 ARM64 sysroot and Rust LLD. The stripped
release binary uses these clean source revisions:

| Build input | Commit |
| --- | --- |
| `virtual-yubihsm` | `7ec995fca3236ffcb638495dd40cfc4eb2af07a0` |
| `software-key-core` | `7657ef333815fb72650d5e2218e511fc997b1bcd` |

The source commit's `Cargo.lock` records the dependency resolution.
This binary uses the P-256 device key for attesting ID zero and supports
P-256 and RSA user signers. The [shared RSA test identity and expanded
signer support](../../README.md#key-attestation) require a build from the
corresponding sources. An embedded HSM served by
`pkcs11rs-connector` uses the connector's own prebuilt executable.

The AArch64 PIE executable requires at most
`GLIBC_2.34`, compatible with Raspberry Pi OS Debian 13 using glibc 2.41.
Verify before installation:

```sh
(cd prebuilt/aarch64 && sha256sum -c SHA256SUMS)
```

## Building for Cortex-A53

Both deployment boards have Cortex-A53 r0p4 cores with `REVIDR_EL1 = 0x80`.
Bit 7 confirms the hardware fix for erratum 835769, so the build leaves
that compiler option to the toolchain. Check this bit before deploying
to other Cortex-A53 boards. See [Arm's implementation fixes for r0p4](https://documentation-service.arm.com/static/5fa29fddb209f547eebd361d#page=16).

Bit 8 is clear, so the [worker build script](../../crates/virtual-yubihsm-i2c/build.rs)
passes `-Wl,--fix-cortex-a53-843419` for `aarch64-unknown-linux-gnu`.
This sends the workaround directly to GNU ld or LLD even when the compiler
driver ignores `-mfix-cortex-a53-843419` for this target.

For a native build on a capable ARM64 GNU/Linux host, omit
`--target aarch64-unknown-linux-gnu`.

```sh
cargo rustc --release --locked -p virtual-yubihsm-i2c \
  --features firmware-full --target aarch64-unknown-linux-gnu -- -C strip=symbols
```

Do not run Rust builds on `i2c-target-1` or `i2c-target-2`; they do not have
enough RAM for the dependency graph. Build on `build-host`, update the binary,
checksum and provenance in the canonical Mac repository, then commit and push.
Targets receive the prebuilt through Git. Preserve device state and service
activation; restart an active profile after replacing a changed binary.
