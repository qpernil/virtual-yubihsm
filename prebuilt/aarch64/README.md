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
| `virtual-yubihsm` | `3f01da6eff14e28a195c170ba9aa3681144257d2` |
| `software-key-core` | `7657ef333815fb72650d5e2218e511fc997b1bcd` |

The source commit's `Cargo.lock` records the dependency resolution.
The worker supports [key attestation](../../README.md#key-attestation)
with P-256 and RSA attesting keys. An embedded HSM served by
`pkcs11rs-connector` uses the connector's own prebuilt executable.

The AArch64 PIE executable requires at most
`GLIBC_2.34`, compatible with Raspberry Pi OS Debian 13 using glibc 2.41.
Verify before installation:

```sh
(cd prebuilt/aarch64 && sha256sum -c SHA256SUMS)
```

## Building for Cortex-A53

Run Cargo from this workspace so it loads the [target settings](../../.cargo/config.toml).
For `aarch64-unknown-linux-gnu`, two independent workarounds apply.

- **835769** — Cargo requests `+fix-cortex-a53-835769` for Rust code compiled
  for this target, including dependencies. LLVM separates memory accesses
  from certain 64-bit multiply-accumulate instructions. This does not rewrite
  precompiled libraries or handwritten assembly.
- **843419** — The [worker build script](../../crates/virtual-yubihsm-i2c/build.rs)
  passes `--fix-cortex-a53-843419` to the linker to handle sequences that
  depend on page layout. Use a GCC or Clang driver with GNU ld or LLD.

`RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` override the Cargo target flags.
If setting either, include `-Ctarget-feature=+fix-cortex-a53-835769`.
Rust 1.101 warns that this LLVM feature is unstable but passes it through.
After toolchain changes, check the compiler arguments with `cargo rustc -vv`
and verify the generated instructions against
[Arm's errata notice, pages 20–21](https://documentation-service.arm.com/static/5fa29fddb209f547eebd361d#page=20).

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
