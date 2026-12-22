# Experimental I2C transport

Hostnames and device/account identifiers below are illustrative; replace them with your own configured values.

I2C is a niche experimental frontend. `virtual-yubihsm-i2c` exposes the real
`virtual-yubihsm-core` protocol through
the Linux character device provided by
[`raspberry-pi-i2c-target`](https://github.com/qpernil/raspberry-pi-i2c-target).
It is a transport frontend, not a separate HSM implementation or a mock:
authentication, secure sessions, objects, cryptographic commands, options, and
audit records use the same device core as the USB-gadget and
embedded-connector frontends. State locking, restoration, command mutation
accounting, and persistence use the core's optional `persistent-runtime`
feature. The I2C binary owns only argument validation, target-device I/O,
READY-aware request/response exchange, and process signals.

## Oscilloscope experiments

This frontend extends the same Raspberry Pi bench work as the
[Virtual Trezor I2C display plan](https://github.com/qpernil/virtual-trezor/blob/main/docs/i2c-display-plan.md),
whose Siglent SDS824X HD observes SCL, SDA, and timing markers. The HSM adds
request/response traffic and READY signaling. Use those signals to
inspect response latency and staged-read completion, and measure the physical
SCL rate rather than relying on the configured adapter rate. The display notes
describe the Pi 4 clock-scaling discrepancy observed with the scope.

The controller-side
[I2C experiment notes](https://github.com/qpernil/pkcs11rs/blob/master/docs/i2c-stability.md#oscilloscope-experiments)
and target-driver
[hardware validation plan](https://github.com/qpernil/raspberry-pi-i2c-target/blob/main/docs/hardware-test-plan.md)
describe the exchange contract, signal-integrity checks, and evidence to retain.

## Shared-bus qualification

The [2026-11-01 bench record](https://github.com/qpernil/raspberry-pi-i2c-target/blob/main/docs/bench-validation-2026-11-01.md)
includes configure-once receive-only reproduction and production low/release
READY controls. Finite 4 mA runs pass substantial traffic but a later ordinary
production run still fails; no GPIO tuning is deployed. Rebooted pad defaults
and normal target services are restored. A distinct fresh Echo succeeds after
one natural transport failure without restarting the connector or targets,
with recovery-counter increments. This does not qualify authenticated-session
or PQC recovery, or guarantee release of a physically stuck bus.

Concurrent operation across targets on one shared BSC bus remains unqualified.
Ordinary echo and read-only SDK traffic reproduce transport and MAC-verification
failures. Reducing the rate to 100 kHz or increasing SDA hold does not qualify
this mode. The precise peripheral or electrical mechanism remains unestablished.
Separate physical adapters remain independent. See the
[controller qualification and limits](https://github.com/qpernil/pkcs11rs/blob/master/docs/i2c-stability.md#pqc-provider-qualification)
for single-target baseline results and historical experiment evidence.

## Wire exchange

Response mode requires an active-low, open-drain READY GPIO and driver ABI 3.
Upgrade the controller and HSM frontend together with a recovery-capable driver. Receive-only display
workloads do not require READY and retain their 1,024-record receive ring.
The HSM transport accepts complete frames up to 8,192 bytes. Its frontend checks
the kernel driver's reported maximum transfer at startup and fails if the driver
cannot carry a full frame. This is the common semi-arbitrary implementation
ceiling, believed to be large enough for all anticipated post-quantum payloads;
it is not an I2C or YubiHSM wire-format limit.

Ordinary HSM request and response bytes are unchanged. The controller holds the
bus lock through the write and request acceptance acknowledgment, releases it
while computation runs, then reacquires it for the complete response read.
BSC stays in I2C mode during normal exchanges. The connector retains rising-only
READY detection and polls response readiness without changing edge configuration.

On open/reconnect, the connector first sends the reserved I2C-frontend operation
`00 00 0d`, ASCII `BSCRECOV`, byte `01`, and a four-byte big-endian token. The
frontend recognizes only the exact 16-byte control request and calls the driver's
`BSC_TARGET_IOC_RECOVER` (`0x4203`) before confirming the same frame with command
byte `80`. This bypasses HSM execution and does not alter objects or credentials.
The controller retains the shared bus lock through the whole recovery exchange.
The frontend requires ABI 3 with READY and the recovery capability bit in
GET_INFO `reserved[1]`. Generic driver clients have no reserved wire sequence.

An incomplete or uncertain exchange closes the controller transport. It must
recover before another command and must not replay the failed operation. The
kernel driver clears stale transmit state only for the explicit ioctl. Adapter
errors, HSM framing checks and authenticated-session MACs retain their existing
roles; the driver does not add another data envelope or checksum. Raw protocols
without integrity checks cannot detect all silent corruption. See the
[driver contract](https://github.com/qpernil/raspberry-pi-i2c-target/blob/main/docs/response-transport.md).

One worker executes requests sequentially. With READY, the driver retains only
one pending request, replacing it when newer input arrives. A worker response
is published only if it belongs to the latest receive generation; a superseded
write succeeds but discards its bytes. This cannot undo an executed operation's
side effects. A controller must not automatically replay uncertain commands.
The connector sets Linux adapter retries to zero under the shared bus lock
before request and response I/O. Other bus clients must preserve that
adapter-wide policy; retrying a partially consumed response also loses framing.
A read and its corresponding write belong to one worker; concurrent worker
reads are not supported. Requests must have a STOP and wait for acknowledgment
before another request. Incomplete exchanges require explicit recovery; arbitrary
adjacent writes are unsupported.

The bus lock covers the complete header/body read, but not HSM computation.
Separate READY lines permit computation on different targets to overlap. This
protocol capability does not establish reliable concurrent shared-bus operation.
All controllers sharing the physical bus must cooperate in this lock; other
kernel drivers and raw clients do not do so automatically. Administrative
activation, close and unload still require quiescent controller traffic.

## Verified transport checks

The coordinated driver, HSM frontend and connector pass the finite raw-byte
recovery checks in the [validation record](https://github.com/qpernil/raspberry-pi-i2c-target/blob/main/docs/explicit-recovery-validation.json): 100 normal echoes with one
startup recovery, 50 exchanges with every fifth response deliberately incomplete,
30 concurrent echoes per target, reconnects, and exact 8192-byte requests/replies
on both targets. The unchanged `controller-long` works with the committed C echo
fixture, including an 8192-byte reply. Receive-only test records arrive unchanged.
Neither path reports overruns or underruns.

Four-channel scope records cover SCL, SDA and both READY signals. Threshold
decoding matches the complete 3133-byte echo request and reply in both a steady
capture and a READY2 pulse-control capture. All ten pulse-control echoes pass;
this short run does not establish a fix for the intermittent fault. A native
20 ns excerpt measures SCL at approximately 391 kHz. C3 observes READY2 via the
breadboard; Pi2 READY is on controller GPIO22/pin 15. Concurrent authenticated
PQC remains unqualified. Full display application qualification is not repeated
by the receive-only byte check.

## Manual bench test

Use a Linux controller with `/dev/i2c-1` enabled and a Pi 3B/3B+ or Pi 4B
target. Follow the driver's
[wiring table](https://github.com/qpernil/raspberry-pi-i2c-target#wiring)
for SDA, SCL, and common ground; power the boards separately. Connect target GPIO17 to the configured controller
READY input (GPIO23 in this example). Stop any service
already using `/dev/bsc-target0` before a foreground run.

Use current builds of `virtual-yubihsm-i2c` and
`usb-gadget-supervisor`. Install the [device profile](#profile-based-service)
once, using the configured unprivileged account. No device group or dedicated account
is required. Only `i2c-target-1` and `i2c-target-2` use the checksummed
supervisor and I2C HSM binaries under their repositories' `prebuilt/aarch64/`
directories; substitute those paths for `target/release/` on those two hosts.
All other lab hosts build locally. The kernel module always needs a local C
build against the running kernel.

**Target Pi:** from `raspberry-pi-i2c-target`, build and install the kernel
artifacts as your normal user plus `sudo` for the root-owned installation:

```sh
make -C kernel
sudo install -d -o root -g root -m 0755 \
  /opt/usb-gadget-supervisor/bsc-target
sudo install -o root -g root -m 0644 \
  kernel/bcm27xx_bsc_target.ko \
  kernel/bsc-target-pi3.dtbo \
  kernel/bsc-target-pi4.dtbo \
  /opt/usb-gadget-supervisor/bsc-target/
```

The kernel build needs a C toolchain, matching running-kernel headers, and
`dtc`. The runtime needs `dtoverlay` and the Linux module tools. After installing
the supervisor and profile as described below, start a foreground target with:

```sh
sudo /opt/usb-gadget-supervisor/usb-gadget-supervisor \
  --profile virtual-yubihsm-i2c
```

The profile contains the Pi 3 and Pi 4 model variants. The supervisor selects
exactly one variant from `/proc/device-tree/model`, loads its overlay and the
module, opens `/dev/bsc-target0`, passes it as FD 3, and runs the HSM as the configured unprivileged user.
Unsupported hardware, including Pi 5, fails before any overlay or module is
loaded. The HSM never loads the driver, reads the profile, or accesses READY;
its `--inherited-device` option consumes FD 3 and the kernel driver owns READY.

Ctrl-C stops the worker, allowing pending state to flush, closes the target
device, then unloads the module and overlay. Startup cleans up a stale inactive
instance, while the kernel refuses removal when another process still owns the
device. State persists in the profile's state directory; first startup creates
factory-default HSM state, and later starts reuse it.

Set the serial, I2C address, READY GPIO, state location, and worker command in
the profile. The supplied profile uses address `0x24`; the standalone
`target-driver` diagnostic retains its ordinary echo-test default of `0x13`.

**Controller:** ensure your account can access the I2C bus and any READY GPIO.
From `pkcs11rs`, build and run the native connector:

```sh
cargo build --release --locked -p pkcs11rs-connector --features experimental-i2c
./target/release/pkcs11rs-connector \
  --hardware-discovery false --i2c-yubihsm /dev/i2c-1@0x24=/dev/gpiochip0:23
```

In another controller terminal, from `virtual-yubihsm`:

```sh
cargo run --release --locked -p yubihsm-qualification -- \
  connector http://127.0.0.1:12345 24000001 smoke
```

Smoke is read-only and needs no login password. Use the serial configured in
the target profile. For PKCS #11, set
`PKCS11RS_YUBIHSM_URLS=http://127.0.0.1:12345` for the client. Stop the
connector with Ctrl-C after testing.

## Profile-based service

Install the current supervisor following its
[build and installation recipe](https://github.com/qpernil/usb-gadget-supervisor#build).
Install the HSM executable under root-owned parents without symlinks or
group/other write access. On `i2c-target-1` and `i2c-target-2`, skip the
Cargo build and use the checksummed `prebuilt/aarch64/virtual-yubihsm-i2c`
as the install source.

```sh
cargo build --release --locked -p virtual-yubihsm-i2c
sudo install -o root -g root -m 0755 target/release/virtual-yubihsm-i2c \
  /opt/usb-gadget-supervisor/virtual-yubihsm-i2c
cp profiles/virtual-yubihsm-i2c.toml /tmp/virtual-yubihsm-i2c.toml
editor /tmp/virtual-yubihsm-i2c.toml
sudo install -o root -g root -m 0644 /tmp/virtual-yubihsm-i2c.toml \
  /opt/usb-gadget-supervisor/profiles/virtual-yubihsm-i2c.toml
```

Set `worker.command` to `/opt/usb-gadget-supervisor/virtual-yubihsm-i2c`. The supplied
[profile](../profiles/virtual-yubihsm-i2c.toml) uses the existing `worker` account,
serial `24000001`, and state under `/var/lib/virtual-yubihsm-i2c`. Adjust the
account if needed. No new service account or device group is required.
The supervisor creates private directories and passes the device declared as
`fd = 3`; the HSM receives no supplementary groups. Add `--persistence`,
`immediate` to the profile's arguments for immediate durable writes.

The ordinary supervisor template is also the permanent service. No `ExecStart`
override or second project executable is needed:

```sh
sudo systemctl enable --now \
  usb-gadget-supervisor@virtual-yubihsm-i2c.service
```

The unit's `KillMode=mixed` and stop timeout let the supervisor stop the worker,
close the target descriptor, and unload the module and overlay. SIGHUP performs
the same resource cleanup before loading the replacement root-owned profile.
Stop the service before rebuilding or replacing the kernel artifacts. Rebuild
and reinstall the module after kernel upgrades.

## Service installation

The following alternative directly launches the HSM using a dedicated account
and a udev rule. The profile-based recipe above uses the existing account and
inherited FD 3 instead.

Arrange for a separate privileged boot task to load the device-tree overlay
and the kernel module before starting the direct-launch service. The supervisor-owned `bsc-target` resource above manages this lifetime
automatically. The supplied
service waits for `/dev/bsc-target0`; it does not install or load either artifact.
Rebuild the module against the running kernel after kernel upgrades. The protocol
service itself needs only read/write access to `/dev/bsc-target0` and exclusive
access to its state directory. It does not configure the overlay, module,
target address, or READY GPIO.

The supplied udev rule grants the character device to a dedicated
`virtual-yubihsm` group. The systemd unit runs with no capabilities, denies all
IP networking, and gives its service identity a private state directory with
mode `0700`. The CBOR state files contain private key material and are always
written with mode `0600` using an atomic, synced replacement. Mutations are
batched for at most 500 ms by default, coalescing a burst of commands into one
replacement. Graceful shutdown flushes pending state. Use
`--persistence immediate` when a successful mutating response must wait for its
own durable write. A sidecar lock prevents concurrent service instances.
Corrupt or wrong-serial state fails closed rather than causing an implicit
factory reset.

An example installation, after installing the driver and its overlay, is:

```sh
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin virtual-yubihsm
sudo install -o root -g root -m 0755 target/release/virtual-yubihsm-i2c \
  /usr/local/sbin/virtual-yubihsm-i2c
sudo install -o root -g root -m 0644 deploy/90-virtual-yubihsm-i2c.rules \
  /etc/udev/rules.d/90-virtual-yubihsm-i2c.rules
sudo install -o root -g root -m 0644 deploy/virtual-yubihsm-i2c.service \
  /etc/systemd/system/virtual-yubihsm-i2c.service
printf 'YUBIHSM_SERIAL=12345678\nYUBIHSM_PERSISTENCE=batched\n' | \
  sudo tee /etc/virtual-yubihsm-i2c >/dev/null
sudo chmod 0600 /etc/virtual-yubihsm-i2c
sudo udevadm control --reload
sudo udevadm trigger /dev/bsc-target0
sudo systemctl daemon-reload
sudo systemctl enable --now virtual-yubihsm-i2c.service
```

The controller can also run persistently using the connector's
[systemd recipe](https://github.com/qpernil/pkcs11rs/blob/master/docs/connector.md#running-as-a-systemd-service),
with `experimental-i2c` enabled and the configured endpoint in `ExecStart`.

The target can then run with no configured network interface. Installing new
software is a separate administrative operation and can be performed before
network isolation or by replacing the SD-card image.

## Qualification through the connector

The Rust controller implementation lives entirely in `pkcs11rs-connector`.
Both the PKCS #11 module and `yubihsm-qualification` use its HTTP API; the
qualification tool does not open I2C or READY GPIO devices.

From the `pkcs11rs` checkout on a Linux controller, opt into the experimental
transport and serve a configured target:

```sh
cargo run --release -p pkcs11rs-connector --features experimental-i2c -- \
  --hardware-discovery false \
  --i2c-yubihsm /dev/i2c-1@0x24=/dev/gpiochip0:23
```

The connector registers the serial
returned by DeviceInfo. For a target reporting serial 24000001, run the
read-only profile from the `virtual-yubihsm` checkout:

```sh
cargo run -p yubihsm-qualification -- \
  connector http://127.0.0.1:12345 24000001 smoke
```

`managed` and `extensions` profiles use the same HTTP transport. Provide the
credential through the existing qualification environment variables; never
put an Authentication Key password in process arguments. The separate
`pkcs11rs/tools/i2c-stress.py` tool exercises raw bus framing, delayed
header/body reads, and READY directly for lab diagnostics.

## Hardware validation

The bench uses build-host as controller and the 1 GiB Pi 3B+ targets
`i2c-target-1` and `i2c-target-2` at `0x24` and
`0x25`, with READY inputs GPIO23 and GPIO22. Each target is profile-launched as the configured unprivileged user with inherited FD 3 and separate qualification state. The ABI 3 handshake
requires coordinated updates; qualification must cover both authenticated
compatibility and simultaneous traffic during a slow command. See the driver
[hardware plan](https://github.com/qpernil/raspberry-pi-i2c-target/blob/main/docs/hardware-test-plan.md).

ABI 3 qualification passes all 31 supported vendor shell cases on each target,
with continuous peer echo traffic during cryptographic operations. Both targets
also pass 1,000 simultaneous raw exchanges with delayed reads and intentional
abandonment. A delayed worker-response probe confirms latest-request recovery
without changing the HSM's synchronous read/execute/write loop.

HTTP smoke, managed and extension qualification pass against both deployed targets.
