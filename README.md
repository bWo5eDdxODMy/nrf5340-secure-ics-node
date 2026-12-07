# nrf5340-secure-ics-node

A hardware OT/ICS security platform built on a single Nordic **nRF5340 DK** with
an ST sensor shield. It emulates a secure industrial **RTU** driving a
cyber-physical process (a pump station), with PLC-style I/O, Modbus RTU, Arm
TrustZone isolation, a signed boot chain, authenticated control, signed
telemetry and alerts, a tamper-evident log, and host-side forensics.

The same codebase builds two ways: a **hardened** build for operation, and an
isolated **training/CTF** build whose weaknesses an organiser switches on at run
time. Everything uses open-source tooling.

![The nRF5340 DK and the I/O the ICS node uses](docs/nrf5340-io-map.png)

![The operator screen, live from the board: a bearing fault trips the pump, then it is reset](docs/hmi-demo.gif)

See it run with one command (stock Python, no board needed):

```sh
python3 tools/hmi.py
```

It opens the operator screen above in your browser. With the board plugged in it
shows the live device; without one it runs a built-in simulation of the same
process.

## What it is

The platform is a realistic industrial field device you can attack and defend on
the bench. On the application core it runs a condition-monitoring and control
stack, the secure world (TF-M) holds the keys, and the network core is the radio.

- **Cyber-physical process.** A pump keeps a tank between two levels, with safety
  interlocks (high-high, low-low/dry-run, vibration trip, emergency stop) and
  latched incidents (overflow, pump damage). Defeating the interlocks over the
  network has physical consequences.
- **Condition monitoring.** Vibration is sampled from the shield's IMU, or from a
  synthetic machine with injectable faults, reduced to FFT features, and scored
  against a learned baseline. A bad bearing trips the pump, and the alert goes out
  over BLE.
- **PLC-style I/O.** The DK's LEDs and buttons are the local panel, and the
  process is exposed as Modbus coils and discrete inputs alongside the analogue
  registers.
- **Security by construction.** TrustZone-isolated keys, a signed boot chain,
  authenticated and replay-protected writes, signed attestation, authenticated
  BLE beacons, and a log that can prove it has not been edited.

### Hardware

- **nRF5340 DK**: dual-core (application plus network) Arm Cortex-M33 SoC with
  onboard J-Link. Two USB serial ports (console and Modbus), and a native USB
  port that carries a second Modbus interface.
- **ST X-NUCLEO-IKS02A1** shield on the Arduino headers: ISM330DHCX accel+gyro
  (I2C `0x6b`, the vibration source), IIS2DLPC accel (`0x19`), IIS2MDC
  magnetometer (`0x1e`), and a MEMS microphone. I2C on P1.02/P1.03.

No extra wiring is required: a USB cable to each port, and the shield seated on
the headers.

## The process

![The emulated pump station](docs/process-pid.svg)

The pump station runs as its own supervised task, fed by a watchdog. It is
controlled locally from the panel, or remotely over Modbus, and enforces its
interlocks regardless of where a command comes from. The vibration detector and
the process are coupled: a fault raises an alarm that trips the pump, and a
stopped pump produces no vibration to judge.

| Panel element | Role |
|---|---|
| LED1 / LED2 / LED3 / LED4 | pump running / inlet valve / trip-alarm / heartbeat |
| Button 1 | local pump start-stop (drops to manual) |
| Button 2 | emergency stop (latched; press again to release) |
| Button 3 | reset trip and acknowledge alarm |
| Button 4 | maintenance key switch (interlock override needs it) |

## Two builds, one codebase

![Hardened and training builds](docs/build-control-matrix.svg)

```sh
scripts/build.sh all        # hardened: TF-M application + network-core radio
scripts/flash.sh secure     # bootloader + TF-M + application
```

The **training build** (`scripts/build.sh ctf`, flashed with `flash.sh ctf`)
adds run-time-selectable weaknesses and per-device flags. It uses its own keys
and storage, so it never shares secrets with the hardened build, and it
announces itself on every interface. It is for isolated, authorised competition
and research only. See [`firmware/ics_node/ctf/README.md`](firmware/ics_node/ctf/README.md).

> First-time setup of a blank or locked chip: the network core can only be
> unlocked while the application core powers it, and unlocking erases both
> cores. Run `flash.sh secure`, flash the network core with
> `probe-rs download --chip nRF5340_xxAA --allow-erase-all --binary-format hex build/hci_ipc/zephyr/zephyr.hex`,
> then `flash.sh secure` again.

## Security model

The application runs in the non-secure world. Keys are generated inside TF-M's
secure world and used through the PSA Crypto API, so application code never sees
them.

| Threat | Defence |
|---|---|
| Tampered firmware | MCUboot verifies the signed TF-M and application images at boot |
| Fake device or altered readings | `attest`: the device signs a fresh report (your nonce, the live values, and the log digest) with its identity key (ECDSA P-256) |
| Anyone on the bus changing settings | after `pair`, control writes need an HMAC-SHA256 tag and a rising counter; others are refused and logged |
| Replayed commands or alerts | a monotonic per-write counter in sealed storage, and a per-boot epoch in BLE alerts |
| Spoofed BLE alerts | paired alerts carry a counter and a truncated HMAC tag, checked by the listener |
| Hijacking the pairing | the pairing key is signed by the identity key, and re-pairing needs an authenticated `unpair` first |
| Edited or truncated logs | records are sequence-numbered, and a signed digest covers the whole log |

Keys are drawn from the network core's hardware random generator and imported
into TF-M. (TF-M's own entropy seed is a fixed constant in this open-source
build, so its generator is not used for key material. Firmware from before this
change retires those predictable keys on first boot.)

```sh
# PY is any Python with the `cryptography` package (the Zephyr workspace venv has it).
PY="$ZEPHYR_WORKSPACE/.venv/bin/python"
$PY tools/icsnode.py sec        # identity fingerprint, paired or not, build type
$PY tools/icsnode.py pair       # once: pins the identity, derives the shared key (ECDH + HKDF)
$PY tools/icsnode.py attest     # signed, verified report
$PY tools/icsnode.py forensics  # dump the log and verify it against the signed digest
```

The operator's shared key and the pinned device identity live under `~/.icsnode/`
(one file per device identity, mode 600). **Back that up.** If it is lost the
control registers stay locked, and recovery is a full chip erase
(`scripts/flash.sh unlock`), which also wipes the device's keys, followed by
first-time setup and a new `pair`.

**Scope and known gaps.** This demonstrates a secure-IoT design on real
hardware. It is not a certified product.

- Boot images are signed with TF-M's public sample keys, so the boot chain is
  verified but not yet rooted in a private key. Using our own keys needs TF-M's
  provisioning flow (the key hash is fused on first boot) and a chip erase.
- The debug port is left open for bench work; a fielded device would lock it.
- Modbus is authenticated where it matters but not encrypted, so readings are
  public on the wire.
- First pairing is trust-on-first-use over the wired link.
- TF-M isolation level 1, with no PSA attestation token or firmware-update path
  yet.

## Operating it from a host

`tools/icsnode.py` is a dependency-free Modbus RTU client (the signed-crypto
commands above need `cryptography`). Any standard master such as pymodbus,
OpenPLC, mbpoll or a real PLC speaks the same register map. It auto-detects the
port on macOS (pass `--port` elsewhere); add `--usb` to use the DK's native USB
port instead of the J-Link serial port.

```sh
tools/icsnode.py status                         # full process + health + security summary
tools/icsnode.py proc 30                        # live pump-station view
tools/icsnode.py pump on                        # operate coils (pump, inlet, auto, override, reset-trip)
tools/icsnode.py set sp_start 80                # change a setpoint
tools/icsnode.py emu bearing 60                 # inject a fault, raising an alarm, pump trip and BLE beacon
tools/icsnode.py watch 10                        # one line per analysis window
tools/icsnode.py snapshot vib.csv               # waveform + spectrum
tools/icsnode.py log                            # the event log in external flash
tools/icsnode.py forensics case.json            # verified log dump with a tamper check
tools/icsnode.py registers                      # the Modbus map (regs, coils, discrete inputs)
```

### Operator screen

`tools/hmi.py` is an operator HMI that makes attacks visible: tamper with the
device over Modbus or BLE and watch the interlocks, trips and security events
play out on an animated process view. Operator commands are authenticated on a
paired device, and the server only listens on 127.0.0.1.

The tank, valve, pump, pressure and vibration animate from live Modbus data. The
board itself is drawn as the RTU-01 cabinet, wired to the valve, level transmitter and pump it
controls, with its four LEDs and buttons mirrored live and its antenna radiating
while it sends BLE alerts.

```sh
python3 tools/hmi.py             # live board if one is attached, otherwise the simulation
python3 tools/hmi.py --control   # adds operator controls (authenticated on a paired device)
python3 tools/hmi.py --demo      # force the built-in simulation
```

The page opens at http://127.0.0.1:8040/ (`--no-browser` to skip that).

It is stock Python and holds the serial port while it runs, so stop it before using `icsnode.py` on the same port.

`tools/ble_alert_listen.py` receives and decodes the alert beacons, flagging each
as authentic, forged or replayed (needs `bleak`).

## Firmware layout

`firmware/ics_node` is a Zephyr application for the application core. The network
core runs Zephyr's open-source BLE controller (`samples/bluetooth/hci_ipc` with
`firmware/netcore/hci_ipc.conf`).

| Part | File | What it does |
|---|---|---|
| Acquisition | `src/acq.c` | 256-sample windows from the ISM330DHCX, data-ready interrupt driven |
| Emulated machine | `src/emu.c` | synthetic rotating machine with injectable faults |
| Features | `src/features.c` | RMS, peak, crest factor, dominant frequency, four FFT band energies |
| Anomaly detection | `src/detect.c` | per-feature z-scores against a learned baseline; alarm after N windows |
| Process & PLC I/O | `src/proc.c` | pump-station model, coils, discrete inputs, LEDs/buttons, interlocks, watchdog |
| Modbus RTU server | `src/modbus_srv.c` | registers, coils, discrete inputs, a vendor diagnostic function |
| Security monitor | `src/secmon.c` | counts and logs security events, and drives an intrusion output |
| BLE alert | `src/alert_ble.c` | radio silent until an alarm, then a signed beacon |
| Event log | `src/evlog.c` | sequence-numbered records plus baseline in QSPI flash, with a signed digest |
| Security | `src/sec.c` | TF-M-held keys: identity, pairing, authenticated writes, signed reports |
| Training mode | `src/ctf.c` | selectable weaknesses and per-device flags (training build only) |

## Bring-up and diagnostic scripts

Standalone tools that need no firmware on the target. They were used to bring the
boards up and are still useful for debugging.

- `scripts/swd_status.sh`: read-only health check over SWD (flash state,
  protection, faults, reset reason, network-core state, UART setup).
- `scripts/swd_i2c.py scan|read|write|dump`: drives the nRF5340's I2C master from
  the host through the debugger, no firmware required. It halts the core, so
  reset afterwards.
- `scripts/iks02a1_read.py [SAMPLES]`: live accel/gyro/mag/temperature the same
  way.
- `scripts/uart_sniff.py BAUD SECONDS [SEND]`: listens on every USB serial port
  at any baud rate, including 1 Mbaud. Stock Python. `scripts/uart_sniff.sh` does
  the same for standard rates with no Python.

## Toolchain (all open source)

- **Zephyr** workspace managed with **west**, trimmed to the modules this project
  needs (cmsis, hal_nordic, hal_st, mbedtls, tf-psa-crypto, tf-psa-crypto-drivers,
  trusted-firmware-m, mcuboot, zcbor, open-amp, libmetal, segger). Set
  `ZEPHYR_WORKSPACE` to its path, which the build scripts honour.
- **Zephyr SDK** Arm toolchain.
- **probe-rs** for flashing and debug through the onboard J-Link.
- Host tools are plain Python. The crypto commands use the `cryptography`
  package, installed in the workspace's `.venv`.

## Engineering notes

A few lessons from bring-up and from working against TF-M, kept because they cost
time to find:

- An FTDI cable's RTS output had been wired onto P0.20, the console TX pin, which
  silenced the console. Keep FTDI outputs off nRF output pins.
- probe-rs reports the network core as "locked" whenever the application core is
  not powering it. That alone does not mean it is protected.
- Under TF-M, `probe-rs reset` has no effect, and `scripts/swd_status.sh` stalls
  the firmware because it reads secure peripherals. Use `tools/icsnode.py reboot`.
- The J-Link USB link drops occasionally mid-transfer, so `flash.sh` retries.
- probe-rs's GDB server writes memory byte by byte, which peripheral registers
  reject. `scripts/swd_i2c.py` works around it with a small routine in RAM.
- TF-M's default entropy seed is a build-time constant, so its random generator
  produces identical "random" keys on every device. Key material is taken from
  the radio core's hardware RNG instead.

## License

Licensed under the Apache License, Version 2.0; see [`LICENSE`](LICENSE). The
training build exists for authorised, isolated security research and competition
only.

The board photo in the I/O map is Nordic Semiconductor's, annotated here; the
nRF5340 DK and X-NUCLEO-IKS02A1 names are trademarks of their respective owners.
