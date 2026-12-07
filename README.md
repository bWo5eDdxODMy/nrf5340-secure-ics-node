# nrf5340-secure-ics-node

A secure IoT industrial-control field device, emulated on an nRF5340 DK: a
vibration condition-monitoring node with on-device anomaly detection, Modbus
RTU, BLE alerts and flash logging, running on Arm TrustZone (TF-M) with
authenticated control and signed telemetry. Built entirely with open-source
tools. The bring-up scripts used to get there are included.

Hardware on the bench:

- nRF5340 DK, onboard J-Link. Its two USB serial ports are used as:
  `/dev/cu.usbmodem…3` console (115200), `/dev/cu.usbmodem…1` Modbus RTU.
- ST X-NUCLEO-IKS02A1 sensor shield on the Arduino headers: ISM330DHCX
  accel+gyro (I2C 0x6b), IIS2DLPC accel (0x19), IIS2MDC magnetometer (0x1e).
  I2C is on P1.02 (SDA) / P1.03 (SCL).

## ics_node firmware

`firmware/ics_node` is a Zephyr application for the application core. It is a
vibration condition-monitoring node of the kind found on motors and pumps:

| Part | File | What it does |
|---|---|---|
| Acquisition | `src/acq.c` | 256-sample windows from the ISM330DHCX at its 416 Hz setting (measured about 447 Hz on this board), data-ready interrupt driven |
| Emulated machine | `src/emu.c` | synthetic rotating machine with injectable faults: imbalance, misalignment, bearing defect, looseness, stuck sensor |
| Features | `src/features.c` | RMS, peak, crest factor, dominant frequency, four FFT band energies |
| Anomaly detection | `src/detect.c` | distance from a learned baseline (per-feature z-scores); alarm after N abnormal windows |
| Modbus RTU server | `src/modbus_srv.c` | unit 1, 115200 8N1; live values, waveform, spectrum, log, and control registers |
| BLE alert | `src/alert_ble.c` | radio silent until an alarm, then a beacon carrying score and vibration figures |
| Event log | `src/evlog.c` | events and the baseline in the external QSPI flash; survives reboots |
| USB | overlay + `prj.conf` | the same Modbus server on the chip's own USB port ("nRF USB" socket); `icsnode.py --usb` |
| Security | `src/sec.c` | TF-M-held keys: device identity, signed reports, pairing, authenticated writes and alerts |

The network core runs Zephyr's open-source BLE controller
(`samples/bluetooth/hci_ipc` with `firmware/netcore/hci_ipc.conf`).

### Build and flash

```sh
scripts/build.sh all        # secure application (TF-M) + network core
scripts/flash.sh secure     # bootloader + TF-M + application (the usual case)
```

`build.sh app` / `flash.sh app` give a plain build without TrustZone and
without the security features.

First-time setup of a locked or blank chip: the network core can only be
unlocked while the application core is running and powering it, and unlocking
erases both cores. So: `flash.sh secure`, then
`probe-rs download --chip nRF5340_xxAA --allow-erase-all --binary-format hex build/hci_ipc/zephyr/zephyr.hex`,
then `flash.sh secure` again.

### Security model

The application runs in the non-secure world; keys live in TF-M's secure world
and are used through the PSA Crypto API, so application code never sees them.

| Threat | Defence |
|---|---|
| Tampered firmware | MCUboot verifies signed TF-M and application images at boot |
| Fake device or altered readings | `attest`: the device signs a fresh report (your nonce + live values) with its identity key (ECDSA P-256) |
| Anyone on the Modbus line changing settings | after `pair`, control writes need an HMAC-SHA256 tag and a rising counter; plain writes get a Modbus exception |
| Replayed commands or alerts | counters: per-write counter stored in TF-M, per-boot epoch in BLE alerts |
| Spoofed BLE alerts | paired alerts carry a counter and a truncated HMAC tag, checked by `ble_alert_listen.py` |
| Hijacking the pairing | the pairing key is signed by the identity key; re-pairing needs an authenticated `unpair` first |

```sh
PY=~/Projects/zephyr-workspace/.venv/bin/python     # has the `cryptography` package
$PY tools/icsnode.py sec       # identity fingerprint, paired or not
$PY tools/icsnode.py pair      # once: pins the identity, derives the shared key (ECDH + HKDF)
$PY tools/icsnode.py attest    # signed, verified report
tools/icsnode.py reboot        # authenticated like every other control write
```

The operator's copy of the shared key and the pinned device identity are in
`~/.icsnode/device.json` (mode 600). **Back that file up.** If it is lost the
control registers stay locked; recovery is a full chip erase
(`scripts/flash.sh unlock`), which also wipes the device's keys, followed by
the first-time setup above and a new `pair`.

Known gaps, in order of importance:

- Boot images are signed with TF-M's public sample keys, so the boot chain is
  verified but not trustworthy. Using our own keys needs TF-M's provisioning
  flow (the key hash is written to one-time memory on first boot) and a chip erase.
- The debug port is open (needed on the bench). A fielded device would lock it.
- Modbus traffic is authenticated where it matters but not encrypted; readings
  are public on the wire.
- First pairing is trust-on-first-use over the wired link.
- TF-M isolation level 1; no PSA attestation token, no firmware update path.
- This is not PSA Certified: that is a lab certification of a product, not software.

### Use it from the Mac

```sh
tools/icsnode.py status
tools/icsnode.py emu none && tools/icsnode.py learn 20   # healthy emulated machine, learn baseline
tools/icsnode.py emu bearing 60                          # inject a fault -> alarm, BLE beacon, log entry
tools/icsnode.py watch 10
tools/icsnode.py snapshot vib.csv                        # waveform + spectrum
tools/icsnode.py log
tools/icsnode.py real && tools/icsnode.py learn 20       # back to the real accelerometer
tools/icsnode.py registers                               # the Modbus register map
```

`tools/icsnode.py` is a dependency-free Modbus RTU client; any standard master
(pymodbus, OpenPLC, mbpoll, a PLC) can read the same registers.
`tools/ble_alert_listen.py` receives and decodes the alert beacons (needs
`pip install bleak`; it is installed in the Zephyr workspace's `.venv`).

### Not done yet

- Thread and Bluetooth Mesh transport: need a second radio node to mean anything.
- Polling external Modbus devices (gateway role) and RS-485: need a transceiver and wiring.
- The shield's microphone.
- A trained ML model: detection is statistical; emlearn or TensorFlow Lite
  Micro could replace `detect.c` using data captured with `snapshot`.

## Bring-up scripts

- `scripts/swd_status.sh` reads the application core's health over SWD: flash
  present or blank, protection, faults, reset reason, network core state and
  UART pin/baud setup. Read-only. Needs `brew install probe-rs-tools`.
- `scripts/swd_i2c.py scan|read|write|dump` drives the nRF5340's I2C master
  from the Mac through the debugger, with no firmware needed. It halts the
  core; reset the board afterwards. If firmware that uses the same bus was
  running, reset or erase first so it is not caught mid-transfer.
- `scripts/iks02a1_read.py [SAMPLES]` prints live accelerometer, gyroscope,
  magnetometer and temperature readings the same way.
- `scripts/uart_sniff.py BAUD SECONDS [SEND]` listens on every USB serial port
  at any baud rate, including 1000000, which macOS `stty` refuses. Stock Python.
- `scripts/uart_sniff.sh` does the same for standard baud rates with no Python.

```sh
scripts/swd_status.sh
scripts/swd_i2c.py scan
scripts/iks02a1_read.py 5
scripts/uart_sniff.py 1000000 6
scripts/uart_sniff.sh -t 15 -s help
```

## Toolchain (all open source)

- Zephyr 4.5.0 workspace in `~/Projects/zephyr-workspace` (west, trimmed to
  cmsis, hal_nordic, hal_st, mbedtls, tf-psa-crypto, tf-psa-crypto-drivers,
  trusted-firmware-m, mcuboot, zcbor, open-amp, libmetal, segger), Python deps in its `.venv`
- Zephyr SDK 1.0.1 Arm toolchain in `~/zephyr-sdk-1.0.1`
- probe-rs for flashing and debug through the onboard J-Link

## Notes from bring-up

- The FTDI cable's RTS output had been wired onto P0.20, the console TX pin,
  which silenced the console. Keep FTDI outputs off nRF output pins.
- probe-rs reports the network core as "locked" whenever the application core
  is not powering it; that alone does not mean it is protected.
- Under TF-M, `probe-rs reset` silently does nothing and `scripts/swd_status.sh`
  stalls the firmware (it reads secure peripherals). Use `tools/icsnode.py reboot`.
- The J-Link USB link drops occasionally; `flash.sh` retries.
- probe-rs's GDB server writes memory byte by byte, which peripheral registers
  reject; `scripts/swd_i2c.py` works around it with a small routine in RAM.
