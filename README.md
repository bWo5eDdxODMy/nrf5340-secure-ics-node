# nrf5340-bringup

Tools for bringing up and diagnosing an nRF5340 DK from macOS.

Hardware on the bench:

- nRF5340 DK, onboard J-Link (two VCOM ports, `/dev/cu.usbmodem…`)
- FTDI TTL-232R cable (`/dev/cu.usbserial-…`)
- ST X-NUCLEO MEMS sensor shield stacked on the Arduino headers. Its sensors
  identify as the IKS02A1 set: ISM330DHCX accel+gyro (I2C 0x6b), IIS2DLPC
  accel (0x19), IIS2MDC magnetometer (0x1e). I2C is on P1.02 (SDA) / P1.03 (SCL).

## scripts

- `scripts/swd_status.sh` reads the application core's health over SWD: flash
  present or blank, protection, faults, reset reason, network core state and
  UART pin/baud setup. Read-only. Needs `brew install probe-rs-tools`.
- `scripts/swd_i2c.py scan|read|write|dump` drives the nRF5340's I2C master
  from the Mac through the debugger, with no firmware needed. It halts the
  core; reset the board afterwards.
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
