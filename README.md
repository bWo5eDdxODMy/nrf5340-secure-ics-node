# nrf5340-bringup

Tools for bringing up and diagnosing an nRF5340 DK from macOS.

Hardware on the bench:

- nRF5340 DK, onboard J-Link (two VCOM ports, `/dev/cu.usbmodem…`)
- FTDI TTL-232R cable (`/dev/cu.usbserial-…`)
- ST X-NUCLEO-IKS03A2 MEMS sensor shield (not yet in use)

## scripts

- `scripts/swd_status.sh` reads the application core's health over SWD: flash
  present or blank, protection, faults, reset reason, network core state and
  UART pin/baud setup. Read-only. Needs `brew install probe-rs-tools`.
- `scripts/uart_sniff.py BAUD SECONDS [SEND]` listens on every USB serial port
  at any baud rate, including 1000000, which macOS `stty` refuses. Stock Python.
- `scripts/uart_sniff.sh` does the same for standard baud rates with no Python.

```sh
scripts/swd_status.sh
scripts/uart_sniff.py 1000000 6
scripts/uart_sniff.sh -t 15 -s help
```
