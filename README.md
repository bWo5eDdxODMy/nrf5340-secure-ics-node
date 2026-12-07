# nrf5340-bringup

Tools for bringing up and diagnosing an nRF5340 DK from macOS.

Hardware on the bench:

- nRF5340 DK, onboard J-Link (two VCOM ports, `/dev/cu.usbmodem…`)
- FTDI TTL-232R cable (`/dev/cu.usbserial-…`)
- ST X-NUCLEO-IKS03A2 MEMS sensor shield (not yet in use)

## scripts

`scripts/uart_sniff.sh` listens on every attached USB serial port at once and
prints what each one received. It uses only stock macOS tools.

```sh
scripts/uart_sniff.sh                 # 8 s at 115200 on all ports
scripts/uart_sniff.sh -t 15 -b 9600   # longer, different baud
scripts/uart_sniff.sh -s help         # send "help" and show the reply
```

Start it and press RESET on the board to catch a boot banner.
