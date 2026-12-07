#!/usr/bin/env python3
"""Listen for ics_node BLE alert beacons and decode them.

usage: ble_alert_listen.py [SECONDS]

Needs the open-source `bleak` package (pip install bleak) and, on macOS,
Bluetooth permission for the terminal application running it.
"""
import asyncio
import struct
import sys
import time

from bleak import BleakScanner

COMPANY = 0xFFFF
STATUS_BITS = ["sensor_ok", "emulated", "baseline", "learning", "ALARM", "latched", "ble_adv", "log_ok"]


async def main(seconds):
    seen = 0
    start = time.time()

    def on_adv(device, adv):
        nonlocal seen
        data = adv.manufacturer_data.get(COMPANY)
        if not data or data[:2] != b"IC" or len(data) < 9:
            return
        status, score, rms, dom = struct.unpack("<BHHH", data[2:9])
        flags = [n for i, n in enumerate(STATUS_BITS) if status >> i & 1]
        seen += 1
        print("%6.1fs  %s  rssi %4d  score %6.2f  rms %6.1f mg  dominant %5.1f Hz  [%s]" % (
            time.time() - start, adv.local_name or device.name or "?", adv.rssi, score / 100, rms / 10, dom / 10,
            " ".join(flags)), flush=True)

    async with BleakScanner(on_adv):
        await asyncio.sleep(seconds)
    print(f"{seen} alert beacons received in {seconds:.0f} s")


if __name__ == "__main__":
    asyncio.run(main(float(sys.argv[1]) if len(sys.argv) > 1 else 20))
