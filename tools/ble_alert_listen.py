#!/usr/bin/env python3
"""Listen for ics_node BLE alert beacons and decode them.

usage: ble_alert_listen.py [SECONDS]

Needs the open-source `bleak` package (pip install bleak) and, on macOS,
Bluetooth permission for the terminal application running it.
"""
import asyncio
import hashlib
import hmac
import json
import os
import struct
import sys
import time

from bleak import BleakScanner

COMPANY = 0xFFFF
KEYDIR = os.path.expanduser("~/.icsnode")


def shared_keys():
    """Shared keys of every device `icsnode.py pair` has saved (one file per identity)."""
    keys = []
    try:
        names = sorted(os.listdir(KEYDIR))
    except FileNotFoundError:
        return keys
    for name in names:
        if not (name.startswith("device") and name.endswith(".json")):
            continue
        try:
            with open(os.path.join(KEYDIR, name)) as f:
                key = json.load(f).get("mac_key")
        except (OSError, ValueError):
            continue
        if key and bytes.fromhex(key) not in keys:
            keys.append(bytes.fromhex(key))
    return keys


def tag_ok(keys, data):
    return any(hmac.compare_digest(hmac.new(k, data[:13], hashlib.sha256).digest()[:6], data[13:19])
               for k in keys)


STATUS_BITS = ["sensor_ok", "emulated", "baseline", "learning", "ALARM", "latched", "ble_adv", "log_ok"]


async def main(seconds):
    seen = 0
    start = time.time()
    keys = shared_keys()
    last_counter = -1

    def on_adv(device, adv):
        nonlocal seen, last_counter
        data = adv.manufacturer_data.get(COMPANY)
        if not data or data[:1] != b"I" or len(data) < 9:
            return
        if data[:2] == b"IS" and len(data) >= 19:
            counter = struct.unpack("<I", data[9:13])[0]
            if not keys:
                auth = "signed, no key to check"
            elif not tag_ok(keys, data):
                auth = "FORGED (bad tag)"
            elif counter < last_counter:
                auth = "REPLAY (old counter)"
            else:
                auth = "authentic"
                last_counter = counter
        elif data[:2] == b"IC":
            auth = "unauthenticated"
        else:
            return
        status, score, rms, dom = struct.unpack("<BHHH", data[2:9])
        flags = [n for i, n in enumerate(STATUS_BITS) if status >> i & 1]
        seen += 1
        print("%6.1fs  %-24s rssi %4d  score %6.2f  rms %6.1f mg  dominant %5.1f Hz  [%s]" % (
            time.time() - start, auth, adv.rssi, score / 100, rms / 10, dom / 10,
            " ".join(flags)), flush=True)

    async with BleakScanner(on_adv):
        await asyncio.sleep(seconds)
    print(f"{seen} alert beacons received in {seconds:.0f} s")


if __name__ == "__main__":
    asyncio.run(main(float(sys.argv[1]) if len(sys.argv) > 1 else 20))
