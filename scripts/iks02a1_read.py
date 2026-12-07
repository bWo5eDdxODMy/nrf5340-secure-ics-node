#!/usr/bin/env python3
"""Live readings from the X-NUCLEO-IKS02A1 sensors, over SWD (see swd_i2c.py).

usage: iks02a1_read.py [SAMPLES]

  0x6b ISM330DHCX  6-axis accelerometer + gyroscope
  0x19 IIS2DLPC    3-axis accelerometer
  0x1e IIS2MDC     3-axis magnetometer
"""
import struct
import sys
import time

import swd_i2c

IMU, ACC, MAG = 0x6B, 0x19, 0x1E


def main():
    samples = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    with swd_i2c.session() as bus:
        ids = [bus.xfer(IMU, b"\x0f", 1), bus.xfer(ACC, b"\x0f", 1), bus.xfer(MAG, b"\x4f", 1)]
        print("WHO_AM_I: imu=%s (want 6b)  accel=%s (want 44)  mag=%s (want 40)"
              % tuple("none" if x is None else x.hex() for x in ids))
        if None in ids:
            sys.exit("a sensor did not answer")
        bus.xfer(IMU, bytes([0x10, 0x40]))  # CTRL1_XL: 104 Hz, +-2 g
        bus.xfer(IMU, bytes([0x11, 0x40]))  # CTRL2_G: 104 Hz, 250 dps
        bus.xfer(ACC, bytes([0x20, 0x44]))  # CTRL1: 50 Hz, high-performance
        bus.xfer(ACC, bytes([0x21, 0x0C]))  # CTRL2: block data update, auto-increment
        bus.xfer(MAG, bytes([0x60, 0x80]))  # CFG_REG_A: temp compensation, continuous 10 Hz
        bus.xfer(MAG, bytes([0x62, 0x10]))  # CFG_REG_C: block data update
        time.sleep(0.3)
        for _ in range(samples):
            raw = bus.xfer(IMU, b"\x20", 14)
            t, gx, gy, gz, ax, ay, az = struct.unpack("<7h", raw)
            bx, by, bz = struct.unpack("<3h", bus.xfer(ACC, b"\x28", 6))
            mx, my, mz = struct.unpack("<3h", bus.xfer(MAG, b"\x68", 6))
            print("imu  acc[g] %+6.3f %+6.3f %+6.3f  gyro[dps] %+7.2f %+7.2f %+7.2f  %4.1f C"
                  % (ax * 61e-6, ay * 61e-6, az * 61e-6, gx * 8.75e-3, gy * 8.75e-3, gz * 8.75e-3, 25 + t / 256))
            # IIS2DLPC high-performance mode is 14-bit left-justified: 0.244 mg per count after >> 2
            print("acc2 acc[g] %+6.3f %+6.3f %+6.3f   mag[uT] %+6.1f %+6.1f %+6.1f"
                  % ((bx >> 2) * 244e-6, (by >> 2) * 244e-6, (bz >> 2) * 244e-6, mx * 0.15, my * 0.15, mz * 0.15))
            time.sleep(0.2)
        for addr, reg in ((IMU, 0x10), (IMU, 0x11), (ACC, 0x20), (MAG, 0x60)):
            bus.xfer(addr, bytes([reg, 0x03 if addr == MAG else 0x00]))  # back to power-down / idle


if __name__ == "__main__":
    main()
