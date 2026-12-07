#!/usr/bin/env python3
"""Modbus RTU client for the ics_node firmware. Stock Python, no dependencies.

usage: icsnode.py [--port DEV] COMMAND ...

  status                     one-shot summary of the process image
  watch [SECONDS]            print a line per analysis window
  real                       use the real accelerometer
  emu [FAULT [SEVERITY]]     use the emulated machine; FAULT is one of
                             none imbalance misalignment bearing looseness stuck
  set NAME VALUE             write a holding register by name (see `registers`)
  learn [WINDOWS]            learn a new baseline and wait for it
  ack                        acknowledge (unlatch) the alarm
  clear-baseline | clear-log
  snapshot [FILE.csv]        save the current waveform and spectrum
  log                        dump the event log kept in external flash
  registers                  list the register map
  read-input ADDR [COUNT] | read-holding ADDR [COUNT] | write ADDR VALUE

The node is Modbus unit 1 at 115200 baud, 8N1, on the DK's second serial port.
Any standard Modbus master (pymodbus, OpenPLC, mbpoll, a real PLC) can use the same map.
"""
import argparse
import csv
import fcntl
import glob
import os
import select
import struct
import sys
import termios
import time

UNIT = 1

INPUT = ["status", "score", "windows", "rms", "peak", "crest", "domfreq",
         "band0", "band1", "band2", "band3", "mean_x", "mean_y", "mean_z",
         "gyro_x", "gyro_y", "gyro_z", "mag_x", "mag_y", "mag_z", "temp",
         "alarms", "log_count", "uptime_lo", "uptime_hi", "fs", "baseline_n",
         "fw", "over", "dropped"]
HOLDING = ["mode", "fault", "severity", "rpm", "threshold", "command",
           "learn_windows", "persistence", "axis", "hold", "log_index"]
IR_WAVEFORM, WINDOW_LEN = 100, 256
IR_SPECTRUM, NUM_BINS = 400, 128
IR_LOGREC, LOGREC_REGS = 600, 8
FAULTS = ["none", "imbalance", "misalignment", "bearing", "looseness", "stuck"]
STATUS_BITS = ["sensor_ok", "emulated", "baseline", "learning", "ALARM", "latched", "ble_adv", "log_ok"]
EVENTS = {1: "boot", 2: "alarm on", 3: "alarm off", 4: "baseline learned", 5: "periodic"}
CMD_LEARN, CMD_ACK, CMD_CLEAR_BASELINE, CMD_CLEAR_LOG = 1, 2, 3, 4
SIGNED = {"mean_x", "mean_y", "mean_z", "gyro_x", "gyro_y", "gyro_z", "mag_x", "mag_y", "mag_z", "temp"}


class ModbusError(Exception):
    pass


def crc16(data):
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return struct.pack("<H", crc)


class Rtu:
    def __init__(self, port, baud=115200, timeout=1.0):
        self.timeout = timeout
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attr = termios.tcgetattr(self.fd)
        attr[0] = attr[1] = attr[3] = 0
        attr[2] = termios.CS8 | termios.CREAD | termios.CLOCAL  # 8N1
        attr[4] = attr[5] = getattr(termios, f"B{baud}")
        attr[6][termios.VMIN] = attr[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, attr)
        fcntl.ioctl(self.fd, termios.TIOCMBIS, struct.pack("I", termios.TIOCM_DTR | termios.TIOCM_RTS))
        time.sleep(0.05)
        termios.tcflush(self.fd, termios.TCIOFLUSH)

    def _read(self, n, deadline):
        buf = b""
        while len(buf) < n:
            left = deadline - time.time()
            if left <= 0:
                raise ModbusError(f"timeout: got {len(buf)} of {n} bytes")
            if select.select([self.fd], [], [], left)[0]:
                buf += os.read(self.fd, n - len(buf))
        return buf

    def request(self, pdu, retries=2):
        frame = bytes([UNIT]) + pdu
        frame += crc16(frame)
        for attempt in range(retries + 1):
            try:
                termios.tcflush(self.fd, termios.TCIFLUSH)
                os.write(self.fd, frame)
                deadline = time.time() + self.timeout
                head = self._read(2, deadline)
                if head[1] & 0x80:
                    rest = self._read(3, deadline)
                    raise ModbusError(f"device answered exception {rest[0]}")
                if head[1] in (3, 4):
                    count = self._read(1, deadline)
                    body = count + self._read(count[0] + 2, deadline)
                else:
                    body = self._read(6, deadline)
                reply = head + body
                if crc16(reply[:-2]) != reply[-2:]:
                    raise ModbusError("bad CRC in reply")
                return reply[2:-2]
            except ModbusError as err:
                if "exception" in str(err) or attempt == retries:
                    raise
                time.sleep(0.05)

    def read(self, func, addr, count):
        out = []
        while count:
            n = min(count, 120)
            data = self.request(struct.pack(">BHH", func, addr, n))
            out += struct.unpack(f">{n}H", data[1:])
            addr += n
            count -= n
        return out

    def read_input(self, addr, count=1):
        return self.read(4, addr, count)

    def read_holding(self, addr, count=1):
        return self.read(3, addr, count)

    def write(self, addr, value):
        self.request(struct.pack(">BHH", 6, addr, value))


def s16(v):
    return v - 65536 if v & 0x8000 else v


def image(bus):
    raw = bus.read_input(0, len(INPUT))
    d = {name: (s16(v) if name in SIGNED else v) for name, v in zip(INPUT, raw)}
    d["flags"] = [name for i, name in enumerate(STATUS_BITS) if d["status"] >> i & 1]
    return d


def line(d):
    return ("win %5d  %-4s  rms %6.1f mg  peak %6.1f  crest %4.2f  dom %5.1f Hz  bands %5.1f %5.1f %5.1f %5.1f  "
            "score %6.2f  %s" % (
                d["windows"], "emu" if "emulated" in d["flags"] else "real", d["rms"] / 10, d["peak"] / 10,
                d["crest"] / 100, d["domfreq"] / 10, d["band0"] / 10, d["band1"] / 10, d["band2"] / 10,
                d["band3"] / 10, d["score"] / 100,
                " ".join(f for f in d["flags"] if f in ("learning", "ALARM", "latched", "ble_adv"))))


def cmd_status(bus, _):
    d = image(bus)
    h = dict(zip(HOLDING, bus.read_holding(0, len(HOLDING))))
    print("firmware     %d.%d   uptime %d s   windows %d   sample rate %.1f Hz   dropped %d" % (
        d["fw"] >> 8, d["fw"] & 0xFF, d["uptime_lo"] | d["uptime_hi"] << 16, d["windows"], d["fs"] / 10, d["dropped"]))
    print("status       " + (", ".join(d["flags"]) or "-"))
    print("source       %s%s" % ("emulated machine" if h["mode"] else "real accelerometer",
                                 "  fault=%s severity=%d%% rpm=%d" % (FAULTS[h["fault"]], h["severity"], h["rpm"]) if h["mode"] else ""))
    print("vibration    rms %.1f mg   peak %.1f mg   crest %.2f   dominant %.1f Hz" % (
        d["rms"] / 10, d["peak"] / 10, d["crest"] / 100, d["domfreq"] / 10))
    print("bands        %.1f / %.1f / %.1f / %.1f mg  (0-26, 26-52, 52-104, 104-208 Hz)" % tuple(d[f"band{i}"] / 10 for i in range(4)))
    print("anomaly      score %.2f   threshold %.2f   persistence %d   over %d   baseline %d windows   alarms %d" % (
        d["score"] / 100, h["threshold"] / 100, h["persistence"], d["over"], d["baseline_n"], d["alarms"]))
    print("orientation  %d / %d / %d mg    gyro %.1f / %.1f / %.1f dps" % (
        d["mean_x"], d["mean_y"], d["mean_z"], d["gyro_x"] / 10, d["gyro_y"] / 10, d["gyro_z"] / 10))
    print("field        %d / %d / %d mG    temperature %.1f C    log records %d" % (
        d["mag_x"], d["mag_y"], d["mag_z"], d["temp"] / 100, d["log_count"]))


def cmd_watch(bus, args):
    secs = float(args[0]) if args else 30
    end, last = time.time() + secs, None
    while time.time() < end:
        d = image(bus)
        if d["windows"] != last:
            last = d["windows"]
            print(line(d), flush=True)
        time.sleep(0.15)


def cmd_set(bus, args):
    name, value = args[0], int(args[1], 0)
    bus.write(HOLDING.index(name), value)


def cmd_emu(bus, args):
    fault = FAULTS.index(args[0]) if args else 0
    bus.write(HOLDING.index("fault"), fault)
    if len(args) > 1:
        bus.write(HOLDING.index("severity"), int(args[1]))
    bus.write(HOLDING.index("mode"), 1)


def cmd_learn(bus, args):
    if args:
        bus.write(HOLDING.index("learn_windows"), int(args[0]))
    bus.write(HOLDING.index("command"), CMD_LEARN)
    time.sleep(1.5)
    while "learning" in image(bus)["flags"]:
        time.sleep(0.5)
    d = image(bus)
    print("baseline learned over %d windows" % d["baseline_n"] if "baseline" in d["flags"] else "learning did not finish")


def cmd_snapshot(bus, args):
    path = args[0] if args else "snapshot.csv"
    hold = HOLDING.index("hold")
    bus.write(hold, 1)
    try:
        fs = bus.read_input(INPUT.index("fs"))[0] / 10
        wave = [s16(v) for v in bus.read_input(IR_WAVEFORM, WINDOW_LEN)]
        spec = [v / 10 for v in bus.read_input(IR_SPECTRUM, NUM_BINS)]
    finally:
        bus.write(hold, 0)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["sample", "time_s", "accel_mg", "bin", "freq_hz", "amplitude_mg"])
        for i in range(WINDOW_LEN):
            row = [i, round(i / fs, 5), wave[i]]
            row += [i, round(i * fs / WINDOW_LEN, 2), spec[i]] if i < NUM_BINS else ["", "", ""]
            w.writerow(row)
    top = sorted(range(1, NUM_BINS), key=lambda k: -spec[k])[:5]
    print(f"saved {path}: {WINDOW_LEN} samples at {fs:.1f} Hz")
    print("strongest spectral lines: " + ", ".join(f"{k * fs / WINDOW_LEN:.1f} Hz ({spec[k]:.1f} mg)" for k in top))


def cmd_log(bus, _):
    count = bus.read_input(INPUT.index("log_count"))[0]
    print(f"{count} records")
    for i in range(count):
        bus.write(HOLDING.index("log_index"), i)
        try:
            r = bus.read_input(IR_LOGREC, LOGREC_REGS)
        except ModbusError as err:
            print(f"  #{i}: {err}")
            continue
        print("  #%-4d t=%7d s  %-16s score %6.2f  rms %6.1f mg  peak %6.1f  dom %5.1f Hz  boot %d" % (
            i, r[0] | r[1] << 16, EVENTS.get(r[2], f"event {r[2]}"), r[3] / 100, r[4] / 10, r[5] / 10, r[6] / 10, r[7]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port")
    ap.add_argument("command")
    ap.add_argument("args", nargs="*")
    a = ap.parse_args()

    if a.command == "registers":
        print("input registers (function 4):")
        for i, n in enumerate(INPUT):
            print(f"  {i:4d}  {n}")
        print(f"  {IR_WAVEFORM}-{IR_WAVEFORM + WINDOW_LEN - 1}  waveform, mg\n  {IR_SPECTRUM}-{IR_SPECTRUM + NUM_BINS - 1}  spectrum, mg x10"
              f"\n  {IR_LOGREC}-{IR_LOGREC + LOGREC_REGS - 1}  log record selected by log_index")
        print("holding registers (functions 3 and 6):")
        for i, n in enumerate(HOLDING):
            print(f"  {i:4d}  {n}")
        return

    port = a.port or next(iter(sorted(glob.glob("/dev/cu.usbmodem*1"))), None)
    if not port:
        sys.exit("no serial port found; pass --port")
    bus = Rtu(port)
    simple = {
        "real": lambda: bus.write(HOLDING.index("mode"), 0),
        "ack": lambda: bus.write(HOLDING.index("command"), CMD_ACK),
        "clear-baseline": lambda: bus.write(HOLDING.index("command"), CMD_CLEAR_BASELINE),
        "clear-log": lambda: bus.write(HOLDING.index("command"), CMD_CLEAR_LOG),
        "read-input": lambda: print(bus.read_input(int(a.args[0], 0), int(a.args[1], 0) if len(a.args) > 1 else 1)),
        "read-holding": lambda: print(bus.read_holding(int(a.args[0], 0), int(a.args[1], 0) if len(a.args) > 1 else 1)),
        "write": lambda: bus.write(int(a.args[0], 0), int(a.args[1], 0)),
    }
    table = {"status": cmd_status, "watch": cmd_watch, "set": cmd_set, "emu": cmd_emu,
             "learn": cmd_learn, "snapshot": cmd_snapshot, "log": cmd_log}
    try:
        if a.command in simple:
            simple[a.command]()
        elif a.command in table:
            table[a.command](bus, a.args)
        else:
            sys.exit(f"unknown command {a.command!r}; see --help")
    except ModbusError as err:
        sys.exit(f"Modbus error: {err}")


if __name__ == "__main__":
    main()
