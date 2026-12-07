#!/usr/bin/env python3
"""Modbus RTU client for the ics_node firmware. Stock Python, no dependencies.

usage: icsnode.py [--port DEV | --usb] COMMAND ...

  status                     one-shot summary of the process image
  proc [SECONDS]             pump-station view: level, pump, valve, interlocks
  pump on|off | inlet on|off | auto on|off | override on|off | reset-trip | proc-reset
                             operate the process (coils); `set` changes setpoints
  watch [SECONDS]            print a line per analysis window
  real                       use the real accelerometer
  emu [FAULT [SEVERITY]]     use the emulated machine; FAULT is one of
                             none imbalance misalignment bearing looseness stuck
  set NAME VALUE             write a holding register by name (see `registers`)
  learn [WINDOWS]            learn a new baseline and wait for it
  ack                        acknowledge (unlatch) the alarm
  clear-baseline | clear-log | reboot
  snapshot [FILE.csv]        save the current waveform and spectrum
  log                        dump the event log kept in external flash
  forensics [FILE.json]      dump the log, check it against the device's signed digest,
                             look for gaps, and summarise security events
  diag [OFFSET [LENGTH]]     vendor diagnostic read (function 0x41)
  registers                  list the register map
  sec                        security status and device identity
  pair                       verify the device identity and agree a shared key (once)
  attest                     fetch a signed report and verify it
  unpair                     authenticated: drop the shared key on the device

On the secure (TF-M) build, pairing locks the control registers: after it, writes
are sent with an HMAC tag and counter using the key in ~/.icsnode/device-<identity>.json.
`pair` and `attest` need the `cryptography` package (present in the Zephyr venv).
  read-input ADDR [COUNT] | read-holding ADDR [COUNT] | write ADDR VALUE

The node is Modbus unit 1 at 115200 baud, 8N1, on the DK's second serial port.
Any standard Modbus master (pymodbus, OpenPLC, mbpoll, a real PLC) can use the same map.
"""
import argparse
import csv
import fcntl
import glob
import hashlib
import hmac
import json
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
         "fw", "over", "dropped", "level", "inflow", "outflow", "pump_rpm", "pressure",
         "proc", "trip_cause", "incidents", "sec_events", "sec_last", "ctf"]
HOLDING = ["mode", "fault", "severity", "rpm", "threshold", "command",
           "learn_windows", "persistence", "axis", "hold", "log_index",
           "sp_start", "sp_stop", "sp_hh", "sp_ll", "inflow_rate", "vib_trip", "ctf_mask", "maint_pin"]
COILS = ["pump", "inlet", "auto", "reset", "override"]
DISCRETE = ["pump_running", "inlet_open", "level_hh", "level_ll", "tripped", "estop", "key_switch",
            "auto", "override", "vib_alarm", "OVERFLOW", "PUMP_DAMAGE", "intrusion"]
TRIPS = ["none", "vibration", "dry run", "emergency stop"]
SOURCES = ["auto", "local panel", "remote", "remote (authenticated)", "interlock"]
COIL_ADDR = 0x4000
IR_WAVEFORM, WINDOW_LEN = 100, 256
IR_SPECTRUM, NUM_BINS = 400, 128
IR_LOGREC, LOGREC_REGS = 600, 8
FAULTS = ["none", "imbalance", "misalignment", "bearing", "looseness", "stuck"]
STATUS_BITS = ["sensor_ok", "emulated", "baseline", "learning", "ALARM", "latched", "ble_adv", "log_ok"]
EVENTS = {1: "boot", 2: "alarm on", 3: "alarm off", 4: "baseline learned", 5: "periodic", 6: "LOG CLEARED",
          16: "pump", 17: "trip", 18: "trip reset", 19: "INCIDENT", 20: "mode", 21: "override", 22: "e-stop",
          32: "write refused", 33: "bad auth tag", 34: "replayed write", 35: "paired", 36: "unpaired",
          37: "pairing refused", 38: "write (no auth)", 39: "write (authenticated)", 40: "maintenance login failed",
          41: "maintenance login", 42: "diagnostic read out of range", 43: "weakness mask set", 44: "flag earned",
          45: "bluetooth", 46: "unknown address read"}
SECURITY_EVENTS = range(32, 48)
HOSTILE_EVENTS = {32, 33, 34, 37, 40, 42, 46}
(CMD_LEARN, CMD_ACK, CMD_CLEAR_BASELINE, CMD_CLEAR_LOG, CMD_UNPAIR, CMD_REBOOT, CMD_PROC_RESET,
 CMD_CTF_REVEAL, CMD_CTF_RESET) = range(1, 10)
SEC_IR, SEC_HR_NONCE, SEC_HR_PEER, SEC_HR_WRITE = 700, 100, 110, 150
OPEN_REGS = {8, 9, 10}  # axis, hold, log_index: display only, never locked
KEYDIR = os.path.expanduser("~/.icsnode")
LEGACY_KEYFILE = os.path.join(KEYDIR, "device.json")
KDF_INFO = b"ics-node mac v1"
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
    def __init__(self, port, baud=115200, timeout=3.0):
        self.timeout = timeout
        self._key = False  # False = not looked up yet
        self._id = False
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
                if head[1] in (1, 2, 3, 4, 0x41):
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

    def read_bits(self, func, addr, count):
        data = self.request(struct.pack(">BHH", func, addr, count))
        return [data[1 + i // 8] >> (i % 8) & 1 for i in range(count)]

    def diag(self, offset, length):
        return self.request(bytes([0x41, offset, length]))[1:]

    def identity(self):
        """The device's identity public key, or None when it has no security registers."""
        if self._id is False:
            try:
                st = self.read_input(SEC_IR + 96, 1)[0]
            except ModbusError:
                st = None
            if st is not None and st & 0x8000:
                sys.exit(f"secure build, but its security setup failed at boot (PSA error -{st & 0xFF}); "
                         "see the device console")
            try:
                self._id = regs_bytes(self.read_input(SEC_IR, 32))
            except ModbusError:
                self._id = None
        return self._id

    def write_multi(self, addr, values):
        body = struct.pack(f">{len(values)}H", *values)
        self.request(struct.pack(">BHHB", 16, addr, len(values), len(body)) + body)

    def plain_write(self, addr, value):
        if addr >= COIL_ADDR:
            self.request(struct.pack(">BHH", 5, addr - COIL_ADDR, 0xFF00 if value else 0))
        else:
            self.request(struct.pack(">BHH", 6, addr, value))

    def secure_write(self, addr, value, key):
        st = self.read_input(SEC_IR + 96, 3)
        ctr = (st[1] << 16 | st[2]) + 1
        tag = hmac.new(key, b"W" + struct.pack(">HHI", addr, value, ctr), hashlib.sha256).digest()[:8]
        self.write_multi(SEC_HR_WRITE, [addr, value, ctr >> 16, ctr & 0xFFFF, *struct.unpack(">4H", tag)])

    def key(self):
        """The shared key if the device is paired (None on an unpaired or non-secure device)."""
        if self._key is False:
            self._key = None
            try:
                paired = self.read_input(SEC_IR + 96, 1)[0] & 2
            except ModbusError:
                paired = 0
            if paired:
                saved = load_keyfile(self.identity())
                if not saved.get("mac_key"):
                    raise ModbusError(f"device is paired but {keyfile(self.identity())} has no key for it")
                self._key = bytes.fromhex(saved["mac_key"])
        return self._key

    def write(self, addr, value):
        key = None if addr in OPEN_REGS else self.key()
        if key:
            self.secure_write(addr, value, key)
        else:
            self.plain_write(addr, value)


def keyfile(id_pub):
    return os.path.join(KEYDIR, f"device-{fingerprint(id_pub)}.json")


def load_keyfile(id_pub):
    """Saved state for the device with this identity ({} if it is not known)."""
    if id_pub is None:
        return {}
    for path in (keyfile(id_pub), LEGACY_KEYFILE):
        try:
            with open(path) as f:
                data = json.load(f)
            if data.get("id_pub") == id_pub.hex():
                return data
        except FileNotFoundError:
            pass
    return {}


def save_keyfile(id_pub, data):
    os.makedirs(KEYDIR, mode=0o700, exist_ok=True)
    fd = os.open(keyfile(id_pub), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)


def regs_bytes(regs):
    return struct.pack(f">{len(regs)}H", *regs)


def bytes_regs(data):
    return list(struct.unpack(f">{len(data) // 2}H", data))


def fingerprint(pub):
    return hashlib.sha256(pub).hexdigest()[:16]


def crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    except ImportError:
        sys.exit("this command needs the `cryptography` package: run it with a Python "
                 "that has it (the Zephyr workspace venv does), or `pip install cryptography`")
    return ec, utils, hashes, HKDF, InvalidSignature


def p256_public(raw):
    ec = crypto()[0]
    return ec.EllipticCurvePublicNumbers(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"),
                                         ec.SECP256R1()).public_key()


def verify(pub_raw, sig, message):
    ec, utils, hashes, _, InvalidSignature = crypto()
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        p256_public(pub_raw).verify(der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def device_identity(bus):
    """The identity key, and whether this computer already knows the device."""
    id_pub = bus.identity()
    if id_pub is None:
        sys.exit("not a secure build (no TF-M security registers)")
    return id_pub, bool(load_keyfile(id_pub))


def cmd_sec(bus, _):
    try:
        st = bus.read_input(SEC_IR + 96, 4)
    except ModbusError:
        print("not a secure build (no TF-M security registers)")
        return
    id_pub, pinned = device_identity(bus)
    ctf = bus.read_input(INPUT.index("ctf"))[0]
    print("secure build   yes (TF-M)%s" % ("   TRAINING BUILD, weaknesses 0x%03x" % (ctf & 0x7FFF) if ctf & 0x8000 else ""))
    print("identity       %s  (%s)" % (fingerprint(id_pub), "known to this computer" if pinned else "not known to this computer"))
    print("paired         %s" % ("yes: control writes need authentication" if st[0] & 2 else "no: control writes are open"))
    print("write counter  %d    boot epoch %d" % (st[1] << 16 | st[2], st[3]))


def cmd_pair(bus, _):
    ec, _, hashes, HKDF, _ = crypto()
    id_pub, pinned = device_identity(bus)
    ecdh_pub = regs_bytes(bus.read_input(SEC_IR + 32, 32))
    sig = regs_bytes(bus.read_input(SEC_IR + 64, 32))
    if not verify(id_pub, sig, ecdh_pub):
        sys.exit("pairing key is not signed by the device identity; refusing")
    mine = ec.generate_private_key(ec.SECP256R1())
    shared = mine.exchange(ec.ECDH(), p256_public(ecdh_pub))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=KDF_INFO).derive(shared)
    nums = mine.public_key().public_numbers()
    bus.write_multi(SEC_HR_PEER, bytes_regs(nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")))
    save_keyfile(id_pub, {"id_pub": id_pub.hex(), "mac_key": key.hex()})
    bus._key = key
    bus.secure_write(HOLDING.index("axis"), bus.read_holding(HOLDING.index("axis"))[0], key)  # proves both sides agree
    print("paired with device %s%s" % (fingerprint(id_pub), "" if pinned else "  (identity pinned on first use)"))
    print(f"shared key saved to {keyfile(id_pub)}; control writes are now authenticated")


def signed_report(bus):
    """A fresh signed report: (identity, known, values, log digest). Exits if the signature is bad."""
    id_pub, pinned = device_identity(bus)
    nonce = os.urandom(16)
    bus.write_multi(SEC_HR_NONCE, bytes_regs(nonce))
    sig = regs_bytes(bus.read_input(SEC_IR + 100, 32))
    vals = bus.read_input(SEC_IR + 132, len(INPUT))
    digest = regs_bytes(bus.read_input(SEC_IR + 132 + len(INPUT), 16))
    if not verify(id_pub, sig, nonce + regs_bytes(vals) + digest):
        sys.exit("SIGNATURE INVALID: report is not from this device or was altered")
    return id_pub, pinned, vals, digest


def cmd_attest(bus, _):
    id_pub, pinned, vals, digest = signed_report(bus)
    d = {name: (s16(v) if name in SIGNED else v) for name, v in zip(INPUT, vals)}
    d["flags"] = [name for i, name in enumerate(STATUS_BITS) if d["status"] >> i & 1]
    print("signature valid: fresh report signed by device %s%s" % (
        fingerprint(id_pub), "" if pinned else "  (WARNING: unknown device; run `pair` first)"))
    print(line(d))
    print(proc_line(d))
    print("event log: %d records, digest %s" % (d["log_count"], digest.hex()[:16]))


def cmd_unpair(bus, _):
    key = bus.key()
    if not key:
        sys.exit("device is not paired")
    bus.secure_write(HOLDING.index("command"), CMD_UNPAIR, key)
    saved = load_keyfile(bus.identity())
    saved.pop("mac_key", None)
    save_keyfile(bus.identity(), saved)
    print("unpaired: control writes are open again")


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


def proc_line(d):
    bits = [name for i, name in enumerate(DISCRETE) if d["proc"] >> i & 1]
    return ("level %5.1f %%  in %4.1f  out %4.1f %%/s  pump %4d rpm  %5.1f kPa  trip: %s  [%s]" % (
        d["level"] / 10, d["inflow"] / 10, d["outflow"] / 10, d["pump_rpm"], d["pressure"] / 10,
        TRIPS[d["trip_cause"]], " ".join(bits)))


def cmd_proc(bus, args):
    end = time.time() + (float(args[0]) if args else 0)
    while True:
        print(proc_line(image(bus)), flush=True)
        if time.time() >= end:
            break
        time.sleep(1)


def onoff(args):
    if not args or args[0] not in ("on", "off", "1", "0"):
        sys.exit("say on or off")
    return int(args[0] in ("on", "1"))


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
    print("process      " + proc_line(d))
    print("setpoints    start %d %%  stop %d %%  high-high %d %%  low-low %d %%  inflow %.1f %%/s  vibration trip %s" % (
        h["sp_start"], h["sp_stop"], h["sp_hh"], h["sp_ll"], h["inflow_rate"] / 10, "on" if h["vib_trip"] else "off"))
    print("security     %d events since boot, last: %s%s" % (
        d["sec_events"], EVENTS.get(d["sec_last"], "-") if d["sec_last"] else "-",
        "   TRAINING BUILD, weaknesses 0x%03x" % (d["ctf"] & 0x7FFF) if d["ctf"] & 0x8000 else ""))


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


def describe(ev, a, b, c):
    """Human-readable detail of one log record."""
    def target(addr):
        if addr >= COIL_ADDR:
            return "coil " + (COILS[addr - COIL_ADDR] if addr - COIL_ADDR < len(COILS) else str(addr - COIL_ADDR))
        return "register " + (HOLDING[addr] if addr < len(HOLDING) else str(addr))
    src = SOURCES[b] if b < len(SOURCES) else str(b)
    times = f"  x{c}" if c > 1 else ""
    if ev == 1:
        return f"boot #{a}"
    if ev in (2, 3, 4, 5):
        return "score %.2f  rms %.1f mg  dominant %.1f Hz" % (a / 100, b / 10, c / 10)
    if ev == 16:
        return f"{'start' if a else 'stop'} by {src}"
    if ev == 17:
        return TRIPS[a] if a < len(TRIPS) else str(a)
    if ev == 18:
        return f"by {src}"
    if ev == 19:
        return {1: "TANK OVERFLOW", 2: "PUMP RAN DRY"}.get(a, str(a)) + "  at level %.1f %%" % (b / 10)
    if ev == 20:
        return f"{'automatic' if a else 'manual'} by {src}"
    if ev == 21:
        return f"interlocks {'BYPASSED' if a else 'restored'} by {src}"
    if ev == 22:
        return "pressed" if a else "released"
    if ev in (32, 33, 38, 39):
        return f"{target(a)} = {b}{times}"
    if ev == 34:
        return f"{target(b)}, counter ..{a}{times}"
    if ev == 40:
        return f"last PIN tried {a:04d}{times}"
    if ev == 42:
        return f"offset {a} length {b}{times}"
    if ev == 43:
        return f"0x{a:03x}"
    if ev == 44:
        return f"challenge {a}"
    if ev == 45:
        return {1: "connected", 2: "link secured", 3: "write accepted", 4: "write refused"}.get(a, str(a)) + times
    if ev == 46:
        return f"address {a}{times}"
    return f"{a} {b} {c}" if (a or b or c) else ""


def read_log(bus, count):
    """Records 0..count-1 as dicts; `raw` is the 16 bytes exactly as stored on the device."""
    out = []
    for i in range(count):
        bus.write(HOLDING.index("log_index"), i)
        r = bus.read_input(IR_LOGREC, LOGREC_REGS)
        t, seq = r[0] | r[1] << 16, r[2] | r[3] << 16
        out.append({"index": i, "uptime_s": t, "seq": seq, "event": r[4], "a": r[5], "b": r[6], "c": r[7],
                    "name": EVENTS.get(r[4], f"event {r[4]}"), "detail": describe(*r[4:8]),
                    "raw": struct.pack("<IIHHHH", t, seq, *r[4:8]).hex()})
    return out


def print_records(recs):
    for r in recs:
        print("  %6d  t=%7d s  %-28s %s" % (r["seq"], r["uptime_s"], r["name"], r["detail"]))


def cmd_log(bus, _):
    count = bus.read_input(INPUT.index("log_count"))[0]
    print(f"{count} records (sequence number, uptime, event)")
    print_records(read_log(bus, count))


def cmd_forensics(bus, args):
    for _ in range(3):
        id_pub, pinned, vals, digest = signed_report(bus)
        count = vals[INPUT.index("log_count")]
        recs = read_log(bus, count)
        if hashlib.sha256(b"".join(bytes.fromhex(r["raw"]) for r in recs)).digest() == digest:
            break
    else:
        sys.exit("log dump does not match the device's signed digest (changed while reading, or altered in transit)")
    print("log integrity   %d records match the digest signed by device %s%s" % (
        count, fingerprint(id_pub), "" if pinned else " (unknown device)"))
    seqs = [r["seq"] for r in recs]
    gaps = [(a, b) for a, b in zip(seqs, seqs[1:]) if b != a + 1]
    if recs and seqs[0] != 1:
        print("history         starts at record %d: %d earlier records are gone (%s)" % (
            seqs[0], seqs[0] - 1, "log was cleared" if recs[0]["event"] == 6 else "oldest records recycled or removed"))
    for a, b in gaps:
        print(f"GAP             records {a + 1}..{b - 1} are missing")
    if not gaps:
        print("continuity      no gaps in the sequence numbers")
    boots = [r for r in recs if r["event"] == 1]
    print("boots           %d in this log" % len(boots))
    sec = [r for r in recs if r["event"] in SECURITY_EVENTS or r["event"] in (6, 19, 21)]
    hostile = [r for r in recs if r["event"] in HOSTILE_EVENTS]
    print("security        %d security-relevant records, %d of them hostile-looking" % (len(sec), len(hostile)))
    print_records(sec)
    if args:
        with open(args[0], "w") as f:
            json.dump({"device": fingerprint(id_pub), "digest": digest.hex(), "records": recs}, f, indent=1)
        print(f"saved {args[0]}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port")
    ap.add_argument("--usb", action="store_true", help="use the board's own USB port instead of the debug-probe serial port")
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
        print("coils (functions 1 and 5):")
        for i, n in enumerate(COILS):
            print(f"  {i:4d}  {n}")
        print("discrete inputs (function 2):")
        for i, n in enumerate(DISCRETE):
            print(f"  {i:4d}  {n.lower()}")
        return

    # J-Link serial ports are named after its 12-digit serial number; the node's own USB port is not.
    ports = sorted(glob.glob("/dev/cu.usbmodem*"))
    jlink = [p for p in ports if len(p.rsplit("usbmodem", 1)[1]) >= 12]
    wanted = [p for p in ports if p not in jlink] if a.usb else [p for p in jlink if p.endswith("1")]
    port = a.port or next(iter(wanted), None)
    if not port:
        sys.exit("no serial port found; pass --port")
    bus = Rtu(port)
    simple = {
        "real": lambda: bus.write(HOLDING.index("mode"), 0),
        "ack": lambda: bus.write(HOLDING.index("command"), CMD_ACK),
        "clear-baseline": lambda: bus.write(HOLDING.index("command"), CMD_CLEAR_BASELINE),
        "clear-log": lambda: bus.write(HOLDING.index("command"), CMD_CLEAR_LOG),
        "reboot": lambda: bus.write(HOLDING.index("command"), CMD_REBOOT),
        "proc-reset": lambda: bus.write(HOLDING.index("command"), CMD_PROC_RESET),
        "pump": lambda: bus.write(COIL_ADDR + 0, onoff(a.args)),
        "inlet": lambda: bus.write(COIL_ADDR + 1, onoff(a.args)),
        "auto": lambda: bus.write(COIL_ADDR + 2, onoff(a.args)),
        "reset-trip": lambda: bus.write(COIL_ADDR + 3, 1),
        "override": lambda: bus.write(COIL_ADDR + 4, onoff(a.args)),
        "diag": lambda: print(bus.diag(int(a.args[0], 0) if a.args else 0,
                                       int(a.args[1], 0) if len(a.args) > 1 else 32)),
        "read-coils": lambda: print(bus.read_bits(1, 0, len(COILS))),
        "read-discrete": lambda: print(bus.read_bits(2, 0, len(DISCRETE))),
        "read-input": lambda: print(bus.read_input(int(a.args[0], 0), int(a.args[1], 0) if len(a.args) > 1 else 1)),
        "read-holding": lambda: print(bus.read_holding(int(a.args[0], 0), int(a.args[1], 0) if len(a.args) > 1 else 1)),
        "write": lambda: bus.write(int(a.args[0], 0), int(a.args[1], 0)),
    }
    table = {"status": cmd_status, "watch": cmd_watch, "set": cmd_set, "emu": cmd_emu,
             "learn": cmd_learn, "snapshot": cmd_snapshot, "log": cmd_log,
             "proc": cmd_proc, "forensics": cmd_forensics,
             "sec": cmd_sec, "pair": cmd_pair, "attest": cmd_attest, "unpair": cmd_unpair}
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
