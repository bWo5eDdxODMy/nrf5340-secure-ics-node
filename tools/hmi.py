#!/usr/bin/env python3
"""SCADA-style operator screen for the ics_node pump station, served on localhost.

usage: hmi.py [--port DEV | --usb | --demo] [--http 8040] [--control] [--no-browser]

Polls the board over Modbus RTU, serves an animated process view at
http://127.0.0.1:8040/ and opens it in the browser. Stock Python, no
dependencies (it reuses icsnode.py). With no board attached it falls back to
the built-in simulation, so `python3 tools/hmi.py` always shows something.

  --demo     run the built-in simulation of the same process even if a board
             is attached
  --control  also show operator controls (pump, inlet, mode, reset, faults).
             On a paired device these writes are authenticated with the key
             `icsnode.py pair` saved. Without this flag the screen is view-only.

The server listens on 127.0.0.1 only. It holds the serial port while it runs,
so stop it before using icsnode.py on the same port.
"""
import argparse
import glob
import json
import os
import random
import secrets
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import icsnode as ics  # noqa: E402

PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hmi.html")
EVENT_TAIL = 40
SRC_LOCAL = 1


def find_port(usb):
    ports = sorted(glob.glob("/dev/cu.usbmodem*") + glob.glob("/dev/ttyACM*"))
    jlink = [p for p in ports if "usbmodem" in p and len(p.rsplit("usbmodem", 1)[1]) >= 12]
    if usb:
        wanted = [p for p in ports if p not in jlink]
    else:
        wanted = [p for p in jlink if p.endswith("1")] or [p for p in ports if p.endswith("ACM1")]
    return next(iter(wanted), None)


class Board:
    """The real device, read over Modbus."""

    def __init__(self, port):
        self.port = port
        self.bus = None
        self.lock = threading.Lock()
        self.slow = {}
        self.events = []
        self.log_seen = None
        self.tick = 0

    def connect(self):
        self.bus = ics.Rtu(self.port, timeout=1.0)
        self.log_seen = None
        self.slow = {}

    def poll(self):
        with self.lock:
            if self.bus is None:
                self.connect()
            d = ics.image(self.bus)
            if self.tick % 5 == 0 or not self.slow:
                h = dict(zip(ics.HOLDING, self.bus.read_holding(0, len(ics.HOLDING))))
                self.slow["h"] = h
                self.slow["spectrum"] = [v / 10 for v in self.bus.read_input(ics.IR_SPECTRUM, ics.NUM_BINS)]
                try:
                    st = self.bus.read_input(ics.SEC_IR + 96, 1)[0]
                    self.slow["secure"], self.slow["paired"] = True, bool(st & 2)
                except ics.ModbusError:
                    self.slow["secure"], self.slow["paired"] = False, False
                if "identity" not in self.slow:
                    try:
                        self.slow["identity"] = ics.fingerprint(ics.regs_bytes(self.bus.read_input(ics.SEC_IR, 32)))
                    except ics.ModbusError:
                        self.slow["identity"] = None
            self._tail_log(d["log_count"])
            self.tick += 1
            return d, self.slow["h"], self.slow

    def _tail_log(self, count):
        if self.log_seen is None:
            first = max(0, count - 48)
        elif count < self.log_seen:        # log was cleared
            first = 0
        else:
            first = self.log_seen
        last = min(count, first + 8)       # a few per poll keeps the screen responsive
        for i in range(first, last):
            self.bus.write(ics.HOLDING.index("log_index"), i)
            r = self.bus.read_input(ics.IR_LOGREC, ics.LOGREC_REGS)
            if r[4] == 5:                   # routine periodic record: not worth a line on screen
                continue
            self.events.append({"seq": r[2] | r[3] << 16, "t": r[0] | r[1] << 16, "code": r[4],
                                "a": r[5], "b": r[6],
                                "name": ics.EVENTS.get(r[4], f"event {r[4]}"),
                                "detail": ics.describe(*r[4:8])})
        self.log_seen = last
        del self.events[:-EVENT_TAIL]

    def command(self, cmd, value):
        hold, coil = ics.HOLDING.index, lambda n: ics.COIL_ADDR + ics.COILS.index(n)
        with self.lock:
            w = self.bus.write
            if cmd in ("pump", "inlet", "auto", "override"):
                w(coil(cmd), 1 if value else 0)
            elif cmd == "reset":
                w(coil("reset"), 1)
                w(hold("command"), ics.CMD_ACK)
            elif cmd == "fault":
                w(hold("fault"), max(0, min(len(ics.FAULTS) - 1, int(value))))
                w(hold("mode"), 1)
            elif cmd == "severity":
                w(hold("severity"), max(0, min(100, int(value))))
            elif cmd == "proc-reset":
                w(hold("command"), ics.CMD_PROC_RESET)
            else:
                raise ValueError(f"unknown command {cmd!r}")


class Demo:
    """A stand-in for the board: the same process rules as firmware/ics_node/src/proc.c."""

    def __init__(self):
        self.t0 = time.time()
        self.last = time.time()
        self.level = 55.0
        self.cmd = {"pump": False, "inlet": True, "auto": True, "override": False}
        self.trip = 0
        self.estop = False
        self.incidents = 0
        self.fault, self.severity = 0, 50
        self.hh = self.ll = False
        self.dry = 0.0
        self.over = 0
        self.alarm = False
        self.events, self.seq = [], 0
        self.h = {"sp_start": 70, "sp_stop": 30, "sp_hh": 90, "sp_ll": 10, "inflow_rate": 20, "vib_trip": 1,
                  "threshold": 400, "persistence": 3, "mode": 1, "rpm": 1770}
        self.log(1, 1, 0)

    def log(self, code, a, b):
        self.seq += 1
        self.events.append({"seq": self.seq, "t": int(time.time() - self.t0), "code": code, "a": a, "b": b,
                            "name": ics.EVENTS.get(code, str(code)), "detail": ics.describe(code, a, b, 0)})
        del self.events[:-EVENT_TAIL]

    def do_trip(self, cause):
        if not self.trip:
            self.trip = cause
            self.log(17, cause, 0)

    def poll(self):
        now = time.time()
        dt, self.last = min(now - self.last, 0.5), now
        h = self.h
        if self.cmd["auto"]:
            if self.level >= h["sp_start"]:
                self.cmd["pump"] = True
            elif self.level <= h["sp_stop"]:
                self.cmd["pump"] = False
        bypass = self.cmd["override"]
        self.hh = self.level >= h["sp_hh"] or (self.hh and self.level > h["sp_hh"] - 2)
        self.ll = self.level <= h["sp_ll"] or (self.ll and self.level < h["sp_ll"] + 2)
        run = self.cmd["pump"] and not self.trip and not self.estop and (not self.ll or bypass)
        # vibration: healthy machine ~0.6 mg, a fault scales with severity
        amp = 0.6 + (self.fault > 0 and run) * self.severity * 0.5
        score = (0.2 + random.random() * 0.4) if not (self.fault and run) else self.severity * 0.6 + random.random()
        self.over = self.over + 1 if score * 100 > h["threshold"] else 0
        self.alarm = self.over >= h["persistence"]
        if self.alarm and run and h["vib_trip"] and not bypass:
            self.do_trip(1)
            run = False
        inlet = self.cmd["inlet"] and (not self.hh or bypass)
        fin = h["inflow_rate"] / 10 if inlet else 0.0
        fout = 3.5 if run else 0.0
        if run and self.level <= 0.5:
            fout = 0.0
            self.dry += dt
            if self.dry >= 5:
                if not self.incidents & 2:
                    self.incidents |= 2
                    self.log(19, 2, int(self.level * 10))
                self.do_trip(2)
                run = False
        else:
            self.dry = 0.0
        self.level = max(0.0, min(100.0, self.level + (fin - fout) * dt))
        if self.level >= 100 and fin > 0 and not self.incidents & 1:
            self.incidents |= 1
            self.log(19, 1, 1000)
        bits = [run, inlet, self.hh, self.ll, bool(self.trip), self.estop, False, self.cmd["auto"], bypass,
                self.alarm, bool(self.incidents & 1), bool(self.incidents & 2), False]
        up = int(now - self.t0)
        dom = 29.5 if not self.fault else (170.1 if self.fault == 3 else 59.0)
        d = {"status": 0, "flags": ["sensor_ok", "emulated", "baseline", "log_ok"] + (["ALARM"] if self.alarm else []),
             "score": int(score * 100), "rms": int(amp * 10 * (1 if run else 0.3)), "peak": int(amp * 14),
             "crest": 140, "domfreq": int(dom * 10), "band0": 1, "band1": 6, "band2": 1, "band3": 1, "temp": 3050,
             "level": int(self.level * 10), "inflow": int(fin * 10), "outflow": int(fout * 10),
             "pump_rpm": h["rpm"] if run else 0, "pressure": int(270 + random.random() * 3) * 10 if run else 170,
             "proc": sum(1 << i for i, b in enumerate(bits) if b), "trip_cause": self.trip,
             "incidents": self.incidents, "sec_events": 0, "sec_last": 0, "ctf": 0,
             "uptime_lo": up & 0xFFFF, "uptime_hi": up >> 16, "fw": 0x0100, "alarms": 0, "log_count": self.seq}
        spec = [0.05 + random.random() * 0.05 for _ in range(ics.NUM_BINS)]
        spec[int(dom / 1.625) % ics.NUM_BINS] = amp * (1 if run else 0.3)
        hh = dict(h, fault=self.fault, severity=self.severity)
        return d, hh, {"spectrum": spec, "secure": False, "paired": False, "identity": None}

    def command(self, cmd, value):
        if cmd in self.cmd:
            self.cmd[cmd] = bool(value)
            if cmd == "pump":
                self.cmd["auto"] = False
                self.log(16, int(bool(value)), 2)
            elif cmd == "auto":
                self.log(20, int(bool(value)), 2)
            elif cmd == "override":
                self.log(21, int(bool(value)), 2)
        elif cmd == "reset":
            if self.trip and not self.estop:
                self.trip, self.dry = 0, 0.0
                self.log(18, 0, 2)
        elif cmd == "fault":
            self.fault = int(value)
        elif cmd == "severity":
            self.severity = int(value)
        elif cmd == "proc-reset":
            self.level, self.trip, self.incidents, self.fault = 55.0, 0, 0, 0
            self.cmd.update(pump=False, inlet=True, auto=True, override=False)
        elif cmd == "estop":
            self.estop = not self.estop
            self.log(22, int(self.estop), 0)
            if self.estop:
                self.do_trip(3)
        else:
            raise ValueError(f"unknown command {cmd!r}")


class Hub:
    """Polls the source in the background and keeps the latest snapshot."""

    def __init__(self, source, demo, control):
        self.source, self.demo, self.control = source, demo, control
        self.state = {"ok": False, "error": "starting", "demo": demo, "control": control}
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                self.state = self.snapshot(*self.source.poll())
                time.sleep(0.2)
            except (ics.ModbusError, OSError) as err:
                self.state = {"ok": False, "error": str(err), "demo": self.demo, "control": self.control}
                if not self.demo:
                    self.source.bus = None
                time.sleep(1.5)

    def snapshot(self, d, h, slow):
        return {
            "ok": True, "demo": self.demo, "control": self.control, "t": time.time(),
            "level": d["level"] / 10, "inflow": d["inflow"] / 10, "outflow": d["outflow"] / 10,
            "rpm": d["pump_rpm"], "pressure": d["pressure"] / 10,
            "di": {n.lower(): bool(d["proc"] >> i & 1) for i, n in enumerate(ics.DISCRETE)},
            "trip": ics.TRIPS[d["trip_cause"]] if d["trip_cause"] < len(ics.TRIPS) else str(d["trip_cause"]),
            "flags": d["flags"], "score": d["score"] / 100, "rms": d["rms"] / 10, "peak": d["peak"] / 10,
            "domfreq": d["domfreq"] / 10, "temp": d["temp"] / 100,
            "threshold": h["threshold"] / 100,
            "sp": {"start": h["sp_start"], "stop": h["sp_stop"], "hh": h["sp_hh"], "ll": h["sp_ll"]},
            "fault": ics.FAULTS[h["fault"]] if h["fault"] < len(ics.FAULTS) else "?", "severity": h["severity"],
            "emulated": bool(h["mode"]), "spectrum": slow["spectrum"],
            "uptime": d["uptime_lo"] | d["uptime_hi"] << 16, "fw": "%d.%d" % (d["fw"] >> 8, d["fw"] & 0xFF),
            "sec": {"events": d["sec_events"], "last": ics.EVENTS.get(d["sec_last"], "") if d["sec_last"] else "",
                    "secure": slow["secure"], "paired": slow["paired"], "identity": slow["identity"],
                    "training": bool(d["ctf"] & 0x8000), "weak": d["ctf"] & 0x7FFF},
            "events": list(self.source.events),
        }


def make_handler(hub, token):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def local(self):
            """Refuse anything not addressed to this machine (blocks DNS-rebinding pages)."""
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            return host in ("127.0.0.1", "localhost")

        def reply(self, code, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not self.local():
                return self.reply(403, {"error": "local use only"})
            if self.path == "/":
                with open(PAGE, "rb") as f:
                    page = f.read().replace(b"__TOKEN__", token.encode())
                return self.reply(200, page, "text/html; charset=utf-8")
            if self.path == "/api/state":
                return self.reply(200, hub.state)
            self.reply(404, {"error": "not found"})

        def do_POST(self):
            if not self.local() or self.path != "/api/cmd":
                return self.reply(403, {"error": "refused"})
            if not hub.control:
                return self.reply(403, {"error": "view-only: start hmi.py with --control"})
            if not secrets.compare_digest(self.headers.get("X-HMI-Token") or "", token):
                return self.reply(403, {"error": "bad token"})
            try:
                body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1024)))
                hub.source.command(str(body.get("cmd")), body.get("value", 0))
                self.reply(200, {"ok": True})
            except (ValueError, TypeError, AttributeError) as err:
                self.reply(400, {"error": str(err)})
            except (ics.ModbusError, OSError) as err:
                self.reply(502, {"error": str(err)})
    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", help="serial port of the board (auto-detected if omitted)")
    ap.add_argument("--usb", action="store_true", help="use the board's native USB port")
    ap.add_argument("--demo", action="store_true", help="simulate the process; no board needed")
    ap.add_argument("--http", type=int, default=8040, help="HTTP port on 127.0.0.1 (default 8040)")
    ap.add_argument("--control", action="store_true", help="show operator controls")
    ap.add_argument("--no-browser", action="store_true", help="do not open the page in a browser")
    a = ap.parse_args()

    if a.demo:
        source = Demo()
    else:
        port = a.port or find_port(a.usb)
        if port:
            source = Board(port)
        else:
            print("no board found: running the built-in simulation (pass --port to choose a serial port)")
            a.demo = True
            source = Demo()
    hub = Hub(source, a.demo, a.control or a.demo)
    server = ThreadingHTTPServer(("127.0.0.1", a.http), make_handler(hub, secrets.token_hex(16)))
    print(f"HMI on http://127.0.0.1:{a.http}/  ({'simulation' if a.demo else source.port}, "
          f"{'controls on' if hub.control else 'view-only'})  Ctrl-C to stop")
    if not a.no_browser:
        threading.Timer(0.5, webbrowser.open, [f"http://127.0.0.1:{a.http}/"]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
