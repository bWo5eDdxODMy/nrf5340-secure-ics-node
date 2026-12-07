#!/usr/bin/env python3
"""Drive the nRF5340's I2C master from the Mac over SWD, with no firmware on the chip.

The application core is halted and its TWIM1 peripheral is operated through
probe-rs's GDB server. That server writes memory one byte at a time, which
peripheral registers reject, so an 18-byte routine is placed in RAM and run on
the core to do the 32-bit register writes. Enough to scan a bus and read or
write sensor registers on an Arduino shield.

Side effects: overwrites a little RAM at 0x20002000-0x200031ff and the CPU
registers, and leaves the core halted in the routine. Reset the board to
restart whatever firmware was running.

usage:
  swd_i2c.py scan
  swd_i2c.py read  ADDR REG [COUNT]      e.g. read 0x6b 0x0f
  swd_i2c.py write ADDR REG VALUE...     e.g. write 0x6b 0x10 0x40
  swd_i2c.py dump  ADDR [FIRST LAST]     hex dump of a register range

Options: --sda P1.02 --scl P1.03 (DK Arduino header defaults).
Requires: brew install probe-rs-tools. Stock Python otherwise.
"""
import argparse
import contextlib
import socket
import struct
import subprocess
import sys
import time

CHIP = "nRF5340_xxAA_APPONLY"
PORT = 13377

TWIM = 0x50009000          # TWIM1, secure alias
GPIO = {0: 0x50842500, 1: 0x50842800}
TXBUF, RXBUF = 0x20002000, 0x20002100
STUB, POKES = 0x20003000, 0x20003100
MPU_CTRL = 0xE000ED94
# r4 -> list of (address, value) pairs ending in address 0:
#   cpsid i   (so the firmware's interrupts cannot take the CPU away from the routine)
#   loop: ldr r0,[r4]; ldr r1,[r4,#4]; adds r4,#8; cmp r0,#0; beq done; str r1,[r0]; b loop; done: bkpt
STUB_CODE = bytes.fromhex("72b6 2068 6168 0834 0028 01d0 0160 f8e7 00be")
MAX_POKES = 30

TASKS_STARTRX, TASKS_STARTTX, TASKS_STOP = 0x000, 0x008, 0x014
EVENTS_STOPPED, EVENTS_ERROR = 0x104, 0x124
SHORTS, ERRORSRC, ENABLE = 0x200, 0x4C4, 0x500
PSEL_SCL, PSEL_SDA, FREQUENCY = 0x508, 0x50C, 0x524
RXD_PTR, RXD_MAXCNT, TXD_PTR, TXD_MAXCNT, ADDRESS = 0x534, 0x538, 0x544, 0x548, 0x588
SHORT_LASTTX_STARTRX, SHORT_LASTTX_STOP, SHORT_LASTRX_STOP = 1 << 7, 1 << 9, 1 << 12


class Gdb:
    """Minimal GDB remote client: memory read and write only."""

    def __init__(self, port):
        deadline = time.time() + 10
        while True:
            try:
                self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
        self.buf = b""

    def cmd(self, payload):
        data = payload.encode()
        self.s.sendall(b"$" + data + b"#" + b"%02x" % (sum(data) & 0xFF))
        while True:
            start = self.buf.find(b"$")
            end = self.buf.find(b"#", start + 1) if start >= 0 else -1
            if end >= 0 and len(self.buf) >= end + 3:
                reply = self.buf[start + 1:end]
                self.buf = self.buf[end + 3:]
                self.s.sendall(b"+")
                return self._expand(reply.decode())
            chunk = self.s.recv(4096)
            if not chunk:
                raise ConnectionError("GDB server closed the connection")
            self.buf += chunk

    @staticmethod
    def _expand(text):
        """Undo GDB run-length encoding: 'X*n' repeats X a further ord(n)-29 times."""
        out = []
        i = 0
        while i < len(text):
            if text[i] == "*" and out and i + 1 < len(text):
                out.append(out[-1] * (ord(text[i + 1]) - 29))
                i += 2
            else:
                out.append(text[i])
                i += 1
        return "".join(out)

    def read(self, addr, n):
        reply = self.cmd(f"m{addr:x},{n:x}")
        if reply.startswith("E") and len(reply) == 3:
            raise IOError(f"read {addr:#x} failed: {reply}")
        return bytes.fromhex(reply)

    def write(self, addr, data):
        reply = self.cmd(f"M{addr:x},{len(data):x}:{data.hex()}")
        if reply != "OK":
            raise IOError(f"write {addr:#x} failed: {reply}")

    def r32(self, addr):
        return int.from_bytes(self.read(addr, 4), "little")

    def halt(self):
        self.cmd("?")
        # Firmware such as Zephyr marks RAM non-executable; MPU_CTRL = 0 turns the MPU off.
        # (All-zero values survive the server's byte-wise writes.)
        self.write(MPU_CTRL, bytes(4))
        if self.r32(MPU_CTRL) != 0:
            raise IOError("could not disable the MPU")
        self.write(STUB, STUB_CODE)

    def poke(self, pairs):
        """32-bit writes to peripheral registers, performed by the routine in RAM."""
        pairs = list(pairs)
        assert len(pairs) <= MAX_POKES
        flat = [word for pair in pairs for word in pair] + [0, 0]
        self.write(POKES, struct.pack(f"<{len(flat)}I", *flat))
        for reg, value in ((4, POKES), (15, STUB), (0x19, 0x01000000)):  # r4, pc, xPSR (Thumb)
            if self.cmd(f"P{reg:x}={struct.pack('<I', value).hex()}") != "OK":
                raise IOError("could not set a CPU register")
        reply = self.cmd("c")
        if not reply.startswith("T05"):
            raise IOError(f"routine did not stop at its breakpoint: {reply}")


def parse_pin(text):
    port, pin = text.upper().lstrip("P").split(".")
    return int(port), int(pin)


class I2C:
    def __init__(self, gdb, sda, scl):
        self.g = gdb
        self.pins = [sda, scl]
        # input connected, pull-up, standard-0 / disconnect-1 (open drain)
        gdb.poke([(TWIM + ENABLE, 0)]
                 + [(GPIO[port] + 0x200 + 4 * pin, 0x0000060C) for port, pin in self.pins]
                 + [(TWIM + PSEL_SCL, scl[0] << 5 | scl[1]),
                    (TWIM + PSEL_SDA, sda[0] << 5 | sda[1]),
                    (TWIM + FREQUENCY, 0x01980000),  # 100 kHz
                    (TWIM + ENABLE, 6)])

    def recover(self):
        """Free a bus left stuck mid-transfer: clock SCL until SDA is released, then send STOP."""
        g = self.g
        (sp, sn), (cp, cn) = self.pins
        scl_lo, scl_hi = (GPIO[cp] + 0x00C, 1 << cn), (GPIO[cp] + 0x008, 1 << cn)
        sda_lo, sda_hi = (GPIO[sp] + 0x00C, 1 << sn), (GPIO[sp] + 0x008, 1 << sn)
        # TWIM off; both pins become open-drain GPIO outputs, released high
        g.poke([(TWIM + ENABLE, 0), scl_hi, sda_hi,
                (GPIO[cp] + 0x200 + 4 * cn, 0x0000060D), (GPIO[sp] + 0x200 + 4 * sn, 0x0000060D)])
        for _ in range(18):
            g.poke([scl_lo])
            g.poke([scl_hi])
        for step in (scl_lo, sda_lo, scl_hi, sda_hi):  # STOP condition
            g.poke([step])
        g.poke([(GPIO[cp] + 0x200 + 4 * cn, 0x0000060C), (GPIO[sp] + 0x200 + 4 * sn, 0x0000060C),
                (TWIM + ENABLE, 6)])
        return self.lines_idle_high()

    def lines_idle_high(self):
        return all(self.g.r32(GPIO[port] + 0x010) >> pin & 1 for port, pin in self.pins)

    def close(self):
        self.g.poke([(TWIM + ENABLE, 0), (TWIM + PSEL_SCL, 0xFFFFFFFF), (TWIM + PSEL_SDA, 0xFFFFFFFF)]
                    + [(GPIO[port] + 0x200 + 4 * pin, 2) for port, pin in self.pins])

    def xfer(self, addr, tx=b"", nrx=0):
        """Write tx then read nrx bytes. Returns the bytes read, or None if not acknowledged."""
        g = self.g
        ops = [(TWIM + ERRORSRC, 7), (TWIM + EVENTS_STOPPED, 0), (TWIM + EVENTS_ERROR, 0),
               (TWIM + ADDRESS, addr)]
        if tx:
            g.write(TXBUF, bytes(tx))
            ops += [(TWIM + TXD_PTR, TXBUF), (TWIM + TXD_MAXCNT, len(tx))]
        if nrx:
            ops += [(TWIM + RXD_PTR, RXBUF), (TWIM + RXD_MAXCNT, nrx)]
        if tx and nrx:
            ops.append((TWIM + SHORTS, SHORT_LASTTX_STARTRX | SHORT_LASTRX_STOP))
        elif tx:
            ops.append((TWIM + SHORTS, SHORT_LASTTX_STOP))
        else:
            ops.append((TWIM + SHORTS, SHORT_LASTRX_STOP))
        ops.append((TWIM + (TASKS_STARTTX if tx else TASKS_STARTRX), 1))
        g.poke(ops)

        deadline = time.time() + 0.5
        failed = False
        while not g.r32(TWIM + EVENTS_STOPPED):
            if g.r32(TWIM + EVENTS_ERROR) and not failed:
                failed = True
                g.poke([(TWIM + EVENTS_ERROR, 0), (TWIM + TASKS_STOP, 1)])
            if time.time() > deadline:
                g.poke([(TWIM + TASKS_STOP, 1)])
                raise TimeoutError("I2C bus did not finish; SDA or SCL may be stuck low")
        if failed or g.r32(TWIM + ERRORSRC):
            return None
        return g.read(RXBUF, nrx) if nrx else b""


@contextlib.contextmanager
def session(sda="P1.02", scl="P1.03"):
    """Start the GDB server, halt the core and yield a ready I2C bus."""
    server = subprocess.Popen(
        ["probe-rs", "gdb", "--chip", CHIP, "--protocol", "swd",
         "--gdb-connection-string", f"127.0.0.1:{PORT}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        time.sleep(1.0)
        if server.poll() is not None:
            sys.exit("probe-rs gdb failed to start:\n" + server.stderr.read().decode())
        g = Gdb(PORT)
        g.halt()  # firmware must not run while the peripheral is driven from here
        bus = I2C(g, parse_pin(sda), parse_pin(scl))
        try:
            if not bus.lines_idle_high():
                if bus.recover():
                    print("note: the bus was stuck mid-transfer and has been recovered")
                else:
                    print("warning: SDA/SCL are not both high at idle (no pull-ups, or a line is held low)")
            yield bus
        finally:
            bus.close()
    finally:
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sda", default="P1.02")
    ap.add_argument("--scl", default="P1.03")
    ap.add_argument("command", choices=["scan", "read", "write", "dump"])
    ap.add_argument("args", nargs="*", type=lambda t: int(t, 0))
    a = ap.parse_args()

    with session(a.sda, a.scl) as bus:
        if a.command == "scan":
            found = [addr for addr in range(0x08, 0x78) if bus.xfer(addr, nrx=1) is not None]
            print("devices found:", " ".join(f"{x:#04x}" for x in found) or "none")
        elif a.command == "read":
            addr, reg = a.args[0], a.args[1]
            count = a.args[2] if len(a.args) > 2 else 1
            data = bus.xfer(addr, bytes([reg]), count)
            print("no acknowledge" if data is None else data.hex(" "))
        elif a.command == "write":
            ok = bus.xfer(a.args[0], bytes(a.args[1:])) is not None
            print("ok" if ok else "no acknowledge")
        elif a.command == "dump":
            addr = a.args[0]
            first, last = (a.args[1], a.args[2]) if len(a.args) > 2 else (0x00, 0x7F)
            for base in range(first & ~0xF, last + 1, 16):
                data = bus.xfer(addr, bytes([base]), 16)
                print(f"{base:02x}: " + ("no acknowledge" if data is None else data.hex(" ")))


if __name__ == "__main__":
    main()
