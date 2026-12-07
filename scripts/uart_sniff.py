import os, sys, glob, time, termios, fcntl, struct, select
IOSSIOSPEED = 0x80045402
baud = int(sys.argv[1]); secs = float(sys.argv[2]); send = sys.argv[3].encode().decode('unicode_escape').encode('latin1') if len(sys.argv) > 3 else b''
ports = sorted(glob.glob('/dev/cu.usbmodem*') + glob.glob('/dev/cu.usbserial*'))
fds = {}
for p in ports:
    fd = os.open(p, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    a = termios.tcgetattr(fd)
    a[0] = 0; a[1] = 0; a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL; a[3] = 0
    a[6][termios.VMIN] = 0; a[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, a)
    fcntl.ioctl(fd, IOSSIOSPEED, struct.pack('L', baud))
    fds[fd] = (p, bytearray())
t0 = time.time(); sent = False
while time.time() - t0 < secs:
    if send and not sent and time.time() - t0 > 0.5:
        for fd in fds: os.write(fd, send)
        sent = True
    r, _, _ = select.select(list(fds), [], [], 0.1)
    for fd in r:
        try: fds[fd][1].extend(os.read(fd, 4096))
        except BlockingIOError: pass
for fd, (p, buf) in fds.items():
    print(f"=== {os.path.basename(p)} @ {baud}: {len(buf)} bytes ===")
    if buf:
        print(bytes(buf[:64]).hex(' '))
        print(''.join(chr(b) if 32 <= b < 127 else '.' for b in buf[:300]))
