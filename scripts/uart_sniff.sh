#!/bin/zsh
# Listen on every attached USB serial port at once and report what each one says.
# Needs nothing beyond stock macOS (no pyserial, no SEGGER tools).
#
# usage: uart_sniff.sh [-b baud] [-t seconds] [-s string_to_send] [-o outdir] [port ...]
#   With no ports given, all /dev/cu.usbmodem* and /dev/cu.usbserial* are used.
#   -s sends the string followed by CR LF half a second after opening the port.
#
# Tip: start it, then press RESET on the board to catch the boot banner.

baud=115200
secs=8
send=""
send_set=0
outdir="${TMPDIR:-/tmp}/uart_sniff.$$"

while getopts "b:t:s:o:h" opt; do
  case $opt in
    b) baud=$OPTARG ;;
    t) secs=$OPTARG ;;
    s) send=$OPTARG; send_set=1 ;;
    o) outdir=$OPTARG ;;
    *) sed -n '2,9p' "$0"; exit 1 ;;
  esac
done
shift $((OPTIND - 1))

ports=("$@")
if (( ${#ports} == 0 )); then
  ports=(/dev/cu.usbmodem*(N) /dev/cu.usbserial*(N))
fi
if (( ${#ports} == 0 )); then
  echo "no USB serial ports found" >&2
  exit 1
fi

mkdir -p "$outdir" || exit 1
pids=()
for port in $ports; do
  out="$outdir/${port:t}.$baud.bin"
  (
    exec 3<>"$port" || exit 1
    # Settings only last while the port is held open, hence fd 3.
    stty -f "$port" "$baud" cs8 -cstopb -parenb raw -echo clocal || exit 1
    if (( send_set )); then
      ( sleep 0.5; printf '%s\r\n' "$send" >&3 ) &
    fi
    exec cat <&3 >"$out"
  ) &
  pids+=($!)
done

sleep "$secs"
for pid in $pids; do
  pkill -P "$pid" 2>/dev/null
  kill "$pid" 2>/dev/null
done
wait 2>/dev/null

for port in $ports; do
  out="$outdir/${port:t}.$baud.bin"
  n=$(wc -c <"$out" 2>/dev/null | tr -d ' ')
  echo "=== ${port:t} @ $baud: ${n:-0} bytes ==="
  if (( ${n:-0} > 0 )); then
    head -c 2000 "$out" | LC_ALL=C tr -c '[:print:]\n\t' '.'
    echo
    echo "--- hex (first 64 bytes) ---"
    head -c 64 "$out" | xxd
  fi
done
echo "raw captures: $outdir"
