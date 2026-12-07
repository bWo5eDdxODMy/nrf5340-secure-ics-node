#!/bin/zsh
# Read-only health check of the nRF5340 application core over SWD (probe-rs + onboard J-Link).
# Writes nothing and erases nothing. Uses the APPONLY target so the network core is left alone.
# Requires: brew install probe-rs-tools

C=(--chip nRF5340_xxAA_APPONLY --protocol swd)
rd() { probe-rs read $C b32 $1 ${2:-1} 2>/dev/null | sed 's/^[0-9a-f]*: //' | tr '\n' ' ' | sed 's/ *$//'; }
row() { printf "%-34s %s\n" "$1" "$2"; }

vt=($(rd 0x00000000 2))
if [[ -z "$vt" ]]; then echo "could not read the application core (probe missing, board off, or core locked)" >&2; exit 1; fi
row "FICR part / variant" "$(rd 0x00FF020C 2)"
row "initial SP / reset vector" "$vt"
[[ $vt[1] == ffffffff ]] && echo "  -> application flash is blank"
row "UICR APPROTECT / SECUREAPPROTECT" "$(rd 0x00FF8000) / $(rd 0x00FF801C)   (50fa50fa = unprotected)"
dh=$(rd 0xE000EDF0)
row "DHCSR" "$dh  lockup=$(( (0x$dh >> 19) & 1 )) sleep=$(( (0x$dh >> 18) & 1 )) halted=$(( (0x$dh >> 17) & 1 ))"
row "CFSR HFSR (faults)" "$(rd 0xE000ED28 2)"
row "RESETREAS" "$(rd 0x50005400)"
row "NETWORK.FORCEOFF" "$(rd 0x50005614)   (1 = network core held off)"
row "P0 DIR / P1 DIR (outputs)" "$(rd 0x50842514) / $(rd 0x50842814)"
i=0
for base in 0x50008000 0x50009000 0x5000B000 0x5000C000; do
  en=$(rd $(( base + 0x500 )))
  if [[ $en != 00000000 ]]; then
    row "UARTE$i PSEL RTS TXD CTS RXD" "$(rd $(( base + 0x508 )) 4)   (pin = low 6 bits, bit 5 = port 1)"
    row "UARTE$i BAUDRATE / CONFIG" "$(rd $(( base + 0x524 ))) / $(rd $(( base + 0x56C )))   (01d60000=115200, 10000000=1M)"
    row "UARTE$i ERRORSRC / TXD.AMOUNT" "$(rd $(( base + 0x480 ))) / $(rd $(( base + 0x54C )))"
  else
    row "UARTE$i" "disabled"
  fi
  i=$(( i + 1 ))
done
