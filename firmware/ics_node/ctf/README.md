# Training / CTF build

A build of the same RTU firmware for **authorised, isolated** security training
and competition. It contains deliberately weak behaviours, each switched on at
run time by an organiser, and a set of per-device flags that prove a challenge
was solved.

**Never deploy this build.** It exists so people can practise attacking and
defending an industrial device on hardware you control. Keep it on an isolated
bench or RF-quiet space.

## How it stays separate from the hardened build

- Built only with `CONFIG_ICS_CTF=y` (`scripts/build.sh ctf`).
- Uses its own TF-M key and storage identifiers, so it never shares an identity,
  pairing or counters with a hardened device.
- Announces itself: a distinct BLE name and USB product string, and bit 15 of
  the `ctf` input register set, so a tool can tell at a glance it is a training
  unit.
- Flags are derived from a per-device secret created from the hardware RNG, so
  every board's flags differ and cannot be precomputed.

## Running a session

Weaknesses are a bitmask in holding register `ctf_mask` (an organiser action;
on a paired device it requires authentication). Enable some, or all, then hand
the bench to players.

```sh
# organiser
tools/icsnode.py set ctf_mask 0x1FF     # enable everything
tools/icsnode.py set ctf_mask 0x08      # or just the diagnostic over-read
tools/icsnode.py sec                    # shows "TRAINING BUILD, weaknesses 0x..."
```

A solved challenge is recorded in the log and the flag becomes readable; the
flag registers are zero until then.

## The weaknesses

| Bit | Name | What it enables | Challenge |
|---|---|---|---|
| 0x001 | legacy | control writes accepted without authentication | operate the process over plain Modbus |
| 0x002 | replay | an authenticated write with a stale counter is accepted | capture and replay a command |
| 0x004 | maintenance | maintenance login by 4-digit PIN with no lock-out | brute-force the PIN |
| 0x008 | diagnostic | the vendor diagnostic read checks its range against the wrong size | over-read to leak adjacent memory |
| 0x010 | bypass | interlock override does not need the panel key switch | force an overflow or dry-run remotely |
| 0x020 | ble | a connectable GATT service controls the process with no pairing | reach the device over the air and drive it |
| 0x040 | beacon | alerts are broadcast unsigned | forge or spoof an alert |
| 0x080 | log-wipe | the event log can be cleared without authentication | destroy the forensic trail |
| 0x100 | rf | a status beacon is broadcast in the clear continuously | recover process state passively by RF |

Each maps to a real OT/ICS weakness class: missing authentication on a control
protocol, replayable commands, weak maintenance access, a memory-safety bug in a
vendor function, defeated safety interlocks, and information disclosure over RF.

## Defensive view

With every weakness off, the training build behaves like the hardened build, and
the security monitor and forensic log show each attack attempt. Running the same
scenario with weaknesses off is the "patched" exercise: confirm the attack now
fails and is logged.
