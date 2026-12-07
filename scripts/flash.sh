#!/bin/zsh
# Flash built firmware through the onboard J-Link with probe-rs.
# usage: flash.sh [secure|ctf|app|net|all|unlock]
#   secure  TF-M + bootloader + application, from build.sh secure (application core only)
#   ctf     the training build, from build.sh ctf
#   app  plain application build (leaves the network core alone)
#   net  network core only
#   all  both
# The first time the network core is flashed it must be unlocked, which erases
# the whole chip: run  flash.sh unlock  once, then  flash.sh all.
set -e
repo=${0:A:h:h}

# The J-Link's USB link can drop mid-transfer; retry a few times before giving up.
dl() {
  local n
  for n in 1 2 3 4; do
    probe-rs download --protocol swd --binary-format hex "$@" && return 0
    echo "flash attempt $n failed, retrying..." >&2
    sleep 3
  done
  return 1
}
what=${1:-app}
app=$repo/build/ics_node/zephyr/zephyr.hex
net=$repo/build/hci_ipc/zephyr/zephyr.hex
case $what in
  secure)
    dl --chip nRF5340_xxAA_APPONLY $repo/build/ics_node_ns/zephyr/tfm_merged.hex
    probe-rs reset --chip nRF5340_xxAA_APPONLY --protocol swd ;;
  ctf)
    dl --chip nRF5340_xxAA_APPONLY $repo/build/ics_node_ctf/zephyr/tfm_merged.hex
    probe-rs reset --chip nRF5340_xxAA_APPONLY --protocol swd ;;
  app)
    dl --chip nRF5340_xxAA_APPONLY $app
    probe-rs reset --chip nRF5340_xxAA_APPONLY --protocol swd ;;
  net)
    dl --chip nRF5340_xxAA $net
    probe-rs reset --chip nRF5340_xxAA --protocol swd ;;
  all)
    dl --chip nRF5340_xxAA $net
    dl --chip nRF5340_xxAA $app
    probe-rs reset --chip nRF5340_xxAA --protocol swd ;;
  unlock)
    probe-rs erase --chip nRF5340_xxAA --protocol swd --allow-erase-all ;;
  *) echo "usage: flash.sh [secure|ctf|app|net|all|unlock]" >&2; exit 1 ;;
esac
