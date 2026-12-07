#!/bin/zsh
# Flash built firmware through the onboard J-Link with probe-rs.
# usage: flash.sh [app|net|all]
#   app  application core only (leaves the network core alone)
#   net  network core only
#   all  both
# The first time the network core is flashed it must be unlocked, which erases
# the whole chip: run  flash.sh unlock  once, then  flash.sh all.
set -e
repo=${0:A:h:h}
what=${1:-app}
app=$repo/build/ics_node/zephyr/zephyr.hex
net=$repo/build/hci_ipc/zephyr/zephyr.hex
case $what in
  app)
    probe-rs download --chip nRF5340_xxAA_APPONLY --protocol swd --binary-format hex $app
    probe-rs reset --chip nRF5340_xxAA_APPONLY --protocol swd ;;
  net)
    probe-rs download --chip nRF5340_xxAA --protocol swd --core 1 --binary-format hex $net
    probe-rs reset --chip nRF5340_xxAA --protocol swd ;;
  all)
    probe-rs download --chip nRF5340_xxAA --protocol swd --core 1 --binary-format hex $net
    probe-rs download --chip nRF5340_xxAA --protocol swd --core 0 --binary-format hex $app
    probe-rs reset --chip nRF5340_xxAA --protocol swd ;;
  unlock)
    probe-rs erase --chip nRF5340_xxAA --protocol swd --allow-erase-all ;;
  *) echo "usage: flash.sh [app|net|all|unlock]" >&2; exit 1 ;;
esac
