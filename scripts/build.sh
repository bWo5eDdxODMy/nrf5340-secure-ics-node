#!/bin/zsh
# Build the application-core firmware (and, with "net", the network-core BLE controller).
# usage: build.sh [app|net|all] [extra west build args]
set -e
repo=${0:A:h:h}
ws=${ZEPHYR_WORKSPACE:-$HOME/Projects/zephyr-workspace}
what=${1:-app}
[[ $# -gt 0 ]] && shift
source $ws/.venv/bin/activate
cd $ws
if [[ $what == app || $what == all ]]; then
  west build -b nrf5340dk/nrf5340/cpuapp -d $repo/build/ics_node $repo/firmware/ics_node "$@"
fi
if [[ $what == net || $what == all ]]; then
  west build -b nrf5340dk/nrf5340/cpunet -d $repo/build/hci_ipc zephyr/samples/bluetooth/hci_ipc "$@" \
    -- -DEXTRA_CONF_FILE=$repo/firmware/netcore/hci_ipc.conf
fi
