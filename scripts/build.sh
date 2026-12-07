#!/bin/zsh
# Build firmware.
# usage: build.sh [secure|app|net|all] [extra west build args]
#   secure  application as a non-secure image on top of TF-M, with a signed boot chain
#           and the security features (the recommended build)
#   ctf     training/competition build: as secure, plus selectable weaknesses (ctf/README.md)
#   app     plain application build without TrustZone (no security features)
#   net     network-core BLE controller
#   all     secure + net
# NOTE: the secure build still signs its images with TF-M's public sample keys (see README).
set -e
repo=${0:A:h:h}
ws=${ZEPHYR_WORKSPACE:-$HOME/Projects/zephyr-workspace}
what=${1:-app}
[[ $# -gt 0 ]] && shift
source $ws/.venv/bin/activate
cd $ws
if [[ $what == secure || $what == all ]]; then
  west build -b nrf5340dk/nrf5340/cpuapp/ns -d $repo/build/ics_node_ns $repo/firmware/ics_node "$@"
fi
if [[ $what == ctf ]]; then
  west build -b nrf5340dk/nrf5340/cpuapp/ns -d $repo/build/ics_node_ctf $repo/firmware/ics_node "$@" \
    -- -DEXTRA_CONF_FILE=$repo/firmware/ics_node/ctf.conf
fi
if [[ $what == app ]]; then
  west build -b nrf5340dk/nrf5340/cpuapp -d $repo/build/ics_node $repo/firmware/ics_node "$@"
fi
if [[ $what == net || $what == all ]]; then
  west build -b nrf5340dk/nrf5340/cpunet -d $repo/build/hci_ipc zephyr/samples/bluetooth/hci_ipc "$@" \
    -- -DEXTRA_CONF_FILE=$repo/firmware/netcore/hci_ipc.conf
fi
