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
#
# Set ZEPHYR_WORKSPACE to your west workspace, or run this from inside it; if a
# .venv/ is present there it is activated automatically.
set -e
repo=${0:A:h:h}
ws=${ZEPHYR_WORKSPACE:-$(west topdir 2>/dev/null)}
if [[ -z $ws ]]; then
  echo "set ZEPHYR_WORKSPACE to your west workspace, or run from inside one" >&2
  exit 1
fi
what=${1:-app}
[[ $# -gt 0 ]] && shift
[[ -f $ws/.venv/bin/activate ]] && source $ws/.venv/bin/activate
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
