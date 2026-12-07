cmake_minimum_required(VERSION 3.20.0)

set(SHIELD x_nucleo_iks02a1)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(ics_node)

target_sources(app PRIVATE
  src/main.c
  src/node.c
  src/acq.c
  src/emu.c
  src/features.c
  src/detect.c
  src/modbus_srv.c
  src/proc.c
  src/secmon.c
)
target_sources_ifdef(CONFIG_ICS_CTF app PRIVATE src/ctf.c)
target_sources_ifdef(CONFIG_BT app PRIVATE src/alert_ble.c)
target_sources_ifdef(CONFIG_FCB app PRIVATE src/evlog.c)
target_sources_ifdef(CONFIG_BUILD_WITH_TFM app PRIVATE src/sec.c)
