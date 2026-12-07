/*
 * ics_node: an emulated industrial field device on the nRF5340 DK.
 *
 * Samples vibration (real ISM330DHCX or a synthetic rotating machine with
 * injectable faults), extracts features, scores them against a learned
 * baseline, raises an alarm, and serves everything over Modbus RTU.
 */
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

#include "acq.h"
#include "alert_ble.h"
#include "ctf.h"
#include "evlog.h"
#include "features.h"
#include "modbus_srv.h"
#include "node.h"
#include "proc.h"
#include "sec.h"

LOG_MODULE_REGISTER(main, LOG_LEVEL_INF);

int main(void)
{
	int err;

	node_init();
	features_init();
	if (IS_ENABLED(CONFIG_BT)) {
		alert_ble_init();
	}
	sec_init();
	ctf_init();

	err = modbus_srv_init();
	if (err) {
		LOG_ERR("Modbus server failed to start (%d)", err);
	} else {
		LOG_INF("Modbus RTU server: unit 1, 115200 8N1");
	}

	evlog_init();
	proc_start();
	acq_start();
	return 0;
}
