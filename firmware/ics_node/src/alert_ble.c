/*
 * BLE alert: the radio (network core) stays silent until an alarm is raised,
 * then the node advertises a non-connectable beacon carrying the alarm data
 * until the alarm goes away.
 *
 * Manufacturer data (company 0xFFFF = test/unassigned):
 *   'I' 'C'  status_lo  score_x100 (LE16)  rms_mg_x10 (LE16)  dominant_hz_x10 (LE16)
 */
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>

#include "acq.h"
#include "alert_ble.h"

LOG_MODULE_REGISTER(alert, LOG_LEVEL_INF);

static uint8_t mfg[11] = {0xFF, 0xFF, 'I', 'C'};
static const struct bt_data ad[] = {
	BT_DATA(BT_DATA_MANUFACTURER_DATA, mfg, sizeof(mfg)),
	BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME, sizeof(CONFIG_BT_DEVICE_NAME) - 1),
};
static bool ready;
static bool advertising;

static void bt_ready(int err)
{
	if (err) {
		LOG_WRN("Bluetooth unavailable (%d): is the network core flashed?", err);
		return;
	}
	ready = true;
	LOG_INF("Bluetooth ready; radio idle until an alarm");
}

void alert_ble_init(void)
{
	int err = bt_enable(bt_ready);

	if (err) {
		LOG_WRN("bt_enable failed (%d)", err);
	}
}

void alert_update(bool alarm, float score, const struct features *ft)
{
	int err;

	if (!ready) {
		return;
	}

	mfg[4] = (uint8_t)node.ir[IR_STATUS] | (alarm ? ST_ALARM : 0);
	sys_put_le16(sat_u16(score * 100.0f), &mfg[5]);
	sys_put_le16(sat_u16(ft->f[F_RMS] * 10.0f), &mfg[7]);
	sys_put_le16(sat_u16(ft->f[F_DOMFREQ] * 10.0f), &mfg[9]);

	if (alarm && !advertising) {
		err = bt_le_adv_start(BT_LE_ADV_PARAM(BT_LE_ADV_OPT_USE_IDENTITY, BT_GAP_ADV_FAST_INT_MIN_2,
						      BT_GAP_ADV_FAST_INT_MAX_2, NULL),
				      ad, ARRAY_SIZE(ad), NULL, 0);
		if (err) {
			LOG_ERR("advertising failed to start (%d)", err);
			return;
		}
		advertising = true;
		LOG_WRN("BLE alert: advertising started");
	} else if (alarm) {
		bt_le_adv_update_data(ad, ARRAY_SIZE(ad), NULL, 0);
	} else if (advertising) {
		bt_le_adv_stop();
		advertising = false;
		LOG_INF("BLE alert: advertising stopped");
	}
	node_set_status(ST_BLE_ADV, advertising);
}
