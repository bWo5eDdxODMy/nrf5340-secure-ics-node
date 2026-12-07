/*
 * BLE alert: the radio (network core) stays silent until an alarm is raised,
 * then the node advertises a non-connectable beacon carrying the alarm data
 * until the alarm goes away.
 *
 * Manufacturer data (company 0xFFFF = test/unassigned):
 *   'I' 'C'  status_lo  score_x100 (LE16)  rms_mg_x10 (LE16)  dominant_hz_x10 (LE16)
 * When the node is paired the marker is 'I' 'S' and two fields follow:
 *   counter (LE32, boot epoch << 16 | sequence)  tag (first 6 bytes of HMAC-SHA256
 *   over everything from the marker to the counter)
 */
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>

#include "acq.h"
#include "alert_ble.h"
#include "ctf.h"
#include "sec.h"

LOG_MODULE_REGISTER(alert, LOG_LEVEL_INF);

#define MFG_PLAIN  11
#define MFG_SIGNED 21

static uint8_t mfg[MFG_SIGNED] = {0xFF, 0xFF, 'I', 'C'};
static struct bt_data ad[] = {
	BT_DATA(BT_DATA_MANUFACTURER_DATA, mfg, MFG_PLAIN),
	BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME, sizeof(CONFIG_BT_DEVICE_NAME) - 1),
};
static bool ready;
static bool advertising;

/* Blocks until the radio core answers: key generation needs its random generator. */
void alert_ble_init(void)
{
	int err = bt_enable(NULL);

	if (err) {
		LOG_WRN("Bluetooth unavailable (%d): is the network core flashed?", err);
		return;
	}
	ready = true;
	LOG_INF("Bluetooth ready; radio idle until an alarm");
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

	/* Signed form leaves no room for the name, so it is dropped (31-byte limit). */
	size_t ad_len = ARRAY_SIZE(ad);

	mfg[3] = 'C';
	ad[0].data_len = MFG_PLAIN;
	/* Paired devices sign alert beacons; the training VULN_BEACON weakness leaves them
	 * in the clear so they can be forged or spoofed over the air.
	 */
	if (alarm && sec_paired() && !ctf_vuln(VULN_BEACON)) {
		mfg[3] = 'S';
		sys_put_le32(sec_next_counter(), &mfg[11]);
		if (sec_mac(&mfg[2], 13, &mfg[15], 6) == 0) {
			ad[0].data_len = MFG_SIGNED;
			ad_len = 1;
		} else {
			mfg[3] = 'C';
		}
	}

	/* Normally the radio is silent until an alarm. The training VULN_RF weakness keeps a
	 * cleartext telemetry beacon on the air at all times, so process state leaks to any
	 * nearby SDR (e.g. a bladeRF watching 2.4 GHz) without a connection.
	 */
	bool want_adv = alarm || ctf_vuln(VULN_RF);

	if (want_adv && !advertising) {
		err = bt_le_adv_start(BT_LE_ADV_PARAM(BT_LE_ADV_OPT_USE_IDENTITY, BT_GAP_ADV_FAST_INT_MIN_2,
						      BT_GAP_ADV_FAST_INT_MAX_2, NULL),
				      ad, ad_len, NULL, 0);
		if (err) {
			LOG_ERR("advertising failed to start (%d)", err);
			return;
		}
		advertising = true;
		LOG_WRN("BLE: advertising started (%s)", alarm ? "alarm" : "continuous telemetry");
	} else if (want_adv) {
		bt_le_adv_update_data(ad, ad_len, NULL, 0);
	} else if (advertising) {
		bt_le_adv_stop();
		advertising = false;
		LOG_INF("BLE: advertising stopped");
	}
	node_set_status(ST_BLE_ADV, advertising);
}
