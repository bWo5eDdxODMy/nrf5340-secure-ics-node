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
#if defined(CONFIG_ICS_CTF)
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#endif

#include "acq.h"
#include "alert_ble.h"
#include "ctf.h"
#include "sec.h"
#if defined(CONFIG_ICS_CTF)
#include "node.h"
#include "proc.h"
#include "secmon.h"
#endif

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
static bool adv_conn;        /* advertising in connectable mode (VULN_BLE) */
static bool ble_connected;   /* a central is connected; the stack pauses advertising */

#if defined(CONFIG_ICS_CTF)
/*
 * Training VULN_BLE weakness: a connectable GATT service that lets anyone drive
 * the process over the air, with no pairing and no authentication. The device
 * only advertises connectable while the weakness is set, so it is unreachable
 * otherwise. The hardened build never compiles this (it is broadcaster only).
 *
 *   service  49435300-5243-5455-0001-000000435446
 *   control  49435301-5243-5455-0001-000000435446
 *     read  -> level(LE16, %x10) status(u8) proc_bits(u8) score(LE16) pressure(LE16)
 *     write -> [coil_index, value]  applies a coil with no authentication
 */
static struct bt_uuid_128 ics_svc_uuid =
	BT_UUID_INIT_128(BT_UUID_128_ENCODE(0x49435300, 0x5243, 0x5455, 0x0001, 0x000000435446));
static struct bt_uuid_128 ics_ctrl_uuid =
	BT_UUID_INIT_128(BT_UUID_128_ENCODE(0x49435301, 0x5243, 0x5455, 0x0001, 0x000000435446));

static ssize_t ics_ctrl_read(struct bt_conn *conn, const struct bt_gatt_attr *attr,
			     void *buf, uint16_t len, uint16_t offset)
{
	uint8_t snap[8];

	k_mutex_lock(&node.lock, K_FOREVER);
	sys_put_le16(node.ir[IR_LEVEL], &snap[0]);
	snap[2] = (uint8_t)node.ir[IR_STATUS];
	snap[3] = (uint8_t)node.ir[IR_PROC];
	sys_put_le16(node.ir[IR_SCORE], &snap[4]);
	sys_put_le16(node.ir[IR_PRESSURE], &snap[6]);
	k_mutex_unlock(&node.lock);

	return bt_gatt_attr_read(conn, attr, buf, len, offset, snap, sizeof(snap));
}

static ssize_t ics_ctrl_write(struct bt_conn *conn, const struct bt_gatt_attr *attr,
			      const void *buf, uint16_t len, uint16_t offset, uint8_t flags)
{
	const uint8_t *b = buf;

	if (offset != 0 || len < 2) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
	}
	/* No pairing, no counter, no tag checked: the weakness itself. */
	if (!ctf_vuln(VULN_BLE)) {
		secmon_event(EV_SEC_BLE, 4, 0);
		return BT_GATT_ERR(BT_ATT_ERR_WRITE_NOT_PERMITTED);
	}
	if (b[0] >= COIL_COUNT) {
		return BT_GATT_ERR(BT_ATT_ERR_VALUE_NOT_ALLOWED);
	}
	proc_coil_wr(b[0], b[1] != 0, SRC_REMOTE);
	secmon_event(EV_SEC_BLE, 3, b[0]);
	ctf_award(FLAG_BLE);
	return len;
}

BT_GATT_SERVICE_DEFINE(ics_ctrl_svc,
	BT_GATT_PRIMARY_SERVICE(&ics_svc_uuid),
	BT_GATT_CHARACTERISTIC(&ics_ctrl_uuid.uuid,
			       BT_GATT_CHRC_READ | BT_GATT_CHRC_WRITE,
			       BT_GATT_PERM_READ | BT_GATT_PERM_WRITE,
			       ics_ctrl_read, ics_ctrl_write, NULL),
);

static void ics_connected(struct bt_conn *conn, uint8_t err)
{
	if (err) {
		return;
	}
	ble_connected = true;
	advertising = false;   /* the stack stops the advertiser on connection */
	secmon_event(EV_SEC_BLE, 1, 0);
	LOG_WRN("BLE: central connected to the open control service");
}

static void ics_disconnected(struct bt_conn *conn, uint8_t reason)
{
	ble_connected = false;   /* alert_update re-advertises on its next pass */
}

BT_CONN_CB_DEFINE(ics_conn_cb) = {
	.connected = ics_connected,
	.disconnected = ics_disconnected,
};
#endif /* CONFIG_ICS_CTF */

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

	/* Normally the radio is silent until an alarm. Two training weaknesses change that:
	 * VULN_RF keeps a cleartext telemetry beacon on the air at all times (process state
	 * leaks to any nearby SDR, e.g. a bladeRF watching 2.4 GHz, with no connection), and
	 * VULN_BLE advertises connectable so a central can reach the open control service.
	 */
	bool want_conn = ctf_vuln(VULN_BLE);
	bool want_adv = (alarm || ctf_vuln(VULN_RF) || want_conn) && !ble_connected;
	uint32_t opt = BT_LE_ADV_OPT_USE_IDENTITY | (want_conn ? BT_LE_ADV_OPT_CONN : 0);

	if (want_adv && (!advertising || want_conn != adv_conn)) {
		if (advertising) {
			bt_le_adv_stop();
		}
		err = bt_le_adv_start(BT_LE_ADV_PARAM(opt, BT_GAP_ADV_FAST_INT_MIN_2,
						      BT_GAP_ADV_FAST_INT_MAX_2, NULL),
				      ad, ad_len, NULL, 0);
		if (err) {
			LOG_ERR("advertising failed to start (%d)", err);
			advertising = false;
			return;
		}
		advertising = true;
		adv_conn = want_conn;
		LOG_WRN("BLE: advertising started (%s%s)", want_conn ? "connectable " : "",
			alarm ? "alarm" : "telemetry");
	} else if (want_adv) {
		bt_le_adv_update_data(ad, ad_len, NULL, 0);
	} else if (advertising && !ble_connected) {
		bt_le_adv_stop();
		advertising = false;
		LOG_INF("BLE: advertising stopped");
	}
	node_set_status(ST_BLE_ADV, advertising);
}
