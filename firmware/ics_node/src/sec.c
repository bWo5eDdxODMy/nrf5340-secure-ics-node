#include <errno.h>
#include <string.h>
#include <psa/crypto.h>
#include <psa/internal_trusted_storage.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>

#include "node.h"
#include "sec.h"

LOG_MODULE_REGISTER(sec, LOG_LEVEL_INF);

#define KEY_IDENTITY ((psa_key_id_t)0x1001)
#define KEY_ECDH     ((psa_key_id_t)0x1002)
#define KEY_MAC      ((psa_key_id_t)0x1003)
#define UID_EPOCH    0x1001ULL
#define UID_WCTR     0x1002ULL

#define ALG_SIGN  PSA_ALG_ECDSA(PSA_ALG_SHA_256)
#define ALG_AGREE PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(PSA_ALG_SHA_256))
#define ALG_MAC   PSA_ALG_HMAC(PSA_ALG_SHA_256)
static const uint8_t kdf_info[] = "ics-node mac v1";

#define ST_SECURE BIT(0)
#define ST_PAIRED BIT(1)

static K_MUTEX_DEFINE(lock);
static bool ready, paired;
static uint8_t id_pub[64], ecdh_pub[64], ecdh_sig[64];
static uint8_t nonce[16], peer[64], report_sig[64];
static uint16_t report_vals[IR_COUNT];
static uint16_t wreq[8];
static uint16_t epoch, seq;
static uint32_t wctr;

static bool key_exists(psa_key_id_t id)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	bool yes = psa_get_key_attributes(id, &attr) == PSA_SUCCESS;

	psa_reset_key_attributes(&attr);
	return yes;
}

static psa_status_t ensure_ecc_key(psa_key_id_t id, psa_key_usage_t usage, psa_algorithm_t alg,
				   uint8_t *pub64)
{
	uint8_t raw[65];
	size_t len;
	psa_status_t st = PSA_SUCCESS;

	if (!key_exists(id)) {
		psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
		psa_key_id_t out;

		psa_set_key_id(&attr, id);
		psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
		psa_set_key_bits(&attr, 256);
		psa_set_key_usage_flags(&attr, usage);
		psa_set_key_algorithm(&attr, alg);
		st = psa_generate_key(&attr, &out);
		if (st != PSA_SUCCESS) {
			return st;
		}
		LOG_INF("generated key 0x%x inside TF-M", (unsigned int)id);
	}
	st = psa_export_public_key(id, raw, sizeof(raw), &len);
	if (st == PSA_SUCCESS && len == 65) {
		memcpy(pub64, raw + 1, 64);
	}
	return st;
}

static uint32_t its_get_u32(psa_storage_uid_t uid)
{
	uint32_t v = 0;
	size_t len;

	if (psa_its_get(uid, 0, sizeof(v), &v, &len) != PSA_SUCCESS || len != sizeof(v)) {
		v = 0;
	}
	return v;
}

void sec_init(void)
{
	size_t len;
	psa_status_t st = psa_crypto_init();

	if (st == PSA_SUCCESS) {
		st = ensure_ecc_key(KEY_IDENTITY, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_SIGN_HASH,
				    ALG_SIGN, id_pub);
	}
	if (st == PSA_SUCCESS) {
		st = ensure_ecc_key(KEY_ECDH, PSA_KEY_USAGE_DERIVE, ALG_AGREE, ecdh_pub);
	}
	if (st == PSA_SUCCESS) {
		st = psa_sign_message(KEY_IDENTITY, ALG_SIGN, ecdh_pub, sizeof(ecdh_pub), ecdh_sig,
				      sizeof(ecdh_sig), &len);
	}
	if (st != PSA_SUCCESS) {
		LOG_ERR("security setup failed (PSA %d)", (int)st);
		return;
	}

	uint32_t e = its_get_u32(UID_EPOCH) + 1;

	psa_its_set(UID_EPOCH, sizeof(e), &e, PSA_STORAGE_FLAG_NONE);
	epoch = (uint16_t)e;
	wctr = its_get_u32(UID_WCTR);
	paired = key_exists(KEY_MAC);
	ready = true;
	LOG_INF("TF-M security ready: identity %02x%02x%02x%02x..., %s, boot epoch %u",
		id_pub[0], id_pub[1], id_pub[2], id_pub[3], paired ? "paired" : "not paired", epoch);
}

bool sec_paired(void)
{
	return ready && paired;
}

uint32_t sec_next_counter(void)
{
	return ((uint32_t)epoch << 16) | seq++;
}

int sec_mac(const uint8_t *data, size_t len, uint8_t *tag, size_t tag_len)
{
	uint8_t full[32];
	size_t out;

	if (!sec_paired() ||
	    psa_mac_compute(KEY_MAC, ALG_MAC, data, len, full, sizeof(full), &out) != PSA_SUCCESS) {
		return -EACCES;
	}
	memcpy(tag, full, MIN(tag_len, sizeof(full)));
	return 0;
}

static int do_pair(void)
{
	psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t out;
	uint8_t raw[65] = {0x04};
	psa_status_t st;

	if (paired) {
		return -EACCES; /* must be unpaired first, with an authenticated command */
	}
	memcpy(raw + 1, peer, 64);
	psa_set_key_id(&attr, KEY_MAC);
	psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
	psa_set_key_bits(&attr, 256);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE);
	psa_set_key_algorithm(&attr, ALG_MAC);

	st = psa_key_derivation_setup(&op, ALG_AGREE);
	if (st == PSA_SUCCESS) {
		st = psa_key_derivation_key_agreement(&op, PSA_KEY_DERIVATION_INPUT_SECRET, KEY_ECDH,
						      raw, sizeof(raw));
	}
	if (st == PSA_SUCCESS) {
		st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, kdf_info,
						    sizeof(kdf_info) - 1);
	}
	if (st == PSA_SUCCESS) {
		st = psa_key_derivation_output_key(&attr, &op, &out);
	}
	psa_key_derivation_abort(&op);
	if (st != PSA_SUCCESS) {
		LOG_ERR("pairing failed (PSA %d)", (int)st);
		return -EIO;
	}
	wctr = 0;
	psa_its_set(UID_WCTR, sizeof(wctr), &wctr, PSA_STORAGE_FLAG_NONE);
	paired = true;
	LOG_WRN("paired with an operator key: control writes now need authentication");
	return 0;
}

static int do_secure_write(void)
{
	uint16_t addr = wreq[0], val = wreq[1];
	uint32_t ctr = ((uint32_t)wreq[2] << 16) | wreq[3];
	uint8_t msg[9] = {'W'}, want[8], got[8];
	uint8_t diff = 0;
	int rc;

	sys_put_be16(addr, &msg[1]);
	sys_put_be16(val, &msg[3]);
	sys_put_be32(ctr, &msg[5]);
	for (int i = 0; i < 4; i++) {
		sys_put_be16(wreq[4 + i], &got[2 * i]);
	}
	if (sec_mac(msg, sizeof(msg), want, sizeof(want)) != 0) {
		return -EACCES;
	}
	for (int i = 0; i < 8; i++) {
		diff |= want[i] ^ got[i];
	}
	if (diff != 0) {
		LOG_WRN("rejected control write: bad authentication tag");
		return -EACCES;
	}
	if (ctr <= wctr) {
		LOG_WRN("rejected control write: replayed counter %u", (unsigned int)ctr);
		return -EACCES;
	}

	if (addr == HR_COMMAND && val == SEC_CMD_UNPAIR) {
		psa_destroy_key(KEY_MAC);
		paired = false;
		LOG_WRN("unpaired: control writes are open again");
		rc = 0;
	} else {
		rc = node_apply_write(addr, val);
	}
	if (rc == 0) {
		wctr = ctr;
		psa_its_set(UID_WCTR, sizeof(wctr), &wctr, PSA_STORAGE_FLAG_NONE);
	}
	return rc;
}

static int do_report(void)
{
	uint8_t msg[sizeof(nonce) + 2 * IR_COUNT];
	size_t len;

	k_mutex_lock(&node.lock, K_FOREVER);
	memcpy(report_vals, node.ir, sizeof(report_vals));
	k_mutex_unlock(&node.lock);

	memcpy(msg, nonce, sizeof(nonce));
	for (int i = 0; i < IR_COUNT; i++) {
		sys_put_be16(report_vals[i], &msg[sizeof(nonce) + 2 * i]);
	}
	return psa_sign_message(KEY_IDENTITY, ALG_SIGN, msg, sizeof(msg), report_sig,
				sizeof(report_sig), &len) == PSA_SUCCESS ? 0 : -EIO;
}

int sec_input_rd(uint16_t addr, uint16_t *reg)
{
	uint16_t a = addr - SEC_IR_BASE;
	int rc = 0;

	if (!ready) {
		return -ENOTSUP;
	}
	k_mutex_lock(&lock, K_FOREVER);
	if (a < 32) {
		*reg = sys_get_be16(&id_pub[2 * a]);
	} else if (a < 64) {
		*reg = sys_get_be16(&ecdh_pub[2 * (a - 32)]);
	} else if (a < 96) {
		*reg = sys_get_be16(&ecdh_sig[2 * (a - 64)]);
	} else if (a == 96) {
		*reg = ST_SECURE | (paired ? ST_PAIRED : 0);
	} else if (a == 97) {
		*reg = (uint16_t)(wctr >> 16);
	} else if (a == 98) {
		*reg = (uint16_t)wctr;
	} else if (a == 99) {
		*reg = epoch;
	} else if (a < 132) {
		*reg = sys_get_be16(&report_sig[2 * (a - 100)]);
	} else if (a < 132 + IR_COUNT) {
		*reg = report_vals[a - 132];
	} else {
		rc = -ENOTSUP;
	}
	k_mutex_unlock(&lock);
	return rc;
}

int sec_holding_wr(uint16_t addr, uint16_t val)
{
	int rc = 0;

	if (!ready) {
		return -ENOTSUP;
	}
	k_mutex_lock(&lock, K_FOREVER);
	if (addr >= SEC_HR_NONCE && addr < SEC_HR_NONCE + 8) {
		sys_put_be16(val, &nonce[2 * (addr - SEC_HR_NONCE)]);
		if (addr == SEC_HR_NONCE + 7) {
			rc = do_report();
		}
	} else if (addr >= SEC_HR_PEER && addr < SEC_HR_PEER + 32) {
		sys_put_be16(val, &peer[2 * (addr - SEC_HR_PEER)]);
		if (addr == SEC_HR_PEER + 31) {
			rc = do_pair();
		}
	} else if (addr >= SEC_HR_WRITE && addr < SEC_HR_WRITE + 8) {
		wreq[addr - SEC_HR_WRITE] = val;
		if (addr == SEC_HR_WRITE + 7) {
			rc = do_secure_write();
			memset(wreq, 0, sizeof(wreq));
		}
	} else {
		rc = -ENOTSUP;
	}
	k_mutex_unlock(&lock);
	return rc;
}
