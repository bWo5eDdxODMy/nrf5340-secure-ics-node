#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <psa/crypto.h>
#include <psa/internal_trusted_storage.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>

#include "ctf.h"
#include "node.h"
#include "proc.h"
#include "sec.h"
#include "secmon.h"

LOG_MODULE_REGISTER(ctf, LOG_LEVEL_INF);

#define KEY_CTF   ((psa_key_id_t)0x2110)   /* per-device secret the flags derive from */
#define UID_MASK  0x2010ULL
#define REVEAL_MS 30000
#define MAINT_MS  60000

/* Device information followed, in the same object, by a service note. */
static struct {
	char info[DIAG_INFO_LEN];
	char note[FLAG_LEN];
} diag = {.info = "ICS-RTU-5340 pump station rev B"};

static char flags[FLAG_COUNT][FLAG_LEN];
static uint16_t mask, pin, earned;
static int64_t reveal_until, maint_until;
static bool ready;

static int derive(const char *label, uint8_t *out32)
{
	size_t len;

	return psa_mac_compute(KEY_CTF, PSA_ALG_HMAC(PSA_ALG_SHA_256), (const uint8_t *)label,
			       strlen(label), out32, 32, &len) == PSA_SUCCESS ? 0 : -EIO;
}

void ctf_init(void)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t d[32];
	size_t len;

	if (psa_get_key_attributes(KEY_CTF, &attr) != PSA_SUCCESS) {
		psa_key_id_t out;

		psa_set_key_id(&attr, KEY_CTF);
		psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
		psa_set_key_bits(&attr, 256);
		psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
		psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
		if (sec_entropy(d, sizeof(d)) != 0 ||
		    psa_import_key(&attr, d, sizeof(d), &out) != PSA_SUCCESS) {
			LOG_ERR("cannot create the training secret");
			return;
		}
	}
	psa_reset_key_attributes(&attr);

	for (int i = 0; i < FLAG_COUNT; i++) {
		char label[8];

		snprintf(label, sizeof(label), "flag%d", i);
		if (derive(label, d) != 0) {
			return;
		}
		snprintf(flags[i], FLAG_LEN, "ICS{%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x}",
			 d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11]);
	}
	if (derive("pin", d) != 0) {
		return;
	}
	pin = sys_get_be16(d) % 10000;
	memcpy(diag.note, flags[FLAG_DIAG], FLAG_LEN);

	if (psa_its_get(UID_MASK, 0, sizeof(mask), &mask, &len) != PSA_SUCCESS) {
		mask = 0;
	}
	ready = true;
	node.ir[IR_CTF] = BIT(15) | mask;
	node.hr[HR_CTF_MASK] = mask;
	LOG_WRN("TRAINING BUILD: weaknesses enabled 0x%03x. Not for deployment.", mask);
}

bool ctf_vuln(uint16_t bit)
{
	return ready && (mask & bit) != 0;
}

uint16_t ctf_mask(void)
{
	return mask;
}

int ctf_set_mask(uint16_t m)
{
	if (!ready || (m & ~VULN_ALL)) {
		return -EINVAL;
	}
	mask = m;
	psa_its_set(UID_MASK, sizeof(mask), &mask, PSA_STORAGE_FLAG_NONE);
	k_mutex_lock(&node.lock, K_FOREVER);
	node.ir[IR_CTF] = BIT(15) | mask;
	node.hr[HR_CTF_MASK] = mask;
	k_mutex_unlock(&node.lock);
	secmon_event(EV_SEC_CTF_MASK, mask, 0);
	LOG_WRN("weaknesses now 0x%03x", mask);
	return 0;
}

void ctf_award(int flag)
{
	if (ready && !(earned & BIT(flag))) {
		earned |= BIT(flag);
		secmon_event(EV_SEC_FLAG, flag, 0);
		LOG_WRN("challenge %d solved", flag);
	}
}

const char *ctf_flag(int flag)
{
	return flags[flag];
}

int ctf_input_rd(uint16_t addr, uint16_t *reg)
{
	uint16_t i = (addr - CTF_IR_BASE) / 16, off = (addr - CTF_IR_BASE) % 16;

	if (!ready || i >= FLAG_COUNT) {
		return -ENOTSUP;
	}
	*reg = ((earned & BIT(i)) || k_uptime_get() < reveal_until) ? sys_get_be16(&flags[i][2 * off])
								   : 0;
	return 0;
}

int ctf_maint_try(uint16_t attempt)
{
	if (!ctf_vuln(VULN_MAINT)) {
		return -EACCES;
	}
	if (attempt != pin) {
		secmon_event(EV_SEC_MAINT_FAIL, attempt, 0);
		return -EACCES;
	}
	maint_until = k_uptime_get() + MAINT_MS;
	secmon_event(EV_SEC_MAINT_LOGIN, 0, 0);
	ctf_award(FLAG_MAINT);
	return 0;
}

bool ctf_maint_active(void)
{
	return ready && k_uptime_get() < maint_until;
}

void ctf_incident(uint16_t bit)
{
	if (bit == INC_OVERFLOW && ctf_vuln(VULN_BYPASS)) {
		ctf_award(FLAG_SAFETY);
	}
}

void ctf_reveal(void)
{
	reveal_until = k_uptime_get() + REVEAL_MS;
}

void ctf_reset(void)
{
	earned = 0;
	reveal_until = 0;
	maint_until = 0;
}

int diag_read(uint8_t offset, uint8_t len, uint8_t *out)
{
	/* The weakness: the range is checked against the whole object, not the field. */
	size_t limit = ctf_vuln(VULN_DIAG) ? sizeof(diag) : sizeof(diag.info);

	if ((size_t)offset + len > limit) {
		secmon_event(EV_SEC_DIAG_RANGE, offset, len);
		return -EINVAL;
	}
	if ((size_t)offset + len > sizeof(diag.info)) {
		secmon_event(EV_SEC_DIAG_RANGE, offset, len);
	}
	memcpy(out, (const uint8_t *)&diag + offset, len);
	return 0;
}
