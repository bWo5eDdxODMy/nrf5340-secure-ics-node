#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

#include "evlog.h"
#include "node.h"
#include "secmon.h"

LOG_MODULE_REGISTER(secmon, LOG_LEVEL_INF);

#define KINDS     (EV_SEC_LAST - EV_SEC_REJECTED)
#define FOLD_MS   1000
#define RECENT_MS 10000
#define HOSTILE   (BIT(EV_SEC_REJECTED - 32) | BIT(EV_SEC_BAD_TAG - 32) | BIT(EV_SEC_REPLAY - 32) | \
		   BIT(EV_SEC_PAIR_REFUSED - 32) | BIT(EV_SEC_MAINT_FAIL - 32) | \
		   BIT(EV_SEC_DIAG_RANGE - 32) | BIT(EV_SEC_BAD_ADDR - 32))

static K_MUTEX_DEFINE(lock);
static int64_t last_logged[KINDS];
static uint16_t folded[KINDS];
static int64_t last_hostile = -RECENT_MS;
static uint16_t total;

void secmon_event(uint16_t event, uint16_t a, uint16_t b)
{
	uint16_t k = event - EV_SEC_REJECTED;
	int64_t now = k_uptime_get();
	uint16_t n = 0;

	if (k >= KINDS) {
		return;
	}
	k_mutex_lock(&lock, K_FOREVER);
	total++;
	folded[k] = MIN(folded[k] + 1, UINT16_MAX - 1);
	if (BIT(k) & HOSTILE) {
		last_hostile = now;
	}
	if (last_logged[k] == 0 || now - last_logged[k] >= FOLD_MS) {
		last_logged[k] = now;
		n = folded[k];
		folded[k] = 0;
	}
	k_mutex_unlock(&lock);

	k_mutex_lock(&node.lock, K_FOREVER);
	node.ir[IR_SEC_EVENTS] = total;
	node.ir[IR_SEC_LAST] = event;
	k_mutex_unlock(&node.lock);
	if (n != 0) {
		if (BIT(k) & HOSTILE) {
			LOG_WRN("security event %u (a=%u b=%u) x%u", event, a, b, n);
		}
		evlog_put(event, a, b, n);
	}
}

bool secmon_recent(void)
{
	return k_uptime_get() - last_hostile < RECENT_MS;
}
