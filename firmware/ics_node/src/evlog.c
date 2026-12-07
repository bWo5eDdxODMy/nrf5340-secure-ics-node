/*
 * Event log and baseline storage in the DK's external QSPI flash, using
 * Zephyr's flash circular buffer (FCB): appends are power-fail safe and the
 * oldest sector is recycled when the area fills up.
 *
 * Two record kinds share the log, told apart by length:
 *   event record     16 bytes, read back over Modbus (IR_LOGREC)
 *   baseline record  the learned baseline, restored at boot (newest one wins)
 */
#include <zephyr/fs/fcb.h>
#include <zephyr/logging/log.h>
#include <zephyr/storage/flash_map.h>

#include "acq.h"
#include "detect.h"
#include "evlog.h"

LOG_MODULE_REGISTER(evlog, LOG_LEVEL_INF);

#define AREA_ID     PARTITION_ID(evlog_partition)
#define MAX_SECTORS 64
#define BASE_MAGIC  0x42415345 /* "BASE" */

struct ev_rec {
	uint32_t uptime_s;
	uint16_t event;
	uint16_t score;   /* x100 */
	uint16_t rms;     /* mg x10 */
	uint16_t peak;    /* mg x10 */
	uint16_t dom;     /* Hz x10 */
	uint16_t boot;
};
BUILD_ASSERT(sizeof(struct ev_rec) == 16);

struct base_rec {
	uint32_t magic;
	struct detect_baseline b;
};
BUILD_ASSERT(sizeof(struct base_rec) != sizeof(struct ev_rec));

struct walk_ctx {
	uint16_t want;       /* event index to fetch, or UINT16_MAX to just scan */
	uint16_t events;
	uint16_t boots;
	bool found;
	bool have_base;
	struct ev_rec rec;
	struct base_rec base;
};

static struct flash_sector sectors[MAX_SECTORS];
static struct fcb log_fcb = {
	.f_magic = 0x49435331,
	.f_version = 1,
	.f_sectors = sectors,
};
static K_MUTEX_DEFINE(lock);
static bool ok;
static uint16_t count;
static uint16_t boot_count;

static int walk_cb(struct fcb_entry_ctx *e, void *arg)
{
	struct walk_ctx *w = arg;
	off_t off = FCB_ENTRY_FA_DATA_OFF(e->loc);

	if (e->loc.fe_data_len == sizeof(struct ev_rec)) {
		struct ev_rec r;

		if (w->events == w->want || w->want == UINT16_MAX) {
			if (flash_area_read(e->fap, off, &r, sizeof(r)) == 0) {
				if (w->events == w->want) {
					w->rec = r;
					w->found = true;
				}
				w->boots += r.event == EV_BOOT;
			}
		}
		w->events++;
	} else if (e->loc.fe_data_len == sizeof(struct base_rec) && w->want == UINT16_MAX) {
		struct base_rec b;

		if (flash_area_read(e->fap, off, &b, sizeof(b)) == 0 && b.magic == BASE_MAGIC) {
			w->base = b;
			w->have_base = true;
		}
	}
	return 0;
}

static void scan(struct walk_ctx *w)
{
	*w = (struct walk_ctx){.want = UINT16_MAX};
	fcb_walk(&log_fcb, NULL, walk_cb, w);
	count = w->events;
}

static int append(const void *data, uint16_t len);

static void store_baseline(void)
{
	struct base_rec b = {.magic = BASE_MAGIC, .b = *detect_baseline()};

	append(&b, sizeof(b));
}

static int append(const void *data, uint16_t len)
{
	struct fcb_entry loc;
	int rc = fcb_append(&log_fcb, len, &loc);

	if (rc == -ENOSPC) {
		struct walk_ctx w;

		/* Full: drop the oldest sector, then make sure the baseline is still stored. */
		fcb_rotate(&log_fcb);
		scan(&w);
		if (!w.have_base && detect_baseline()->windows && len != sizeof(struct base_rec)) {
			store_baseline();
		}
		rc = fcb_append(&log_fcb, len, &loc);
	}
	if (rc) {
		return rc;
	}
	rc = flash_area_write(log_fcb.fap, FCB_ENTRY_FA_DATA_OFF(loc), data, len);
	if (rc) {
		return rc;
	}
	return fcb_append_finish(&log_fcb, &loc);
}

static void publish_count(void)
{
	k_mutex_lock(&node.lock, K_FOREVER);
	node.ir[IR_LOG_COUNT] = count;
	k_mutex_unlock(&node.lock);
}

void evlog_init(void)
{
	uint32_t n = MAX_SECTORS;
	struct walk_ctx w;
	int rc = flash_area_get_sectors(AREA_ID, &n, sectors);

	if (rc && rc != -ENOMEM) {
		LOG_ERR("external flash not available (%d)", rc);
		return;
	}
	log_fcb.f_sector_cnt = n;
	rc = fcb_init(AREA_ID, &log_fcb);
	if (rc) {
		const struct flash_area *fa;

		LOG_WRN("log area unreadable (%d), erasing it", rc);
		if (flash_area_open(AREA_ID, &fa) == 0) {
			flash_area_erase(fa, 0, fa->fa_size);
			flash_area_close(fa);
		}
		rc = fcb_init(AREA_ID, &log_fcb);
	}
	if (rc) {
		LOG_ERR("cannot initialise the log (%d)", rc);
		return;
	}

	scan(&w);
	boot_count = w.boots + 1;
	if (w.have_base && w.base.b.windows) {
		/* Resume on the source the baseline describes, or it would alarm at once. */
		w.base.b.emulated = w.base.b.emulated == 1;
		node.hr[HR_MODE] = w.base.b.emulated;
		detect_set_baseline(&w.base.b);
		LOG_INF("baseline restored from flash (%u windows, %s)", w.base.b.windows,
			w.base.b.emulated ? "emulated machine" : "real sensor");
	}
	ok = true;
	node_set_status(ST_LOG_OK, true);
	publish_count();
	LOG_INF("event log: %u records in %u sectors, boot #%u", count, n, boot_count);
}

void evlog_event(enum node_event ev, float score, const struct features *ft)
{
	struct ev_rec r = {
		.uptime_s = (uint32_t)(k_uptime_get() / 1000),
		.event = ev,
		.score = sat_u16(score * 100.0f),
		.boot = boot_count,
	};

	if (!ok) {
		return;
	}
	if (ft) {
		r.rms = sat_u16(ft->f[F_RMS] * 10.0f);
		r.peak = sat_u16(ft->f[F_PEAK] * 10.0f);
		r.dom = sat_u16(ft->f[F_DOMFREQ] * 10.0f);
	}
	k_mutex_lock(&lock, K_FOREVER);
	if (append(&r, sizeof(r)) == 0) {
		count++;
	} else {
		LOG_ERR("log write failed");
	}
	k_mutex_unlock(&lock);
	publish_count();
}

void baseline_changed(void)
{
	if (!ok) {
		return;
	}
	k_mutex_lock(&lock, K_FOREVER);
	store_baseline();
	k_mutex_unlock(&lock);
}

void evlog_clear(void)
{
	if (!ok) {
		return;
	}
	k_mutex_lock(&lock, K_FOREVER);
	fcb_clear(&log_fcb);
	count = 0;
	if (detect_baseline()->windows) {
		store_baseline();
	}
	k_mutex_unlock(&lock);
	publish_count();
	LOG_INF("event log cleared");
}

/* Fill the Modbus view of one event record: uptime lo/hi, event, score, rms, peak, dom, boot. */
int evlog_read_regs(uint16_t index, uint16_t *regs)
{
	struct walk_ctx w = {.want = index};

	if (!ok || index == UINT16_MAX) {
		return -ENOENT;
	}
	k_mutex_lock(&lock, K_FOREVER);
	fcb_walk(&log_fcb, NULL, walk_cb, &w);
	k_mutex_unlock(&lock);
	if (!w.found) {
		return -ENOENT;
	}
	regs[0] = (uint16_t)w.rec.uptime_s;
	regs[1] = (uint16_t)(w.rec.uptime_s >> 16);
	regs[2] = w.rec.event;
	regs[3] = w.rec.score;
	regs[4] = w.rec.rms;
	regs[5] = w.rec.peak;
	regs[6] = w.rec.dom;
	regs[7] = w.rec.boot;
	return 0;
}
