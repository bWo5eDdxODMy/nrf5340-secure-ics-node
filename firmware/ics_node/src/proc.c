#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/watchdog.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

#include "evlog.h"
#include "node.h"
#include "proc.h"
#include "secmon.h"
#if defined(CONFIG_ICS_CTF)
#include "ctf.h"
#endif

LOG_MODULE_REGISTER(proc, LOG_LEVEL_INF);

#define TICK_MS       100
#define DT_S          (TICK_MS / 1000.0f)
#define PUMP_RATE     3.5f    /* % per second at nominal speed */
#define NOMINAL_RPM   1770.0f
#define HYSTERESIS    5.0f
#define DRY_RUN_LIMIT 5.0f    /* seconds a pump survives running dry */

static const struct gpio_dt_spec leds[] = {
	GPIO_DT_SPEC_GET(DT_ALIAS(led0), gpios), GPIO_DT_SPEC_GET(DT_ALIAS(led1), gpios),
	GPIO_DT_SPEC_GET(DT_ALIAS(led2), gpios), GPIO_DT_SPEC_GET(DT_ALIAS(led3), gpios),
};
static const struct gpio_dt_spec buttons[] = {
	GPIO_DT_SPEC_GET(DT_ALIAS(sw0), gpios), GPIO_DT_SPEC_GET(DT_ALIAS(sw1), gpios),
	GPIO_DT_SPEC_GET(DT_ALIAS(sw2), gpios), GPIO_DT_SPEC_GET(DT_ALIAS(sw3), gpios),
};

static K_MUTEX_DEFINE(lock);
static K_THREAD_STACK_DEFINE(proc_stack, 2048);
static struct k_thread proc_thread;

static struct {
	float level;
	float dry_s;
	bool cmd[COIL_COUNT];
	bool di[DI_COUNT];
	bool hh, ll;
	uint16_t trip_cause;
	uint16_t incidents;
} p;

static void defaults(void)
{
	memset(&p, 0, sizeof(p));
	p.level = 50.0f;
	p.cmd[COIL_INLET] = true;
	p.cmd[COIL_AUTO] = true;
}

void proc_reset(void)
{
	k_mutex_lock(&lock, K_FOREVER);
	defaults();
	k_mutex_unlock(&lock);
	LOG_INF("process reset");
}

bool proc_pump_running(void)
{
	return p.di[DI_PUMP_RUNNING];
}

bool proc_key_switch(void)
{
	return p.di[DI_KEY_SWITCH];
}

int proc_coil_rd(uint16_t addr, bool *state)
{
	if (addr >= COIL_COUNT) {
		return -ENOTSUP;
	}
	*state = p.cmd[addr];
	return 0;
}

int proc_coil_wr(uint16_t addr, bool state, uint16_t src)
{
	if (addr >= COIL_COUNT) {
		return -ENOTSUP;
	}
	k_mutex_lock(&lock, K_FOREVER);
	switch (addr) {
	case COIL_RESET:
		if (state && p.trip_cause != TRIP_NONE && !p.di[DI_ESTOP]) {
			p.trip_cause = TRIP_NONE;
			p.dry_s = 0.0f;
			evlog_put(EV_TRIP_RESET, 0, src, 0);
		}
		break;
	case COIL_PUMP:
		if (p.cmd[addr] != state && !p.cmd[COIL_AUTO]) {
			evlog_put(EV_PUMP, state, src, 0);
		}
		p.cmd[addr] = state;
		break;
	case COIL_AUTO:
		if (p.cmd[addr] != state) {
			evlog_put(EV_MODE, state, src, 0);
		}
		p.cmd[addr] = state;
		break;
	case COIL_OVERRIDE:
		if (p.cmd[addr] != state) {
			evlog_put(EV_OVERRIDE, state, src, 0);
			LOG_WRN("interlock override %s", state ? "ON" : "off");
		}
		p.cmd[addr] = state;
		break;
	default:
		p.cmd[addr] = state;
		break;
	}
	k_mutex_unlock(&lock);
	return 0;
}

int proc_di_rd(uint16_t addr, bool *state)
{
	if (addr >= DI_COUNT) {
		return -ENOTSUP;
	}
	*state = p.di[addr];
	return 0;
}

static void trip(uint16_t cause)
{
	if (p.trip_cause == TRIP_NONE) {
		p.trip_cause = cause;
		evlog_put(EV_TRIP, cause, 0, 0);
		LOG_WRN("pump tripped (cause %u)", cause);
	}
}

static void incident(uint16_t bit)
{
	if (!(p.incidents & bit)) {
		p.incidents |= bit;
		evlog_put(EV_INCIDENT, bit, sat_u16(p.level * 10.0f), 0);
		LOG_ERR("INCIDENT: %s", bit == INC_OVERFLOW ? "tank overflow" : "pump ran dry");
#if defined(CONFIG_ICS_CTF)
		ctf_incident(bit);
#endif
	}
}

/* Local panel: act on button presses (edges), return the key switch level. */
static void panel(void)
{
	static bool was[ARRAY_SIZE(buttons)];
	bool now[ARRAY_SIZE(buttons)];

	for (int i = 0; i < ARRAY_SIZE(buttons); i++) {
		now[i] = gpio_pin_get_dt(&buttons[i]) > 0;
	}
	if (now[0] && !was[0]) {
		if (p.cmd[COIL_AUTO]) {
			p.cmd[COIL_AUTO] = false;
			evlog_put(EV_MODE, 0, SRC_LOCAL, 0);
			p.cmd[COIL_PUMP] = !p.di[DI_PUMP_RUNNING];
		} else {
			p.cmd[COIL_PUMP] = !p.cmd[COIL_PUMP];
		}
		evlog_put(EV_PUMP, p.cmd[COIL_PUMP], SRC_LOCAL, 0);
	}
	if (now[1] && !was[1]) {
		p.di[DI_ESTOP] = !p.di[DI_ESTOP];
		evlog_put(EV_ESTOP, p.di[DI_ESTOP], 0, 0);
		if (p.di[DI_ESTOP]) {
			trip(TRIP_ESTOP);
		}
	}
	if (now[2] && !was[2]) {
		if (p.trip_cause != TRIP_NONE && !p.di[DI_ESTOP]) {
			p.trip_cause = TRIP_NONE;
			p.dry_s = 0.0f;
			evlog_put(EV_TRIP_RESET, 0, SRC_LOCAL, 0);
		}
		node_post_command(CMD_ACK_ALARM);
	}
	p.di[DI_KEY_SWITCH] = now[3];
	memcpy(was, now, sizeof(was));
}

static void step(uint32_t tick)
{
	float hh = node_hr(HR_SP_HH), ll = node_hr(HR_SP_LL);
	float rpm_set = node_hr(HR_RPM);
	bool vib = (node.ir[IR_STATUS] & ST_ALARM) != 0;
	bool bypass = p.cmd[COIL_OVERRIDE];
	bool run, inlet;
	float in, out;

	panel();

	/* Automatic level control with hysteresis between the two setpoints. */
	if (p.cmd[COIL_AUTO]) {
		if (p.level >= node_hr(HR_SP_START)) {
			p.cmd[COIL_PUMP] = true;
		} else if (p.level <= node_hr(HR_SP_STOP)) {
			p.cmd[COIL_PUMP] = false;
		}
	}

	/* Interlocks. */
	p.hh = p.level >= hh || (p.hh && p.level > hh - HYSTERESIS);
	p.ll = p.level <= ll || (p.ll && p.level < ll + HYSTERESIS);
	if (vib && p.di[DI_PUMP_RUNNING] && node_hr(HR_VIB_TRIP) && !bypass) {
		trip(TRIP_VIBRATION);
	}

	run = p.cmd[COIL_PUMP] && p.trip_cause == TRIP_NONE && !p.di[DI_ESTOP] && (!p.ll || bypass);
	inlet = p.cmd[COIL_INLET] && (!p.hh || bypass);

	in = inlet ? node_hr(HR_INFLOW) / 10.0f : 0.0f;
	out = run ? PUMP_RATE * rpm_set / NOMINAL_RPM : 0.0f;
	if (run && p.level <= 0.5f) {
		out = 0.0f;
		p.dry_s += DT_S;
		if (p.dry_s >= DRY_RUN_LIMIT) {
			incident(INC_PUMP_DAMAGE);
			trip(TRIP_DRY_RUN);
			run = false;
		}
	} else {
		p.dry_s = 0.0f;
	}
	p.level = CLAMP(p.level + (in - out) * DT_S, 0.0f, 100.0f);
	if (p.level >= 100.0f && in > 0.0f) {
		incident(INC_OVERFLOW);
	}

	p.di[DI_PUMP_RUNNING] = run;
	p.di[DI_INLET_OPEN] = inlet;
	p.di[DI_LEVEL_HH] = p.hh;
	p.di[DI_LEVEL_LL] = p.ll;
	p.di[DI_TRIPPED] = p.trip_cause != TRIP_NONE;
	p.di[DI_AUTO] = p.cmd[COIL_AUTO];
	p.di[DI_OVERRIDE] = bypass;
	p.di[DI_VIB_ALARM] = vib;
	p.di[DI_OVERFLOW] = (p.incidents & INC_OVERFLOW) != 0;
	p.di[DI_PUMP_DAMAGE] = (p.incidents & INC_PUMP_DAMAGE) != 0;
	p.di[DI_INTRUSION] = secmon_recent();
	p.cmd[COIL_RESET] = false;

	/* Outputs: LED3 blinks on a trip or alarm, flickers while under attack. */
	bool warn = p.di[DI_TRIPPED] || vib || p.incidents;

	gpio_pin_set_dt(&leds[0], run);
	gpio_pin_set_dt(&leds[1], inlet);
	gpio_pin_set_dt(&leds[2], p.di[DI_INTRUSION] ? (tick & 1) : (warn && (tick / 3) % 2));
	gpio_pin_set_dt(&leds[3], IS_ENABLED(CONFIG_ICS_CTF) ? (tick % 10 == 0 || tick % 10 == 2)
							     : (tick / 10) % 2);

	uint16_t bits = 0;
	float speed = run ? rpm_set : 0.0f;
	float pressure = (run ? 250.0f * (speed / NOMINAL_RPM) * (speed / NOMINAL_RPM) : 0.0f) +
			 p.level * 0.3f;

	for (int i = 0; i < DI_COUNT; i++) {
		bits |= p.di[i] << i;
	}
	k_mutex_lock(&node.lock, K_FOREVER);
	node.ir[IR_LEVEL] = sat_u16(p.level * 10.0f);
	node.ir[IR_INFLOW] = sat_u16(in * 10.0f);
	node.ir[IR_OUTFLOW] = sat_u16(out * 10.0f);
	node.ir[IR_PUMP_RPM] = sat_u16(speed);
	node.ir[IR_PRESSURE] = sat_u16(pressure * 10.0f);
	node.ir[IR_PROC] = bits;
	node.ir[IR_TRIP_CAUSE] = p.trip_cause;
	node.ir[IR_INCIDENTS] = p.incidents;
	k_mutex_unlock(&node.lock);
}

static void proc_loop(void *a, void *b, void *c)
{
	const struct device *const wdt = DEVICE_DT_GET(DT_ALIAS(watchdog0));
	static const struct wdt_timeout_cfg wdt_cfg = {
		.window.max = 4000,
		.flags = WDT_FLAG_RESET_SOC,
	};
	int wdt_ch = device_is_ready(wdt) ? wdt_install_timeout(wdt, &wdt_cfg) : -ENODEV;
	int64_t next = k_uptime_get();

	if (wdt_ch < 0 || wdt_setup(wdt, WDT_OPT_PAUSE_HALTED_BY_DBG) != 0) {
		LOG_WRN("no watchdog");
		wdt_ch = -1;
	}
	for (uint32_t tick = 0;; tick++) {
		k_mutex_lock(&lock, K_FOREVER);
		step(tick);
		k_mutex_unlock(&lock);
		if (wdt_ch >= 0) {
			wdt_feed(wdt, wdt_ch);
		}
		next += TICK_MS;
		k_sleep(K_TIMEOUT_ABS_MS(next));
	}
}

void proc_start(void)
{
	defaults();
	for (int i = 0; i < ARRAY_SIZE(leds); i++) {
		gpio_pin_configure_dt(&leds[i], GPIO_OUTPUT_INACTIVE);
		gpio_pin_configure_dt(&buttons[i], GPIO_INPUT);
	}
	k_thread_create(&proc_thread, proc_stack, K_THREAD_STACK_SIZEOF(proc_stack), proc_loop,
			NULL, NULL, NULL, K_PRIO_PREEMPT(7), K_FP_REGS, K_NO_WAIT);
	k_thread_name_set(&proc_thread, "proc");
}
