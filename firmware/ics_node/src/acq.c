#include <zephyr/device.h>
#include <zephyr/drivers/sensor.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/reboot.h>

#include "acq.h"
#include "detect.h"
#include "emu.h"
#include "evlog.h"
#include "proc.h"
#if defined(CONFIG_ICS_CTF)
#include "ctf.h"
#endif

LOG_MODULE_REGISTER(acq, LOG_LEVEL_INF);

#define MG_PER_MS2  101.9716f
#define DPS_PER_RAD 57.29578f
#define PERIODIC_LOG_WINDOWS 100

struct sample {
	float v[3];
};

static const struct device *const imu = DEVICE_DT_GET(DT_ALIAS(accel1));
static const struct device *const mag = DEVICE_DT_GET(DT_NODELABEL(iis2mdc_x_nucleo_iks02a1));

K_MSGQ_DEFINE(sample_q, sizeof(struct sample), 64, 4);
static K_THREAD_STACK_DEFINE(acq_stack, 4096);
static struct k_thread acq_thread;

static float bx[WINDOW_LEN], by[WINDOW_LEN], bz[WINDOW_LEN];
static struct features ft;
static bool sensor_ok;
static uint32_t dropped;
static volatile bool collecting;

__weak void alert_update(bool alarm, float score, const struct features *f) { }

static void evlog_event(enum node_event ev, float score, const struct features *f)
{
	evlog_put(ev, sat_u16(score * 100.0f), f ? sat_u16(f->f[F_RMS] * 10.0f) : 0,
		  f ? sat_u16(f->f[F_DOMFREQ] * 10.0f) : 0);
}
__weak void baseline_changed(void) { }

static void imu_ready(const struct device *dev, const struct sensor_trigger *trig)
{
	struct sensor_value val[3];
	struct sample s;

	if (sensor_sample_fetch_chan(dev, SENSOR_CHAN_ACCEL_XYZ) < 0 ||
	    sensor_channel_get(dev, SENSOR_CHAN_ACCEL_XYZ, val) < 0) {
		return;
	}
	for (int i = 0; i < 3; i++) {
		s.v[i] = sensor_value_to_float(&val[i]) * MG_PER_MS2;
	}
	if (collecting && k_msgq_put(&sample_q, &s, K_NO_WAIT) != 0) {
		dropped++;
	}
}

static bool sensors_init(void)
{
	static const struct sensor_trigger trig = {
		.type = SENSOR_TRIG_DATA_READY,
		.chan = SENSOR_CHAN_ACCEL_XYZ,
	};
	struct sensor_value odr = {.val1 = SAMPLE_HZ};
	struct sensor_value fs;
	struct sensor_value gyro_odr = {.val1 = 104};

	if (!device_is_ready(imu)) {
		LOG_ERR("%s not ready", imu->name);
		return false;
	}
	sensor_g_to_ms2(4, &fs);
	if (sensor_attr_set(imu, SENSOR_CHAN_ACCEL_XYZ, SENSOR_ATTR_FULL_SCALE, &fs) < 0 ||
	    sensor_attr_set(imu, SENSOR_CHAN_ACCEL_XYZ, SENSOR_ATTR_SAMPLING_FREQUENCY, &odr) < 0 ||
	    sensor_attr_set(imu, SENSOR_CHAN_GYRO_XYZ, SENSOR_ATTR_SAMPLING_FREQUENCY, &gyro_odr) < 0) {
		LOG_ERR("cannot configure %s", imu->name);
		return false;
	}
	if (sensor_trigger_set(imu, &trig, imu_ready) < 0) {
		LOG_ERR("cannot set data-ready trigger");
		return false;
	}
	if (!device_is_ready(mag)) {
		LOG_WRN("%s not ready", mag->name);
	}
	return true;
}

/* Collect one window from the accelerometer. Returns the measured sample rate, 0 on failure. */
static float acquire_real(void)
{
	struct sample s;
	int64_t t0 = 0, t1 = 0;

	k_msgq_purge(&sample_q);
	collecting = true;
	for (int i = 0; i < WINDOW_LEN; i++) {
		if (k_msgq_get(&sample_q, &s, K_MSEC(200)) != 0) {
			collecting = false;
			return 0.0f;
		}
		t1 = k_uptime_ticks();
		if (i == 0) {
			t0 = t1;
		}
		bx[i] = s.v[0];
		by[i] = s.v[1];
		bz[i] = s.v[2];
	}

	collecting = false;

	float secs = (float)(t1 - t0) / CONFIG_SYS_CLOCK_TICKS_PER_SEC;
	float fs = secs > 0.0f ? (WINDOW_LEN - 1) / secs : 0.0f;

	/* Trust the measurement only when it is near the configured rate. */
	return (fs > 0.9f * SAMPLE_HZ && fs < 1.1f * SAMPLE_HZ) ? fs : SAMPLE_HZ;
}

static void read_slow_sensors(float *gyro, float *field, float *temp)
{
	struct sensor_value v[3];

	if (!sensor_ok) {
		return;
	}
	if (sensor_sample_fetch_chan(imu, SENSOR_CHAN_GYRO_XYZ) == 0 &&
	    sensor_channel_get(imu, SENSOR_CHAN_GYRO_XYZ, v) == 0) {
		for (int i = 0; i < 3; i++) {
			gyro[i] = sensor_value_to_float(&v[i]) * DPS_PER_RAD;
		}
	}
	if (sensor_sample_fetch_chan(imu, SENSOR_CHAN_DIE_TEMP) == 0 &&
	    sensor_channel_get(imu, SENSOR_CHAN_DIE_TEMP, v) == 0) {
		*temp = sensor_value_to_float(&v[0]);
	}
	if (device_is_ready(mag) && sensor_sample_fetch(mag) == 0 &&
	    sensor_channel_get(mag, SENSOR_CHAN_MAGN_XYZ, v) == 0) {
		for (int i = 0; i < 3; i++) {
			field[i] = sensor_value_to_float(&v[i]) * 1000.0f; /* gauss -> mG */
		}
	}
}

static void acq_loop(void *a, void *b, void *c)
{
	uint32_t windows = 0, alarms = 0;
	uint16_t over = 0;
	bool alarm = false, latched = false;
	float gyro[3] = {0}, field[3] = {0}, temp = 0.0f;

	sensor_ok = sensors_init();
	node_set_status(ST_SENSOR_OK, sensor_ok);
	evlog_event(EV_BOOT, 0.0f, NULL);

	while (true) {
		bool emulated = node_hr(HR_MODE) == 1;
		bool running = true;
		float fs;

		switch (node_take_command()) {
		case CMD_LEARN:
			detect_start_learning(node_hr(HR_LEARN_WINDOWS), emulated);
			LOG_INF("learning baseline over %u windows", node_hr(HR_LEARN_WINDOWS));
			break;
		case CMD_ACK_ALARM:
			latched = false;
			break;
		case CMD_CLEAR_BASELINE:
			detect_clear();
			baseline_changed();
			break;
		case CMD_CLEAR_LOG:
			evlog_clear();
			break;
		case CMD_REBOOT:
			LOG_WRN("reboot requested");
			k_sleep(K_MSEC(100));
			sys_reboot(SYS_REBOOT_COLD);
			break;
		case CMD_PROC_RESET:
			proc_reset();
			break;
#if defined(CONFIG_ICS_CTF)
		case CMD_CTF_REVEAL:
			ctf_reveal();
			break;
		case CMD_CTF_RESET:
			ctf_reset();
			proc_reset();
			break;
#endif
		default:
			break;
		}

		if (emulated) {
			struct emu_params p = {
				.fault = node_hr(HR_FAULT),
				.severity = node_hr(HR_SEVERITY),
				.rpm = node_hr(HR_RPM),
			};

			running = proc_pump_running();
			if (!running) {
				p.fault = FAULT_NONE;
			}

			fs = SAMPLE_HZ;
			emu_generate(&p, bx, by, bz, WINDOW_LEN, fs);
			if (!running) {
				/* stopped machine: only a trace of background vibration */
				for (int i = 0; i < WINDOW_LEN; i++) {
					bx[i] *= 0.03f;
					by[i] *= 0.03f;
					bz[i] = 1000.0f + (bz[i] - 1000.0f) * 0.03f;
				}
			}
			k_sleep(K_MSEC(WINDOW_LEN * 1000 / SAMPLE_HZ));
		} else if (sensor_ok) {
			fs = acquire_real();
			if (fs == 0.0f) {
				LOG_WRN("no samples from the accelerometer");
				node_set_status(ST_SENSOR_OK, false);
				continue;
			}
			node_set_status(ST_SENSOR_OK, true);
		} else {
			k_sleep(K_MSEC(500));
			continue;
		}

		features_compute(bx, by, bz, fs, &ft);
		read_slow_sensors(gyro, field, &temp);
		if (emulated) {
			temp = emu_temperature();
		}

		bool learned = false;
		/* The emulated machine is the pump: nothing to judge while it is stopped. */
		float score = running ? detect_update(ft.f, &learned) : 0.0f;
		float threshold = node_hr(HR_THRESHOLD) / 100.0f;
		bool was_alarm = alarm;

		if (learned) {
			LOG_INF("baseline learned: rms %.1f mg, dominant %.1f Hz",
				(double)detect_baseline()->mean[F_RMS],
				(double)detect_baseline()->mean[F_DOMFREQ]);
			baseline_changed();
			evlog_event(EV_BASELINE, 0.0f, &ft);
		}

		over = (detect_baseline()->windows && !detect_learning() && score > threshold)
			       ? MIN(over + 1, UINT16_MAX - 1) : 0;
		alarm = over >= MAX(node_hr(HR_PERSISTENCE), 1);
		if (alarm && !was_alarm) {
			alarms++;
			latched = true;
			LOG_WRN("ALARM on: score %.2f rms %.1f mg dominant %.1f Hz",
				(double)score, (double)ft.f[F_RMS], (double)ft.f[F_DOMFREQ]);
			evlog_event(EV_ALARM_ON, score, &ft);
		} else if (!alarm && was_alarm) {
			LOG_INF("alarm off: score %.2f", (double)score);
			evlog_event(EV_ALARM_OFF, score, &ft);
		}
		alert_update(alarm, score, &ft);

		windows++;
		if (windows % PERIODIC_LOG_WINDOWS == 0) {
			evlog_event(EV_PERIODIC, score, &ft);
		}
		if (windows % 8 == 1) {
			LOG_INF("%s rms %.1f mg peak %.1f dom %.1f Hz score %.2f%s",
				emulated ? "emu " : "real", (double)ft.f[F_RMS], (double)ft.f[F_PEAK],
				(double)ft.f[F_DOMFREQ], (double)score,
				detect_learning() ? " (learning)" : "");
		}

		/* Publish to the Modbus process image. */
		int64_t up = k_uptime_get() / 1000;
		uint16_t axis = MIN(node_hr(HR_SNAP_AXIS), 2);
		const float *wave = axis == 0 ? bx : (axis == 1 ? by : bz);

		k_mutex_lock(&node.lock, K_FOREVER);
		uint16_t st = node.ir[IR_STATUS] & (ST_SENSOR_OK | ST_BLE_ADV | ST_LOG_OK);

		st |= emulated ? ST_EMULATED : 0;
		st |= detect_baseline()->windows ? ST_BASELINE : 0;
		st |= detect_learning() ? ST_LEARNING : 0;
		st |= alarm ? ST_ALARM : 0;
		st |= latched ? ST_LATCHED : 0;
		node.ir[IR_STATUS] = st;
		node.ir[IR_SCORE] = sat_u16(score * 100.0f);
		node.ir[IR_WINDOWS] = (uint16_t)windows;
		node.ir[IR_RMS] = sat_u16(ft.f[F_RMS] * 10.0f);
		node.ir[IR_PEAK] = sat_u16(ft.f[F_PEAK] * 10.0f);
		node.ir[IR_CREST] = sat_u16(ft.f[F_CREST] * 100.0f);
		node.ir[IR_DOMFREQ] = sat_u16(ft.f[F_DOMFREQ] * 10.0f);
		for (int i = 0; i < 4; i++) {
			node.ir[IR_BAND0 + i] = sat_u16(ft.f[F_BAND0 + i] * 10.0f);
		}
		for (int i = 0; i < 3; i++) {
			node.ir[IR_MEAN_X + i] = sat_i16(ft.mean[i]);
			node.ir[IR_GYRO_X + i] = sat_i16(gyro[i] * 10.0f);
			node.ir[IR_MAG_X + i] = sat_i16(field[i]);
		}
		node.ir[IR_TEMP] = sat_i16(temp * 100.0f);
		node.ir[IR_ALARMS] = (uint16_t)alarms;
		node.ir[IR_UPTIME_LO] = (uint16_t)up;
		node.ir[IR_UPTIME_HI] = (uint16_t)(up >> 16);
		node.ir[IR_FS] = sat_u16(fs * 10.0f);
		node.ir[IR_BASELINE_N] = detect_baseline()->windows;
		node.ir[IR_OVER] = over;
		node.ir[IR_DROPPED] = (uint16_t)dropped;
		if (!node.hr[HR_SNAP_HOLD]) {
			for (int i = 0; i < WINDOW_LEN; i++) {
				node.waveform[i] = (int16_t)sat_i16(wave[i]);
			}
			for (int i = 0; i < NUM_BINS; i++) {
				node.spectrum[i] = sat_u16(ft.spectrum[i] * 10.0f);
			}
		}
		k_mutex_unlock(&node.lock);
	}
}

void acq_start(void)
{
	k_thread_create(&acq_thread, acq_stack, K_THREAD_STACK_SIZEOF(acq_stack), acq_loop,
			NULL, NULL, NULL, K_PRIO_PREEMPT(8), K_FP_REGS, K_NO_WAIT);
	k_thread_name_set(&acq_thread, "acq");
}
