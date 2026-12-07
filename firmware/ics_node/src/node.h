/* Shared state ("process image") of the node, and the Modbus register map. */
#ifndef NODE_H
#define NODE_H

#include <stdbool.h>
#include <stdint.h>
#include <zephyr/kernel.h>

#define WINDOW_LEN   256          /* samples per analysis window (power of two) */
#define SAMPLE_HZ    416          /* accelerometer output data rate */
#define NUM_BINS     (WINDOW_LEN / 2)
#define NUM_FEATURES 8
#define FW_VERSION   0x0100

/* Feature vector order */
enum { F_RMS, F_PEAK, F_CREST, F_DOMFREQ, F_BAND0, F_BAND1, F_BAND2, F_BAND3 };

/* Input registers (function code 4) */
enum {
	IR_STATUS, IR_SCORE, IR_WINDOWS, IR_RMS, IR_PEAK, IR_CREST, IR_DOMFREQ,
	IR_BAND0, IR_BAND1, IR_BAND2, IR_BAND3,
	IR_MEAN_X, IR_MEAN_Y, IR_MEAN_Z, IR_GYRO_X, IR_GYRO_Y, IR_GYRO_Z,
	IR_MAG_X, IR_MAG_Y, IR_MAG_Z, IR_TEMP, IR_ALARMS, IR_LOG_COUNT,
	IR_UPTIME_LO, IR_UPTIME_HI, IR_FS, IR_BASELINE_N, IR_FW, IR_OVER, IR_DROPPED,
	/* process (pump station) */
	IR_LEVEL,       /* tank level, % x10 */
	IR_INFLOW,      /* % per second x10 */
	IR_OUTFLOW,     /* % per second x10 */
	IR_PUMP_RPM,
	IR_PRESSURE,    /* discharge pressure, kPa x10 */
	IR_PROC,        /* same bits as the discrete inputs */
	IR_TRIP_CAUSE,  /* enum trip_cause */
	IR_INCIDENTS,   /* latched INC_* bits */
	/* security monitor */
	IR_SEC_EVENTS,  /* security events since boot */
	IR_SEC_LAST,    /* most recent security event code */
	IR_CTF,         /* bit 15: training build; low bits: enabled weaknesses */
	IR_COUNT
};
#define IR_WAVEFORM 100           /* WINDOW_LEN registers, mg, mean removed */
#define IR_SPECTRUM 400           /* NUM_BINS registers, mg x10 */
#define IR_LOGREC   600           /* LOGREC_REGS registers: record chosen by HR_LOG_INDEX */
#define LOGREC_REGS 8

/* Status bits in IR_STATUS */
#define ST_SENSOR_OK  BIT(0)
#define ST_EMULATED   BIT(1)
#define ST_BASELINE   BIT(2)
#define ST_LEARNING   BIT(3)
#define ST_ALARM      BIT(4)
#define ST_LATCHED    BIT(5)
#define ST_BLE_ADV    BIT(6)
#define ST_LOG_OK     BIT(7)

/* Holding registers (function codes 3, 6, 16) */
enum {
	HR_MODE,          /* 0 = real sensor, 1 = emulated machine */
	HR_FAULT,         /* enum emu_fault */
	HR_SEVERITY,      /* 0..100 */
	HR_RPM,           /* emulated shaft speed */
	HR_THRESHOLD,     /* anomaly score x100 that counts as abnormal */
	HR_COMMAND,       /* enum node_cmd, self-clearing */
	HR_LEARN_WINDOWS, /* windows used to learn the baseline */
	HR_PERSISTENCE,   /* consecutive abnormal windows before the alarm */
	HR_SNAP_AXIS,     /* 0..2: axis shown in the waveform registers */
	HR_SNAP_HOLD,     /* 1 = freeze waveform and spectrum registers */
	HR_LOG_INDEX,     /* record shown at IR_LOGREC, 0 = oldest */
	HR_SP_START,      /* auto control: pump starts at this level, % */
	HR_SP_STOP,       /* auto control: pump stops at this level, % */
	HR_SP_HH,         /* high-high interlock: inlet closes, % */
	HR_SP_LL,         /* low-low interlock: pump inhibited, % */
	HR_INFLOW,        /* simulated inflow with the inlet open, % per second x10 */
	HR_VIB_TRIP,      /* 1 = a vibration alarm trips the pump */
	HR_CTF_MASK,      /* training build: enabled weaknesses (administrator only) */
	HR_MAINT_PIN,     /* training build: maintenance login */
	HR_COUNT
};

enum node_cmd { CMD_NONE, CMD_LEARN, CMD_ACK_ALARM, CMD_CLEAR_BASELINE, CMD_CLEAR_LOG,
		CMD_UNPAIR /* handled in sec.c */, CMD_REBOOT, CMD_PROC_RESET,
		CMD_CTF_REVEAL, CMD_CTF_RESET, CMD_COUNT };

/* Event codes in the flash log. a/b/c are the three data words of a record. */
enum node_event {
	EV_BOOT = 1,      /* a = boot number */
	EV_ALARM_ON,      /* a = score x100, b = rms mg x10, c = dominant Hz x10 */
	EV_ALARM_OFF,
	EV_BASELINE,
	EV_PERIODIC,
	EV_LOG_CLEARED,
	/* process */
	EV_PUMP = 16,     /* a = 1 start / 0 stop, b = source (enum src) */
	EV_TRIP,          /* a = enum trip_cause */
	EV_TRIP_RESET,    /* b = source */
	EV_INCIDENT,      /* a = INC_* bit */
	EV_MODE,          /* a = 1 auto / 0 manual, b = source */
	EV_OVERRIDE,      /* a = 1 on / 0 off, b = source */
	EV_ESTOP,         /* a = 1 pressed / 0 released */
	/* security; c = how many times it happened since the previous record of this kind */
	EV_SEC_REJECTED = 32, /* a = address (0x4000 + n for coil n), b = value */
	EV_SEC_BAD_TAG,
	EV_SEC_REPLAY,        /* a = counter low word */
	EV_SEC_PAIRED,
	EV_SEC_UNPAIRED,
	EV_SEC_PAIR_REFUSED,
	EV_SEC_WRITE,         /* accepted control write: a = address, b = value */
	EV_SEC_WRITE_AUTH,    /* the same, authenticated */
	EV_SEC_MAINT_FAIL,
	EV_SEC_MAINT_LOGIN,
	EV_SEC_DIAG_RANGE,    /* a = offset, b = length */
	EV_SEC_CTF_MASK,      /* a = new mask */
	EV_SEC_FLAG,          /* a = flag index */
	EV_SEC_BLE,           /* a = 1 connected, 2 secured, 3 write accepted, 4 write refused */
	EV_SEC_BAD_ADDR,      /* a = address */
	EV_SEC_LAST
};
enum src { SRC_AUTO, SRC_LOCAL, SRC_REMOTE, SRC_REMOTE_AUTH, SRC_INTERLOCK };
enum emu_fault { FAULT_NONE, FAULT_IMBALANCE, FAULT_MISALIGNMENT, FAULT_BEARING,
		 FAULT_LOOSENESS, FAULT_SENSOR_STUCK, FAULT_COUNT };

struct node_state {
	struct k_mutex lock;
	uint16_t ir[IR_COUNT];
	uint16_t hr[HR_COUNT];
	int16_t waveform[WINDOW_LEN];
	uint16_t spectrum[NUM_BINS];
	uint16_t pending_cmd;
};

extern struct node_state node;

void node_init(void);
uint16_t node_hr(int idx);
uint16_t node_take_command(void);
void node_set_status(uint16_t bits, bool on);
void node_post_command(uint16_t cmd);

static inline uint16_t sat_u16(float v)
{
	return v <= 0.0f ? 0 : (v >= 65535.0f ? 65535 : (uint16_t)(v + 0.5f));
}

static inline uint16_t sat_i16(float v)
{
	int32_t i = (int32_t)(v < 0.0f ? v - 0.5f : v + 0.5f);

	return (uint16_t)(int16_t)CLAMP(i, INT16_MIN, INT16_MAX);
}

#endif
