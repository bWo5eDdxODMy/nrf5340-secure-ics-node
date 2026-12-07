/*
 * Simulated process: a pump station. A tank fills through an inlet valve and
 * is emptied by a pump. The RTU controls the pump on level, enforces safety
 * interlocks, and exposes PLC-style I/O: Modbus coils and discrete inputs,
 * the DK's LEDs as outputs and its buttons as the local panel.
 *
 *   LED1 pump running      Button 1  local pump start/stop (switches to manual)
 *   LED2 inlet valve open  Button 2  emergency stop (press again to release)
 *   LED3 trip / alarm      Button 3  reset trips, acknowledge the alarm
 *   LED4 heartbeat         Button 4  maintenance key switch (hold)
 */
#ifndef PROC_H
#define PROC_H

#include <stdbool.h>
#include <stdint.h>

/* Coils (function codes 1, 5, 15) */
enum {
	COIL_PUMP,      /* manual mode: run the pump */
	COIL_INLET,     /* open the inlet valve */
	COIL_AUTO,      /* automatic level control */
	COIL_RESET,     /* write 1 to reset trips (self-clearing) */
	COIL_OVERRIDE,  /* maintenance: bypass the interlocks */
	COIL_COUNT
};

/* Discrete inputs (function code 2); also the bits of IR_PROC */
enum {
	DI_PUMP_RUNNING, DI_INLET_OPEN, DI_LEVEL_HH, DI_LEVEL_LL, DI_TRIPPED, DI_ESTOP,
	DI_KEY_SWITCH, DI_AUTO, DI_OVERRIDE, DI_VIB_ALARM, DI_OVERFLOW, DI_PUMP_DAMAGE,
	DI_INTRUSION, DI_COUNT
};

enum trip_cause { TRIP_NONE, TRIP_VIBRATION, TRIP_DRY_RUN, TRIP_ESTOP };
#define INC_OVERFLOW    0x0001
#define INC_PUMP_DAMAGE 0x0002

/* In secure-write frames and log records a coil is addressed as COIL_ADDR + n. */
#define COIL_ADDR 0x4000

void proc_start(void);
void proc_reset(void);
bool proc_pump_running(void);
bool proc_key_switch(void);
int proc_coil_rd(uint16_t addr, bool *state);
int proc_coil_wr(uint16_t addr, bool state, uint16_t src);
int proc_di_rd(uint16_t addr, bool *state);

#endif
