/* Emulated rotating machine: synthetic 3-axis vibration with injectable faults. */
#ifndef EMU_H
#define EMU_H

#include "node.h"

struct emu_params {
	uint16_t fault;     /* enum emu_fault */
	uint16_t severity;  /* 0..100 */
	uint16_t rpm;
};

/* Fill one window of acceleration in mg (gravity on z). */
void emu_generate(const struct emu_params *p, float *x, float *y, float *z, int n, float fs);

/* Emulated bearing temperature in degrees C; follows the fault slowly. */
float emu_temperature(void);

#endif
