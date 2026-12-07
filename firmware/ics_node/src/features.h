/* Vibration features of one window: time-domain statistics and FFT band energies. */
#ifndef FEATURES_H
#define FEATURES_H

#include "node.h"

struct features {
	float f[NUM_FEATURES];      /* see enum in node.h; mg, ratio or Hz */
	float mean[3];              /* per-axis mean, mg (gravity / tilt) */
	float spectrum[NUM_BINS];   /* combined-axis amplitude per bin, mg */
};

void features_init(void);

/* x, y, z are modified in place: their mean is removed. */
void features_compute(float *x, float *y, float *z, float fs, struct features *out);

#endif
