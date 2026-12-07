/* Anomaly detection: distance of a feature vector from a learned baseline. */
#ifndef DETECT_H
#define DETECT_H

#include "node.h"

struct detect_baseline {
	uint16_t windows;             /* 0 = no baseline */
	uint16_t emulated;            /* 1 = learned on the emulated machine */
	float mean[NUM_FEATURES];
	float std[NUM_FEATURES];
};

void detect_start_learning(uint16_t windows, bool emulated);
void detect_clear(void);
bool detect_learning(void);
const struct detect_baseline *detect_baseline(void);
void detect_set_baseline(const struct detect_baseline *b);

/* Feed one window. Returns the anomaly score (0 while there is no baseline).
 * *learned is set when this window completed a baseline.
 */
float detect_update(const float *f, bool *learned);

#endif
