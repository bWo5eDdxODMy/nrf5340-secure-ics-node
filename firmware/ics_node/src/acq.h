/* Acquisition and processing loop: one window in, features, score and alarm out. */
#ifndef ACQ_H
#define ACQ_H

#include "features.h"

void acq_start(void);

/* Optional outputs; the defaults do nothing (see alert_ble.c and evlog.c). */
void alert_update(bool alarm, float score, const struct features *ft);
void baseline_changed(void);

#endif
