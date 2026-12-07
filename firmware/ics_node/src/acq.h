/* Acquisition and processing loop: one window in, features, score and alarm out. */
#ifndef ACQ_H
#define ACQ_H

#include "features.h"

enum node_event { EV_BOOT = 1, EV_ALARM_ON, EV_ALARM_OFF, EV_BASELINE, EV_PERIODIC };

void acq_start(void);

/* Optional outputs; the defaults do nothing (see alert_ble.c and evlog.c). */
void alert_update(bool alarm, float score, const struct features *ft);
void evlog_event(enum node_event ev, float score, const struct features *ft);
void evlog_clear(void);
void baseline_changed(void);

#endif
