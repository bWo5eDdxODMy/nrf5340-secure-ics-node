/*
 * Security monitor: counts and logs security-relevant events (refused writes,
 * failed authentication, replays, pairing changes, accepted control writes).
 * Repeats of one kind are folded into one log record per second.
 */
#ifndef SECMON_H
#define SECMON_H

#include <stdbool.h>
#include <stdint.h>

void secmon_event(uint16_t event, uint16_t a, uint16_t b);
/* True for a few seconds after an event that looks hostile. */
bool secmon_recent(void);

#endif
