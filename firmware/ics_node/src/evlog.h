/* Event log in the external flash (see evlog.c). */
#ifndef EVLOG_H
#define EVLOG_H

#include <stdint.h>

#define EVLOG_DIGEST_LEN 32

#if defined(CONFIG_FCB)
void evlog_init(void);
/* Append one record. Safe from any thread. */
void evlog_put(uint16_t event, uint16_t a, uint16_t b, uint16_t c);
void evlog_clear(void);
int evlog_read_regs(uint16_t index, uint16_t *regs);
/* SHA-256 over every stored event record, oldest first; *count is how many. */
int evlog_digest(uint8_t *digest, uint16_t *count);
#else
static inline void evlog_init(void) { }
static inline void evlog_put(uint16_t event, uint16_t a, uint16_t b, uint16_t c) { }
static inline void evlog_clear(void) { }
static inline int evlog_read_regs(uint16_t index, uint16_t *regs) { return -1; }
static inline int evlog_digest(uint8_t *digest, uint16_t *count) { return -1; }
#endif

#endif
