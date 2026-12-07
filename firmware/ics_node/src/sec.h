/*
 * Device security, backed by TF-M (keys never leave the secure world):
 *  - identity key (ECDSA P-256): signs telemetry reports and the pairing key
 *  - pairing (ECDH P-256 + HKDF): derives a shared HMAC key with an operator
 *  - once paired, control writes need a valid HMAC tag and a fresh counter,
 *    and BLE alerts carry a counter and a tag
 */
#ifndef SEC_H
#define SEC_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SEC_IR_BASE    700   /* input registers 700..(848 + IR_COUNT) */
#define SEC_HR_NONCE   100   /* 8 registers; writing the last one builds a signed report */
#define SEC_HR_PEER    110   /* 32 registers: operator public key; last one starts pairing */
#define SEC_HR_WRITE   150   /* 8 registers: addr, value, ctr_hi, ctr_lo, tag[4] */
#define SEC_CMD_UNPAIR 5     /* authenticated write of this value to HR_COMMAND */

#if defined(CONFIG_BUILD_WITH_TFM)
void sec_init(void);
bool sec_paired(void);
int sec_input_rd(uint16_t addr, uint16_t *reg);
int sec_holding_wr(uint16_t addr, uint16_t val);
uint32_t sec_next_counter(void);
int sec_mac(const uint8_t *data, size_t len, uint8_t *tag, size_t tag_len);
int sec_entropy(uint8_t *out, size_t len);
#else
static inline void sec_init(void) { }
static inline bool sec_paired(void) { return false; }
static inline int sec_input_rd(uint16_t addr, uint16_t *reg) { return -ENOTSUP; }
static inline int sec_holding_wr(uint16_t addr, uint16_t val) { return -ENOTSUP; }
static inline uint32_t sec_next_counter(void) { return 0; }
static inline int sec_mac(const uint8_t *d, size_t l, uint8_t *t, size_t tl) { return -ENOTSUP; }
#endif

/* Implemented by the Modbus server: range-checked write to a control register, and the
 * entry point for authenticated writes (registers, or coils at COIL_ADDR + n).
 */
int node_apply_write(uint16_t addr, uint16_t val);
int node_apply_write_auth(uint16_t addr, uint16_t val);

#endif
