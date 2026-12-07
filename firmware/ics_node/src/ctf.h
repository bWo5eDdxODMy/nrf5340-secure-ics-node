/*
 * Training build only (CONFIG_ICS_CTF): selectable weaknesses and the flags
 * that prove a challenge was solved. None of this exists in the production
 * build, where ctf_vuln() is a constant false.
 */
#ifndef CTF_H
#define CTF_H

#include <stdbool.h>
#include <stdint.h>
#include <zephyr/sys/util.h>

/* Weaknesses an administrator can switch on (HR_CTF_MASK). */
#define VULN_LEGACY   BIT(0)  /* control writes need no authentication, as in plain Modbus */
#define VULN_REPLAY   BIT(1)  /* authenticated writes are accepted with an old counter */
#define VULN_MAINT    BIT(2)  /* maintenance login by 4-digit PIN, no lock-out */
#define VULN_DIAG     BIT(3)  /* diagnostic read checks its range against the wrong size */
#define VULN_BYPASS   BIT(4)  /* interlock override does not need the key switch */
#define VULN_BLE      BIT(5)  /* reserved: connectable GATT control service (not yet implemented) */
#define VULN_BEACON   BIT(6)  /* BLE alerts are sent unsigned */
#define VULN_LOGWIPE  BIT(7)  /* the event log can be cleared without authentication */
#define VULN_RF       BIT(8)  /* a telemetry beacon is broadcast in the clear all the time */
#define VULN_ALL      0x01DF  /* every implemented weakness (VULN_BLE is reserved) */

enum { FLAG_LEGACY, FLAG_REPLAY, FLAG_MAINT, FLAG_DIAG, FLAG_SAFETY, FLAG_BLE, FLAG_RF,
       FLAG_COUNT };
#define FLAG_LEN    32
#define CTF_IR_BASE 1000   /* FLAG_COUNT x 16 input registers; zero until earned */

#define DIAG_INFO_LEN 32

#if defined(CONFIG_ICS_CTF)
void ctf_init(void);
bool ctf_vuln(uint16_t bit);
uint16_t ctf_mask(void);
int ctf_set_mask(uint16_t mask);
void ctf_award(int flag);
const char *ctf_flag(int flag);
int ctf_input_rd(uint16_t addr, uint16_t *reg);
int ctf_maint_try(uint16_t pin);
bool ctf_maint_active(void);
void ctf_incident(uint16_t bit);
void ctf_reveal(void);
void ctf_reset(void);
#else
static inline void ctf_init(void) { }
static inline bool ctf_vuln(uint16_t bit) { return false; }
static inline uint16_t ctf_mask(void) { return 0; }
static inline bool ctf_maint_active(void) { return false; }
static inline void ctf_award(int flag) { }
#endif

/* Vendor diagnostic read (Modbus function 0x41): copies device information. */
int diag_read(uint8_t offset, uint8_t len, uint8_t *out);

#endif
