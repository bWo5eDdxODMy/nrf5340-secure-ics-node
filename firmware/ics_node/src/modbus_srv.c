/* Modbus RTU server exposing the node's process image (unit 1, 115200 8N1). */
#include <string.h>
#include <zephyr/device.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/logging/log.h>
#include <zephyr/modbus/modbus.h>

#include "ctf.h"
#include "evlog.h"
#include "modbus_srv.h"
#include "node.h"
#include "proc.h"
#include "sec.h"
#include "secmon.h"

LOG_MODULE_REGISTER(mbsrv, LOG_LEVEL_INF);

static int input_reg_rd(uint16_t addr, uint16_t *reg)
{
	int ret = 0;

#if defined(CONFIG_ICS_CTF)
	if (addr >= CTF_IR_BASE) {
		return ctf_input_rd(addr, reg);
	}
#endif
	if (addr >= SEC_IR_BASE) {
		return sec_input_rd(addr, reg);
	}
	k_mutex_lock(&node.lock, K_FOREVER);
	if (addr < IR_COUNT) {
		*reg = node.ir[addr];
	} else if (addr >= IR_WAVEFORM && addr < IR_WAVEFORM + WINDOW_LEN) {
		*reg = (uint16_t)node.waveform[addr - IR_WAVEFORM];
	} else if (addr >= IR_SPECTRUM && addr < IR_SPECTRUM + NUM_BINS) {
		*reg = node.spectrum[addr - IR_SPECTRUM];
	} else if (addr >= IR_LOGREC && addr < IR_LOGREC + LOGREC_REGS) {
		static uint16_t rec[LOGREC_REGS];
		static int rec_ret;

		if (addr == IR_LOGREC) {
			/* a block read starts here: fetch the record once */
			rec_ret = evlog_read_regs(node.hr[HR_LOG_INDEX], rec);
		}
		ret = rec_ret;
		*reg = rec[addr - IR_LOGREC];
	} else {
		ret = -ENOTSUP;
	}
	k_mutex_unlock(&node.lock);
	if (ret == -ENOTSUP) {
		secmon_event(EV_SEC_BAD_ADDR, addr, 0);
	}
	return ret;
}

static int holding_reg_rd(uint16_t addr, uint16_t *reg)
{
	if (addr >= HR_COUNT) {
		return -ENOTSUP;
	}
	*reg = node_hr(addr);
	return 0;
}

int node_apply_write(uint16_t addr, uint16_t val)
{
	static const struct {
		uint16_t min, max;
	} limit[HR_COUNT] = {
		[HR_MODE] = {0, 1},
		[HR_FAULT] = {0, FAULT_COUNT - 1},
		[HR_SEVERITY] = {0, 100},
		[HR_RPM] = {300, 6000},
		[HR_THRESHOLD] = {50, 10000},
		[HR_COMMAND] = {0, CMD_REBOOT},
		[HR_LEARN_WINDOWS] = {5, 1000},
		[HR_PERSISTENCE] = {1, 100},
		[HR_SNAP_AXIS] = {0, 2},
		[HR_SNAP_HOLD] = {0, 1},
		[HR_LOG_INDEX] = {0, UINT16_MAX},
		[HR_SP_START] = {20, 85},
		[HR_SP_STOP] = {15, 80},
		[HR_SP_HH] = {50, 95},
		[HR_SP_LL] = {5, 40},
		[HR_INFLOW] = {0, 100},
		[HR_VIB_TRIP] = {0, 1},
		[HR_CTF_MASK] = {0, VULN_ALL},
	};

	if (addr >= HR_COUNT || addr == HR_MAINT_PIN) {
		return -ENOTSUP;
	}
	if (val < limit[addr].min || val > limit[addr].max ||
	    (addr == HR_COMMAND && val == CMD_UNPAIR)) {
		return -EINVAL;
	}
	if (addr == HR_CTF_MASK) {
#if defined(CONFIG_ICS_CTF)
		return ctf_set_mask(val);
#else
		return -ENOTSUP;
#endif
	}
	k_mutex_lock(&node.lock, K_FOREVER);
	if (addr == HR_COMMAND) {
		node.pending_cmd = val;
	} else {
		node.hr[addr] = val;
	}
	k_mutex_unlock(&node.lock);
	return 0;
}

static bool display_reg(uint16_t addr)
{
	return addr == HR_SNAP_AXIS || addr == HR_SNAP_HOLD || addr == HR_LOG_INDEX;
}

/* Things only the paired administrator may do, whatever weaknesses are enabled. */
static bool admin_only(uint16_t addr, uint16_t val)
{
	return addr == HR_CTF_MASK ||
	       (addr == HR_COMMAND && (val == CMD_CTF_REVEAL || val == CMD_CTF_RESET));
}

/* May a write without authentication change the process right now? */
static bool open_write(void)
{
	return !sec_paired() || ctf_vuln(VULN_LEGACY) || ctf_maint_active();
}

/* The interlock override needs the key switch on the panel, however it is asked for. */
static bool override_allowed(bool state)
{
	return !state || proc_key_switch() || ctf_vuln(VULN_BYPASS);
}

/* Entry point for authenticated writes (called by sec.c after the tag is verified). */
int node_apply_write_auth(uint16_t addr, uint16_t val)
{
	int rc;

	if (addr >= COIL_ADDR) {
		if (addr == COIL_ADDR + COIL_OVERRIDE && !override_allowed(val != 0)) {
			return -EPERM;
		}
		rc = proc_coil_wr(addr - COIL_ADDR, val != 0, SRC_REMOTE_AUTH);
	} else {
		rc = node_apply_write(addr, val);
	}
	if (rc == 0 && !display_reg(addr)) {
		secmon_event(EV_SEC_WRITE_AUTH, addr, val);
	}
	return rc;
}

static int holding_reg_wr(uint16_t addr, uint16_t val)
{
	int rc;

	if (addr >= SEC_HR_NONCE) {
		return sec_holding_wr(addr, val);
	}
	if (display_reg(addr)) {
		return node_apply_write(addr, val);
	}
#if defined(CONFIG_ICS_CTF)
	if (addr == HR_MAINT_PIN) {
		return ctf_maint_try(val);
	}
#endif
	if ((admin_only(addr, val) && sec_paired()) ||
	    (!open_write() &&
	     !(addr == HR_COMMAND && val == CMD_CLEAR_LOG && ctf_vuln(VULN_LOGWIPE)))) {
		secmon_event(EV_SEC_REJECTED, addr, val);
		return -EACCES;
	}
	rc = node_apply_write(addr, val);
	if (rc == 0) {
		secmon_event(EV_SEC_WRITE, addr, val);
		if (sec_paired() && ctf_vuln(VULN_LEGACY)) {
			ctf_award(FLAG_LEGACY);
		}
	}
	return rc;
}

static int coil_rd(uint16_t addr, bool *state)
{
	return proc_coil_rd(addr, state);
}

static int coil_wr(uint16_t addr, bool state)
{
	int rc;

	if (addr >= COIL_COUNT) {
		return -ENOTSUP;
	}
	if (!open_write() || (addr == COIL_OVERRIDE && !override_allowed(state))) {
		secmon_event(EV_SEC_REJECTED, COIL_ADDR + addr, state);
		return -EACCES;
	}
	rc = proc_coil_wr(addr, state, SRC_REMOTE);
	if (rc == 0) {
		secmon_event(EV_SEC_WRITE, COIL_ADDR + addr, state);
		if (sec_paired() && ctf_vuln(VULN_LEGACY)) {
			ctf_award(FLAG_LEGACY);
		}
	}
	return rc;
}

static int discrete_input_rd(uint16_t addr, bool *state)
{
	return proc_di_rd(addr, state);
}

#if !defined(CONFIG_ICS_CTF)
int diag_read(uint8_t offset, uint8_t len, uint8_t *out)
{
	static const char info[DIAG_INFO_LEN] = "ICS-RTU-5340 pump station rev B";

	if ((size_t)offset + len > sizeof(info)) {
		secmon_event(EV_SEC_DIAG_RANGE, offset, len);
		return -EINVAL;
	}
	memcpy(out, info + offset, len);
	return 0;
}
#endif

/* Vendor function 0x41: request = offset, length; reply = length, bytes. */
static bool diag_fc(const int iface, const struct modbus_adu *const rx, struct modbus_adu *const tx,
		    uint8_t *const excep, void *const user_data)
{
	if (rx->length != 2 || rx->data[1] == 0 || rx->data[1] > 64) {
		*excep = MODBUS_EXC_ILLEGAL_DATA_VAL;
		return true;
	}
	if (diag_read(rx->data[0], rx->data[1], &tx->data[1]) != 0) {
		*excep = MODBUS_EXC_ILLEGAL_DATA_ADDR;
		return true;
	}
	tx->data[0] = rx->data[1];
	tx->length = 1 + rx->data[1];
	return true;
}

MODBUS_CUSTOM_FC_DEFINE(diag_uart, diag_fc, 0x41, NULL);
MODBUS_CUSTOM_FC_DEFINE(diag_usb, diag_fc, 0x41, NULL);

static struct modbus_user_callbacks callbacks = {
	.coil_rd = coil_rd,
	.coil_wr = coil_wr,
	.discrete_input_rd = discrete_input_rd,
	.input_reg_rd = input_reg_rd,
	.holding_reg_rd = holding_reg_rd,
	.holding_reg_wr = holding_reg_wr,
};

static const struct modbus_iface_param param = {
	.mode = MODBUS_MODE_RTU,
	.server = {
		.user_cb = &callbacks,
		.unit_id = 1,
	},
	.serial = {
		.baud = 115200,
		.parity = UART_CFG_PARITY_NONE,
		/* The spec asks for 2 stop bits without parity, but the DK's USB serial
		 * bridge only sends 1, as do most PC adapters by default.
		 */
		.stop_bits = UART_CFG_STOP_BITS_1,
	},
};

int modbus_srv_init(void)
{
	/* The wired port must work; the USB port is a second way in. */
	static const char *const names[] = {
		DEVICE_DT_NAME(DT_NODELABEL(modbus_uart)),
#if DT_NODE_HAS_STATUS_OKAY(DT_NODELABEL(modbus_usb))
		DEVICE_DT_NAME(DT_NODELABEL(modbus_usb)),
#endif
	};
	int first = 0;

	for (int i = 0; i < ARRAY_SIZE(names); i++) {
		int iface = modbus_iface_get_by_name(names[i]);
		int ret = iface < 0 ? iface : modbus_init_server(iface, param);

		if (ret == 0) {
			modbus_register_user_fc(iface, i == 0 ? &modbus_cfg_diag_uart
							      : &modbus_cfg_diag_usb);
		}

		if (ret != 0) {
			LOG_ERR("Modbus on %s: %d", names[i], ret);
			if (i == 0) {
				first = ret;
			}
		}
	}
	return first;
}
