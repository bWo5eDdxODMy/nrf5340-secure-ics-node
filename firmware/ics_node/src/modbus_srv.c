/* Modbus RTU server exposing the node's process image (unit 1, 115200 8N1). */
#include <zephyr/device.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/logging/log.h>
#include <zephyr/modbus/modbus.h>

#include "modbus_srv.h"
#include "node.h"
#include "sec.h"

LOG_MODULE_REGISTER(mbsrv, LOG_LEVEL_INF);

int evlog_read_regs(uint16_t index, uint16_t *regs);

#if !defined(CONFIG_FCB)
int evlog_read_regs(uint16_t index, uint16_t *regs)
{
	return -ENOTSUP;
}
#endif

static int input_reg_rd(uint16_t addr, uint16_t *reg)
{
	int ret = 0;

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
	};

	if (addr >= HR_COUNT) {
		return -ENOTSUP;
	}
	if (val < limit[addr].min || val > limit[addr].max) {
		return -EINVAL;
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

static int holding_reg_wr(uint16_t addr, uint16_t val)
{
	if (addr >= SEC_HR_NONCE) {
		return sec_holding_wr(addr, val);
	}
	/* Once paired, only display-related registers accept unauthenticated writes. */
	if (sec_paired() && addr != HR_SNAP_AXIS && addr != HR_SNAP_HOLD && addr != HR_LOG_INDEX) {
		return -EACCES;
	}
	return node_apply_write(addr, val);
}

static struct modbus_user_callbacks callbacks = {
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

		if (ret != 0) {
			LOG_ERR("Modbus on %s: %d", names[i], ret);
			if (i == 0) {
				first = ret;
			}
		}
	}
	return first;
}
