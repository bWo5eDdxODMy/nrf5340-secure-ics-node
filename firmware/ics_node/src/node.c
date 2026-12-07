#include "node.h"

struct node_state node;

void node_init(void)
{
	k_mutex_init(&node.lock);
	node.hr[HR_MODE] = 0;
	node.hr[HR_FAULT] = FAULT_NONE;
	node.hr[HR_SEVERITY] = 50;
	node.hr[HR_RPM] = 1770;
	node.hr[HR_THRESHOLD] = 400;
	node.hr[HR_LEARN_WINDOWS] = 20;
	node.hr[HR_PERSISTENCE] = 3;
	node.hr[HR_SNAP_AXIS] = 2;
	node.hr[HR_SP_START] = 70;
	node.hr[HR_SP_STOP] = 30;
	node.hr[HR_SP_HH] = 90;
	node.hr[HR_SP_LL] = 10;
	node.hr[HR_INFLOW] = 20;
	node.hr[HR_VIB_TRIP] = 1;
	node.ir[IR_FW] = FW_VERSION;
}

uint16_t node_hr(int idx)
{
	uint16_t v;

	k_mutex_lock(&node.lock, K_FOREVER);
	v = node.hr[idx];
	k_mutex_unlock(&node.lock);
	return v;
}

uint16_t node_take_command(void)
{
	uint16_t cmd;

	k_mutex_lock(&node.lock, K_FOREVER);
	cmd = node.pending_cmd;
	node.pending_cmd = CMD_NONE;
	k_mutex_unlock(&node.lock);
	return cmd;
}

void node_set_status(uint16_t bits, bool on)
{
	k_mutex_lock(&node.lock, K_FOREVER);
	if (on) {
		node.ir[IR_STATUS] |= bits;
	} else {
		node.ir[IR_STATUS] &= ~bits;
	}
	k_mutex_unlock(&node.lock);
}

void node_post_command(uint16_t cmd)
{
	k_mutex_lock(&node.lock, K_FOREVER);
	node.pending_cmd = cmd;
	k_mutex_unlock(&node.lock);
}
