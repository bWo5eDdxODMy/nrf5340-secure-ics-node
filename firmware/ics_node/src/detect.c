#include <math.h>
#include <string.h>
#include "detect.h"

static struct detect_baseline base;
static uint16_t learn_target;
static uint16_t learn_n;
static bool learn_emulated;
static float acc_mean[NUM_FEATURES];
static float acc_m2[NUM_FEATURES];

/* Smallest spread accepted per feature, so a very quiet baseline is not hypersensitive. */
static const float floor_abs[NUM_FEATURES] = {0.5f, 1.5f, 0.15f, 1.0f, 0.3f, 0.3f, 0.3f, 0.3f};
#define FLOOR_REL 0.05f

void detect_start_learning(uint16_t windows, bool emulated)
{
	learn_emulated = emulated;
	learn_target = CLAMP(windows, 5, 1000);
	learn_n = 0;
	memset(acc_mean, 0, sizeof(acc_mean));
	memset(acc_m2, 0, sizeof(acc_m2));
}

void detect_clear(void)
{
	learn_target = 0;
	base.windows = 0;
}

bool detect_learning(void)
{
	return learn_target != 0;
}

const struct detect_baseline *detect_baseline(void)
{
	return &base;
}

void detect_set_baseline(const struct detect_baseline *b)
{
	base = *b;
}

float detect_update(const float *f, bool *learned)
{
	*learned = false;

	if (learn_target) {
		/* Welford running mean and variance */
		learn_n++;
		for (int i = 0; i < NUM_FEATURES; i++) {
			float d = f[i] - acc_mean[i];

			acc_mean[i] += d / learn_n;
			acc_m2[i] += d * (f[i] - acc_mean[i]);
		}
		if (learn_n >= learn_target) {
			for (int i = 0; i < NUM_FEATURES; i++) {
				float sd = sqrtf(acc_m2[i] / (learn_n - 1));

				base.mean[i] = acc_mean[i];
				base.std[i] = MAX(sd, MAX(floor_abs[i], FLOOR_REL * fabsf(acc_mean[i])));
			}
			base.windows = learn_n;
			base.emulated = learn_emulated;
			learn_target = 0;
			*learned = true;
		}
		return 0.0f;
	}

	if (base.windows == 0) {
		return 0.0f;
	}

	float sum = 0.0f;

	for (int i = 0; i < NUM_FEATURES; i++) {
		float zs = (f[i] - base.mean[i]) / base.std[i];

		sum += zs * zs;
	}
	return sqrtf(sum / NUM_FEATURES);
}
