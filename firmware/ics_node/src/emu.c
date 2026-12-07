#include <math.h>
#include "emu.h"

#define TWO_PI 6.28318530718f

static uint32_t rng_state = 0x1234abcdu;
static float shaft_phase;      /* radians */
static float burst_phase;      /* 0..1 position inside the bearing-defect period */
static float burst_env;
static float carrier_phase;
static float temperature = 35.0f;
static float stuck[3] = {0.0f, 0.0f, 1000.0f};

static float uniform(void)
{
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 17;
	rng_state ^= rng_state << 5;
	return (float)(rng_state >> 8) * (1.0f / 16777216.0f);
}

/* Roughly Gaussian, unit variance (sum of 4 uniforms). */
static float noise(void)
{
	return (uniform() + uniform() + uniform() + uniform() - 2.0f) * 1.7320508f;
}

void emu_generate(const struct emu_params *p, float *x, float *y, float *z, int n, float fs)
{
	const float s = MIN(p->severity, 100) / 100.0f;
	const float f0 = CLAMP(p->rpm, 300, 6000) / 60.0f;
	const float dphi = TWO_PI * f0 / fs;
	float a1 = 20.0f;          /* 1x shaft-speed amplitude, mg */
	float sigma = 3.0f;        /* broadband noise, mg */
	float target_temp = 35.0f;

	switch (p->fault) {
	case FAULT_IMBALANCE:
		a1 *= 1.0f + 4.0f * s;
		target_temp += 10.0f * s;
		break;
	case FAULT_LOOSENESS:
		sigma += 15.0f * s;
		target_temp += 5.0f * s;
		break;
	case FAULT_BEARING:
		target_temp += 30.0f * s;
		break;
	case FAULT_MISALIGNMENT:
		target_temp += 15.0f * s;
		break;
	default:
		break;
	}

	for (int i = 0; i < n; i++) {
		float vx = a1 * sinf(shaft_phase) + sigma * noise();
		float vy = a1 * cosf(shaft_phase) + sigma * noise();
		float vz = 0.3f * a1 * sinf(shaft_phase + 0.5f) + sigma * noise();

		switch (p->fault) {
		case FAULT_MISALIGNMENT:
			/* strong 2x and 3x harmonics, also axial */
			vx += 30.0f * s * sinf(2.0f * shaft_phase) + 15.0f * s * sinf(3.0f * shaft_phase);
			vy += 30.0f * s * cosf(2.0f * shaft_phase);
			vz += 25.0f * s * sinf(2.0f * shaft_phase + 1.0f);
			break;
		case FAULT_BEARING: {
			/* outer-race defect: a resonance rings each time a ball passes */
			burst_phase += 3.57f * f0 / fs;
			if (burst_phase >= 1.0f) {
				burst_phase -= 1.0f;
				burst_env = 1.0f;
			}
			carrier_phase += TWO_PI * 170.0f / fs;
			if (carrier_phase > TWO_PI) {
				carrier_phase -= TWO_PI;
			}
			float ring = 80.0f * s * burst_env * sinf(carrier_phase);

			burst_env *= 0.55f;
			vx += ring;
			vy += 0.6f * ring;
			vz += 0.4f * ring;
			break;
		}
		case FAULT_LOOSENESS:
			/* half-order subharmonic plus higher harmonics */
			vx += 25.0f * s * sinf(0.5f * shaft_phase) + 12.0f * s * sinf(3.0f * shaft_phase);
			vy += 25.0f * s * cosf(0.5f * shaft_phase) + 12.0f * s * sinf(4.0f * shaft_phase);
			break;
		default:
			break;
		}

		vz += 1000.0f; /* gravity */

		if (p->fault == FAULT_SENSOR_STUCK && s > 0.0f) {
			vx = stuck[0];
			vy = stuck[1];
			vz = stuck[2];
		} else {
			stuck[0] = vx;
			stuck[1] = vy;
			stuck[2] = vz;
		}

		x[i] = vx;
		y[i] = vy;
		z[i] = vz;

		shaft_phase += dphi;
		if (shaft_phase > 2.0f * TWO_PI) {
			shaft_phase -= 2.0f * TWO_PI; /* keep the half-order term continuous */
		}
	}

	temperature += 0.05f * (target_temp - temperature) + 0.02f * noise();
}

float emu_temperature(void)
{
	return temperature;
}
