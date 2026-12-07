#include <math.h>
#include <string.h>
#include "features.h"

#define N WINDOW_LEN
#define TWO_PI 6.28318530718f

static float hann[N];
static float cos_tab[N / 2];
static float sin_tab[N / 2];
static uint16_t bitrev[N];
static float re[N], im[N];
static float power[NUM_BINS];

void features_init(void)
{
	int bits = 0;

	while ((1 << bits) < N) {
		bits++;
	}
	for (int i = 0; i < N; i++) {
		uint16_t r = 0;

		for (int b = 0; b < bits; b++) {
			if (i & (1 << b)) {
				r |= 1 << (bits - 1 - b);
			}
		}
		bitrev[i] = r;
		hann[i] = 0.5f - 0.5f * cosf(TWO_PI * i / N);
	}
	for (int i = 0; i < N / 2; i++) {
		cos_tab[i] = cosf(TWO_PI * i / N);
		sin_tab[i] = sinf(TWO_PI * i / N);
	}
}

/* In-place radix-2 FFT of re[] / im[]. */
static void fft(void)
{
	for (int i = 0; i < N; i++) {
		int j = bitrev[i];

		if (j > i) {
			float t = re[i];

			re[i] = re[j];
			re[j] = t;
			t = im[i];
			im[i] = im[j];
			im[j] = t;
		}
	}
	for (int len = 2; len <= N; len <<= 1) {
		int half = len / 2;
		int step = N / len;

		for (int start = 0; start < N; start += len) {
			for (int k = 0; k < half; k++) {
				float wr = cos_tab[k * step];
				float wi = -sin_tab[k * step];
				int a = start + k;
				int b = a + half;
				float tr = re[b] * wr - im[b] * wi;
				float ti = re[b] * wi + im[b] * wr;

				re[b] = re[a] - tr;
				im[b] = im[a] - ti;
				re[a] += tr;
				im[a] += ti;
			}
		}
	}
}

static float remove_mean(float *v)
{
	float sum = 0.0f;

	for (int i = 0; i < N; i++) {
		sum += v[i];
	}
	sum /= N;
	for (int i = 0; i < N; i++) {
		v[i] -= sum;
	}
	return sum;
}

void features_compute(float *x, float *y, float *z, float fs, struct features *out)
{
	float *axis[3] = {x, y, z};
	float sumsq = 0.0f;
	float peak = 0.0f;

	for (int a = 0; a < 3; a++) {
		out->mean[a] = remove_mean(axis[a]);
	}
	for (int i = 0; i < N; i++) {
		float m2 = x[i] * x[i] + y[i] * y[i] + z[i] * z[i];

		sumsq += m2;
		peak = MAX(peak, m2);
	}

	float rms = sqrtf(sumsq / N);

	peak = sqrtf(peak);
	out->f[F_RMS] = rms;
	out->f[F_PEAK] = peak;
	out->f[F_CREST] = rms > 0.01f ? peak / rms : 0.0f;

	memset(power, 0, sizeof(power));
	for (int a = 0; a < 3; a++) {
		for (int i = 0; i < N; i++) {
			re[i] = axis[a][i] * hann[i];
			im[i] = 0.0f;
		}
		fft();
		for (int k = 1; k < NUM_BINS; k++) {
			power[k] += re[k] * re[k] + im[k] * im[k];
		}
	}

	/* One-sided power, corrected for the Hann window: a sine of RMS r gives total r^2. */
	const float scale = 2.0f / (0.375f * N * N);
	static const int edge[5] = {1, NUM_BINS / 8, NUM_BINS / 4, NUM_BINS / 2, NUM_BINS};
	int dom = 1;

	for (int k = 1; k < NUM_BINS; k++) {
		power[k] *= scale;
		if (power[k] > power[dom]) {
			dom = k;
		}
	}
	out->spectrum[0] = 0.0f;
	for (int k = 1; k < NUM_BINS; k++) {
		out->spectrum[k] = sqrtf(power[k]);
	}
	for (int b = 0; b < 4; b++) {
		float e = 0.0f;

		for (int k = edge[b]; k < edge[b + 1]; k++) {
			e += power[k];
		}
		out->f[F_BAND0 + b] = sqrtf(e);
	}

	/* Parabolic interpolation around the strongest bin for a finer frequency estimate. */
	float delta = 0.0f;

	if (dom > 1 && dom < NUM_BINS - 1) {
		float l = out->spectrum[dom - 1], c = out->spectrum[dom], r = out->spectrum[dom + 1];
		float den = l - 2.0f * c + r;

		if (fabsf(den) > 1e-6f) {
			delta = 0.5f * (l - r) / den;
		}
	}
	out->f[F_DOMFREQ] = rms > 0.01f ? (dom + delta) * fs / N : 0.0f;
}
