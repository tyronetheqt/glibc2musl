/*
 * Baseline SSE libmvec ABI for glibc-linked binaries running on musl.
 *
 * glibc's libmvec exports vector math functions with the x86-64 SysV
 * calling convention: a 128-bit vector argument arrives in xmm0 (a second
 * one in xmm1) and the 128-bit result is returned in xmm0.  The "b" in
 * _ZGVbN4v_expf selects the 128-bit SSE variant, N4 is four floats (N2 is
 * two doubles) and the trailing v/vv counts vector parameters.
 *
 * This is a compatibility implementation, not glibc's vector math: each
 * lane is dispatched to musl's scalar function.  Only the unmasked SSE
 * baseline is provided; AVX/AVX2/AVX-512 variants, masked (vv) forms and
 * the _finite entry points are intentionally absent.  Callers that want a
 * symbol we do not export fail at load time instead of getting a wrong
 * result silently.
 *
 * Copyright (c) 2026 glibc2musl contributors
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "g2m.h"

#include <math.h>

typedef float v4sf __attribute__((vector_size(16)));
typedef double v2df __attribute__((vector_size(16)));

#define MVEC_EXPORT G2M_EXPORT

/* Lane 0 is the lowest-addressed element, i.e. the low lane of xmm0. */

/* ---- single precision: four floats per vector ----------------------- */

MVEC_EXPORT v4sf _ZGVbN4v_expf(v4sf x)
{
	return (v4sf){ expf(x[0]), expf(x[1]), expf(x[2]), expf(x[3]) };
}

MVEC_EXPORT v4sf _ZGVbN4v_logf(v4sf x)
{
	return (v4sf){ logf(x[0]), logf(x[1]), logf(x[2]), logf(x[3]) };
}

MVEC_EXPORT v4sf _ZGVbN4v_sinf(v4sf x)
{
	return (v4sf){ sinf(x[0]), sinf(x[1]), sinf(x[2]), sinf(x[3]) };
}

MVEC_EXPORT v4sf _ZGVbN4v_cosf(v4sf x)
{
	return (v4sf){ cosf(x[0]), cosf(x[1]), cosf(x[2]), cosf(x[3]) };
}

MVEC_EXPORT v4sf _ZGVbN4vv_powf(v4sf x, v4sf y)
{
	return (v4sf){ powf(x[0], y[0]), powf(x[1], y[1]),
		       powf(x[2], y[2]), powf(x[3], y[3]) };
}

/* ---- double precision: two doubles per vector ----------------------- */

MVEC_EXPORT v2df _ZGVbN2v_exp(v2df x)
{
	return (v2df){ exp(x[0]), exp(x[1]) };
}

MVEC_EXPORT v2df _ZGVbN2v_log(v2df x)
{
	return (v2df){ log(x[0]), log(x[1]) };
}

MVEC_EXPORT v2df _ZGVbN2v_sin(v2df x)
{
	return (v2df){ sin(x[0]), sin(x[1]) };
}

MVEC_EXPORT v2df _ZGVbN2v_cos(v2df x)
{
	return (v2df){ cos(x[0]), cos(x[1]) };
}

MVEC_EXPORT v2df _ZGVbN2vv_pow(v2df x, v2df y)
{
	return (v2df){ pow(x[0], y[0]), pow(x[1], y[1]) };
}
