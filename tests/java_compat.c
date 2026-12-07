/*
 * Glibc-linked discovery test for the shim's libgcc CPU-model bridge.
 *
 * libgcc_s references __cpu_indicator_init and __cpu_model with a non-default
 * symbol version, which musl cannot resolve.  The shim exports unversioned
 * definitions; this checks that they are present, that the initializer runs
 * and is idempotent, and that the result is a truthful CPU model (the x86-64
 * baseline always includes SSE and SSE2, and a known vendor string must map
 * to the matching libgcc vendor number).
 */
#define _GNU_SOURCE
#include <cpuid.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* libgcc's public model layout (gcc/common/config/i386/cpuinfo.h). */
struct g2m_processor_model {
	unsigned int vendor;
	unsigned int type;
	unsigned int subtype;
	unsigned int features[1];
};

int main(void)
{
	const char *libdir = getenv("G2M_LIBDIR");
	char path[4096];
	char id[13];
	void *handle;
	int (*init)(void);
	struct g2m_processor_model *model;
	unsigned int vendor, features;
	unsigned int eax, ebx, ecx, edx;

	if (!libdir) {
		puts("G2M_LIBDIR is not set");
		return 1;
	}
	if (snprintf(path, sizeof path, "%s/libglibc2musl.so.1", libdir) >=
	    (int)sizeof path)
		return 1;
	handle = dlopen(path, RTLD_NOW);
	if (!handle) {
		printf("dlopen %s: %s\n", path, dlerror());
		return 1;
	}

	init = (int (*)(void))dlsym(handle, "__cpu_indicator_init");
	model = (struct g2m_processor_model *)dlsym(handle, "__cpu_model");
	if (!init || !model) {
		puts("__cpu_indicator_init or __cpu_model is missing");
		return 1;
	}

	if (init() != 0) {
		puts("__cpu_indicator_init did not return 0");
		return 1;
	}
	vendor = model->vendor;
	features = model->features[0];
	if (!vendor) {
		puts("__cpu_model.__cpu_vendor was not initialized");
		return 1;
	}
	/* SSE (3) and SSE2 (4) are guaranteed on x86-64. */
	if (!(features & (1u << 3)) || !(features & (1u << 4))) {
		printf("baseline features missing: %08x\n", features);
		return 1;
	}

	/* A second call must not disturb the detected model. */
	if (init() != 0 || model->vendor != vendor ||
	    model->features[0] != features) {
		puts("__cpu_indicator_init is not idempotent");
		return 1;
	}

	/* Known CPUID vendor strings must map to libgcc's enum values. */
	if (!__get_cpuid(0, &eax, &ebx, &ecx, &edx))
		return 1;
	memcpy(id, &ebx, 4);
	memcpy(id + 4, &edx, 4);
	memcpy(id + 8, &ecx, 4);
	id[12] = 0;
	if ((!strcmp(id, "GenuineIntel") && vendor != 1) ||
	    (!strcmp(id, "AuthenticAMD") && vendor != 2)) {
		printf("vendor %u does not match CPUID vendor %s\n", vendor, id);
		return 1;
	}

	printf("java_compat OK: vendor=%u features=%08x\n", vendor, features);
	return 0;
}
