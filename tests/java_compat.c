/*
 * Glibc-linked discovery test for the shim's libgcc CPU-model bridge:
 * libgcc_s references __cpu_indicator_init and __cpu_model with a
 * non-default symbol version, which musl cannot resolve, so the shim
 * exports them unversioned.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <cpuid.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* libgcc's public model layout (gcc/common/config/i386/cpuinfo.h). */
struct g2m_processor_model {
	unsigned int vendor;
	unsigned int type;
	unsigned int subtype;
	unsigned int features[1];
};

/*
 * Call fn with the stack misaligned the way musl's i386 do_init_fini calls
 * init-array constructors (4-byte aligned instead of the psABI's 16).  This
 * is how libgallium's dlopen reaches __cpu_indicator_init through libgcc_s.
 * Top-level assembly keeps the compiler's own call ABI from realigning the
 * stack back up.
 */
#if defined(__x86_64__)
__asm__(
	".text\n"
	".globl g2m_call_misaligned\n"
	".type g2m_call_misaligned, @function\n"
	"g2m_call_misaligned:\n"
	"\tcall *%rdi\n"
	"\tret\n"
	".size g2m_call_misaligned, .-g2m_call_misaligned\n");
#elif defined(__i386__)
__asm__(
	".text\n"
	".globl g2m_call_misaligned\n"
	".type g2m_call_misaligned, @function\n"
	"g2m_call_misaligned:\n"
	"\tcall *4(%esp)\n"
	"\tret\n"
	".size g2m_call_misaligned, .-g2m_call_misaligned\n");
#endif

#if defined(__x86_64__) || defined(__i386__)
int g2m_call_misaligned(int (*fn)(void));
#endif

static int call_misaligned(int (*fn)(void))
{
#if defined(__x86_64__) || defined(__i386__)
	return g2m_call_misaligned(fn);
#else
	return fn();
#endif
}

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
	pid_t pid;
	int status;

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

	/*
	 * A misaligned caller must not crash.  The fixture cannot load a
	 * libgcc_s that exports the versioned __cpu_indicator_init/
	 * __cpu_model pair, so the movaps path inside the shim is not
	 * reachable here, but the entry point's stack-realignment contract
	 * is.  Run it in a child so a fault is a reported failure instead of
	 * a dead test binary.
	 */
	pid = fork();
	if (pid < 0) {
		puts("fork failed");
		return 1;
	}
	if (pid == 0)
		_exit(call_misaligned(init) == 0 ? 0 : 2);
	if (waitpid(pid, &status, 0) != pid) {
		puts("waitpid failed");
		return 1;
	}
	if (WIFSIGNALED(status)) {
		printf("__cpu_indicator_init crashed with a misaligned stack: signal %d\n",
		       WTERMSIG(status));
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("__cpu_indicator_init failed with a misaligned stack: status %#x\n",
		       status);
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
