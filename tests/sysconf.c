/*
 * sysconf() cache-geometry and forwarding test.
 *
 * This is a glibc-linked binary (built by scripts/build-glibc-test.sh and run
 * through the musl loader stub with the shim preloaded by tests/run.sh).  The
 * same binary can also be run against the real glibc fixture without the
 * shim, so the cache checks do not assume the shim is answering:
 *
 *   - /sys/devices/system/cpu/cpu0/cache/index* is used as an independent
 *     oracle whenever the kernel exposes it.  glibc's cache values come from
 *     the same CPUID/kernel geometry, so a correct answer (glibc's or the
 *     shim's) matches it;
 *   - structural invariants cover systems without /sys: a reported size is
 *     positive, a multiple of the line size, and ways * line size divides it
 *     evenly; the line size is a power of two (64 bytes on this x86-64 host);
 *     a set count is a power of two.
 *
 * Under the shim we additionally require every reported cache to have a
 * positive associativity, because the shim reads the deterministic CPUID
 * leaves directly.  glibc 2.41 has known gaps (it
 * returns -1 for _SC_LEVEL1_ICACHE_ASSOC and for all _SC_LEVEL4_CACHE_*
 * names), which are tolerated when unmodified glibc answers.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

enum {
	SLOT_L1I,
	SLOT_L1D,
	SLOT_L2,
	SLOT_L3,
	SLOT_L4,
	SLOT_COUNT
};

struct sysfs_cache {
	int level;
	int type; /* 1 data, 2 instruction, 3 unified */
	unsigned long size;
	unsigned long linesize;
	unsigned long assoc;
};

static int shim_active(void)
{
	FILE *f = fopen("/proc/self/maps", "r");
	char line[512];
	int found = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof line, f)) {
		if (strstr(line, "libglibc2musl")) {
			found = 1;
			break;
		}
	}
	fclose(f);
	return found;
}

static int read_sysfs(int index, const char *name, char *buf, size_t cap)
{
	char path[256];
	FILE *f;

	snprintf(path, sizeof path,
		 "/sys/devices/system/cpu/cpu0/cache/index%d/%s",
		 index, name);
	f = fopen(path, "r");
	if (!f)
		return -1;
	if (!fgets(buf, (int)cap, f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	buf[strcspn(buf, "\r\n")] = 0;
	return 0;
}

static int read_sysfs_caches(struct sysfs_cache *out, int max)
{
	int index, n = 0;
	char buf[128];

	for (index = 0; index < 16 && n < max; index++) {
		struct sysfs_cache c;
		char *p;

		if (read_sysfs(index, "level", buf, sizeof buf) < 0)
			break;
		memset(&c, 0, sizeof c);
		c.level = (int)strtol(buf, NULL, 10);
		if (c.level < 1 || c.level > 4)
			continue;
		if (read_sysfs(index, "type", buf, sizeof buf) == 0) {
			if (!strcmp(buf, "Data"))
				c.type = 1;
			else if (!strcmp(buf, "Instruction"))
				c.type = 2;
			else if (!strcmp(buf, "Unified"))
				c.type = 3;
		}
		if (!c.type)
			continue;
		if (read_sysfs(index, "size", buf, sizeof buf) == 0) {
			c.size = strtoul(buf, &p, 10);
			if (*p == 'K' || *p == 'k')
				c.size <<= 10;
			else if (*p == 'M' || *p == 'm')
				c.size <<= 20;
		}
		if (read_sysfs(index, "coherency_line_size", buf,
			       sizeof buf) == 0)
			c.linesize = strtoul(buf, NULL, 10);
		if (read_sysfs(index, "ways_of_associativity", buf,
			       sizeof buf) == 0)
			c.assoc = strtoul(buf, NULL, 10);
		out[n++] = c;
	}
	return n;
}

/* The unique /sys entry for a slot, or NULL when absent or ambiguous
 * (for example a split L2 that has both data and instruction entries). */
static struct sysfs_cache *sysfs_for(struct sysfs_cache *c, int n, int slot)
{
	struct sysfs_cache *found = NULL;
	int i;

	for (i = 0; i < n; i++) {
		int match = 0;

		switch (slot) {
		case SLOT_L1I:
			match = c[i].level == 1 && c[i].type == 2;
			break;
		case SLOT_L1D:
			match = c[i].level == 1 && c[i].type == 1;
			break;
		case SLOT_L2:
			match = c[i].level == 2;
			break;
		case SLOT_L3:
			match = c[i].level == 3;
			break;
		case SLOT_L4:
			match = c[i].level == 4;
			break;
		}
		if (!match)
			continue;
		if (found)
			return NULL;
		found = &c[i];
	}
	return found;
}

static void check_cache(int slot, const char *label, int sc_size,
			int sc_assoc, int sc_line, int shim,
			struct sysfs_cache *sf, int nsys)
{
	struct sysfs_cache *s = sysfs_for(sf, nsys, slot);
	long size, assoc, line;

	errno = 0;
	size = sysconf(sc_size);
	assoc = sysconf(sc_assoc);
	line = sysconf(sc_line);

	if (s) {
		if (s->size)
			CHECK(size == (long)s->size);
		if (s->linesize)
			CHECK(line == (long)s->linesize);
		/* glibc does not report every associativity. */
		if (s->assoc && shim)
			CHECK(assoc == (long)s->assoc);
	}

	if (size > 0) {
		CHECK(line > 0);
		if (line > 0) {
			CHECK((line & (line - 1)) == 0);
			CHECK(size % line == 0);
		}
		if (assoc > 0 && line > 0) {
			long sets = size / (assoc * line);

			CHECK(size % (assoc * line) == 0);
			CHECK(sets > 0);
			CHECK((sets & (sets - 1)) == 0);
		}
		if (shim)
			CHECK(assoc > 0);
	} else {
		CHECK(size == -1);
		if (shim) {
			CHECK(assoc == -1);
			CHECK(line == -1);
			/* The shim keeps the caller's errno. */
			CHECK(errno == 0);
		}
	}

	printf("%-4s size=%-9ld assoc=%-4ld line=%-4ld%s\n",
	       label, size, assoc, line, s ? " (sysfs)" : "");
}

static void write_cache_file(const char *root, int index, const char *name,
			     const char *text)
{
	char path[256];
	FILE *f;

	snprintf(path, sizeof path, "%s/index%d/%s", root, index, name);
	f = fopen(path, "w");
	if (!f) {
		CHECK(0);
		return;
	}
	fputs(text, f);
	fclose(f);
}

static void cleanup_fake_sysfs(const char *root)
{
	static const char *const files[] = {
		"index0/level", "index0/type", "index0/size",
		"index0/coherency_line_size", "index0/ways_of_associativity",
		"index1/level", "index1/type", "index1/size",
		"index1/coherency_line_size", "index1/ways_of_associativity",
		NULL
	};
	char path[256];
	int i;

	for (i = 0; files[i] != NULL; i++) {
		snprintf(path, sizeof path, "%s/%s", root, files[i]);
		unlink(path);
	}
	snprintf(path, sizeof path, "%s/index2/level", root);
	rmdir(path);
	for (i = 0; i < 4; i++) {
		snprintf(path, sizeof path, "%s/index%d", root, i);
		rmdir(path);
	}
	rmdir(root);
}

/*
 * G2M_SYSFS_CACHE_DIR makes the shim read a fake cache tree instead of
 * CPUID.  Empty and unreadable attributes must fall back to -1 without
 * disturbing the caller's errno.
 */
static void fake_sysfs_child(void)
{
	char root[] = "/tmp/g2m-sysconf.XXXXXX";
	char path[256];
	int i;

	if (mkdtemp(root) == NULL) {
		CHECK(0);
		return;
	}
	for (i = 0; i < 4; i++) {
		snprintf(path, sizeof path, "%s/index%d", root, i);
		if (mkdir(path, 0700) != 0) {
			CHECK(0);
			cleanup_fake_sysfs(root);
			return;
		}
	}
	write_cache_file(root, 0, "level", "1\n");
	write_cache_file(root, 0, "type", "Data\n");
	write_cache_file(root, 0, "size", "32K\n");
	write_cache_file(root, 0, "coherency_line_size", "64\n");
	write_cache_file(root, 0, "ways_of_associativity", "8\n");

	/* Empty size: the documented -1 fallback, not a bogus zero cache. */
	write_cache_file(root, 1, "level", "2\n");
	write_cache_file(root, 1, "type", "Unified\n");
	write_cache_file(root, 1, "size", "");
	write_cache_file(root, 1, "coherency_line_size", "64\n");
	write_cache_file(root, 1, "ways_of_associativity", "4\n");

	/* A directory opens but cannot be read: the read-error edge. */
	snprintf(path, sizeof path, "%s/index2/level", root);
	if (mkdir(path, 0700) != 0)
		CHECK(0);

	if (setenv("G2M_SYSFS_CACHE_DIR", root, 1) != 0) {
		CHECK(0);
		cleanup_fake_sysfs(root);
		return;
	}
	CHECK(sysconf(_SC_LEVEL1_DCACHE_SIZE) == 32768);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_ASSOC) == 8);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_LINESIZE) == 64);
	CHECK(sysconf(_SC_LEVEL1_ICACHE_SIZE) == -1);
	CHECK(sysconf(_SC_LEVEL2_CACHE_SIZE) == -1);
	CHECK(sysconf(_SC_LEVEL2_CACHE_ASSOC) == -1);
	CHECK(sysconf(_SC_LEVEL3_CACHE_SIZE) == -1);
	errno = EDOM;
	CHECK(sysconf(_SC_LEVEL2_CACHE_SIZE) == -1);
	CHECK(errno == EDOM);

	unsetenv("G2M_SYSFS_CACHE_DIR");
	cleanup_fake_sysfs(root);
}

static void test_fake_sysfs(void)
{
	pid_t pid;
	int status;

	if (!shim_active()) {
		printf("SKIP fake sysfs (shim not active)\n");
		return;
	}
	pid = fork();
	if (pid < 0) {
		CHECK(0);
		return;
	}
	if (pid == 0) {
		failures = 0;
		fake_sysfs_child();
		_exit(failures ? 1 : 0);
	}
	if (waitpid(pid, &status, 0) != pid ||
	    !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("FAIL fake sysfs child (status 0x%x)\n", status);
		failures++;
	}
}

static void check_forwarding(void)
{
	long page = sysconf(_SC_PAGESIZE);

	CHECK(page > 0);
	CHECK(page == getpagesize());
	CHECK((page & (page - 1)) == 0);
	CHECK(sysconf(_SC_PAGE_SIZE) == page);
	CHECK(sysconf(_SC_NPROCESSORS_ONLN) > 0);
	CHECK(sysconf(_SC_NPROCESSORS_CONF) > 0);
	CHECK(sysconf(_SC_ARG_MAX) > 0);
	CHECK(sysconf(_SC_OPEN_MAX) > 0);
	CHECK(sysconf(_SC_CLK_TCK) == 100);
	CHECK(sysconf(_SC_PHYS_PAGES) > 0);
	CHECK(sysconf(_SC_AVPHYS_PAGES) > 0);

	/* Not a name any libc defines: forwarded musl reports EINVAL,
	 * glibc leaves errno alone, so only the -1 is required. */
	errno = 0;
	CHECK(sysconf(0x40000000) == -1);
	CHECK(errno == 0 || errno == EINVAL);
}

int main(void)
{
	struct sysfs_cache sf[16];
	int shim = shim_active();
	int nsys = read_sysfs_caches(sf, 16);

	printf("running %s the shim, %d /sys cache entries\n",
	       shim ? "under" : "against glibc without", nsys);

	test_fake_sysfs();
	check_forwarding();
	check_cache(SLOT_L1I, "L1I", _SC_LEVEL1_ICACHE_SIZE,
		    _SC_LEVEL1_ICACHE_ASSOC, _SC_LEVEL1_ICACHE_LINESIZE,
		    shim, sf, nsys);
	check_cache(SLOT_L1D, "L1D", _SC_LEVEL1_DCACHE_SIZE,
		    _SC_LEVEL1_DCACHE_ASSOC, _SC_LEVEL1_DCACHE_LINESIZE,
		    shim, sf, nsys);
	check_cache(SLOT_L2, "L2", _SC_LEVEL2_CACHE_SIZE,
		    _SC_LEVEL2_CACHE_ASSOC, _SC_LEVEL2_CACHE_LINESIZE,
		    shim, sf, nsys);
	check_cache(SLOT_L3, "L3", _SC_LEVEL3_CACHE_SIZE,
		    _SC_LEVEL3_CACHE_ASSOC, _SC_LEVEL3_CACHE_LINESIZE,
		    shim, sf, nsys);
	check_cache(SLOT_L4, "L4", _SC_LEVEL4_CACHE_SIZE,
		    _SC_LEVEL4_CACHE_ASSOC, _SC_LEVEL4_CACHE_LINESIZE,
		    shim, sf, nsys);

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("sysconf OK");
	return 0;
}
