/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * sysconf() cache geometry from a fake /sys tree (src/lib/sysconf_compat.c).
 * G2M_SYSFS_CACHE_DIR is the documented test hook; because results are cached
 * for the life of the process, every scenario runs in a forked child.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static char root[] = "/tmp/g2m-sysfs.XXXXXX";

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

static void write_file(const char *dir, int index, const char *name,
		       const char *value)
{
	char path[512];
	FILE *fp;

	snprintf(path, sizeof path, "%s/index%d/%s", dir, index, name);
	fp = fopen(path, "w");
	if (fp == NULL) {
		printf("FAIL: fopen(%s): %s\n", path, strerror(errno));
		failures++;
		return;
	}
	fputs(value, fp);
	fclose(fp);
}

static void make_index(const char *dir, int index)
{
	char path[512];

	snprintf(path, sizeof path, "%s/index%d", dir, index);
	if (mkdir(path, 0700) != 0 && errno != EEXIST) {
		printf("FAIL: mkdir(%s): %s\n", path, strerror(errno));
		failures++;
	}
}

static void cache_entry(const char *dir, int index, const char *level,
			const char *type, const char *size,
			const char *line, const char *assoc)
{
	make_index(dir, index);
	write_file(dir, index, "level", level);
	write_file(dir, index, "type", type);
	write_file(dir, index, "size", size);
	write_file(dir, index, "coherency_line_size", line);
	write_file(dir, index, "ways_of_associativity", assoc);
}

typedef void (*scenario_fn)(const char *dir);

/* Run one scenario in a fresh process so the one-time probe runs afresh. */
static void run_scenario(const char *name, scenario_fn fn)
{
	pid_t pid = fork();
	int status;

	if (pid < 0) {
		printf("FAIL: fork: %s\n", strerror(errno));
		failures++;
		return;
	}
	if (pid == 0) {
		char dir[256];

		snprintf(dir, sizeof dir, "%s/%s", root, name);
		if (mkdir(dir, 0700) != 0 && errno != EEXIST)
			exit(2);
		fn(dir);
		/* exit(), not _exit(): the child's coverage counters must be
		   flushed just like the parent's. */
		exit(failures ? 1 : 0);
	}
	if (waitpid(pid, &status, 0) < 0) {
		printf("FAIL: waitpid: %s\n", strerror(errno));
		failures++;
		return;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("FAIL: scenario %s (status %#x)\n", name, status);
		failures++;
	}
}

static void scenario_basic(const char *dir)
{
	cache_entry(dir, 0, "1\n", "Data\n", "32K\n", "64\n", "8\n");
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_SIZE) == 32768);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_ASSOC) == 8);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_LINESIZE) == 64);
	CHECK(sysconf(_SC_LEVEL1_ICACHE_SIZE) == -1);
	CHECK(sysconf(_SC_LEVEL2_CACHE_SIZE) == -1);
	/* errno must not be disturbed by cache queries. */
	errno = EDOM;
	CHECK(sysconf(_SC_LEVEL2_CACHE_SIZE) == -1);
	CHECK(errno == EDOM);
}

static void scenario_instruction(const char *dir)
{
	cache_entry(dir, 0, "1\n", "Instruction\n", "16K\n", "64\n", "4\n");
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	CHECK(sysconf(_SC_LEVEL1_ICACHE_SIZE) == 16384);
	CHECK(sysconf(_SC_LEVEL1_ICACHE_ASSOC) == 4);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_SIZE) == -1);
}

static void scenario_unified_l1(const char *dir)
{
	cache_entry(dir, 0, "1\n", "Unified\n", "64K\n", "64\n", "4\n");
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	CHECK(sysconf(_SC_LEVEL1_ICACHE_SIZE) == 65536);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_SIZE) == 65536);
}

static void scenario_conflict(const char *dir)
{
	cache_entry(dir, 0, "1\n", "Data\n", "32K\n", "64\n", "8\n");
	cache_entry(dir, 1, "1\n", "Data\n", "64K\n", "64\n", "8\n");
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	/* Conflicting reports make the whole cache unusable, not the
	   larger or the first value. */
	CHECK(sysconf(_SC_LEVEL1_DCACHE_SIZE) == -1);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_ASSOC) == -1);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_LINESIZE) == -1);
	CHECK(sysconf(_SC_LEVEL1_ICACHE_SIZE) == -1);
}

static void scenario_split_l2(const char *dir)
{
	cache_entry(dir, 0, "2\n", "Instruction\n", "16K\n", "64\n", "4\n");
	cache_entry(dir, 1, "2\n", "Data\n", "24K\n", "64\n", "6\n");
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	CHECK(sysconf(_SC_LEVEL2_CACHE_SIZE) == -1);
	CHECK(sysconf(_SC_LEVEL3_CACHE_SIZE) == -1);
}

static void scenario_l3_suffixes(const char *dir)
{
	cache_entry(dir, 0, "3\n", "Unified\n", "2M\n", "128\n", "16\n");
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	CHECK(sysconf(_SC_LEVEL3_CACHE_SIZE) == 2 * 1024 * 1024);
	CHECK(sysconf(_SC_LEVEL3_CACHE_LINESIZE) == 128);
	CHECK(sysconf(_SC_LEVEL3_CACHE_ASSOC) == 16);
}

static void scenario_malformed(const char *dir)
{
	/* size is not numeric: the entry contributes nothing. */
	cache_entry(dir, 0, "1\n", "Data\n", "banana\n", "64\n", "8\n");
	/* level out of range. */
	cache_entry(dir, 1, "7\n", "Data\n", "32K\n", "64\n", "8\n");
	/* unknown type. */
	cache_entry(dir, 2, "1\n", "Weird\n", "32K\n", "64\n", "8\n");
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_SIZE) == -1);
	CHECK(sysconf(_SC_LEVEL4_CACHE_SIZE) == -1);
}

static void scenario_gap_stops_scan(const char *dir)
{
	/* index1 has no level file: the scan stops there, so index2 is
	   never consulted. */
	cache_entry(dir, 0, "1\n", "Data\n", "32K\n", "64\n", "8\n");
	make_index(dir, 1);
	make_index(dir, 2);
	write_file(dir, 2, "level", "2\n");
	write_file(dir, 2, "type", "Unified\n");
	write_file(dir, 2, "size", "256K\n");
	write_file(dir, 2, "coherency_line_size", "64\n");
	write_file(dir, 2, "ways_of_associativity", "8\n");
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	CHECK(sysconf(_SC_LEVEL2_CACHE_SIZE) == -1);
}

static void scenario_partial_entry(const char *dir)
{
	/* Missing line size and associativity are reported as unavailable,
	   the size still works. */
	make_index(dir, 0);
	write_file(dir, 0, "level", "2\n");
	write_file(dir, 0, "type", "Unified\n");
	write_file(dir, 0, "size", "256K\n");
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	CHECK(sysconf(_SC_LEVEL2_CACHE_SIZE) == 262144);
	CHECK(sysconf(_SC_LEVEL2_CACHE_LINESIZE) == -1);
	CHECK(sysconf(_SC_LEVEL2_CACHE_ASSOC) == -1);
}

static void scenario_empty_tree(const char *dir)
{
	setenv("G2M_SYSFS_CACHE_DIR", dir, 1);
	CHECK(sysconf(_SC_LEVEL1_DCACHE_SIZE) == -1);
	CHECK(sysconf(_SC_LEVEL4_CACHE_LINESIZE) == -1);
	/* Forwarded names still reach musl's sysconf. */
	CHECK(sysconf(_SC_PAGESIZE) > 0);
}

int main(void)
{
	char cmd[512];

	if (mkdtemp(root) == NULL) {
		printf("FAIL: mkdtemp: %s\n", strerror(errno));
		return 1;
	}
	run_scenario("basic", scenario_basic);
	run_scenario("instruction", scenario_instruction);
	run_scenario("unified", scenario_unified_l1);
	run_scenario("conflict", scenario_conflict);
	run_scenario("split-l2", scenario_split_l2);
	run_scenario("l3-suffixes", scenario_l3_suffixes);
	run_scenario("malformed", scenario_malformed);
	run_scenario("gap", scenario_gap_stops_scan);
	run_scenario("partial", scenario_partial_entry);
	run_scenario("empty", scenario_empty_tree);

	snprintf(cmd, sizeof cmd, "rm -rf '%s'", root);
	if (system(cmd) != 0)
		puts("note: could not remove the temporary directory");
	if (failures) {
		printf("sysconf_cache_sysfs: %d failure(s)\n", failures);
		return 1;
	}
	puts("sysconf_cache_sysfs OK");
	return 0;
}
