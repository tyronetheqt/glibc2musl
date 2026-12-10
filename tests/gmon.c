/*
 * gmon profiling test (glibc-linked, runs through the shim).
 *
 * Starts profiling over this executable, burns CPU in a few known
 * functions, stops, and validates that gmon.out has the documented
 * header and a non-empty time histogram.  It deliberately does not
 * assert exact sample counts: sampling is statistical.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/gmon.h>
#include <time.h>
#include <unistd.h>

/* Linker-provided bounds of the executable's text. */
extern char __executable_start[];
extern char etext[];

static volatile unsigned long burn_sink;

__attribute__((noinline)) static unsigned long burn_inner(unsigned long x)
{
	unsigned long acc = x;

	for (unsigned long i = 0; i < 4096; i++)
		acc = acc * 6364136223846793005UL + 1442695040888963407UL;
	return acc;
}

__attribute__((noinline)) static unsigned long burn_middle(unsigned long x)
{
	for (int i = 0; i < 8; i++)
		x = burn_inner(x);
	return x;
}

__attribute__((noinline)) static unsigned long burn_outer(unsigned long x)
{
	for (int i = 0; i < 8; i++)
		x = burn_middle(x);
	return x;
}

/* Keep three functions busy for the requested number of seconds. */
static void burn_cpu(double seconds)
{
	struct timespec start, now;
	double elapsed;
	unsigned long x = 1;

	clock_gettime(CLOCK_MONOTONIC, &start);
	do {
		x = burn_outer(x);
		burn_sink = x;
		clock_gettime(CLOCK_MONOTONIC, &now);
		elapsed = (double)(now.tv_sec - start.tv_sec) +
			  (double)(now.tv_nsec - start.tv_nsec) / 1e9;
	} while (elapsed < seconds);
}

static int read_full(int fd, void *buf, size_t len)
{
	char *p = buf;

	while (len > 0) {
		ssize_t n = read(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static uint32_t get32(const unsigned char *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const unsigned char *p)
{
	return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

/* Returns 0 when gmon.out has a valid header and a non-empty histogram. */
static int check_gmon_out(void)
{
	unsigned char header[20];
	unsigned char tag;
	unsigned char hist[40];
	unsigned short *counters;
	uint32_t hist_size, prof_rate, version;
	uint64_t low_pc, high_pc;
	unsigned long long total = 0;
	unsigned long nonzero = 0;
	int fd, ret = -1;

	fd = open("gmon.out", O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "gmon: open gmon.out: %s\n", strerror(errno));
		return -1;
	}

	if (read_full(fd, header, sizeof header) < 0)
		goto out;
	if (memcmp(header, "gmon", 4) != 0) {
		fprintf(stderr, "gmon: bad magic\n");
		goto out;
	}
	version = get32(header + 4);
	if (version != 1) {
		fprintf(stderr, "gmon: unexpected version %u\n", version);
		goto out;
	}

	if (read_full(fd, &tag, 1) < 0 || tag != 0) {
		fprintf(stderr, "gmon: missing time histogram record (tag %u)\n",
			tag);
		goto out;
	}
	if (read_full(fd, hist, sizeof hist) < 0)
		goto out;

	low_pc = get64(hist);
	high_pc = get64(hist + 8);
	hist_size = get32(hist + 16);
	prof_rate = get32(hist + 20);
	if (hist_size == 0 || high_pc <= low_pc || prof_rate == 0) {
		fprintf(stderr,
			"gmon: bad histogram header (low=%llu high=%llu size=%u rate=%u)\n",
			(unsigned long long)low_pc,
			(unsigned long long)high_pc, hist_size, prof_rate);
		goto out;
	}
	if (memcmp(hist + 24, "seconds", 7) != 0 || hist[39] != 's') {
		fprintf(stderr, "gmon: bad histogram dimension fields\n");
		goto out;
	}

	counters = malloc((size_t)hist_size * sizeof(*counters));
	if (counters == NULL)
		goto out;
	if (read_full(fd, counters, (size_t)hist_size * sizeof(*counters)) < 0) {
		free(counters);
		goto out;
	}
	for (uint32_t i = 0; i < hist_size; i++) {
		total += counters[i];
		if (counters[i] != 0)
			nonzero++;
	}
	free(counters);

	if (total == 0) {
		fprintf(stderr, "gmon: histogram is empty\n");
		goto out;
	}

	printf("gmon: header ok, %u buckets, %lu nonzero, %llu samples\n",
	       hist_size, nonzero, total);
	ret = 0;
out:
	close(fd);
	return ret;
}

int main(void)
{
	char dirname[4096];
	char cwd[4096];
	const char *tmpdir;
	int cwd_fd;
	int ret = 1;

	tmpdir = getenv("TMPDIR");
	if (tmpdir == NULL || tmpdir[0] == '\0')
		tmpdir = "/tmp";
	if ((size_t)snprintf(dirname, sizeof dirname, "%s/gmon-test.XXXXXX",
			    tmpdir) >= sizeof dirname)
		return 1;

	if (mkdtemp(dirname) == NULL) {
		fprintf(stderr, "gmon: mkdtemp: %s\n", strerror(errno));
		return 1;
	}

	cwd_fd = open(".", O_RDONLY | O_DIRECTORY);
	if (cwd_fd < 0 || getcwd(cwd, sizeof cwd) == NULL) {
		fprintf(stderr, "gmon: cannot record cwd: %s\n",
			strerror(errno));
		if (cwd_fd >= 0)
			close(cwd_fd);
		rmdir(dirname);
		return 1;
	}

	/* gmon.out must land in the scratch directory, not the source tree. */
	if (chdir(dirname) < 0) {
		fprintf(stderr, "gmon: chdir: %s\n", strerror(errno));
		close(cwd_fd);
		rmdir(dirname);
		return 1;
	}
	unsetenv("GMON_OUT_PREFIX");

	monstartup((unsigned long)__executable_start,
		   (unsigned long)etext);
	burn_cpu(0.75);
	_mcleanup();

	if (check_gmon_out() == 0)
		ret = 0;

	unlink("gmon.out");
	if (fchdir(cwd_fd) < 0) {
		fprintf(stderr, "gmon: fchdir back: %s\n", strerror(errno));
		ret = 1;
	}
	close(cwd_fd);
	if (rmdir(dirname) < 0) {
		fprintf(stderr, "gmon: rmdir %s: %s\n", dirname,
			strerror(errno));
		ret = 1;
	}
	return ret;
}
