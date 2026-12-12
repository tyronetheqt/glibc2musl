/*
 * Tests for mmap/mmap64 file offsets.
 *
 * On i386 glibc's plain mmap takes a 32-bit off_t while musl's takes
 * 64-bit, so the shim has to recover the caller's offset from the low half
 * of the argument slot.  A zero offset read as 0x1_00000000 (the next
 * stack word in the high half) maps the file 4 GiB past EOF and touching
 * the mapping raises SIGBUS; this test touches every mapping it creates.
 *
 * This is a glibc-linked binary (built by scripts/build-glibc-test.sh) run
 * through the musl loader stub with the shim preloaded.  It also builds and
 * runs natively on i386 and x86-64 musl, where mmap already takes a 64-bit
 * offset.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n", \
				__FILE__, __LINE__, #cond, errno, \
				strerror(errno)); \
			failures++; \
		} \
	} while (0)

/* A SIGBUS from a mapping past EOF fails the test with a message instead
   of killing the whole runner. */
static void on_bus(int sig)
{
	static const char msg[] = "FAIL: SIGBUS while touching a mapping\n";

	(void)sig;
	write(STDERR_FILENO, msg, sizeof msg - 1);
	_exit(1);
}

static unsigned char pattern_at(size_t off)
{
	return (unsigned char)(off * 7u + 3u);
}

static void fill_pattern(int fd, size_t size)
{
	unsigned char *buf = malloc(size);
	size_t i;

	if (!buf) {
		perror("malloc");
		exit(1);
	}
	for (i = 0; i < size; i++)
		buf[i] = pattern_at(i);
	if (pwrite(fd, buf, size, 0) != (ssize_t)size) {
		perror("pwrite");
		exit(1);
	}
	free(buf);
}

static void check_mapping(int fd, size_t len, size_t off, int use64)
{
	unsigned char *p;
	size_t i;

	errno = 0;
	p = use64 ? (unsigned char *)mmap64(NULL, len, PROT_READ,
					   MAP_PRIVATE, fd, (off64_t)off)
		  : (unsigned char *)mmap(NULL, len, PROT_READ,
					  MAP_PRIVATE, fd, (off_t)off);
	if (p == MAP_FAILED) {
		fprintf(stderr, "FAIL mmap%s off=%zu: %s\n",
			use64 ? "64" : "", off, strerror(errno));
		failures++;
		return;
	}
	/* Touch every page and verify the file contents behind it. */
	for (i = 0; i < len; i++) {
		if (p[i] != pattern_at(off + i)) {
			fprintf(stderr,
				"FAIL mmap%s off=%zu: byte %zu is %#x, want %#x\n",
				use64 ? "64" : "", off, i, p[i],
				pattern_at(off + i));
			failures++;
			break;
		}
	}
	CHECK(munmap(p, len) == 0);
}

/*
 * A mapping exactly at 2^32: the boundary the i386 argument-slot split
 * turns a zero offset into.  Only mmap64 can express it on i386.
 */
static void check_high_offset(int fd, size_t page)
{
	static const unsigned char marker[8] = { 'H', 'I', 'G', 'H', 'O', 'F', 'F', '!' };
	off64_t off = (off64_t)1 << 32;
	unsigned char *p;

	if (pwrite64(fd, marker, sizeof marker, off) !=
	    (ssize_t)sizeof marker) {
		fprintf(stderr, "FAIL pwrite64 at 4 GiB: %s\n",
			strerror(errno));
		failures++;
		return;
	}
	p = mmap64(NULL, page, PROT_READ, MAP_PRIVATE, fd, off);
	if (p == MAP_FAILED) {
		fprintf(stderr, "FAIL mmap64 at 4 GiB: %s\n", strerror(errno));
		failures++;
		return;
	}
	if (memcmp(p, marker, sizeof marker) != 0) {
		fprintf(stderr, "FAIL mmap64 at 4 GiB: wrong contents\n");
		failures++;
	}
	CHECK(munmap(p, page) == 0);
}

int main(void)
{
	char path[] = "/tmp/g2m-mmap-offset.XXXXXX";
	long pagesz = sysconf(_SC_PAGESIZE);
	size_t page = pagesz > 0 ? (size_t)pagesz : 4096;
	size_t size = page * 3;
	struct stat64 st;
	int fd;

	signal(SIGBUS, on_bus);

	fd = mkstemp(path);
	if (fd < 0) {
		perror("mkstemp");
		return 1;
	}
	unlink(path);
	fill_pattern(fd, size);

	CHECK(fstat64(fd, &st) == 0);
	CHECK(st.st_size == (off64_t)size);

	/* Offset zero is the case that used to become 4 GiB. */
	check_mapping(fd, size, 0, 0);
	/* Non-zero page offsets must survive the i386 argument-slot split. */
	check_mapping(fd, page, page, 0);
	check_mapping(fd, page * 2, page, 0);
	check_mapping(fd, page - 1, page, 0);
	/* The LFS spellings take a real 64-bit offset on every ABI. */
	check_mapping(fd, size, 0, 1);
	check_mapping(fd, page, page, 1);
	check_mapping(fd, page * 2, page, 1);
	check_high_offset(fd, page);

	close(fd);

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("mmap offset checks passed\n");
	return 0;
}
