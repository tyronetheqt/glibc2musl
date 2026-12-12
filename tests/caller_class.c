/*
 * Tests for src/lib/caller_class.c.
 *
 * This binary is glibc-linked (built by scripts/build-glibc-test.sh) but
 * runs on musl's loader with libglibc2musl.so.1 preloaded.  The process
 * therefore contains both kinds of object: this executable lists
 * libc.so.6 in DT_NEEDED and must classify as glibc, while the shim is
 * musl-linked and must classify as musl.  The primitive is reached
 * through dlsym because the test links against glibc, not the shim.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../include/caller_class.h"

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

#define CHECK_CLASS(what, address, want)				\
	do {								\
		int got_ = classify(address);				\
		if (got_ != (want)) {					\
			fprintf(stderr,					\
				"FAIL %s: got %d, want %d\n",		\
				what, got_, want);			\
			failures++;					\
		}							\
	} while (0)

typedef int (*g2m_classify_fn)(const void *);
typedef void (*g2m_reset_fn)(void);
typedef int (*g2m_parse_maps_fn)(const char *, size_t, uintptr_t *,
				 uintptr_t *, uintptr_t *, int *, int *,
				 char *, size_t);
typedef int (*g2m_scan_maps_fn)(const char *, size_t);

static g2m_classify_fn classify;
static g2m_reset_fn reset_cache;
static g2m_parse_maps_fn parse_maps;
static g2m_scan_maps_fn scan_maps;
static void *shim_code;

/*
 * The return address of this function is a call site in the glibc-linked
 * test executable, which is exactly the "own frame" case.
 */
static __attribute__((noinline)) int classify_caller(void)
{
	return classify(__builtin_return_address(0));
}

/*
 * Distinct call instructions into the classifier.  The cache is keyed by
 * return address, so these populate different keys (and, spread over the
 * text, collide in the set-associative cache); hammering them from several
 * threads at once is what exercises the per-entry seqlock.
 */
#define G2M_CLASSIFY_SITE(n)						\
	static __attribute__((noinline)) int classify_site##n(void)	\
	{								\
		return classify(__builtin_return_address(0));		\
	}
G2M_CLASSIFY_SITE(0)
G2M_CLASSIFY_SITE(1)
G2M_CLASSIFY_SITE(2)
G2M_CLASSIFY_SITE(3)
G2M_CLASSIFY_SITE(4)
G2M_CLASSIFY_SITE(5)
G2M_CLASSIFY_SITE(6)
G2M_CLASSIFY_SITE(7)

static int (*const classify_sites[])(void) = {
	classify_site0, classify_site1, classify_site2, classify_site3,
	classify_site4, classify_site5, classify_site6, classify_site7,
};
#define CLASSIFY_SITES (sizeof classify_sites / sizeof classify_sites[0])

static void test_glibc_caller(void)
{
	CHECK(classify_caller() == G2M_CALLER_GLIBC);
}

/*
 * The shim is musl-native code already loaded in this process: an
 * address inside it must be classified as musl, not glibc.
 */
static void test_musl_caller(void)
{
	void *musl_code;

	CHECK(shim_code != NULL);
	CHECK_CLASS("musl-linked shim", shim_code, G2M_CALLER_MUSL);

	/* The shim does not interpose write, so RTLD_NEXT reaches musl's
	 * own libc, the musl-native helper in this process. */
	musl_code = dlsym(RTLD_NEXT, "write");
	if (musl_code)
		CHECK_CLASS("musl libc", musl_code, G2M_CALLER_MUSL);
}

static void test_unknown(void)
{
	void *anon;

	CHECK_CLASS("NULL", NULL, G2M_CALLER_UNKNOWN);
	CHECK_CLASS("unmapped", (const void *)(uintptr_t)1,
		    G2M_CALLER_UNKNOWN);

	/*
	 * Anonymous memory has no ELF object to classify.  Unlike heap or
	 * stack pointers, this mapping is created explicitly, so the
	 * expectation does not depend on the allocator, ASLR or sanitizer
	 * instrumentation (the contract leaves data pointers unspecified).
	 */
	anon = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(anon != MAP_FAILED);
	if (anon != MAP_FAILED) {
		CHECK_CLASS("anonymous mapping", anon, G2M_CALLER_UNKNOWN);
		munmap(anon, 4096);
	}
}


/*
 * Crafted mapped ELF objects.  Each image is file-backed (the classifier
 * needs a path in /proc/self/maps) and mapped between PROT_NONE guard
 * pages, so an out-of-bounds read faults instead of finding neighbour
 * memory.  The mapping is a full page and the file is that long, so the
 * remaining file-size-vs-mapping limitation does not apply here.
 */
#define ELF_IMAGE 4096

struct elf_map {
	void *region;
	size_t reserve;
	unsigned char *base;
	size_t len;
	char path[64];
};

/*
 * Fixtures use the native ELF class through ElfW(): ELF32 on i386, ELF64
 * on x86-64, which is the only class the classifier can ever be asked
 * about in a real process.
 */
#if defined(__LP64__)
#define G2M_TEST_ELFCLASS ELFCLASS64
#define G2M_TEST_EM EM_X86_64
#else
#define G2M_TEST_ELFCLASS ELFCLASS32
#define G2M_TEST_EM EM_386
#endif

static void elf_header(unsigned char *p, uint16_t type, uint64_t phoff,
		       uint16_t phnum, uint16_t phentsize)
{
	ElfW(Ehdr) eh;

	memset(&eh, 0, sizeof eh);
	memcpy(eh.e_ident, ELFMAG, SELFMAG);
	eh.e_ident[EI_CLASS] = G2M_TEST_ELFCLASS;
	eh.e_ident[EI_DATA] = ELFDATA2LSB;
	eh.e_ident[EI_VERSION] = EV_CURRENT;
	eh.e_type = type;
	eh.e_machine = G2M_TEST_EM;
	eh.e_version = EV_CURRENT;
	eh.e_phoff = (ElfW(Off))phoff;
	eh.e_ehsize = sizeof eh;
	eh.e_phentsize = phentsize;
	eh.e_phnum = phnum;
	memcpy(p, &eh, sizeof eh);
}

static void elf_phdr(unsigned char *p, uint32_t type, uint64_t vaddr,
		     uint64_t memsz)
{
	ElfW(Phdr) ph;

	memset(&ph, 0, sizeof ph);
	ph.p_type = type;
	ph.p_flags = PF_R;
	ph.p_offset = (ElfW(Off))vaddr;
	ph.p_vaddr = (ElfW(Addr))vaddr;
	ph.p_paddr = (ElfW(Addr))vaddr;
	ph.p_filesz = (ElfW(Xword))memsz;
	ph.p_memsz = (ElfW(Xword))memsz;
	ph.p_align = 8;
	memcpy(p, &ph, sizeof ph);
}

static void elf_dyn(unsigned char *p, int64_t tag, uint64_t val)
{
	ElfW(Dyn) d;

	memset(&d, 0, sizeof d);
	d.d_tag = (ElfW(Sxword))tag;
	d.d_un.d_val = (ElfW(Xword))val;
	memcpy(p, &d, sizeof d);
}

static int elf_map(struct elf_map *m, const void *data, size_t size)
{
	long page = sysconf(_SC_PAGESIZE);
	size_t len;
	int fd;

	m->region = MAP_FAILED;
	m->base = NULL;
	m->len = 0;
	m->path[0] = 0;
	if (page <= 0 || size == 0)
		return -1;
	len = (size + (size_t)page - 1) & ~((size_t)page - 1);
	if (len == 0)
		len = (size_t)page;
	snprintf(m->path, sizeof m->path, "/tmp/g2m-caller-elf.XXXXXX");
	fd = mkstemp(m->path);
	if (fd < 0)
		return -1;
	if (ftruncate(fd, (off_t)len) != 0
	    || pwrite(fd, data, size, 0) != (ssize_t)size) {
		close(fd);
		unlink(m->path);
		return -1;
	}
	m->reserve = len + 2 * (size_t)page;
	m->region = mmap(NULL, m->reserve, PROT_NONE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (m->region == MAP_FAILED) {
		close(fd);
		unlink(m->path);
		return -1;
	}
	m->base = (unsigned char *)m->region + page;
	if (mmap(m->base, len, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0)
	    == MAP_FAILED) {
		close(fd);
		munmap(m->region, m->reserve);
		unlink(m->path);
		return -1;
	}
	close(fd);
	m->len = len;
	return 0;
}

static void elf_unmap(struct elf_map *m)
{
	if (m->region != MAP_FAILED)
		munmap(m->region, m->reserve);
	if (m->path[0])
		unlink(m->path);
	m->region = MAP_FAILED;
	m->path[0] = 0;
}

/* Classify the start of a crafted image; it must return WANT, not crash. */
static void check_elf_image(const unsigned char *data, size_t size, int want)
{
	struct elf_map m;

	if (elf_map(&m, data, size) != 0) {
		fprintf(stderr, "FAIL %s:%d: elf_map\n", __FILE__, __LINE__);
		failures++;
		return;
	}
	reset_cache();
	CHECK_CLASS("crafted ELF", m.base, want);
	elf_unmap(&m);
}

static void test_crafted_elf(void)
{
	unsigned char data[ELF_IMAGE];
	unsigned i;

	/* Program header table past the end of the mapping. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, ELF_IMAGE, 1, sizeof(ElfW(Phdr)));
	check_elf_image(data, sizeof data, G2M_CALLER_UNKNOWN);

	/* Absurd e_phnum must be capped, not walked. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(ElfW(Ehdr)), 0xffff,
		   sizeof(ElfW(Phdr)));
	check_elf_image(data, sizeof data, G2M_CALLER_UNKNOWN);

	/* Odd e_phoff: UBSan used to report a misaligned ElfW(Phdr) read. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, 1, 1, sizeof(ElfW(Phdr)));
	check_elf_image(data, sizeof data, G2M_CALLER_UNKNOWN);

	/* Dynamic array with no DT_NULL: the walk stops at the mapping. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(ElfW(Ehdr)), 2, sizeof(ElfW(Phdr)));
	elf_phdr(data + sizeof(ElfW(Ehdr)), PT_LOAD, 0, ELF_IMAGE);
	elf_phdr(data + sizeof(ElfW(Ehdr)) + sizeof(ElfW(Phdr)),
		 PT_DYNAMIC, 0x800, 0x800);
	for (i = 0; i < 0x800 / sizeof(ElfW(Dyn)); i++)
		elf_dyn(data + 0x800 + i * sizeof(ElfW(Dyn)), DT_NEEDED, 0);
	check_elf_image(data, sizeof data, G2M_CALLER_UNKNOWN);

	/* DT_STRTAB without DT_STRSZ and without a NUL before the mapping
	 * end: the name scan must stop at the bound and report not-glibc. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(ElfW(Ehdr)), 2, sizeof(ElfW(Phdr)));
	elf_phdr(data + sizeof(ElfW(Ehdr)), PT_LOAD, 0, ELF_IMAGE);
	elf_phdr(data + sizeof(ElfW(Ehdr)) + sizeof(ElfW(Phdr)),
		 PT_DYNAMIC, 0x400, 0x100);
	elf_dyn(data + 0x400, DT_STRTAB, ELF_IMAGE - 9);
	elf_dyn(data + 0x410, DT_NEEDED, 0);
	elf_dyn(data + 0x420, DT_NULL, 0);
	memcpy(data + ELF_IMAGE - 9, "libc.so.6", 9);
	check_elf_image(data, sizeof data, G2M_CALLER_MUSL);

	/* Valid object: the hardened checks must still say glibc. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(ElfW(Ehdr)), 2, sizeof(ElfW(Phdr)));
	elf_phdr(data + sizeof(ElfW(Ehdr)), PT_LOAD, 0, ELF_IMAGE);
	elf_phdr(data + sizeof(ElfW(Ehdr)) + sizeof(ElfW(Phdr)),
		 PT_DYNAMIC, 0x400, 0x100);
	elf_dyn(data + 0x400, DT_STRTAB, 0x100);
	elf_dyn(data + 0x410, DT_STRSZ, 0x100);
	elf_dyn(data + 0x420, DT_NEEDED, 0);
	elf_dyn(data + 0x430, DT_NULL, 0);
	memcpy(data + 0x100, "libc.so.6", 10);
	check_elf_image(data, sizeof data, G2M_CALLER_GLIBC);
}

/*
 * A complete ELF object of the other class, with a DT_NEEDED of libc.so.6:
 * a class-agnostic reader would call it glibc, but no process maps an
 * object of a foreign class, so the classifier must reject it by EI_CLASS.
 * On x86-64 this is the 32-bit ELF object; the ELF32 parsing path itself is
 * only reachable from a 32-bit (i386) build of the classifier, which the
 * native fixtures above exercise there.
 */
#if defined(__LP64__)
typedef Elf32_Ehdr foreign_ehdr;
typedef Elf32_Phdr foreign_phdr;
typedef Elf32_Dyn foreign_dyn;
#define FOREIGN_CLASS ELFCLASS32
#else
typedef Elf64_Ehdr foreign_ehdr;
typedef Elf64_Phdr foreign_phdr;
typedef Elf64_Dyn foreign_dyn;
#define FOREIGN_CLASS ELFCLASS64
#endif

static void foreign_elf(unsigned char *data)
{
	foreign_ehdr eh;
	foreign_phdr ph;
	foreign_dyn d;

	memset(data, 0, ELF_IMAGE);
	memset(&eh, 0, sizeof eh);
	memcpy(eh.e_ident, ELFMAG, SELFMAG);
	eh.e_ident[EI_CLASS] = FOREIGN_CLASS;
	eh.e_ident[EI_DATA] = ELFDATA2LSB;
	eh.e_ident[EI_VERSION] = EV_CURRENT;
	eh.e_type = ET_DYN;
	eh.e_version = EV_CURRENT;
	eh.e_phoff = sizeof eh;
	eh.e_ehsize = sizeof eh;
	eh.e_phentsize = sizeof ph;
	eh.e_phnum = 2;
	memcpy(data, &eh, sizeof eh);

	memset(&ph, 0, sizeof ph);
	ph.p_type = PT_LOAD;
	ph.p_flags = PF_R;
	ph.p_memsz = ELF_IMAGE;
	memcpy(data + sizeof eh, &ph, sizeof ph);
	ph.p_type = PT_DYNAMIC;
	ph.p_vaddr = 0x400;
	ph.p_memsz = 0x100;
	memcpy(data + sizeof eh + sizeof ph, &ph, sizeof ph);

	memset(&d, 0, sizeof d);
	d.d_tag = DT_STRTAB;
	d.d_un.d_val = 0x100;
	memcpy(data + 0x400, &d, sizeof d);
	d.d_tag = DT_STRSZ;
	d.d_un.d_val = 0x100;
	memcpy(data + 0x400 + sizeof d, &d, sizeof d);
	d.d_tag = DT_NEEDED;
	d.d_un.d_val = 0;
	memcpy(data + 0x400 + 2 * sizeof d, &d, sizeof d);
	d.d_tag = DT_NULL;
	d.d_un.d_val = 0;
	memcpy(data + 0x400 + 3 * sizeof d, &d, sizeof d);
	memcpy(data + 0x100, "libc.so.6", 10);
}

static void test_foreign_class(void)
{
	unsigned char data[ELF_IMAGE];

	foreign_elf(data);
	check_elf_image(data, sizeof data, G2M_CALLER_UNKNOWN);
}

/*
 * Hostile /proc/self/maps content.  A process cannot make the kernel print
 * a malformed or overlong maps line, so the parser and the snapshot scanner
 * are reached through the shim's test hooks instead.
 */
#define TEST_MAPS_PATH 192

struct parsed_maps {
	uintptr_t start;
	uintptr_t end;
	uintptr_t offset;
	int readable;
	int truncated;
};

static int maps_parse(const char *line, size_t len, char *path, size_t pathsz,
		      struct parsed_maps *p)
{
	memset(p, 0, sizeof *p);
	return parse_maps(line, len, &p->start, &p->end, &p->offset,
			  &p->readable, &p->truncated, path, pathsz);
}

static void expect_maps_line(const char *line, int want)
{
	struct parsed_maps p;
	char path[TEST_MAPS_PATH];

	CHECK(maps_parse(line, strlen(line), path, sizeof path, &p) == want);
}

static void test_maps_parser(void)
{
	struct parsed_maps p;
	char path[TEST_MAPS_PATH];
	char small[8];
	char data[8192];
	const char *good =
		"7f000000-7f001000 r-xp 00001000 08:01 123456 /usr/lib/x.so";
	const char *two =
		"7f000000-7f001000 r-xp 0 00:00 0 /a\n"
		"7f001000-7f002000 rw-p 0 00:00 0 /b\n";
	const char *junk =
		"\nnot a maps line\n"
		"7f000000-7f001000 r-xp 0 00:00 0 /a\n";
	size_t n;

	CHECK(parse_maps != NULL);
	CHECK(scan_maps != NULL);
	if (!parse_maps || !scan_maps)
		return;

	/* Well-formed lines keep every field. */
	CHECK(maps_parse(good, strlen(good), path, sizeof path, &p) == 1);
	CHECK(p.start == (uintptr_t)0x7f000000);
	CHECK(p.end == (uintptr_t)0x7f001000);
	CHECK(p.offset == (uintptr_t)0x1000);
	CHECK(p.readable == 1);
	CHECK(p.truncated == 0);
	CHECK(strcmp(path, "/usr/lib/x.so") == 0);

	/* No pathname, a pathname with spaces, and non-readable perms. */
	expect_maps_line("7f002000-7f003000 rw-p 00000000 00:00 0", 1);
	expect_maps_line("7f002000-7f003000 r--p 00000000 00:00 0 /tmp/a b", 1);
	expect_maps_line("7f002000-7f003000 ---p 00000000 00:00 0 [stack]", 1);

	/* Short, truncated and malformed lines. */
	expect_maps_line("", 0);
	expect_maps_line("7f000000", 0);
	expect_maps_line("7f000000-", 0);
	expect_maps_line("7f000000-7f001000", 0);
	expect_maps_line("7f000000-7f001000 r-xp", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000 00:00", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000 00:00 ", 0);
	expect_maps_line("zzzzzzzz-7f001000 r-xp 0000 00:00 0", 0);
	expect_maps_line("7f000000-zzzzzzzz r-xp 0000 00:00 0", 0);
	expect_maps_line("7f001000-7f000000 r-xp 0000 00:00 0", 0);
	expect_maps_line("7f000000-7f001000 r-xq 0000 00:00 0", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000 0000 0", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000 00:00 xyz", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000 00:00 0x", 0);

	/* Overflowing hex fields are rejected, never wrapped. */
	expect_maps_line("fffffffffffffffff-1000 r-xp 0 00:00 0", 0);
	expect_maps_line("0-fffffffffffffffff r-xp 0 00:00 0", 0);
	expect_maps_line("0-1000 r-xp fffffffffffffffff 00:00 0", 0);

	/* The pathname is bounded by the caller's buffer. */
	{
		const char *longer =
			"7f000000-7f001000 r-xp 0 00:00 0 /1234567890";
		const char *exact =
			"7f000000-7f001000 r-xp 0 00:00 0 /123456";

		CHECK(maps_parse(longer, strlen(longer), small,
				 sizeof small, &p) == 1);
		CHECK(strcmp(small, "/123456") == 0);
		CHECK(p.truncated == 1);
		CHECK(maps_parse(exact, strlen(exact), small,
				 sizeof small, &p) == 1);
		CHECK(strcmp(small, "/123456") == 0);
		CHECK(p.truncated == 0);
	}

	/* An 8 KiB line is rejected before its tail is read. */
	n = (size_t)snprintf(data, sizeof data,
			     "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/");
	memset(data + n, 'a', sizeof data - n - 1);
	data[sizeof data - 1] = 0;
	CHECK(maps_parse(data, strlen(data), path, sizeof path, &p) == 0);

	/* An embedded NUL is not a line terminator. */
	memcpy(data, good, strlen(good) + 1);
	n = strlen(good);
	data[10] = 0;
	CHECK(maps_parse(data, n, path, sizeof path, &p) == 0);

	/* Scanner: normal lines, with and without a final newline. */
	CHECK(scan_maps(two, strlen(two)) == 2);
	CHECK(scan_maps(two, strlen(two) - 1) == 2);

	/* Malformed lines are skipped, good ones around them survive. */
	CHECK(scan_maps(junk, strlen(junk)) == 1);

	/*
	 * An overlong line whose prefix is a complete, valid mapping must
	 * be skipped as a whole, not parsed as that prefix; the following
	 * line still counts.  The old prefix parser reported two here.
	 */
	n = (size_t)snprintf(data, sizeof data,
			     "7f000000-7f001000 r-xp 00000000 00:00 0 /tmp/");
	memset(data + n, 'a', 5000);
	n += 5000;
	memcpy(data + n, "\n7f001000-7f002000 rw-p 0 00:00 0 /b\n", 38);
	CHECK(scan_maps(data, n + 38) == 1);

	/* Without the newline the overlong tail is the last line: skipped. */
	CHECK(scan_maps(data, n) == 0);
}


#define WORKERS 8
#define WORKER_ITERS 400
#define RESETS 400

struct worker {
	int bad;
};

static void *worker_main(void *arg)
{
	struct worker *w = arg;
	int i;
	size_t s;

	for (i = 0; i < WORKER_ITERS; i++) {
		if (classify_caller() != G2M_CALLER_GLIBC)
			w->bad++;
		for (s = 0; s < CLASSIFY_SITES; s++)
			if (classify_sites[s]() != G2M_CALLER_GLIBC)
				w->bad++;
		if (classify(shim_code) != G2M_CALLER_MUSL)
			w->bad++;
		if (classify(NULL) != G2M_CALLER_UNKNOWN)
			w->bad++;
	}
	return NULL;
}

static void *reset_main(void *arg)
{
	int i;

	(void)arg;
	for (i = 0; i < RESETS; i++)
		reset_cache();
	return NULL;
}

static void test_threads(void)
{
	pthread_t workers[WORKERS];
	pthread_t resetter;
	struct worker w[WORKERS];
	int i, bad = 0;

	memset(w, 0, sizeof w);
	CHECK(pthread_create(&resetter, NULL, reset_main, NULL) == 0);
	for (i = 0; i < WORKERS; i++)
		CHECK(pthread_create(&workers[i], NULL, worker_main,
				     &w[i]) == 0);
	for (i = 0; i < WORKERS; i++) {
		CHECK(pthread_join(workers[i], NULL) == 0);
		bad += w[i].bad;
	}
	CHECK(pthread_join(resetter, NULL) == 0);
	CHECK(bad == 0);

	/* A reset must only invalidate: the answers stay the same. */
	reset_cache();
	CHECK(classify_caller() == G2M_CALLER_GLIBC);
	CHECK(classify(shim_code) == G2M_CALLER_MUSL);
	CHECK(classify(NULL) == G2M_CALLER_UNKNOWN);
}

int main(void)
{
	classify = (g2m_classify_fn)dlsym(RTLD_DEFAULT,
					  "g2m_caller_is_glibc");
	reset_cache = (g2m_reset_fn)dlsym(RTLD_DEFAULT,
					  "g2m_caller_class_reset");
	parse_maps = (g2m_parse_maps_fn)dlsym(
		RTLD_DEFAULT, "g2m_test_caller_class_parse_maps_line");
	scan_maps = (g2m_scan_maps_fn)dlsym(
		RTLD_DEFAULT, "g2m_test_caller_class_scan_maps");
	if (!classify || !reset_cache) {
		fprintf(stderr, "FAIL dlsym: %s\n",
			dlerror() ? dlerror() : "missing shim symbols");
		return 1;
	}
	shim_code = (void *)(uintptr_t)classify;

	reset_cache();
	test_glibc_caller();
	test_musl_caller();
	test_unknown();
	test_crafted_elf();
	test_foreign_class();
	test_maps_parser();
	test_threads();

	if (failures) {
		printf("caller_class: %d failure(s)\n", failures);
		return 1;
	}
	printf("caller_class: ok\n");
	return 0;
}
