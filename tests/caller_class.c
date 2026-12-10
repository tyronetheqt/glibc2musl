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

static g2m_classify_fn classify;
static g2m_reset_fn reset_cache;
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

static void elf_put16(unsigned char *p, uint16_t v)
{
	memcpy(p, &v, sizeof v);
}

static void elf_put32(unsigned char *p, uint32_t v)
{
	memcpy(p, &v, sizeof v);
}

static void elf_put64(unsigned char *p, uint64_t v)
{
	memcpy(p, &v, sizeof v);
}

static void elf_header(unsigned char *p, uint16_t type, uint64_t phoff,
		       uint16_t phnum, uint16_t phentsize)
{
	memcpy(p, ELFMAG, SELFMAG);
	p[EI_CLASS] = ELFCLASS64;
	p[EI_DATA] = ELFDATA2LSB;
	p[EI_VERSION] = EV_CURRENT;
	elf_put16(p + 16, type);
	elf_put16(p + 18, EM_X86_64);
	elf_put32(p + 20, EV_CURRENT);
	elf_put64(p + 32, phoff);
	elf_put16(p + 52, sizeof(Elf64_Ehdr));
	elf_put16(p + 54, phentsize);
	elf_put16(p + 56, phnum);
}

static void elf_phdr(unsigned char *p, uint32_t type, uint64_t vaddr,
		     uint64_t memsz)
{
	elf_put32(p + 0, type);
	elf_put32(p + 4, PF_R);
	elf_put64(p + 8, vaddr);		/* p_offset */
	elf_put64(p + 16, vaddr);	/* p_vaddr */
	elf_put64(p + 24, vaddr);	/* p_paddr */
	elf_put64(p + 32, memsz);	/* p_filesz */
	elf_put64(p + 40, memsz);	/* p_memsz */
	elf_put64(p + 48, 8);		/* p_align */
}

static void elf_dyn(unsigned char *p, int64_t tag, uint64_t val)
{
	elf_put64(p, (uint64_t)tag);
	elf_put64(p + 8, val);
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
	elf_header(data, ET_DYN, ELF_IMAGE, 1, sizeof(Elf64_Phdr));
	check_elf_image(data, sizeof data, G2M_CALLER_UNKNOWN);

	/* Absurd e_phnum must be capped, not walked. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(Elf64_Ehdr), 0xffff,
		   sizeof(Elf64_Phdr));
	check_elf_image(data, sizeof data, G2M_CALLER_UNKNOWN);

	/* Odd e_phoff: UBSan used to report a misaligned Elf64_Phdr read. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, 1, 1, sizeof(Elf64_Phdr));
	check_elf_image(data, sizeof data, G2M_CALLER_UNKNOWN);

	/* Dynamic array with no DT_NULL: the walk stops at the mapping. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(Elf64_Ehdr), 2, sizeof(Elf64_Phdr));
	elf_phdr(data + sizeof(Elf64_Ehdr), PT_LOAD, 0, ELF_IMAGE);
	elf_phdr(data + sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr),
		 PT_DYNAMIC, 0x800, 0x800);
	for (i = 0; i < 0x800 / sizeof(Elf64_Dyn); i++)
		elf_dyn(data + 0x800 + i * sizeof(Elf64_Dyn), DT_NEEDED, 0);
	check_elf_image(data, sizeof data, G2M_CALLER_UNKNOWN);

	/* DT_STRTAB without DT_STRSZ and without a NUL before the mapping
	 * end: the name scan must stop at the bound and report not-glibc. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(Elf64_Ehdr), 2, sizeof(Elf64_Phdr));
	elf_phdr(data + sizeof(Elf64_Ehdr), PT_LOAD, 0, ELF_IMAGE);
	elf_phdr(data + sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr),
		 PT_DYNAMIC, 0x400, 0x100);
	elf_dyn(data + 0x400, DT_STRTAB, ELF_IMAGE - 9);
	elf_dyn(data + 0x410, DT_NEEDED, 0);
	elf_dyn(data + 0x420, DT_NULL, 0);
	memcpy(data + ELF_IMAGE - 9, "libc.so.6", 9);
	check_elf_image(data, sizeof data, G2M_CALLER_MUSL);

	/* Valid object: the hardened checks must still say glibc. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(Elf64_Ehdr), 2, sizeof(Elf64_Phdr));
	elf_phdr(data + sizeof(Elf64_Ehdr), PT_LOAD, 0, ELF_IMAGE);
	elf_phdr(data + sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr),
		 PT_DYNAMIC, 0x400, 0x100);
	elf_dyn(data + 0x400, DT_STRTAB, 0x100);
	elf_dyn(data + 0x410, DT_STRSZ, 0x100);
	elf_dyn(data + 0x420, DT_NEEDED, 0);
	elf_dyn(data + 0x430, DT_NULL, 0);
	memcpy(data + 0x100, "libc.so.6", 10);
	check_elf_image(data, sizeof data, G2M_CALLER_GLIBC);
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
	test_threads();

	if (failures) {
		printf("caller_class: %d failure(s)\n", failures);
		return 1;
	}
	printf("caller_class: ok\n");
	return 0;
}
