/*
 * exec_path.c -- /proc/self/exe compatibility hook.
 *
 * In shim mode the process really runs on musl's loader, so the kernel
 * reports musl's loader for /proc/self/exe.  The loader records the real
 * program path in G2M_EXEC_PATH and src/lib/exec_path.c returns it to
 * glibc callers.  This test compares the interposed readlink/readlinkat
 * against the raw syscall, which always shows kernel truth.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

static ssize_t raw_readlink(const char *path, char *buf, size_t size)
{
	return (ssize_t)syscall(SYS_readlink, path, buf, size);
}

static ssize_t raw_readlinkat(int dirfd, const char *path, char *buf,
			     size_t size)
{
	return (ssize_t)syscall(SYS_readlinkat, dirfd, path, buf, size);
}

/* Kernel truth for an auxiliary vector entry, bypassing any interposer. */
static unsigned long raw_auxval(unsigned long type)
{
	unsigned long pair[2];
	int fd = open("/proc/self/auxv", O_RDONLY);

	if (fd < 0)
		return 0;
	while (read(fd, pair, sizeof pair) == (ssize_t)sizeof pair) {
		if (pair[0] == type) {
			close(fd);
			return pair[1];
		}
		if (pair[0] == AT_NULL)
			break;
	}
	close(fd);
	return 0;
}

/*
 * The canonical kernel target of /proc/self/exe.  The realpath hook only
 * rewrites the exact /proc exe paths, so resolving the raw readlink target
 * is forwarded and yields what an unvirtualized realpath would return.
 */
static int kernel_exe_realpath(char *out)
{
	char raw[PATH_MAX];
	ssize_t n = raw_readlink("/proc/self/exe", raw, sizeof raw - 1);

	if (n <= 0)
		return -1;
	raw[n] = 0;
	return realpath(raw, out) ? 0 : -1;
}

/* The interposed call must behave exactly like the kernel for PATH. */
static void check_forwarded(const char *path)
{
	char got[PATH_MAX];
	char want[PATH_MAX];
	ssize_t ngot, nwant;
	int egot, ewante;

	errno = 0;
	ngot = readlink(path, got, sizeof got);
	egot = errno;
	errno = 0;
	nwant = raw_readlink(path, want, sizeof want);
	ewante = errno;

	CHECK(ngot == nwant);
	if (ngot < 0) {
		CHECK(egot == ewante);
	} else {
		CHECK(memcmp(got, want, (size_t)ngot) == 0);
	}
}

/*
 * Crafted-ELF regressions for the static header reader in
 * src/lib/exec_path.c, reached through the g2m_test_object_needs_glibc
 * hook.  Each image is file-backed and mapped between PROT_NONE guard
 * pages, so an unbounded read faults instead of silently succeeding.
 */
#define ELF_IMAGE 4096

typedef int (*needs_glibc_fn)(uintptr_t, uintptr_t);
typedef int (*parse_maps_fn)(const char *, size_t, uintptr_t *, uintptr_t *,
			     uintptr_t *, int *, int *, char *, size_t);
typedef int (*scan_maps_fn)(const char *, size_t);

static needs_glibc_fn needs_glibc;
static parse_maps_fn parse_maps;
static scan_maps_fn scan_maps;

struct elf_map {
	void *region;
	size_t reserve;
	unsigned char *base;
	size_t len;
	char path[64];
};

/*
 * Fixtures use the native ELF class through ElfW(): ELF32 on i386, ELF64
 * on x86-64, which is the only class the reader can ever be asked about
 * in a real process.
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

static int map_elf(struct elf_map *m, const void *data, size_t size)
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
	snprintf(m->path, sizeof m->path, "/tmp/g2m-execpath-elf.XXXXXX");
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

static void unmap_elf(struct elf_map *m)
{
	if (m->region != MAP_FAILED)
		munmap(m->region, m->reserve);
	if (m->path[0])
		unlink(m->path);
	m->region = MAP_FAILED;
	m->path[0] = 0;
}

/* Run the reader over DATA; the answer must be WANT and must not fault. */
static void check_elf_image(const unsigned char *data, size_t size, int want)
{
	struct elf_map m;

	if (map_elf(&m, data, size) != 0) {
		fprintf(stderr, "FAIL %s:%d: map_elf\n", __FILE__, __LINE__);
		failures++;
		return;
	}
	CHECK(needs_glibc((uintptr_t)m.base,
			 (uintptr_t)m.base + m.len) == want);
	unmap_elf(&m);
}

static void test_elf_reader(void)
{
	unsigned char data[ELF_IMAGE];
	unsigned i;

	/* Program header table past the end of the mapping. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, ELF_IMAGE, 1, sizeof(ElfW(Phdr)));
	check_elf_image(data, sizeof data, 0);

	/* Absurd e_phnum must be capped, not walked. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(ElfW(Ehdr)), 0xffff,
		   sizeof(ElfW(Phdr)));
	check_elf_image(data, sizeof data, 0);

	/* Odd e_phoff: reject before forming an ElfW(Phdr) pointer. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, 1, 1, sizeof(ElfW(Phdr)));
	check_elf_image(data, sizeof data, 0);

	/* Dynamic array with no DT_NULL: the walk stops at the mapping. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(ElfW(Ehdr)), 2, sizeof(ElfW(Phdr)));
	elf_phdr(data + sizeof(ElfW(Ehdr)), PT_LOAD, 0, ELF_IMAGE);
	elf_phdr(data + sizeof(ElfW(Ehdr)) + sizeof(ElfW(Phdr)),
		 PT_DYNAMIC, 0x800, 0x800);
	for (i = 0; i < 0x800 / sizeof(ElfW(Dyn)); i++)
		elf_dyn(data + 0x800 + i * sizeof(ElfW(Dyn)), DT_NEEDED, 0);
	check_elf_image(data, sizeof data, 0);

	/* DT_STRTAB without DT_STRSZ and without a NUL before the mapping
	 * end: the name scan must stop at the bound. */
	memset(data, 0, sizeof data);
	elf_header(data, ET_DYN, sizeof(ElfW(Ehdr)), 2, sizeof(ElfW(Phdr)));
	elf_phdr(data + sizeof(ElfW(Ehdr)), PT_LOAD, 0, ELF_IMAGE);
	elf_phdr(data + sizeof(ElfW(Ehdr)) + sizeof(ElfW(Phdr)),
		 PT_DYNAMIC, 0x400, 0x100);
	elf_dyn(data + 0x400, DT_STRTAB, ELF_IMAGE - 9);
	elf_dyn(data + 0x410, DT_NEEDED, 0);
	elf_dyn(data + 0x420, DT_NULL, 0);
	memcpy(data + ELF_IMAGE - 9, "libc.so.6", 9);
	check_elf_image(data, sizeof data, 0);

	/* Valid object: the hardened checks must still say yes. */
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
	check_elf_image(data, sizeof data, 1);
}

/*
 * A complete ELF object of the other class, with a DT_NEEDED of libc.so.6:
 * a class-agnostic reader would say yes, but no process maps an object of
 * a foreign class, so the reader must reject it by EI_CLASS.  On x86-64
 * this is the 32-bit ELF object; the ELF32 parsing path itself is only
 * reachable from a 32-bit (i386) build, which the native fixtures above
 * exercise there.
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
	check_elf_image(data, sizeof data, 0);
}

/*
 * Hostile /proc/self/maps content through the parser and reader test
 * hooks.  The kernel cannot be made to print malformed or overlong maps
 * lines, so this is the only way to exercise those paths.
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

	/* No pathname, a pathname with spaces, non-readable perms. */
	expect_maps_line("7f002000-7f003000 rw-p 00000000 00:00 0", 1);
	expect_maps_line("7f002000-7f003000 r--p 00000000 00:00 0 /tmp/a b", 1);
	expect_maps_line("7f002000-7f003000 ---p 00000000 00:00 0 [stack]", 1);

	/* Short, truncated and malformed lines. */
	expect_maps_line("", 0);
	expect_maps_line("7f000000-", 0);
	expect_maps_line("7f000000-7f001000", 0);
	expect_maps_line("7f000000-7f001000 r-xp", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000 00:00", 0);
	expect_maps_line("zzzzzzzz-7f001000 r-xp 0000 00:00 0", 0);
	expect_maps_line("7f000000-zzzzzzzz r-xp 0000 00:00 0", 0);
	expect_maps_line("7f001000-7f000000 r-xp 0000 00:00 0", 0);
	expect_maps_line("7f000000-7f001000 r-xq 0000 00:00 0", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000 0000 0", 0);
	expect_maps_line("7f000000-7f001000 r-xp 0000 00:00 xyz", 0);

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

	/* Reader: normal lines, with and without a final newline. */
	CHECK(scan_maps(two, strlen(two)) == 2);
	CHECK(scan_maps(two, strlen(two) - 1) == 2);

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
	CHECK(scan_maps(data, n) == 0);
}

int main(void)
{
	const char *recorded = getenv("G2M_EXEC_PATH");
	const char *longpath =
		"/g2m/this/is/a/long/recorded/program/path/that/keeps/going"
		"/for/truncation/and/no/nul/terminator";
	char pidpath[64];
	char buf[PATH_MAX];
	char raw[PATH_MAX];
	char dir[] = "/tmp/g2m-execpath.XXXXXX";
	char link[sizeof dir + 16];
	const char target[] = "some/relative/target";
	size_t len;
	ssize_t n, rn;
	int pfd;

	needs_glibc = (needs_glibc_fn)dlsym(RTLD_DEFAULT,
					   "g2m_test_object_needs_glibc");
	parse_maps = (parse_maps_fn)dlsym(
		RTLD_DEFAULT, "g2m_test_exec_path_parse_maps_line");
	scan_maps = (scan_maps_fn)dlsym(
		RTLD_DEFAULT, "g2m_test_exec_path_scan_maps");
	CHECK(needs_glibc != NULL);
	if (needs_glibc) {
		test_elf_reader();
		test_foreign_class();
	}
	test_maps_parser();

	/* The loader recorded the program path, and the hook returns it. */
	CHECK(recorded != NULL);
	CHECK(recorded != NULL && recorded[0] == '/');
	n = readlink("/proc/self/exe", buf, sizeof buf);
	rn = raw_readlink("/proc/self/exe", raw, sizeof raw);
	CHECK(recorded && n == (ssize_t)strlen(recorded));
	CHECK(recorded && n > 0 &&
	      memcmp(buf, recorded, (size_t)n) == 0);
	/* Kernel truth is musl's loader here, not the recorded path. */
	CHECK(rn > 0);
	CHECK(recorded && ((size_t)rn != strlen(recorded) ||
			   memcmp(raw, recorded, (size_t)rn) != 0));

	/* readlinkat with AT_FDCWD and with a dirfd argument. */
	n = readlinkat(AT_FDCWD, "/proc/self/exe", buf, sizeof buf);
	CHECK(recorded && n == (ssize_t)strlen(recorded));
	CHECK(recorded && n > 0 &&
	      memcmp(buf, recorded, (size_t)n) == 0);

	/* /proc/<own pid>/exe is recognized; other pids are not. */
	snprintf(pidpath, sizeof pidpath, "/proc/%ld/exe", (long)getpid());
	n = readlink(pidpath, buf, sizeof buf);
	CHECK(recorded && n == (ssize_t)strlen(recorded));
	CHECK(recorded && n > 0 &&
	      memcmp(buf, recorded, (size_t)n) == 0);
	check_forwarded("/proc/1/exe");

	/* realpath of the same paths reports the recorded program too. */
	CHECK(realpath("/proc/self/exe", buf) == buf);
	CHECK(recorded && strcmp(buf, recorded) == 0);
	CHECK(realpath(pidpath, buf) == buf);
	CHECK(recorded && strcmp(buf, recorded) == 0);
	{
		char *rp = realpath("/proc/self/exe", NULL);

		CHECK(rp != NULL);
		CHECK(recorded && rp && strcmp(rp, recorded) == 0);
		free(rp);
	}
	/* canonicalize_file_name is implemented through realpath. */
	{
		char *rp = canonicalize_file_name("/proc/self/exe");

		CHECK(rp != NULL);
		CHECK(recorded && rp && strcmp(rp, recorded) == 0);
		free(rp);
	}

	/* Truncation: at most BUFSIZ bytes, never a NUL terminator. */
	CHECK(setenv("G2M_EXEC_PATH", longpath, 1) == 0);
	len = strlen(longpath);
	memset(buf, 'Z', sizeof buf);
	n = readlink("/proc/self/exe", buf, 10);
	CHECK(n == 10);
	CHECK(memcmp(buf, longpath, 10) == 0);
	CHECK(buf[10] == 'Z');

	memset(buf, 'Z', sizeof buf);
	n = readlinkat(AT_FDCWD, "/proc/self/exe", buf, len);
	CHECK(n == (ssize_t)len);
	CHECK(memcmp(buf, longpath, len) == 0);
	CHECK(buf[len] == 'Z');

	memset(buf, 'Z', sizeof buf);
	n = readlink("/proc/self/exe", buf, len + 1);
	CHECK(n == (ssize_t)len);
	CHECK(memcmp(buf, longpath, len) == 0);
	CHECK(buf[len] == 'Z');

	/* bufsiz 0 stores nothing and never returns the recorded path. */
	n = readlink("/proc/self/exe", buf, 0);
	CHECK(n <= 0);

	/* A recorded path of PATH_MAX or more cannot be represented. */
	{
		char *huge = malloc(PATH_MAX + 1);

		CHECK(huge != NULL);
		if (huge) {
			memset(huge, 'a', PATH_MAX);
			huge[0] = '/';
			huge[PATH_MAX] = 0;
			CHECK(setenv("G2M_EXEC_PATH", huge, 1) == 0);
			errno = 0;
			CHECK(realpath("/proc/self/exe", buf) == NULL);
			CHECK(errno == ENAMETOOLONG);
			errno = 0;
			CHECK(realpath("/proc/self/exe", NULL) == NULL);
			CHECK(errno == ENAMETOOLONG);
			free(huge);
		}
	}

	/*
	 * The hook reads G2M_EXEC_PATH with secure_getenv.  In this ordinary
	 * process (not AT_SECURE) that must still see the environment, so
	 * the redirect above keeps working exactly as before.  A secure
	 * process, where secure_getenv returns NULL, cannot be created
	 * without privileges.
	 */
	CHECK(getenv("G2M_EXEC_PATH") != NULL);
	CHECK(secure_getenv("G2M_EXEC_PATH") == getenv("G2M_EXEC_PATH"));

	/* Unrelated paths are forwarded unchanged. */
	CHECK(mkdtemp(dir) != NULL);
	snprintf(link, sizeof link, "%s/link", dir);
	CHECK(symlink(target, link) == 0);
	n = readlink(link, buf, sizeof buf);
	CHECK(n == (ssize_t)strlen(target));
	CHECK(memcmp(buf, target, (size_t)n) == 0);
	check_forwarded(link);
	n = readlinkat(AT_FDCWD, link, buf, sizeof buf);
	CHECK(n == (ssize_t)strlen(target));
	check_forwarded("/proc/self/cwd");
	check_forwarded("/proc/self/root");
	unlink(link);
	rmdir(dir);

	/* realpath of any other path is forwarded unchanged. */
	{
		char cwd[PATH_MAX];

		CHECK(getcwd(cwd, sizeof cwd) != NULL);
		CHECK(realpath("/proc/self/cwd", buf) != NULL);
		CHECK(strcmp(buf, cwd) == 0);
		CHECK(realpath(".", buf) != NULL);
		CHECK(strcmp(buf, cwd) == 0);
	}
	errno = 0;
	CHECK(realpath(NULL, buf) == NULL);
	CHECK(errno == EINVAL);
	errno = 0;
	CHECK(realpath("", buf) == NULL);
	CHECK(errno == ENOENT);

	/* Without the recorded path the hook forwards even for exe. */
	CHECK(unsetenv("G2M_EXEC_PATH") == 0);
	check_forwarded("/proc/self/exe");
	check_forwarded(pidpath);
	{
		char want[PATH_MAX];
		char *rp;

		CHECK(kernel_exe_realpath(want) == 0);
		CHECK(realpath("/proc/self/exe", buf) != NULL);
		CHECK(strcmp(buf, want) == 0);
		rp = realpath("/proc/self/exe", NULL);
		CHECK(rp != NULL);
		CHECK(rp && strcmp(rp, want) == 0);
		free(rp);
		/* A relative recorded value is not treated as a path. */
		CHECK(setenv("G2M_EXEC_PATH", "relative/path", 1) == 0);
		CHECK(realpath("/proc/self/exe", buf) != NULL);
		CHECK(strcmp(buf, want) == 0);
		CHECK(unsetenv("G2M_EXEC_PATH") == 0);
	}

	/*
	 * Wine reads AT_EXECFN through getauxval.  The recorded path must
	 * replace it when set, and every other entry (and AT_EXECFN itself
	 * when unset) must stay the kernel's value.
	 */
	{
		unsigned long raw = raw_auxval(AT_EXECFN);

		CHECK(raw != 0);
		CHECK(getauxval(AT_EXECFN) == raw);
		CHECK(getauxval(AT_PAGESZ) == raw_auxval(AT_PAGESZ));
		CHECK(setenv("G2M_EXEC_PATH", longpath, 1) == 0);
		CHECK(getauxval(AT_EXECFN) ==
		      (unsigned long)(uintptr_t)getenv("G2M_EXEC_PATH"));
		CHECK(strcmp((const char *)getauxval(AT_EXECFN),
			     longpath) == 0);
		CHECK(getauxval(AT_PAGESZ) == raw_auxval(AT_PAGESZ));
		CHECK(unsetenv("G2M_EXEC_PATH") == 0);
		CHECK(getauxval(AT_EXECFN) == raw);
	}

	/* A directory fd is not consulted for an absolute path, but the
	 * call must still forward when the path does not match. */
	pfd = open("/proc/self", O_RDONLY | O_DIRECTORY);
	if (pfd >= 0) {
		n = readlinkat(pfd, "exe", buf, sizeof buf);
		rn = raw_readlinkat(pfd, "exe", raw, sizeof raw);
		CHECK(n == rn);
		CHECK(n < 0 || memcmp(buf, raw, (size_t)n) == 0);
		close(pfd);
	}

	if (failures) {
		fprintf(stderr, "exec_path: %d failure(s)\n", failures);
		return 1;
	}
	puts("exec_path OK");
	return 0;
}
