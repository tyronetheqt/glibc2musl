/*
 * glibc-compatible clone().
 *
 * glibc's clone() is a thin raw-syscall wrapper: it accepts CLONE_SETTLS
 * (and every other kernel flag) and runs fn(arg) on the caller-provided
 * stack in the child.  musl's public clone() deliberately rejects
 * CLONE_THREAD, CLONE_SETTLS and CLONE_CHILD_CLEARTID with EINVAL and
 * imposes extra fork-like bookkeeping when CLONE_VM is absent.  Chromium's
 * zygote sandbox uses clone(..., CLONE_FS|SIGCHLD|CLONE_VM|CLONE_VFORK|
 * CLONE_SETTLS, ...), so it needs glibc's behaviour.
 *
 * This interposer identifies the caller ABI from the return address
 * (containing ELF object -> DT_NEEDED libc.so.6, the same rule as
 * regex_compat.c/pthread_object.c).  glibc callers get the full glibc
 * variadic signature implemented with a raw SYS_clone plus the assembly
 * trampoline in clone_compat.S; musl callers are forwarded to RTLD_NEXT
 * with musl's own variadic convention.
 *
 * Supported on x86-64 and i386.  No flag combination is rejected beyond
 * glibc's own NULL checks: the trampoline only relies on the kernel-provided
 * stack and TLS, so the kernel's EINVAL is authoritative.  On i386
 * CLONE_SETTLS takes a struct user_desc pointer for set_thread_area (the
 * kernel ABI), exactly as glibc passes it.  CLONE_THREAD is passed through
 * but not exercised by the tests, and the child does not maintain musl's
 * thread bookkeeping (glibc's clone does not maintain NPTL bookkeeping
 * either; pthread_create does).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Raw clone entry from clone_compat.S. */
extern long g2m_clone_raw(unsigned long flags, void *stack,
			 int *parent_tid, int *child_tid, void *tls,
			 int (*fn)(void *), void *arg);


/*
 * Find the file mapping containing ADDR and its ELF load base by reading
 * /proc/self/maps.  Returns 0 for anonymous mappings (stacks, JIT, vdso) or
 * when /proc is unavailable; those callers are treated as musl.
 */
#define G2M_MAPS_LINE 512
#define G2M_MAPS_PATH 192

/*
 * ELF class of the running ABI: a process only ever maps objects of its
 * own class, so the reader accepts Elf64 headers on x86-64 (LP64) and
 * Elf32 headers on i386 (ILP32).  ElfW() selects the matching structs.
 */
#if G2M_WORDSIZE == 64
#define G2M_ELFCLASS ELFCLASS64
#else
#define G2M_ELFCLASS ELFCLASS32
#endif

static int g2m_parse_hex(const char **pp, uintptr_t *out)
{
	const char *p = *pp;
	uintptr_t v = 0;
	int any = 0;

	for (;;) {
		unsigned d;

		if (*p >= '0' && *p <= '9')
			d = (unsigned)(*p - '0');
		else if (*p >= 'a' && *p <= 'f')
			d = (unsigned)(*p - 'a' + 10);
		else if (*p >= 'A' && *p <= 'F')
			d = (unsigned)(*p - 'A' + 10);
		else
			break;
		v = (v << 4) | d;
		p++;
		any = 1;
	}
	*pp = p;
	*out = v;
	return any;
}

/* Parse one maps line.  Returns 1 when it has a start/end/offset/path. */
static int g2m_parse_maps_line(const char *line, uintptr_t *start,
			      uintptr_t *end, uintptr_t *offset,
			      char *path, size_t pathsz)
{
	const char *p = line;
	int fields;
	char *out = path;

	if (!g2m_parse_hex(&p, start) || *p != '-')
		return 0;
	p++;
	if (!g2m_parse_hex(&p, end))
		return 0;
	/* perms */
	while (*p == ' ')
		p++;
	for (fields = 0; fields < 4; fields++) {
		if (!*p || *p == '\n')
			return 0;
		p++;
	}
	/* offset */
	while (*p == ' ')
		p++;
	if (!g2m_parse_hex(&p, offset))
		return 0;
	/* dev + inode: skip two more space-separated fields */
	for (fields = 0; fields < 2; fields++) {
		while (*p == ' ')
			p++;
		while (*p && *p != ' ' && *p != '\n')
			p++;
	}
	while (*p == ' ')
		p++;
	while (*p && *p != '\n' && (size_t)(out - path) + 1 < pathsz)
		*out++ = *p++;
	*out = 0;
	return 1;
}

static int g2m_mapping_for(uintptr_t addr, uintptr_t *base_out)
{
	int fd;
	char buf[4096];
	char line[G2M_MAPS_LINE];
	size_t linelen = 0;
	uintptr_t cstart = 0, coff = 0;
	char cpath[G2M_MAPS_PATH] = "";
	int have = 0, pass;

	fd = open("/proc/self/maps", O_RDONLY);
	if (fd < 0)
		return 0;
	for (pass = 0; pass < 2; pass++) {
		ssize_t n;

		lseek(fd, 0, SEEK_SET);
		linelen = 0;
		while ((n = read(fd, buf, sizeof buf)) > 0) {
			ssize_t i;

			for (i = 0; i < n; i++) {
				char c = buf[i];
				uintptr_t start, end, off;
				char path[G2M_MAPS_PATH];

				if (c != '\n') {
					if (linelen + 1 < sizeof line)
						line[linelen++] = c;
					continue;
				}
				line[linelen] = 0;
				linelen = 0;
				if (!g2m_parse_maps_line(line, &start, &end,
							&off, path,
							sizeof path))
					continue;
				if (pass == 0) {
					if (addr >= start && addr < end) {
						size_t plen;

						cstart = start;
						coff = off;
						plen = strlen(path);
						if (plen >= sizeof cpath)
							plen = sizeof cpath - 1;
						memcpy(cpath, path, plen);
						cpath[plen] = 0;
						have = 1;
					}
				} else if (have && off == 0
					   && strcmp(path, cpath) == 0) {
					*base_out = start;
					close(fd);
					return 1;
				}
			}
		}
		if (pass == 0 && !have)
			break;
	}
	close(fd);
	if (have) {
		*base_out = cstart - coff;
		return 1;
	}
	return 0;
}

/* Does the ELF object whose header is at BASE list libc.so.6 in DT_NEEDED? */
static int g2m_object_needs_glibc(uintptr_t base)
{
	const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *)base;
	const ElfW(Phdr) *ph;
	const ElfW(Dyn) *dyn = NULL, *d;
	ElfW(Addr) strtab = 0;
	ElfW(Xword) strsz = 0;
	uintptr_t lo = UINTPTR_MAX, hi = 0;
	uintptr_t st;
	uintptr_t bias;
	int i;

	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0
	    || eh->e_ident[EI_CLASS] != G2M_ELFCLASS
	    || eh->e_phentsize != sizeof(ElfW(Phdr)) || !eh->e_phnum
	    || eh->e_phnum > 128)
		return 0;
	/* The header address is the load bias only for ET_DYN; ET_EXEC
	 * segments are already absolute. */
	bias = eh->e_type == ET_EXEC ? 0 : base;
	ph = (const ElfW(Phdr) *)(base + eh->e_phoff);
	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type == PT_LOAD) {
			uintptr_t start = bias + ph[i].p_vaddr;
			uintptr_t end = start + ph[i].p_memsz;

			if (end < start)
				end = UINTPTR_MAX;
			if (start < lo)
				lo = start;
			if (end > hi)
				hi = end;
		} else if (ph[i].p_type == PT_DYNAMIC) {
			dyn = (const ElfW(Dyn) *)(bias + ph[i].p_vaddr);
		}
	}
	if (!dyn)
		return 0;
	for (d = dyn; d->d_tag != DT_NULL; d++) {
		if (d->d_tag == DT_STRTAB)
			strtab = d->d_un.d_ptr;
		else if (d->d_tag == DT_STRSZ)
			strsz = d->d_un.d_val;
	}
	if (!strtab)
		return 0;
	st = (uintptr_t)strtab;
	if (st < lo || st >= hi) {
		if (st > UINTPTR_MAX - bias)
			return 0;
		st += bias;
		if (st < lo || st >= hi)
			return 0;
	}
	for (d = dyn; d->d_tag != DT_NULL; d++) {
		const char *name;

		if (d->d_tag != DT_NEEDED)
			continue;
		if (strsz && d->d_un.d_val >= strsz)
			continue;
		name = (const char *)(st + d->d_un.d_val);
		if (strcmp(name, "libc.so.6") == 0)
			return 1;
	}
	return 0;
}

static int g2m_caller_is_glibc(uintptr_t address)
{
	uintptr_t base;

	if (!address)
		return 0;
	if (!g2m_mapping_for(address, &base))
		return 0;
	return g2m_object_needs_glibc(base);
}

/*
 * Call sites repeat; cache the answer by return address.  Two threads may
 * classify the same address at once and store the same result.
 */
#define G2M_CLASS_CACHE 256

struct g2m_class_cache {
	uintptr_t address;
	int glibc;
};

static struct g2m_class_cache g2m_class_cache[G2M_CLASS_CACHE];

static int g2m_caller_is_glibc_cached(uintptr_t address)
{
	struct g2m_class_cache *slot =
		&g2m_class_cache[(address >> 4) & (G2M_CLASS_CACHE - 1)];
	int glibc;

	if (__atomic_load_n(&slot->address, __ATOMIC_ACQUIRE) == address)
		return __atomic_load_n(&slot->glibc, __ATOMIC_RELAXED);
	glibc = g2m_caller_is_glibc(address);
	__atomic_store_n(&slot->glibc, glibc, __ATOMIC_RELAXED);
	__atomic_store_n(&slot->address, address, __ATOMIC_RELEASE);
	return glibc;
}

#define G2M_CALLER_IS_GLIBC() \
	g2m_caller_is_glibc_cached((uintptr_t)__builtin_return_address(0))

typedef int (*g2m_clone_fn)(int (*)(void *), void *, int, void *, ...);

static g2m_clone_fn g2m_real_clone_ptr;

/* G2M_DEBUG-gated tracing.  Kept allocation-free and stdio-free: clone()
 * can run in delicate post-fork contexts. */
static char *g2m_log_put(char *p, const char *s)
{
	while (*s)
		*p++ = *s++;
	return p;
}

static char *g2m_log_hex(char *p, unsigned long v)
{
	static const char digits[] = "0123456789abcdef";
	char tmp[2 * sizeof v];
	size_t n = 0;

	do {
		tmp[n++] = digits[v & 0xf];
		v >>= 4;
	} while (v);
	*p++ = '0';
	*p++ = 'x';
	while (n)
		*p++ = tmp[--n];
	return p;
}

static char *g2m_log_dec(char *p, long v)
{
	char tmp[24];
	size_t n = 0;
	unsigned long u;

	if (v < 0) {
		*p++ = '-';
		u = (unsigned long)(-(v + 1)) + 1;
	} else {
		u = (unsigned long)v;
	}
	do {
		tmp[n++] = (char)('0' + u % 10);
		u /= 10;
	} while (u);
	while (n)
		*p++ = tmp[--n];
	return p;
}

static void g2m_clone_log(int glibc_caller, unsigned long flags,
			 void *stack, int *ptid, int *ctid, void *tls,
			 long ret, int err)
{
	char buf[320];
	char *p = buf;

	if (!getenv("G2M_DEBUG"))
		return;
	p = g2m_log_put(p, "g2m clone: pid=");
	p = g2m_log_dec(p, (long)getpid());
	p = g2m_log_put(p, " caller=");
	p = g2m_log_put(p, glibc_caller ? "glibc" : "musl");
	p = g2m_log_put(p, " flags=");
	p = g2m_log_hex(p, flags);
	p = g2m_log_put(p, " stack=");
	p = g2m_log_hex(p, (unsigned long)(uintptr_t)stack);
	p = g2m_log_put(p, " ptid=");
	p = g2m_log_hex(p, (unsigned long)(uintptr_t)ptid);
	p = g2m_log_put(p, " ctid=");
	p = g2m_log_hex(p, (unsigned long)(uintptr_t)ctid);
	p = g2m_log_put(p, " tls=");
	p = g2m_log_hex(p, (unsigned long)(uintptr_t)tls);
	{
		/* The thread pointer lives in %fs on x86-64 and in %gs on
		 * i386 (musl's __get_tp is movl %gs:0 there); word 0 is the
		 * TCB self pointer on both. */
		unsigned long tp = 0;
#if defined(__x86_64__)
		__asm__ volatile ("movq %%fs:0, %0" : "=r" (tp));
#else
		__asm__ volatile ("movl %%gs:0, %0" : "=r" (tp));
#endif
		p = g2m_log_put(p, " tp=");
		p = g2m_log_hex(p, tp);
	}
	p = g2m_log_put(p, " ret=");
	p = g2m_log_dec(p, ret);
	p = g2m_log_put(p, " errno=");
	p = g2m_log_dec(p, err);
	*p++ = '\n';
	(void)write(2, buf, (size_t)(p - buf));
}

static g2m_clone_fn g2m_real_clone(void)
{
	g2m_clone_fn p = __atomic_load_n(&g2m_real_clone_ptr, __ATOMIC_ACQUIRE);

	if (!p) {
		p = (g2m_clone_fn)dlsym(RTLD_NEXT, "clone");
		if (!p)
			abort();
		__atomic_store_n(&g2m_real_clone_ptr, p, __ATOMIC_RELEASE);
	}
	return p;
}

G2M_EXPORT int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...)
{
	va_list ap;
	int *parent_tid = NULL, *child_tid = NULL;
	void *tls = NULL;
	long r;
	int glibc_caller = G2M_CALLER_IS_GLIBC();

	va_start(ap, arg);
	if (glibc_caller) {
		/*
		 * glibc's positional variadic order is parent_tid, tls,
		 * child_tid; a later argument implies the earlier ones.
		 * Read only what the flags can use.
		 */
		int need_ctid = flags
			& (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID);
		int need_tls = flags & CLONE_SETTLS;
		int need_ptid = flags & (CLONE_PARENT_SETTID | CLONE_PIDFD);

		if (need_ctid) {
			parent_tid = va_arg(ap, int *);
			tls = va_arg(ap, void *);
			child_tid = va_arg(ap, int *);
		} else if (need_tls) {
			parent_tid = va_arg(ap, int *);
			tls = va_arg(ap, void *);
		} else if (need_ptid) {
			parent_tid = va_arg(ap, int *);
		}
		va_end(ap);

		if (!fn || !stack) {
			errno = EINVAL;
			return -1;
		}
		r = g2m_clone_raw((unsigned long)flags, stack, parent_tid,
				  child_tid, tls, fn, arg);
		if (r < 0) {
			errno = (int)-r;
			g2m_clone_log(1, (unsigned long)flags, stack,
				      parent_tid, child_tid, tls, r,
				      (int)-r);
			return -1;
		}
		g2m_clone_log(1, (unsigned long)flags, stack, parent_tid,
			      child_tid, tls, r, 0);
		return (int)r;
	}

	/* musl's clone() reads its varargs in this order (and only these). */
	{
		int *ptid = NULL, *ctid = NULL;
		void *mtls = NULL;

		if (flags & (CLONE_PIDFD | CLONE_PARENT_SETTID
			     | CLONE_CHILD_SETTID))
			ptid = va_arg(ap, int *);
		if (flags & CLONE_CHILD_SETTID) {
			mtls = va_arg(ap, void *);
			ctid = va_arg(ap, int *);
		}
		va_end(ap);
		{
			int rc = g2m_real_clone()(fn, stack, flags, arg, ptid,
						  mtls, ctid);
			g2m_clone_log(0, (unsigned long)flags, stack, ptid,
				      ctid, mtls, rc, rc < 0 ? errno : 0);
			return rc;
		}
	}
}
