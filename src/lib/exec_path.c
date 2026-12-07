/*
 * /proc/self/exe compatibility for glibc callers.
 *
 * In ordinary shim mode the process is musl's loader: the loader stub
 * re-execs into /lib/ld-musl-x86_64.so.1 and maps the glibc program on top
 * of it.  The kernel therefore reports musl's loader for /proc/self/exe,
 * while Electron (and other apps) derive their resource directory from
 * that path and look for icudtl.dat in the wrong place.
 *
 * The loader records the real program path in G2M_EXEC_PATH before the
 * re-exec.  This file interposes readlink() and readlinkat() and, for the
 * exact paths /proc/self/exe and /proc/<own-pid>/exe, returns that value to
 * glibc-classified callers.  Everything else is forwarded unchanged to
 * musl, including requests from musl callers.
 *
 * This is a compatibility approximation, not kernel identity: /proc entries
 * for other processes are unchanged and /proc/<pid>/exe for any other pid is
 * never faked.
 *
 * The exec family is redirected as well.  Electron child processes re-exec
 * /proc/self/exe; without help the new program's pathname (and therefore its
 * $ORIGIN in the loader) is /proc/self, so bundled libraries next to the
 * application are not found.  For glibc callers,
 * execve/execv/execvp/execvpe/execveat are given G2M_EXEC_PATH instead when
 * the pathname is exactly one of the /proc exe paths.  If the loader
 * recorded no path (for example --native/bwrap runs, where this loader stub
 * is not in the exec chain and /proc/self/exe already names the real main
 * executable), the kernel's own /proc/self/exe target is used instead.
 * fexecve and execveat with AT_EMPTY_PATH (or a relative pathname) are
 * forwarded unchanged because there is no absolute pathname to rewrite.
 *
 * ARGV IS NEVER MODIFIED, including argv[0].  Applications inspect argv[0]
 * and may rely on it being the literal string they passed, so the redirect
 * changes only the file that is executed.  In particular, when a caller
 * passes /proc/self/exe as both pathname and argv[0], argv[0] stays literal.
 * (musl derives the main program's $ORIGIN from argv[0] when the loader is
 * invoked directly, so such a caller can still see $ORIGIN=/proc/self; this
 * is the documented cost of not rewriting application-visible arguments.)
 *
 * Caller classification follows the technique used by pthread_object.c and
 * regex_compat.c: the containing ELF object counts as glibc when its
 * DT_NEEDED lists libc.so.6.  The object is located through /proc/self/maps
 * and the mapped ELF headers rather than dl_iterate_phdr, because the
 * latter takes the loader rwlock, which musl may hold while calling
 * readlink during dlopen.  Results are cached per return address.
 *
 * Known limit: a call that originates inside glibc's own libc.so.6 (rather
 * than in the program or a glibc library) is classified as musl, because
 * libc.so.6 does not list itself in DT_NEEDED.  Such internal calls use
 * hidden symbols and normally do not reach this interposer.
 */
#include "g2m.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* ---- real musl entry points ----------------------------------------- */

static void *g2m_readlink_sym;
static void *g2m_readlinkat_sym;

/*
 * RTLD_NEXT skips this shim, so these are musl's implementations.  Pointer
 * stores are idempotent and a resolved slot is never cleared, so concurrent
 * first calls are safe.
 */
static void *g2m_next_sym(void *volatile *slot, const char *name)
{
	void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);

	if (!p) {
		p = dlsym(RTLD_NEXT, name);
		if (p)
			__atomic_store_n(slot, p, __ATOMIC_RELEASE);
	}
	return p;
}

/* ---- caller ABI identification -------------------------------------- */

#define G2M_MAPS_LINE 512
#define G2M_MAPS_PATH 192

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

/* Parse one /proc/self/maps line: START-END PERMS OFFSET DEV INODE PATH. */
static int g2m_parse_maps_line(const char *line, uintptr_t *start,
			      uintptr_t *end, uintptr_t *offset,
			      char *path, size_t pathsz)
{
	const char *p = line;
	char *out = path;
	int fields;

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
	/* dev and inode */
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

/*
 * Find the file mapping containing ADDR and its ELF load base by reading
 * /proc/self/maps.  Returns 0 for anonymous mappings (stacks, JIT, vdso),
 * non-ELF files, or when /proc is unavailable; those callers count as musl.
 */
static int g2m_mapping_for(uintptr_t addr, uintptr_t *base_out)
{
	int fd;
	char buf[4096];
	char line[G2M_MAPS_LINE];
	size_t linelen = 0;
	uintptr_t hit_start = 0, hit_off = 0;
	char hit_path[G2M_MAPS_PATH] = "";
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
						size_t plen = strlen(path);

						hit_start = start;
						hit_off = off;
						if (plen >= sizeof hit_path)
							plen = sizeof hit_path - 1;
						memcpy(hit_path, path, plen);
						hit_path[plen] = 0;
						have = 1;
					}
				} else if (have && off == 0
					   && strcmp(path, hit_path) == 0) {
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
	if (have && hit_path[0] == '/') {
		*base_out = hit_start - hit_off;
		return 1;
	}
	return 0;
}

/* Does the ELF object whose header is at BASE list libc.so.6 in DT_NEEDED? */
static int g2m_object_needs_glibc(uintptr_t base)
{
	const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
	const Elf64_Phdr *ph;
	const Elf64_Dyn *dyn = NULL, *d;
	Elf64_Addr strtab = 0;
	Elf64_Xword strsz = 0;
	uintptr_t lo = UINTPTR_MAX, hi = 0;
	uintptr_t st;
	uintptr_t bias;
	int i;

	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0
	    || eh->e_ident[EI_CLASS] != ELFCLASS64
	    || eh->e_phentsize != sizeof(Elf64_Phdr) || !eh->e_phnum
	    || eh->e_phnum > 128)
		return 0;
	/* The header address is the load bias only for ET_DYN; ET_EXEC
	 * segments are already absolute. */
	bias = eh->e_type == ET_EXEC ? 0 : base;
	ph = (const Elf64_Phdr *)(base + eh->e_phoff);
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
			dyn = (const Elf64_Dyn *)(bias + ph[i].p_vaddr);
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
 * Call sites repeat; cache the answer per return address.  Two threads may
 * classify the same address at once and store the same result.
 */
#define G2M_CLASS_CACHE 128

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

/* ---- path matching --------------------------------------------------- */

/* True for exactly /proc/self/exe or /proc/<this pid>/exe. */
static int g2m_is_own_exe_path(const char *path)
{
	char own[48];
	char pid[16];
	unsigned long v;
	size_t n = 0, i;
	size_t plen;

	if (!path)
		return 0;
	if (strcmp(path, "/proc/self/exe") == 0)
		return 1;
	v = (unsigned long)getpid();
	do {
		pid[n++] = (char)('0' + v % 10);
		v /= 10;
	} while (v && n < sizeof pid);
	/* pid is reversed; build the expected path forward. */
	{
		static const char prefix[] = "/proc/";
		static const char suffix[] = "/exe";
		size_t k = 0;

		if (sizeof own < sizeof prefix + n + sizeof suffix)
			return 0;
		memcpy(own, prefix, sizeof prefix - 1);
		k = sizeof prefix - 1;
		for (i = n; i > 0; i--)
			own[k++] = pid[i - 1];
		memcpy(own + k, suffix, sizeof suffix);
		plen = k + sizeof suffix - 1;
	}
	return strlen(path) == plen && memcmp(path, own, plen) == 0;
}

/* ---- interposers ----------------------------------------------------- */

/*
 * Return the recorded program path for a matching request from a glibc
 * caller, with readlink's semantics: at most BUFSIZ bytes, never a NUL
 * terminator, return value is the number of bytes stored.  Returns -1 when
 * the request should be forwarded to musl instead.
 */
static ssize_t g2m_exe_readlink(const char *path, char *buf, size_t bufsiz,
			       uintptr_t ra)
{
	const char *target = getenv("G2M_EXEC_PATH");
	size_t len;

	if (!buf || bufsiz == 0 || !target || target[0] != '/')
		return -1;
	if (!g2m_is_own_exe_path(path))
		return -1;
	if (!g2m_caller_is_glibc_cached(ra))
		return -1;
	len = strlen(target);
	if (len > bufsiz)
		len = bufsiz;
	memcpy(buf, target, len);
	return (ssize_t)len;
}

G2M_EXPORT ssize_t readlink(const char *path, char *buf, size_t bufsiz)
{
	typedef ssize_t (*g2m_readlink_fn)(const char *, char *, size_t);
	ssize_t r = g2m_exe_readlink(path, buf, bufsiz,
				    (uintptr_t)__builtin_return_address(0));
	g2m_readlink_fn real;

	if (r >= 0)
		return r;
	real = (g2m_readlink_fn)g2m_next_sym(&g2m_readlink_sym, "readlink");
	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(path, buf, bufsiz);
}

G2M_EXPORT ssize_t readlinkat(int dirfd, const char *path, char *buf,
			      size_t bufsiz)
{
	typedef ssize_t (*g2m_readlinkat_fn)(int, const char *, char *, size_t);
	ssize_t r = g2m_exe_readlink(path, buf, bufsiz,
				    (uintptr_t)__builtin_return_address(0));
	g2m_readlinkat_fn real;

	if (r >= 0)
		return r;
	real = (g2m_readlinkat_fn)g2m_next_sym(&g2m_readlinkat_sym,
					      "readlinkat");
	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(dirfd, path, buf, bufsiz);
}

/* ---- exec family ----------------------------------------------------- */

static void *g2m_execve_sym;
static void *g2m_execv_sym;
static void *g2m_execvp_sym;
static void *g2m_execvpe_sym;
static void *g2m_execveat_sym;
static void *g2m_fexecve_sym;

static ssize_t g2m_next_readlink(const char *path, char *buf, size_t bufsiz)
{
	typedef ssize_t (*g2m_readlink_fn)(const char *, char *, size_t);
	g2m_readlink_fn real = (g2m_readlink_fn)g2m_next_sym(
		&g2m_readlink_sym, "readlink");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(path, buf, bufsiz);
}

/*
 * Return the pathname to execute.  For a matching /proc exe request from a
 * glibc caller this is G2M_EXEC_PATH, or - when the loader recorded none -
 * the kernel's own /proc/self/exe target.  The fallback covers --native /
 * bwrap runs, where this loader stub is not in the exec chain and
 * /proc/self/exe is already the real main executable.  BUF belongs to the
 * caller and only holds the fallback value.  ARGV is never consulted or
 * modified.
 */
static const char *g2m_redirect_path(const char *path, uintptr_t ra,
				     char *buf, size_t bufsz)
{
	const char *target = getenv("G2M_EXEC_PATH");
	ssize_t n;

	if (!path || !g2m_is_own_exe_path(path))
		return path;
	if (!g2m_caller_is_glibc_cached(ra))
		return path;
	if (target && target[0] == '/')
		return target;
	n = g2m_next_readlink(path, buf, bufsz);
	if (n <= 0 || (size_t)n >= bufsz)
		return path;
	buf[n] = 0;
	return buf[0] == '/' ? buf : path;
}

G2M_EXPORT int execve(const char *path, char *const argv[],
		      char *const envp[])
{
	typedef int (*g2m_execve_fn)(const char *, char *const[],
				    char *const[]);
	char pathbuf[PATH_MAX];
	const char *newpath = g2m_redirect_path(
		path, (uintptr_t)__builtin_return_address(0),
		pathbuf, sizeof pathbuf);
	g2m_execve_fn real =
		(g2m_execve_fn)g2m_next_sym(&g2m_execve_sym, "execve");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(newpath, argv, envp);
}

G2M_EXPORT int execv(const char *path, char *const argv[])
{
	typedef int (*g2m_execv_fn)(const char *, char *const[]);
	char pathbuf[PATH_MAX];
	const char *newpath = g2m_redirect_path(
		path, (uintptr_t)__builtin_return_address(0),
		pathbuf, sizeof pathbuf);
	g2m_execv_fn real = (g2m_execv_fn)g2m_next_sym(&g2m_execv_sym, "execv");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(newpath, argv);
}

G2M_EXPORT int execvp(const char *file, char *const argv[])
{
	typedef int (*g2m_execvp_fn)(const char *, char *const[]);
	char pathbuf[PATH_MAX];
	const char *newpath = g2m_redirect_path(
		file, (uintptr_t)__builtin_return_address(0),
		pathbuf, sizeof pathbuf);
	g2m_execvp_fn real =
		(g2m_execvp_fn)g2m_next_sym(&g2m_execvp_sym, "execvp");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(newpath, argv);
}

G2M_EXPORT int execvpe(const char *file, char *const argv[],
		       char *const envp[])
{
	typedef int (*g2m_execvpe_fn)(const char *, char *const[],
				     char *const[]);
	char pathbuf[PATH_MAX];
	const char *newpath = g2m_redirect_path(
		file, (uintptr_t)__builtin_return_address(0),
		pathbuf, sizeof pathbuf);
	g2m_execvpe_fn real =
		(g2m_execvpe_fn)g2m_next_sym(&g2m_execvpe_sym, "execvpe");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(newpath, argv, envp);
}

G2M_EXPORT int execveat(int dirfd, const char *path, char *const argv[],
			char *const envp[], int flags)
{
	typedef int (*g2m_execveat_fn)(int, const char *, char *const[],
				      char *const[], int);
	char pathbuf[PATH_MAX];
	const char *newpath = path;
	g2m_execveat_fn real;

	/* Relative names depend on DIRFD and an empty pathname is an fd
	 * reference; neither can be identified as /proc/<pid>/exe. */
	if (path && path[0] == '/' && !(flags & AT_EMPTY_PATH))
		newpath = g2m_redirect_path(
			path, (uintptr_t)__builtin_return_address(0),
			pathbuf, sizeof pathbuf);
	real = (g2m_execveat_fn)g2m_next_sym(&g2m_execveat_sym,
					   "execveat");
	if (!real) {
		/* musl 1.2.6 does not export execveat; the kernel entry
		 * point is still available. */
#ifdef SYS_execveat
		return (int)syscall(SYS_execveat, dirfd, newpath, argv,
				    envp, flags);
#else
		errno = ENOSYS;
		return -1;
#endif
	}
	return real(dirfd, newpath, argv, envp, flags);
}

G2M_EXPORT int fexecve(int fd, char *const argv[], char *const envp[])
{
	typedef int (*g2m_fexecve_fn)(int, char *const[], char *const[]);
	g2m_fexecve_fn real =
		(g2m_fexecve_fn)g2m_next_sym(&g2m_fexecve_sym, "fexecve");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(fd, argv, envp);
}
