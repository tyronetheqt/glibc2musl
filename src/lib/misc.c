/*
 * Misc glibc ABI compatibility.
 *
 * The important one here is strerror_r: glibc's strerror_r is the GNU
 * variant (returns char *), while musl's is the POSIX variant (returns int).
 * glibc binaries built with _GNU_SOURCE call strerror_r expecting a pointer,
 * so a preloaded shim has to restore the glibc ABI.  The POSIX variant is
 * exported by glibc as __xpg_strerror_r.
 */
#include "g2m.h"

#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <malloc.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/auxv.h>
#include <sys/stat.h>

extern char **environ;

#ifndef RTLD_DL_SYMENT
#define RTLD_DL_SYMENT 1
#endif
#ifndef RTLD_DL_LINKMAP
#define RTLD_DL_LINKMAP 2
#endif

/* ---- process-wide globals glibc exports ------------------------------ */

G2M_EXPORT void *__libc_stack_end;
G2M_EXPORT char **__libc_argv;
G2M_EXPORT int __libc_argc;
G2M_EXPORT int __libc_enable_secure;
G2M_EXPORT char __libc_single_threaded = 0; /* pessimistic: assume threads */
G2M_EXPORT char **_dl_argv;

/* Minimal debugger interface.  We cannot keep it updated without a real
 * loader, but the symbol must exist for debuggers/profilers to link. */
struct r_debug_g2m {
	int r_version;
	struct link_map *r_map;
	ElfW(Addr) r_brk;
	int r_state;
	ElfW(Addr) r_ldbase;
};
G2M_EXPORT struct r_debug_g2m _r_debug = { 1, 0, 0, 0, 0 };

static void g2m_init(void) __attribute__((constructor(101)));

static void g2m_init(void)
{
	char buf[4096];
	ssize_t n;
	char *p, *end;
	int argc = 0;
	char **argv;

	__libc_enable_secure = (getuid() != geteuid() || getgid() != getegid());

	/* Reconstruct argc/argv for the few libraries that read them. */
	n = 0;
	{
		int fd = open("/proc/self/cmdline", O_RDONLY);
		if (fd >= 0) {
			n = read(fd, buf, sizeof buf - 1);
			close(fd);
		}
	}
	if (n > 0) {
		buf[n] = 0;
		for (p = buf, end = buf + n; p < end; p += strlen(p) + 1)
			argc++;
		argv = calloc((size_t)argc + 1, sizeof(char *));
		if (argv) {
			int i = 0;
			for (p = buf; p < end && i < argc; p += strlen(p) + 1)
				argv[i++] = strdup(p);
			argv[i] = 0;
		}
	} else {
		argc = 0;
		argv = calloc(1, sizeof(char *));
	}
	__libc_argc = argc;
	__libc_argv = argv;
	_dl_argv = argv;
	/* The initial environment block lives at the top of the stack.
	 * environ is a good conservative upper bound for stack checks. */
	__libc_stack_end = (void *)environ;
	if (!__libc_stack_end) __libc_stack_end = __builtin_frame_address(0);
}

/* ---- strerror_r ABI -------------------------------------------------- */

/* musl's headers declare the POSIX variant; use an asm label so both the
 * GNU and POSIX ABIs can be exported from the same translation unit. */
G2M_EXPORT char *g2m_strerror_r(int errnum, char *buf, size_t buflen)
	__asm__("strerror_r");

G2M_EXPORT char *g2m_strerror_r(int errnum, char *buf, size_t buflen)
{
	const char *msg = strerror(errnum);
	size_t len;

	if (!buf || !buflen) return (char *)msg;
	len = strlen(msg);
	if (len < buflen) {
		memcpy(buf, msg, len + 1);
		return buf;
	}
	memcpy(buf, msg, buflen - 1);
	buf[buflen - 1] = 0;
	errno = ERANGE;
	return buf;
}

G2M_EXPORT int g2m_xpg_strerror_r(int errnum, char *buf, size_t buflen)
	__asm__("__xpg_strerror_r");

G2M_EXPORT int g2m_xpg_strerror_r(int errnum, char *buf, size_t buflen)
{
	const char *msg;
	size_t len;

	if (!buf || !buflen) return EINVAL;
	msg = strerror(errnum);
	len = strlen(msg);
	if (len >= buflen) {
		memcpy(buf, msg, buflen - 1);
		buf[buflen - 1] = 0;
		return ERANGE;
	}
	memcpy(buf, msg, len + 1);
	return 0;
}

/* ---- dl* extensions -------------------------------------------------- */

G2M_EXPORT void *__libc_dlopen_mode(const char *name, int mode)
{
	return dlopen(name, mode);
}

G2M_EXPORT void *__libc_dlsym(void *handle, const char *name)
{
	return dlsym(handle, name);
}

G2M_EXPORT int __libc_dlclose(void *handle)
{
	return dlclose(handle);
}

G2M_EXPORT void *dlvsym(void *handle, const char *symbol, const char *version)
{
	(void)version; /* musl has no symbol versions */
	return dlsym(handle, symbol);
}

G2M_EXPORT void *dlmopen(long nsid, const char *file, int mode)
{
	(void)nsid; /* no namespaces: single global namespace */
	return dlopen(file, mode);
}

/*
 * glibc's public x86-64 link_map view, as declared in <link.h>.  musl does
 * not expose its internal dso structures, so dladdr1(RTLD_DL_LINKMAP)
 * fills this snapshot instead.  The l_ld/l_next/l_prev fields are safe
 * values rather than pointers into loader-private memory.
 */
struct g2m_link_map {
	ElfW(Addr) l_addr;
	char *l_name;
	ElfW(Dyn) *l_ld;
	struct g2m_link_map *l_next;
	struct g2m_link_map *l_prev;
};

static struct g2m_link_map g2m_extra;
static char g2m_extra_name[4096];

static int g2m_find_object(struct dl_phdr_info *info, size_t size, void *data)
{
	uintptr_t addr = *(uintptr_t *)data;
	ElfW(Dyn) *dynamic = NULL;
	int found = 0;
	(void)size;

	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start = info->dlpi_addr + ph->p_vaddr;
		if (ph->p_type == PT_DYNAMIC)
			dynamic = (ElfW(Dyn) *)start;
		if (ph->p_type == PT_LOAD && addr >= start
		    && addr < start + ph->p_memsz)
			found = 1;
	}
	if (!found) return 0;

	g2m_extra.l_addr = info->dlpi_addr;
	snprintf(g2m_extra_name, sizeof g2m_extra_name, "%s",
		 info->dlpi_name ? info->dlpi_name : "");
	g2m_extra.l_name = g2m_extra_name;
	g2m_extra.l_ld = dynamic;
	g2m_extra.l_next = NULL;
	g2m_extra.l_prev = NULL;
	return 1;
}

struct g2m_sym_ctx {
	uintptr_t address;
	const char *name;
	const ElfW(Sym) *result;
};

/*
 * Recover the dynamic symbol table entry matching what musl's dladdr()
 * reported.  musl derives dli_saddr directly from st_value, so an exact
 * (st_value, name) match identifies the entry.  All table accesses are
 * bounded by the PT_LOAD segment that contains them.
 */
static int g2m_find_symbol(struct dl_phdr_info *info, size_t size, void *data)
{
	struct g2m_sym_ctx *ctx = data;
	const ElfW(Sym) *symtab = NULL;
	const char *strtab = NULL;
	size_t strsz = 0;
	uintptr_t base = info->dlpi_addr;
	uintptr_t symtab_end = 0, strtab_end = 0;
	uintptr_t target;
	int in_object = 0;
	size_t i;
	(void)size;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start, end;
		if (ph->p_type != PT_LOAD) continue;
		start = base + ph->p_vaddr;
		end = start + ph->p_memsz;
		if (ctx->address >= start && ctx->address < end)
			in_object = 1;
	}
	if (!in_object) return 0;

	{
		const ElfW(Dyn) *dyn = NULL;
		for (i = 0; i < info->dlpi_phnum; i++) {
			const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
			if (ph->p_type == PT_DYNAMIC) {
				dyn = (const ElfW(Dyn) *)(base + ph->p_vaddr);
				break;
			}
		}
		if (!dyn) return 0;
		for (; dyn->d_tag != DT_NULL; dyn++) {
			switch (dyn->d_tag) {
			case DT_SYMTAB:
				symtab = (const ElfW(Sym) *)(base
							    + dyn->d_un.d_ptr);
				break;
			case DT_STRTAB:
				strtab = (const char *)(base
							+ dyn->d_un.d_ptr);
				break;
			case DT_STRSZ:
				strsz = dyn->d_un.d_val;
				break;
			}
		}
	}
	if (!symtab || !strtab) return 0;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start, end;
		if (ph->p_type != PT_LOAD) continue;
		start = base + ph->p_vaddr;
		end = start + ph->p_memsz;
		if ((uintptr_t)symtab >= start && (uintptr_t)symtab < end)
			symtab_end = end;
		if ((uintptr_t)strtab >= start && (uintptr_t)strtab < end)
			strtab_end = end;
	}
	if (!symtab_end || !strtab_end) return 0;
	if (strsz > strtab_end - (uintptr_t)strtab)
		strsz = strtab_end - (uintptr_t)strtab;

	target = ctx->address - base;
	for (i = 0; (uintptr_t)(symtab + i) + sizeof(*symtab) <= symtab_end;
	     i++) {
		const ElfW(Sym) *s = &symtab[i];
		if (s->st_value != target) continue;
		if (s->st_name >= strsz) continue;
		if (strcmp(strtab + s->st_name, ctx->name)) continue;
		ctx->result = s;
		return 1;
	}
	return 0;
}

G2M_EXPORT int dladdr1(const void *addr, Dl_info *info, void **extra, int flags)
{
	int r = dladdr(addr, info);
	if (!r || !extra) return r;

	switch (flags) {
	case RTLD_DL_LINKMAP: {
		uintptr_t a = (uintptr_t)addr;
		g2m_extra.l_addr = 0;
		g2m_extra.l_name = g2m_extra_name;
		g2m_extra.l_ld = NULL;
		g2m_extra.l_next = NULL;
		g2m_extra.l_prev = NULL;
		g2m_extra_name[0] = 0;
		dl_iterate_phdr(g2m_find_object, &a);
		*extra = &g2m_extra;
		break;
	}
	case RTLD_DL_SYMENT: {
		struct g2m_sym_ctx ctx = { (uintptr_t)addr, info->dli_sname,
					   NULL };
		if (ctx.name)
			dl_iterate_phdr(g2m_find_symbol, &ctx);
		*extra = (void *)ctx.result;
		break;
	}
	default:
		/* glibc leaves EXTRA untouched for flags 0 or unknown. */
		break;
	}
	return r;
}

/* ---- getauxval alias ------------------------------------------------- */

G2M_EXPORT unsigned long __getauxval(unsigned long type)
{
	return getauxval(type);
}

/* ---- atfork registration --------------------------------------------- */

G2M_EXPORT int __register_atfork(void (*prepare)(void), void (*parent)(void),
				 void (*child)(void), void *dso_handle)
{
	(void)dso_handle;
	return pthread_atfork(prepare, parent, child);
}

/* ---- thread-local destructors (__cxa_thread_atexit_impl) -------------- */

struct g2m_tls_dtor {
	struct g2m_tls_dtor *next;
	void (*fn)(void *);
	void *obj;
};

static pthread_key_t g2m_tls_key;
static pthread_once_t g2m_tls_once = PTHREAD_ONCE_INIT;

static void g2m_run_tls_dtors(void *p)
{
	struct g2m_tls_dtor *d = p;
	while (d) {
		struct g2m_tls_dtor *next = d->next;
		d->fn(d->obj);
		free(d);
		d = next;
	}
}

static void g2m_make_tls_key(void)
{
	if (pthread_key_create(&g2m_tls_key, g2m_run_tls_dtors) != 0)
		abort();
}

G2M_EXPORT int __cxa_thread_atexit_impl(void (*dtor)(void *), void *obj,
				       void *dso_symbol)
{
	struct g2m_tls_dtor *d;
	(void)dso_symbol;
	pthread_once(&g2m_tls_once, g2m_make_tls_key);
	d = malloc(sizeof *d);
	if (!d) return -1;
	d->fn = dtor;
	d->obj = obj;
	d->next = pthread_getspecific(g2m_tls_key);
	pthread_setspecific(g2m_tls_key, d);
	return 0;
}

G2M_EXPORT int __cxa_thread_atexit(void (*dtor)(void *), void *obj,
				   void *dso_symbol)
{
	return __cxa_thread_atexit_impl(dtor, obj, dso_symbol);
}

/* ---- misc libc internals --------------------------------------------- */

G2M_EXPORT void __libc_freeres(void)
{
}

G2M_EXPORT void __libc_fatal(const char *message)
{
	if (message) {
		write(2, message, strlen(message));
		if (message[0] && message[strlen(message) - 1] != '\n')
			write(2, "\n", 1);
	}
	abort();
}

G2M_EXPORT void __libc_message(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fflush(stderr);
	abort();
}

G2M_EXPORT void __assert_perror_fail(int errnum, const char *file,
				     unsigned int line, const char *func)
{
	fprintf(stderr, "%s:%u: %s: Assertion failed: %s\n",
		file ? file : "?", line, func ? func : "?",
		strerror(errnum));
	abort();
}

G2M_EXPORT char *__xpg_basename(char *path)
{
	char *p;
	if (!path || !*path) return (char *)".";
	p = path + strlen(path) - 1;
	while (p > path && *p == '/') *p-- = 0;
	while (p > path && p[-1] != '/') p--;
	return p;
}

G2M_EXPORT char *canonicalize_file_name(const char *path)
{
	return realpath(path, NULL);
}

G2M_EXPORT char *get_current_dir_name(void)
{
	return getcwd(NULL, 0);
}

G2M_EXPORT long __sysconf(int name)
{
	return sysconf(name);
}

G2M_EXPORT int __getpagesize(void)
{
	return getpagesize();
}

G2M_EXPORT char *__secure_getenv(const char *name)
{
	return secure_getenv(name);
}

G2M_EXPORT int __libc_system(const char *cmd)
{
	return system(cmd);
}
