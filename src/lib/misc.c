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
#include <stdatomic.h>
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
#ifndef LM_ID_BASE
#define LM_ID_BASE 0
#endif
#ifndef LM_ID_NEWLM
#define LM_ID_NEWLM -1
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
	int known;

	/*
	 * musl's strerror indexes its table by code, so negative values
	 * must not reach it.  It also returns the same catch-all text for
	 * every unknown code as for 0; glibc's __strerror_r formats those
	 * into buf and reports EINVAL.
	 */
	if (errnum == 0) {
		msg = strerror(0);
		known = 1;
	} else if (errnum > 0) {
		msg = strerror(errnum);
		known = strcmp(msg, strerror(0)) != 0;
	} else {
		msg = NULL;
		known = 0;
	}
	if (!known) {
		if (buf != NULL && buflen > 0)
			snprintf(buf, buflen, "Unknown error %d", errnum);
		return EINVAL;
	}
	/* glibc returns ERANGE for a known code with no room at all. */
	if (buf == NULL || buflen == 0)
		return ERANGE;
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
	if (nsid == LM_ID_BASE)
		return dlopen(file, mode);

	/*
	 * musl has a single global namespace.  Do not pretend that a
	 * private namespace exists: loading the object into the base
	 * namespace and returning its handle would not isolate it.
	 * musl exposes no supported way to set its dlerror state, so the
	 * rejection is reported through errno (the return value is NULL).
	 */
	errno = (nsid == LM_ID_NEWLM) ? ENOSYS : EINVAL;
	return NULL;
}

/*
 * dladdr1(RTLD_DL_LINKMAP) support.
 *
 * The loader does not expose a link_map for an arbitrary loaded object.
 * dlopen() is not an address query: even with RTLD_NOLOAD it can process
 * dependencies, queue constructors for an existing but unconstructed DSO,
 * redo lazy relocations and touch the filesystem.  Instead, keep an
 * immutable snapshot of the public link_map prefix per object, keyed by
 * the object's program headers.  musl never unmaps objects after
 * dlclose(), so a published entry, its key and its copied name stay valid
 * for the life of the process.  Entries are never freed or reused.
 *
 * dladdr() reports dli_fbase as the object's mapping start (p->map),
 * which can differ from link_map.l_addr (the load bias), so objects are
 * matched by address range and l_addr comes from dl_iterate_phdr's
 * dlpi_addr.  l_next/l_prev stay NULL: these snapshots are not a
 * traversal of musl's loader list.
 */
struct g2m_object {
	uintptr_t address;
	uintptr_t base;
	const ElfW(Phdr) *phdr;
	const char *name;
	ElfW(Dyn) *dynamic;
	int found;
};

static int g2m_find_object(struct dl_phdr_info *info, size_t size, void *data)
{
	struct g2m_object *o = data;
	ElfW(Dyn) *dynamic = NULL;
	int in_object = 0;
	(void)size;

	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start;

		if (ph->p_type == PT_DYNAMIC)
			dynamic = (ElfW(Dyn) *)(info->dlpi_addr + ph->p_vaddr);
		if (ph->p_type != PT_LOAD) continue;
		start = info->dlpi_addr + ph->p_vaddr;
		if (o->address >= start && o->address < start + ph->p_memsz)
			in_object = 1;
	}
	if (!in_object) return 0;

	o->base = info->dlpi_addr;
	o->phdr = info->dlpi_phdr;
	o->name = info->dlpi_name ? info->dlpi_name : "";
	o->dynamic = dynamic;
	o->found = 1;
	return 1;
}

struct g2m_map_entry {
	struct link_map map;
	struct g2m_map_entry *next;
	const ElfW(Phdr) *key;
	char name[];
};

/*
 * Published entries are immutable and live for the process lifetime
 * (musl never unmaps objects), so the head only ever grows into a longer
 * list.  That makes compare-exchange publication safe: there is no ABA,
 * no reclamation and no lock to inherit across fork.
 */
static _Atomic(struct g2m_map_entry *) g2m_map_entries;

static struct g2m_map_entry *g2m_find_map(struct g2m_map_entry *head,
					 const ElfW(Phdr) *key)
{
	for (; head; head = head->next)
		if (head->key == key) return head;
	return NULL;
}

static struct link_map *g2m_snapshot_link_map(const struct g2m_object *o)
{
	struct g2m_map_entry *head, *e, *found;
	size_t len;

	head = atomic_load_explicit(&g2m_map_entries, memory_order_acquire);
	found = g2m_find_map(head, o->phdr);
	if (found) return &found->map;

	/* Build the candidate privately, outside any synchronization. */
	len = strlen(o->name);
	e = malloc(sizeof *e + len + 1);
	if (!e) return NULL;
	e->key = o->phdr;
	e->map.l_addr = o->base;
	e->map.l_name = e->name;
	e->map.l_ld = o->dynamic;
	e->map.l_next = NULL;
	e->map.l_prev = NULL;
	memcpy(e->name, o->name, len + 1);

	for (;;) {
		e->next = head;
		if (atomic_compare_exchange_weak_explicit(
			    &g2m_map_entries, &head, e,
			    memory_order_acq_rel, memory_order_acquire))
			return &e->map;
		found = g2m_find_map(head, o->phdr);
		if (found) {
			/* Another thread published the same key; ours is
			 * still private and was never visible. */
			free(e);
			return &found->map;
		}
	}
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
		struct g2m_object o;

		memset(&o, 0, sizeof o);
		o.address = (uintptr_t)addr;
		dl_iterate_phdr(g2m_find_object, &o);
		*extra = o.found ? g2m_snapshot_link_map(&o) : NULL;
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
	if (pthread_setspecific(g2m_tls_key, d) != 0) {
		int save = errno;

		free(d);
		errno = save;
		return -1;
	}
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
