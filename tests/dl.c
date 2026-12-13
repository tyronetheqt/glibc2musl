/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAIL: %s\n", what);
		failures++;
	}
}

/* Find the loaded object whose PT_LOAD segments contain ADDRESS.  The
 * reported base is dlpi_addr (the load bias), not dladdr's dli_fbase. */
struct object {
	uintptr_t address;
	uintptr_t base;
	const char *name;
	int found;
};

static int object_cb(struct dl_phdr_info *info, size_t size, void *data)
{
	struct object *o = data;
	(void)size;

	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start;

		if (ph->p_type != PT_LOAD) continue;
		start = info->dlpi_addr + ph->p_vaddr;
		if (o->address >= start && o->address < start + ph->p_memsz) {
			o->base = info->dlpi_addr;
			o->name = info->dlpi_name ? info->dlpi_name : "";
			o->found = 1;
			return 1;
		}
	}
	return 0;
}

static int count_cb(struct dl_phdr_info *info, size_t size, void *data)
{
	int *n = data;
	(void)info;
	(void)size;
	(*n)++;
	return 0;
}

static int object_count(void)
{
	int n = 0;
	dl_iterate_phdr(count_cb, &n);
	return n;
}

/* One address inside every PT_LOAD segment of every loaded object. */
struct seg_list {
	uintptr_t addr[256];
	size_t n;
};

static int seg_cb(struct dl_phdr_info *info, size_t size, void *data)
{
	struct seg_list *s = data;

	(void)size;
	for (int i = 0; i < info->dlpi_phnum && s->n < 256; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		if (ph->p_type != PT_LOAD || !ph->p_memsz)
			continue;
		s->addr[s->n++] = info->dlpi_addr + ph->p_vaddr;
	}
	return 0;
}

extern unsigned long g2m_test_find_cache_allocations(void);

/*
 * _dl_find_object keeps every answer it ever published: callers may hold
 * the returned link map, so entries cannot be freed.  Without the full
 * list, an address evicted from the small hot set was allocated again on
 * its next call, leaking one entry per call.  Exercise more distinct
 * segments than hot-set slots and check the allocation count stops
 * growing.
 */
static void test_find_object_cache(void)
{
	unsigned long (*allocations)(void) = (unsigned long (*)(void))
		dlsym(RTLD_DEFAULT, "g2m_test_find_cache_allocations");
	struct seg_list s;
	struct dl_find_object r;
	unsigned long before, after;
	int round, i, misses = 0;

	if (allocations == NULL) {
		puts("NOTE: g2m_test_find_cache_allocations not exported");
		return;
	}
	memset(&s, 0, sizeof s);
	dl_iterate_phdr(seg_cb, &s);
	if (s.n <= 8) {
		puts("NOTE: fewer than 9 PT_LOAD segments, cache bound not "
		     "exercised");
		return;
	}
	for (i = 0; i < (int)s.n; i++)
		check(_dl_find_object((void *)s.addr[i], &r) == 0,
		      "_dl_find_object(segment)");
	before = allocations();
	for (round = 0; round < 100; round++)
		for (i = 0; i < (int)s.n; i++)
			if (_dl_find_object((void *)s.addr[i], &r) != 0)
				misses++;
	after = allocations();
	check(misses == 0, "_dl_find_object(segment) repeated");
	check(after == before,
	      "_dl_find_object cache does not reallocate known segments");
}

/*
 * The link map returned by _dl_find_object must stay valid after the next
 * call: entries are published once and never overwritten.  A fresh thread
 * starts with an empty cache, so its first call takes the miss path, which
 * used to hand back the thread-local staging map that the next call
 * overwrites.
 */
struct find_stability {
	int calls_ok;
	int stable;
};

int main(void);

static void *find_stability_thread(void *arg)
{
	struct find_stability *s = arg;
	struct dl_find_object r1, r2;
	void *other = dlsym(RTLD_DEFAULT, "strlen");
	char saved[256];

	if (other == NULL || _dl_find_object((void *)main, &r1) != 0
	    || r1.dlfo_link_map == NULL)
		return NULL;
	snprintf(saved, sizeof saved, "%s",
		 r1.dlfo_link_map->l_name ? r1.dlfo_link_map->l_name : "");
	s->calls_ok = 1;
	if (_dl_find_object(other, &r2) != 0
	    || r2.dlfo_link_map == NULL)
		return NULL;
	s->stable = r1.dlfo_link_map->l_name != NULL
		    && strcmp(r1.dlfo_link_map->l_name, saved) == 0;
	return NULL;
}

static void test_find_object_stability(void)
{
	pthread_t t;
	struct find_stability s = { 0, 0 };

	if (pthread_create(&t, NULL, find_stability_thread, &s) != 0) {
		puts("NOTE: cannot create a thread for _dl_find_object test");
		return;
	}
	pthread_join(t, NULL);
	check(s.calls_ok, "_dl_find_object in a fresh thread");
	check(s.stable, "_dl_find_object link map survives the next call");
}

static struct link_map *check_link_map(const char *what, void *addr)
{
	Dl_info info;
	void *extra = NULL;
	struct link_map *lm;
	struct object o;
	char msg[256];

	memset(&info, 0, sizeof info);
	memset(&o, 0, sizeof o);
	o.address = (uintptr_t)addr;
	snprintf(msg, sizeof msg, "dladdr1(%s, RTLD_DL_LINKMAP)", what);
	check(dladdr1(addr, &info, &extra, RTLD_DL_LINKMAP) != 0, msg);
	snprintf(msg, sizeof msg, "dladdr1(%s) returned a link_map", what);
	check(extra != 0, msg);
	lm = extra;
	if (!lm) return 0;

	dl_iterate_phdr(object_cb, &o);
	snprintf(msg, sizeof msg, "%s is in a dl_iterate_phdr object", what);
	check(o.found, msg);
	if (o.found) {
		snprintf(msg, sizeof msg,
			 "%s link_map l_addr matches the load bias", what);
		check((uintptr_t)lm->l_addr == o.base, msg);
		snprintf(msg, sizeof msg,
			 "%s link_map l_name matches the object path", what);
		check(lm->l_name && strcmp(lm->l_name, o.name) == 0, msg);
	}
	return lm;
}

static int write_file(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");
	int ok;

	if (!f)
		return -1;
	ok = fputs(text, f) >= 0;
	if (fclose(f) != 0)
		ok = 0;
	return ok ? 0 : -1;
}

/* Compile SRC into the shared object SO; 0 on success.  Probe the compiler
 * that built this tree first, then the usual names, like tests/init_args.c. */
static int build_fixture(const char *src, const char *so)
{
	const char *envcc = getenv("CC");
	const char *candidates[5];
	size_t n = 0, i;

	if (envcc && *envcc && !strchr(envcc, ' '))
		candidates[n++] = envcc;
	candidates[n++] = "cc";
	candidates[n++] = "gcc";
	candidates[n++] = "x86_64-pc-linux-musl-gcc";
	candidates[n] = NULL;

	for (i = 0; i < n; i++) {
		char *const args[] = {
			(char *)candidates[i], (char *)"-shared",
			(char *)"-fPIC", (char *)"-O2", (char *)"-o",
			(char *)so, (char *)src, NULL
		};
		pid_t pid = fork();
		int st = 0;

		if (pid < 0)
			continue;
		if (pid == 0) {
			execvp(args[0], args);
			_exit(127);
		}
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
		if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
			return 0;
	}
	return -1;
}

/*
 * The caller of dlsym() must be code in this DSO, so the lookup of
 * RTLD_NEXT starts after the last-loaded object.  The volatile store after
 * the call keeps the compiler from turning it into a tail call, which
 * would make the caller the executable again.
 */
static const char next_fixture_src[] =
	"#include <dlfcn.h>\n"
	"int g2m_dso_marker(void) { return 42; }\n"
	"static volatile int g2m_sink;\n"
	"void *g2m_dso_next(const char *name)\n"
	"{\n"
	"	void *p = dlsym(RTLD_NEXT, name);\n"
	"	g2m_sink = p != 0;\n"
	"	return p;\n"
	"}\n";

int main(void)
{
	Dl_info info;
	void *extra = 0;
	void *h;
	struct dl_find_object r;
	struct link_map *lm = 0;
	struct link_map *main_map, *main_map2;
	char origin[PATH_MAX];
	long lmid = -1;
	Dl_serinfo counts;
	Dl_serinfo *ser;
	const ElfW(Phdr) *ph = 0;
	size_t tls_modid = (size_t)-1;
	void *tls_data = (void *)-1;
	void *sym, *vsym;
	int n;

	/* A function in this executable has a stable, per-object link map. */
	main_map = check_link_map("main", (void *)main);
	main_map2 = check_link_map("main again", (void *)main);
	check(main_map && main_map2 && main_map == main_map2,
	      "dladdr1(main) link_map is stable across lookups");
	if (main_map)
		printf("dl: main link_map load bias is %s\n",
		       main_map->l_addr ? "nonzero (PIE/ET_DYN)"
					: "zero (ET_EXEC)");

	memset(&info, 0, sizeof info);
	extra = 0;
	check(dladdr1((void *)malloc, &info, &extra, RTLD_DL_SYMENT) != 0,
	      "dladdr1(malloc, RTLD_DL_SYMENT)");
	check(info.dli_sname && strcmp(info.dli_sname, "malloc") == 0,
	      "dladdr1(malloc) names malloc");
	check(extra != 0, "dladdr1(malloc) returned a symbol entry");

	/* dlmopen(LM_ID_BASE) is plain dlopen. */
	h = dlmopen(LM_ID_BASE, "libm.so.6", RTLD_LAZY);
	check(h != 0, "dlmopen(LM_ID_BASE, libm.so.6)");
	if (h) dlclose(h);

	/* A new namespace is not supported: it must fail rather than load
	 * the object into the base namespace. */
	{
		const char *dir = getenv("G2M_LIBDIR");
		char fresh[PATH_MAX];
		const char *lib = 0;

		if (dir && *dir) {
			snprintf(fresh, sizeof fresh, "%s/libsigsegv.so.2",
				 dir);
			if (access(fresh, R_OK) == 0) lib = fresh;
		}
		if (lib) {
			h = dlopen(lib, RTLD_NOLOAD | RTLD_LAZY);
			check(h == 0, "dlmopen fixture starts unloaded");
			if (h) dlclose(h);
			else dlerror();

			errno = 0;
			h = dlmopen(LM_ID_NEWLM, lib, RTLD_LAZY);
			check(h == 0, "dlmopen(LM_ID_NEWLM) fails");
			if (h) dlclose(h);
			else check(errno == ENOSYS,
				   "dlmopen(LM_ID_NEWLM) sets ENOSYS");

			h = dlopen(lib, RTLD_NOLOAD | RTLD_LAZY);
			check(h == 0,
			      "dlmopen(LM_ID_NEWLM) did not load into base");
			if (h) dlclose(h);
			else dlerror();
		} else {
			puts("NOTE: no unloaded fixture library for dlmopen");
		}
	}

	errno = 0;
	h = dlmopen(12345, "libm.so.6", RTLD_LAZY);
	check(h == 0, "dlmopen(invalid namespace) fails");
	if (h) dlclose(h);
	else check(errno == EINVAL,
		   "dlmopen(invalid namespace) sets EINVAL");

	memset(&r, 0, sizeof r);
	check(_dl_find_object((void *)main, &r) == 0, "_dl_find_object(main)");
	check(r.dlfo_map_start && r.dlfo_map_end,
	      "_dl_find_object(main) map bounds");
	if (r.dlfo_eh_frame) puts("dl: eh_frame found");

	test_find_object_cache();
	test_find_object_stability();

	h = dlopen(NULL, RTLD_LAZY);
	check(h != 0, "dlopen(NULL)");
	if (h) {
		lm = 0;
		check(dlinfo(h, RTLD_DI_LINKMAP, &lm) == 0,
		      "dlinfo(RTLD_DI_LINKMAP)");
		check(lm && lm->l_name, "dlinfo(RTLD_DI_LINKMAP) l_name");

		origin[0] = 0;
		check(dlinfo(h, RTLD_DI_ORIGIN, origin) == 0,
		      "dlinfo(RTLD_DI_ORIGIN)");
		check(origin[0] != 0, "dlinfo(RTLD_DI_ORIGIN) filled a path");

		lmid = -1;
		check(dlinfo(h, RTLD_DI_LMID, &lmid) == 0,
		      "dlinfo(RTLD_DI_LMID)");
		check(lmid == LM_ID_BASE,
		      "dlinfo(RTLD_DI_LMID) == LM_ID_BASE");

		errno = 0;
		check(dlinfo(h, 9999, &lmid) == -1 && errno == EINVAL,
		      "dlinfo(unknown request) fails with EINVAL");

		memset(&counts, 0, sizeof counts);
		check(dlinfo(h, RTLD_DI_SERINFOSIZE, &counts) == 0,
		      "dlinfo(RTLD_DI_SERINFOSIZE)");
		check(counts.dls_cnt >= 1 && counts.dls_size >= sizeof counts,
		      "dlinfo(RTLD_DI_SERINFOSIZE) counts");
		ser = calloc(1, counts.dls_size);
		check(ser != 0, "calloc(serinfo)");
		if (ser) {
			ser->dls_cnt = counts.dls_cnt;
			ser->dls_size = counts.dls_size;
			check(dlinfo(h, RTLD_DI_SERINFO, ser) == 0,
			      "dlinfo(RTLD_DI_SERINFO)");
			check(ser->dls_cnt == 1
			      && ser->dls_serpath[0].dls_name
			      && ser->dls_serpath[0].dls_name[0],
			      "dlinfo(RTLD_DI_SERINFO) entry");
			free(ser);
		}

		n = dlinfo(h, RTLD_DI_PHDR, &ph);
		check(n > 0 && ph != 0, "dlinfo(RTLD_DI_PHDR)");

		errno = 0;
		n = dlinfo(h, RTLD_DI_TLS_MODID, &tls_modid);
		check(n == 0 ? tls_modid == 0
			     : (n == -1 && errno == EINVAL),
		      "dlinfo(RTLD_DI_TLS_MODID) is honest");
		errno = 0;
		n = dlinfo(h, RTLD_DI_TLS_DATA, &tls_data);
		check(n == 0 ? tls_data == 0
			     : (n == -1 && errno == EINVAL),
		      "dlinfo(RTLD_DI_TLS_DATA) is honest");

		dlclose(h);
	}

	lm = 0;
	check(dlinfo(RTLD_DEFAULT, RTLD_DI_LINKMAP, &lm) == 0 && lm
	      && lm->l_name,
	      "dlinfo(RTLD_DEFAULT, RTLD_DI_LINKMAP)");
	/* The RTLD_DEFAULT map is cached and immutable: repeated calls return
	 * the same entry with the same name pointer. */
	{
		struct link_map *a = 0, *b = 0, *c = 0;
		char *name;

		check(dlinfo(RTLD_DEFAULT, RTLD_DI_LINKMAP, &a) == 0 && a,
		      "dlinfo(RTLD_DEFAULT) cached map");
		check(dlinfo(RTLD_DEFAULT, RTLD_DI_LINKMAP, &b) == 0 && b,
		      "dlinfo(RTLD_DEFAULT) second lookup");
		check(a && a == b, "dlinfo(RTLD_DEFAULT) map is stable");
		if (a && b) {
			name = a->l_name;
			check(dlinfo(RTLD_DEFAULT, RTLD_DI_ORIGIN, origin) == 0,
			      "dlinfo(RTLD_DEFAULT, RTLD_DI_ORIGIN)");
			check(dlinfo(RTLD_DEFAULT, RTLD_DI_LINKMAP, &c) == 0
			      && c == a && c->l_name == name,
			      "dlinfo(RTLD_DEFAULT) name is not overwritten");
		}
	}
	/* ORIGIN writes a bounded, NUL-terminated string. */
	{
		char full[PATH_MAX];

		memset(full, 'X', sizeof full);
		check(dlinfo(RTLD_DEFAULT, RTLD_DI_ORIGIN, full) == 0,
		      "dlinfo(RTLD_DEFAULT, RTLD_DI_ORIGIN) into PATH_MAX");
		check(memchr(full, 0, sizeof full) != 0,
		      "dlinfo(RTLD_DI_ORIGIN) is NUL-terminated");
	}
	lm = 0;
	check(dlinfo(RTLD_NEXT, RTLD_DI_LINKMAP, &lm) == 0 && lm
	      && lm->l_name,
	      "dlinfo(RTLD_NEXT, RTLD_DI_LINKMAP)");

	sym = dlsym(RTLD_DEFAULT, "malloc");
	check(sym != 0, "dlsym(malloc)");
	vsym = dlvsym(RTLD_DEFAULT, "malloc", "GLIBC_2.2.5");
	check(vsym == sym || (vsym == 0 && dlerror() != 0),
	      "dlvsym(malloc, GLIBC_2.2.5) matches dlsym");
	vsym = dlvsym(RTLD_DEFAULT, "malloc", "G2M_no_such_version");
	if (vsym != 0)
		puts("NOTE: dlvsym cannot reject unknown versions "
		     "(no loader versioning)");
	else
		check(dlerror() != 0, "dlvsym(unknown version) has an error");

	/* Distinct objects get distinct maps, including libc and the shim
	 * itself; a dlopened DSO gets its own as well. */
	{
		struct link_map *libc_map, *shim_map, *dso_map;
		void *libc_handle, *libc_sym, *shim_sym, *dso_sym;
		void *dso_handle = 0;
		const char *dir;
		char dso_path[PATH_MAX];

		/* dlsym(RTLD_DEFAULT, "malloc") can return this executable's
		 * PLT slot, so go through a handle for musl's libc instead. */
		libc_handle = dlopen("libc.so.6", RTLD_NOLOAD | RTLD_LAZY);
		libc_sym = libc_handle ? dlsym(libc_handle, "malloc") : 0;
		libc_map = libc_sym ? check_link_map("libc", libc_sym) : 0;
		check(main_map && libc_map && main_map != libc_map,
		      "main and libc have distinct link maps");
		check(libc_map && libc_map->l_addr != 0,
		      "shared object link map has a nonzero load bias");
		if (libc_handle) dlclose(libc_handle);

		shim_sym = dlsym(RTLD_DEFAULT, "canonicalize_file_name");
		shim_map = shim_sym ? check_link_map("shim", shim_sym) : 0;
		check(shim_map && shim_map != main_map
		      && shim_map != libc_map,
		      "shim has its own link map");

		dir = getenv("G2M_LIBDIR");
		if (dir && *dir) {
			snprintf(dso_path, sizeof dso_path,
				 "%s/libsigsegv.so.2", dir);
			dso_handle = dlopen(dso_path, RTLD_LAZY);
		}
		if (dso_handle) {
			int before;

			dso_sym = dlsym(dso_handle, "sigsegv_install_handler");
			before = object_count();
			dso_map = dso_sym ? check_link_map("dlopened DSO",
							  dso_sym) : 0;
			check(object_count() == before,
			      "dladdr1 does not load new objects");
			check(dso_map && dso_map != main_map
			      && dso_map != libc_map && dso_map != shim_map,
			      "dlopened DSO has its own link map");
			dlclose(dso_handle);
		} else {
			puts("NOTE: no companion DSO for dladdr1 check");
		}
	}

	/*
	 * dlsym(RTLD_NEXT) from a late DSO.  musl starts at the caller's next
	 * link-map entry, but glibc searches the caller's local scope, which
	 * for a dlopen()ed object includes libc; the shim must match glibc.
	 * Also check that RTLD_NEXT keeps preferring the next object when it
	 * has the symbol, and that RTLD_DEFAULT is unchanged.
	 */
	{
		char dir[] = "/tmp/g2m-dl-next.XXXXXX";
		char src[PATH_MAX], so[PATH_MAX];
		void *dso = 0, *libc;
		void *next_fn = 0, *marker = 0;
		void *libc_localtime, *libc_fopen;
		void *shim_fopen, *got;

		libc = dlopen("libc.so.6", RTLD_NOLOAD | RTLD_LAZY);
		libc_localtime = libc ? dlsym(libc, "localtime") : 0;
		libc_fopen = libc ? dlsym(libc, "fopen") : 0;

		/* The shim interposes fopen, so it is the next object after
		 * this executable and RTLD_NEXT must return it, not libc's. */
		shim_fopen = dlsym(RTLD_DEFAULT, "fopen");
		got = dlsym(RTLD_NEXT, "fopen");
		check(shim_fopen && got == shim_fopen,
		      "RTLD_NEXT prefers the next object's symbol");
		check(!libc_fopen || got != libc_fopen,
		      "RTLD_NEXT did not fall through to libc");
		check(libc_localtime
		      && dlsym(RTLD_DEFAULT, "localtime") == libc_localtime,
		      "RTLD_DEFAULT still finds libc's symbol");

		if (!mkdtemp(dir)
		    || snprintf(src, sizeof src, "%s/next.c", dir)
		       >= (int)sizeof src
		    || snprintf(so, sizeof so, "%s/next.so", dir)
		       >= (int)sizeof so) {
			puts("NOTE: no temporary directory for RTLD_NEXT DSO");
		} else if (write_file(src, next_fixture_src)
			   || build_fixture(src, so)) {
			puts("NOTE: no compiler for RTLD_NEXT DSO");
			unlink(src);
			rmdir(dir);
		} else {
			dso = dlopen(so, RTLD_NOW | RTLD_GLOBAL);
			unlink(so);
			unlink(src);
			rmdir(dir);
			if (!dso) {
				printf("FAIL: dlopen(RTLD_NEXT fixture): %s\n",
				       dlerror());
				failures++;
			} else {
				next_fn = dlsym(dso, "g2m_dso_next");
				marker = dlsym(dso, "g2m_dso_marker");
			}
		}
		if (dso && next_fn && libc_localtime) {
			dlerror();
			got = ((void *(*)(const char *))next_fn)("localtime");
			check(got == libc_localtime,
			      "DSO dlsym(RTLD_NEXT, localtime) is libc's");
			check(dlerror() == 0,
			      "successful RTLD_NEXT fallback clears dlerror");
		}
		if (dso && next_fn) {
			dlerror();
			got = ((void *(*)(const char *))next_fn)
				("g2m_no_such_symbol");
			check(got == 0,
			      "DSO dlsym(RTLD_NEXT, missing) returns NULL");
			check(dlerror() != 0,
			      "DSO dlsym(RTLD_NEXT, missing) reports an error");
		}
		if (dso && marker) {
			got = dlsym(RTLD_NEXT, "g2m_dso_marker");
			check(got == marker,
			      "RTLD_NEXT reaches the later DSO's symbol");
		}
		if (dso)
			dlclose(dso);
		if (libc)
			dlclose(libc);
	}

	if (failures) {
		printf("%d dl check(s) failed\n", failures);
		return 1;
	}
	puts("dl OK");
	return 0;
}
