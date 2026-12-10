/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

	if (failures) {
		printf("%d dl check(s) failed\n", failures);
		return 1;
	}
	puts("dl OK");
	return 0;
}
