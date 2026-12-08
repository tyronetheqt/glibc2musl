#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAIL: %s\n", what);
		failures++;
	}
}

int main(void)
{
	Dl_info info;
	void *extra = 0;
	void *h;
	struct dl_find_object r;
	struct link_map *lm = 0;
	char origin[PATH_MAX];
	long lmid = -1;
	Dl_serinfo counts;
	Dl_serinfo *ser;
	const ElfW(Phdr) *ph = 0;
	size_t tls_modid = (size_t)-1;
	void *tls_data = (void *)-1;
	void *sym, *vsym;
	int n;

	/* A function in this executable has a link map. */
	memset(&info, 0, sizeof info);
	check(dladdr1((void *)main, &info, &extra, RTLD_DL_LINKMAP) != 0,
	      "dladdr1(main, RTLD_DL_LINKMAP)");
	check(extra != 0, "dladdr1(main) returned a link_map");

	/* The same, with the symbol table entry of an exported function. */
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

	/* A new namespace either works or fails cleanly. */
	errno = 0;
	h = dlmopen(LM_ID_NEWLM, "libm.so.6", RTLD_LAZY);
	if (h) {
		dlclose(h);
	} else {
		check(errno == ENOSYS || errno == EINVAL,
		      "dlmopen(LM_ID_NEWLM) failure is ENOSYS/EINVAL");
	}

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

	if (failures) {
		printf("%d dl check(s) failed\n", failures);
		return 1;
	}
	puts("dl OK");
	return 0;
}
