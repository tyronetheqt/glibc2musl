/*
 * glibc-linked check for the libresolv.so.2 companion shim.
 *
 * The release audit noted that no test binary ever loads libresolv.so.2, so
 * the companion shim was only covered by install/clean file-presence checks.
 * This test opens it the way an application would (dlopen by soname at
 * runtime), resolves the classic resolver entry points, calls only harmless
 * functions (dn_expand on a crafted DNS name, res_init, res_mkquery - no
 * network traffic), and verifies through dladdr that the handle really is
 * our shim in the shim directory.
 */
#define _GNU_SOURCE
#include <arpa/nameser.h>
#include <dlfcn.h>
#include <resolv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s\n", \
				__FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

/* The path must name the shim directory the loader preloaded us from (or a
 * glibc2musl install).  G2M_LIBDIR is set by tests/run.sh. */
static int path_is_shim(const char *path)
{
	const char *dir = getenv("G2M_LIBDIR");

	if (!path)
		return 0;
	if (dir && *dir && strstr(path, dir))
		return 1;
	return strstr(path, "glibc2musl") != NULL;
}

int main(void)
{
	void *h;
	void *query, *init, *expand, *mkquery, *marker, *priv_init;
	Dl_info info;

	h = dlopen("libresolv.so.2", RTLD_NOW);
	CHECK(h != NULL);
	if (!h) {
		fprintf(stderr, "FAIL dlopen(libresolv.so.2): %s\n", dlerror());
		return 1;
	}

	query = dlsym(h, "res_query");
	init = dlsym(h, "res_init");
	expand = dlsym(h, "dn_expand");
	mkquery = dlsym(h, "res_mkquery");
	CHECK(query != NULL);
	CHECK(init != NULL);
	CHECK(expand != NULL);
	CHECK(mkquery != NULL);

	/* Identity: the marker is defined by libresolv.so.2 itself and
	 * __res_init by libglibc2musl.so.1, so both paths name our shim. */
	marker = dlsym(h, "g2m_extra_shim_marker");
	CHECK(marker != NULL);
	if (marker && dladdr(marker, &info)) {
		printf("libresolv.so.2 -> %s\n", info.dli_fname);
		CHECK(path_is_shim(info.dli_fname));
		CHECK(strstr(info.dli_fname, "libresolv.so.2") != NULL);
	} else {
		fprintf(stderr, "FAIL dladdr(g2m_extra_shim_marker)\n");
		failures++;
	}
	priv_init = dlsym(h, "__res_init");
	CHECK(priv_init != NULL);
	if (priv_init && dladdr(priv_init, &info)) {
		printf("__res_init -> %s\n", info.dli_fname);
		CHECK(path_is_shim(info.dli_fname));
	} else {
		fprintf(stderr, "FAIL dladdr(__res_init)\n");
		failures++;
	}

	if (expand) {
		/* Valid uncompressed DNS name: www.example.com. */
		static const unsigned char msg[] = {
			3, 'w', 'w', 'w',
			7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
			3, 'c', 'o', 'm',
			0
		};
		char out[64];
		int (*fn)(const unsigned char *, const unsigned char *,
			  const unsigned char *, char *, int) =
			(int (*)(const unsigned char *, const unsigned char *,
				 const unsigned char *, char *, int))expand;
		int n = fn(msg, msg + sizeof msg, msg, out, sizeof out);

		CHECK(n == (int)sizeof msg);
		CHECK(strcmp(out, "www.example.com") == 0);
	}

	if (init) {
		int (*fn)(void) = (int (*)(void))init;

		/* Reads the local resolver configuration (or falls back to
		 * defaults); no query is sent. */
		CHECK(fn() == 0);
	}

	if (mkquery) {
		unsigned char q[512];
		int (*fn)(int, const char *, int, int, const unsigned char *,
			  int, const unsigned char *, unsigned char *, int) =
			(int (*)(int, const char *, int, int,
				 const unsigned char *, int,
				 const unsigned char *, unsigned char *, int))
			mkquery;
		int n = fn(ns_o_query, "example.com", ns_c_in, ns_t_a,
			   NULL, 0, NULL, q, sizeof q);

		/* Header plus the encoded name and the question tail. */
		CHECK(n > (int)sizeof(HEADER));
	}

	dlclose(h);

	if (failures) {
		printf("resolv_dso: %d failure(s)\n", failures);
		return 1;
	}
	puts("resolv_dso OK");
	return 0;
}
