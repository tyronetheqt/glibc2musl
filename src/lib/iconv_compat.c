/*
 * iconv/gconv compatibility helpers.
 *
 * musl already provides iconv_open/iconv/iconv_close, so this file does not
 * (and must not) redefine them.  It fills in the remaining glibc/GNU
 * interfaces that a glibc-compiled program may reference:
 *
 *   - iconvctl(): a GNU libiconv extension (glibc itself never exported it).
 *   - __gconv_create_spec()/__gconv_destroy_spec(): charset-name parsing.
 *   - __gconv_open(): the glibc 2.41 gconv entry point.
 *   - __gconv_get_alias_db()/__gconv_get_cache()/__gconv_get_modules_db().
 *   - __gconv_transliterate().
 *
 * The gconv structures are copied from glibc 2.41's <gconv.h>
 * (vendor/glibc-src/glibc-2.41/iconv/gconv.h and the installed copy under
 * vendor/glibc-deb/root/usr/include/gconv.h).  musl has no gconv.h, so the
 * definitions are repeated here with static assertions pinning the x86-64
 * LP64 layout and the i386 ILP32 layout.  No GNU C Library source was
 * copied: the parser below is a
 * fresh implementation of the documented charset-triplet syntax.
 *
 * Honest limits (see also the function comments):
 *
 *   - musl's iconv_t is opaque and has no name/flag accessors, and this shim
 *     does not interpose iconv_open/iconv/iconv_close or read musl's private
 *     descriptor layout.  None of the GNU libiconv iconvctl() controls can
 *     therefore be implemented: recognized requests report ENOTSUP without
 *     touching their argument, and no per-descriptor state is kept.  Only
 *     the NULL/(iconv_t)-1 sentinels can be detected as invalid descriptors;
 *     an arbitrary dangling pointer cannot be checked without dereferencing
 *     it.
 *   - glibc gconv modules are loadable ELF objects that expect glibc's
 *     internal ABI; they cannot run in a musl process.  __gconv_open()
 *     therefore reports __GCONV_NOCONV instead of pretending to succeed.
 *   - There is no gconv cache, module database or alias database in this
 *     process, so the three getters return NULL.
 *   - There is no transliteration database, so __gconv_transliterate()
 *     reports illegal input without touching the buffers.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "g2m.h"

#include <ctype.h>
#include <errno.h>
#include <iconv.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wchar.h>


enum {
	G2M_GCONV_OK = 0,
	G2M_GCONV_NOCONV,
	G2M_GCONV_NODB,
	G2M_GCONV_NOMEM,
	G2M_GCONV_EMPTY_INPUT,
	G2M_GCONV_FULL_OUTPUT,
	G2M_GCONV_ILLEGAL_INPUT,
	G2M_GCONV_INCOMPLETE_INPUT,
	G2M_GCONV_ILLEGAL_DESCRIPTOR,
	G2M_GCONV_INTERNAL_ERROR
};

/* glibc's private flag set on __gconv_step_data.__flags when a step saw
 * illegal input (gconv_int.h: __GCONV_ENCOUNTERED_ILLEGAL_INPUT). */
#define G2M_GCONV_ENCOUNTERED_ILLEGAL_INPUT (1U << 30)

struct g2m_gconv_step;
struct g2m_gconv_step_data;
struct g2m_gconv_loaded_object;

typedef int (*g2m_gconv_fct)(struct g2m_gconv_step *,
			     struct g2m_gconv_step_data *,
			     const unsigned char **, const unsigned char *,
			     unsigned char **, size_t *, int, int);
typedef wint_t (*g2m_gconv_btowc_fct)(struct g2m_gconv_step *, unsigned char);
typedef int (*g2m_gconv_init_fct)(struct g2m_gconv_step *);
typedef void (*g2m_gconv_end_fct)(struct g2m_gconv_step *);

struct g2m_gconv_step {
	struct g2m_gconv_loaded_object *__shlib_handle;
	const char *__modname;
	int __counter;
	char *__from_name;
	char *__to_name;
	g2m_gconv_fct __fct;
	g2m_gconv_btowc_fct __btowc_fct;
	g2m_gconv_init_fct __init_fct;
	g2m_gconv_end_fct __end_fct;
	int __min_needed_from;
	int __max_needed_from;
	int __min_needed_to;
	int __max_needed_to;
	int __stateful;
	void *__data;
};

struct g2m_gconv_step_data {
	unsigned char *__outbuf;
	unsigned char *__outbufend;
	int __flags;
	int __invocation_counter;
	int __internal_use;
	mbstate_t *__statep;
	mbstate_t __state;
};

struct g2m_gconv_info {
	size_t __nsteps;
	struct g2m_gconv_step *__steps;
	struct g2m_gconv_step_data __data[];
};

typedef struct g2m_gconv_info *g2m_gconv_t;

/* glibc 2.41 gconv_int.h: struct gconv_spec. */
struct g2m_gconv_spec {
	char *fromcode;
	char *tocode;
	bool translit;
	bool ignore;
};

_Static_assert(sizeof(mbstate_t) == 8, "glibc __mbstate_t is 8 bytes");

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct g2m_gconv_step) == 104,
	       "glibc x86-64 __gconv_step size changed");
_Static_assert(offsetof(struct g2m_gconv_step, __from_name) == 24,
	       "glibc x86-64 __gconv_step.__from_name offset changed");
_Static_assert(offsetof(struct g2m_gconv_step, __to_name) == 32,
	       "glibc x86-64 __gconv_step.__to_name offset changed");
_Static_assert(offsetof(struct g2m_gconv_step, __fct) == 40,
	       "glibc x86-64 __gconv_step.__fct offset changed");
_Static_assert(offsetof(struct g2m_gconv_step, __data) == 96,
	       "glibc x86-64 __gconv_step.__data offset changed");
_Static_assert(sizeof(struct g2m_gconv_step_data) == 48,
	       "glibc x86-64 __gconv_step_data size changed");
_Static_assert(offsetof(struct g2m_gconv_step_data, __flags) == 16,
	       "glibc x86-64 __gconv_step_data.__flags offset changed");
_Static_assert(offsetof(struct g2m_gconv_step_data, __statep) == 32,
	       "glibc x86-64 __gconv_step_data.__statep offset changed");
_Static_assert(offsetof(struct g2m_gconv_step_data, __state) == 40,
	       "glibc x86-64 __gconv_step_data.__state offset changed");
_Static_assert(sizeof(struct g2m_gconv_info) == 16,
	       "glibc x86-64 __gconv_info size changed");
_Static_assert(sizeof(struct g2m_gconv_spec) == 24,
	       "glibc x86-64 gconv_spec size changed");
_Static_assert(offsetof(struct g2m_gconv_spec, tocode) == 8,
	       "glibc x86-64 gconv_spec.tocode offset changed");
_Static_assert(offsetof(struct g2m_gconv_spec, translit) == 16,
	       "glibc x86-64 gconv_spec.translit offset changed");
_Static_assert(offsetof(struct g2m_gconv_spec, ignore) == 17,
	       "glibc x86-64 gconv_spec.ignore offset changed");
#else
/*
 * i386: pointers and size_t are 4 bytes, so every pointer field shrinks.
 * Derived from glibc 2.41 iconv/gconv.h (__gconv_step,
 * __gconv_step_data, __gconv_info) and iconv/gconv_int.h (gconv_spec):
 * __gconv_step is 60 with __from_name at 12 and __data at 56;
 * __gconv_step_data is 32 with __flags at 8, __statep at 20 and
 * __state (a 2-word mbstate_t) at 24; __gconv_info is two words (8);
 * gconv_spec is two pointers plus two bools (12).
 */
_Static_assert(sizeof(struct g2m_gconv_step) == 60,
	       "glibc i386 __gconv_step size changed");
_Static_assert(offsetof(struct g2m_gconv_step, __from_name) == 12,
	       "glibc i386 __gconv_step.__from_name offset changed");
_Static_assert(offsetof(struct g2m_gconv_step, __to_name) == 16,
	       "glibc i386 __gconv_step.__to_name offset changed");
_Static_assert(offsetof(struct g2m_gconv_step, __fct) == 20,
	       "glibc i386 __gconv_step.__fct offset changed");
_Static_assert(offsetof(struct g2m_gconv_step, __data) == 56,
	       "glibc i386 __gconv_step.__data offset changed");
_Static_assert(sizeof(struct g2m_gconv_step_data) == 32,
	       "glibc i386 __gconv_step_data size changed");
_Static_assert(offsetof(struct g2m_gconv_step_data, __flags) == 8,
	       "glibc i386 __gconv_step_data.__flags offset changed");
_Static_assert(offsetof(struct g2m_gconv_step_data, __statep) == 20,
	       "glibc i386 __gconv_step_data.__statep offset changed");
_Static_assert(offsetof(struct g2m_gconv_step_data, __state) == 24,
	       "glibc i386 __gconv_step_data.__state offset changed");
_Static_assert(sizeof(struct g2m_gconv_info) == 8,
	       "glibc i386 __gconv_info size changed");
_Static_assert(sizeof(struct g2m_gconv_spec) == 12,
	       "glibc i386 gconv_spec size changed");
_Static_assert(offsetof(struct g2m_gconv_spec, tocode) == 4,
	       "glibc i386 gconv_spec.tocode offset changed");
_Static_assert(offsetof(struct g2m_gconv_spec, translit) == 8,
	       "glibc i386 gconv_spec.translit offset changed");
_Static_assert(offsetof(struct g2m_gconv_spec, ignore) == 9,
	       "glibc i386 gconv_spec.ignore offset changed");
#endif


/* GNU libiconv's <iconv.h> numbers iconvctl() requests contiguously.  In
 * libiconv 1.19 they run from 0 through 14:
 *
 *   0 ICONV_TRIVIALP                   int *
 *   1 ICONV_GET_TRANSLITERATE          int *
 *   2 ICONV_SET_TRANSLITERATE          const int *
 *   3 ICONV_GET_DISCARD_ILSEQ          int *
 *   4 ICONV_SET_DISCARD_ILSEQ          const int *
 *   5 ICONV_SET_HOOKS                  const struct iconv_hooks *
 *   6 ICONV_SET_FALLBACKS              const struct iconv_fallbacks *
 *   7 ICONV_GET_FROM_SURFACE           unsigned int *
 *   8 ICONV_SET_FROM_SURFACE           const unsigned int *
 *   9 ICONV_GET_TO_SURFACE             unsigned int *
 *  10 ICONV_SET_TO_SURFACE             const unsigned int *
 *  11 ICONV_GET_DISCARD_INVALID        int *
 *  12 ICONV_SET_DISCARD_INVALID        const int *
 *  13 ICONV_GET_DISCARD_NON_IDENTICAL  int *
 *  14 ICONV_SET_DISCARD_NON_IDENTICAL  const int *
 *
 * The argument types do not matter here: musl's descriptor is opaque, so
 * every control is unsupported and ARGUMENT is never read or written.
 */
#define G2M_ICONV_LAST_REQUEST 14

/*
 * GNU libiconv implements iconvctl() by reading and writing fields of its
 * own conversion descriptor.  musl's iconv_t is opaque, and this shim
 * neither interposes the iconv functions nor depends on musl's private
 * descriptor layout, so there is no state we can honestly query or change.
 * Recognize the documented range and report ENOTSUP, without reading or
 * writing ARGUMENT.  Unknown requests are EINVAL, as in GNU libiconv.
 *
 * Only the conventional invalid descriptor values can be detected; an
 * arbitrary dangling pointer would have to be dereferenced to validate it.
 */
G2M_EXPORT int iconvctl(iconv_t cd, int request, void *argument)
{
	(void)argument;

	if (cd == NULL || cd == (iconv_t)-1) {
		errno = EBADF;
		return -1;
	}

	if (request < 0 || request > G2M_ICONV_LAST_REQUEST) {
		errno = EINVAL;
		return -1;
	}

	errno = ENOTSUP;
	return -1;
}


struct g2m_parsed_code {
	char *code;
	int translit;
	int ignore;
};

/* Return the last suffix separator ("/" or ",") when CODE is a triplet,
 * i.e. contains at least two '/'.  Mirrors glibc's find_suffix(). */
static char *g2m_find_suffix(char *code)
{
	int slash_count = 0;
	char *suffix = NULL;
	size_t i;

	for (i = 0; code[i] != '\0'; i++) {
		switch (code[i]) {
		case '/':
			slash_count++;
			__attribute__((fallthrough));
		case ',':
			suffix = &code[i];
			break;
		}
	}
	return slash_count >= 2 ? suffix : NULL;
}

/* Strip and interpret the trailing "/TRANSLIT" and "/IGNORE" options. */
static void g2m_parse_code(struct g2m_parsed_code *pc)
{
	pc->translit = 0;
	pc->ignore = 0;

	for (;;) {
		size_t len = strlen(pc->code);
		char *suffix;

		while (len > 0 &&
		       (isspace((unsigned char)pc->code[len - 1]) ||
			pc->code[len - 1] == ',' ||
			pc->code[len - 1] == '/'))
			len--;
		pc->code[len] = '\0';

		if (len == 0)
			return;

		suffix = g2m_find_suffix(pc->code);
		if (!suffix)
			return;

		if (!strcasecmp(suffix, "/TRANSLIT") ||
		    !strcasecmp(suffix, ",TRANSLIT"))
			pc->translit = 1;
		if (!strcasecmp(suffix, "/IGNORE") ||
		    !strcasecmp(suffix, ",IGNORE"))
			pc->ignore = 1;

		/* Drop the suffix just handled and continue with the rest. */
		suffix[0] = '\0';
	}
}

/* Copy the chars glibc keeps in a normalized code name (C locale:
 * alphanumerics and "_-.,:/", upper-cased, at most two '/'), then pad with
 * '/' up to exactly two. */
static void g2m_strip(char *dst, const char *src)
{
	int slash_count = 0;

	while (*src != '\0') {
		unsigned char c = (unsigned char)*src;

		if (isalnum(c) || c == '_' || c == '-' || c == '.' ||
		    c == ',' || c == ':')
			*dst++ = (char)toupper(c);
		else if (c == '/') {
			if (++slash_count == 3)
				break;
			*dst++ = '/';
		}
		src++;
	}
	while (slash_count++ < 2)
		*dst++ = '/';
	*dst = '\0';
}

/*
 * glibc 2.41: struct gconv_spec *__gconv_create_spec (struct gconv_spec *,
 *             const char *fromcode, const char *tocode)
 *
 * The struct is caller-owned; this fills it and returns it (NULL on
 * allocation failure).  Only the destination code's TRANSLIT/IGNORE
 * suffixes set flags, matching glibc's documented historical behavior.
 */
G2M_EXPORT struct g2m_gconv_spec *
__gconv_create_spec(struct g2m_gconv_spec *spec, const char *fromcode,
		    const char *tocode)
{
	struct g2m_parsed_code pfc = { NULL, 0, 0 };
	struct g2m_parsed_code ptc = { NULL, 0, 0 };
	struct g2m_gconv_spec *ret = NULL;

	if (!spec || !fromcode || !tocode)
		return NULL;

	pfc.code = strdup(fromcode);
	ptc.code = strdup(tocode);
	if (!pfc.code || !ptc.code)
		goto out;

	g2m_parse_code(&pfc);
	g2m_parse_code(&ptc);

	spec->translit = ptc.translit != 0;
	spec->ignore = ptc.ignore != 0;
	spec->fromcode = NULL;
	spec->tocode = NULL;

	/* Two extra '/' plus the terminator, as in glibc. */
	spec->fromcode = malloc(strlen(fromcode) + 3);
	if (!spec->fromcode)
		goto out;
	spec->tocode = malloc(strlen(tocode) + 3);
	if (!spec->tocode) {
		free(spec->fromcode);
		spec->fromcode = NULL;
		goto out;
	}

	g2m_strip(spec->fromcode, pfc.code);
	g2m_strip(spec->tocode, ptc.code);
	ret = spec;

out:
	free(pfc.code);
	free(ptc.code);
	return ret;
}

G2M_EXPORT void __gconv_destroy_spec(struct g2m_gconv_spec *spec)
{
	if (!spec)
		return;
	free(spec->fromcode);
	free(spec->tocode);
	spec->fromcode = NULL;
	spec->tocode = NULL;
}


/* musl has no gconv module cache, module database or alias database.  The
 * glibc getters return the internal pointers; NULL is the honest answer
 * here (and callers must already handle a not-yet-loaded database). */
G2M_EXPORT void *__gconv_get_cache(void)
{
	return NULL;
}

G2M_EXPORT void *__gconv_get_modules_db(void)
{
	return NULL;
}

G2M_EXPORT void *__gconv_get_alias_db(void)
{
	return NULL;
}


/*
 * glibc 2.41: int __gconv_transliterate (struct __gconv_step *step,
 *             struct __gconv_step_data *step_data,
 *             const unsigned char *inbufstart,
 *             const unsigned char **inbufp,
 *             const unsigned char *inbufend,
 *             unsigned char **outbufstart, size_t *irreversible)
 *
 * The transliteration tables live in glibc's locale data, which musl does
 * not have.  Consume nothing, produce nothing, and report the input as
 * illegal (glibc's __gconv_mark_illegal_input() return value).  No pointer
 * or buffer is touched.
 */
G2M_EXPORT int __gconv_transliterate(struct g2m_gconv_step *step,
				    struct g2m_gconv_step_data *step_data,
				    const unsigned char *inbufstart,
				    const unsigned char **inbufp,
				    const unsigned char *inbufend,
				    unsigned char **outbufstart,
				    size_t *irreversible)
{
	(void)step;
	(void)inbufstart;
	(void)inbufp;
	(void)inbufend;
	(void)outbufstart;
	(void)irreversible;

	if (step_data)
		step_data->__flags |=
			(int)G2M_GCONV_ENCOUNTERED_ILLEGAL_INPUT;
	return G2M_GCONV_ILLEGAL_INPUT;
}


/*
 * glibc 2.41: int __gconv_open (struct gconv_spec *conv_spec,
 *                               __gconv_t *handle, int flags)
 *
 * (The older 6-argument __gconv_open signature sometimes quoted for gconv
 * modules is not the one glibc 2.41 exports.)
 *
 * glibc's gconv modules are ELF shared objects built against glibc's
 * internal ABI and loaded by glibc's own gconv loader.  They cannot run
 * inside a musl process, and there is no gconv module database here, so no
 * conversion can be set up.  Report __GCONV_NOCONV and a NULL handle; a
 * caller that needs real conversion uses iconv_open()/iconv() (musl).
 */
G2M_EXPORT int __gconv_open(struct g2m_gconv_spec *conv_spec,
			   g2m_gconv_t *handle, int flags)
{
	(void)conv_spec;
	(void)flags;

	if (!handle)
		return G2M_GCONV_ILLEGAL_DESCRIPTOR;
	*handle = NULL;
	return G2M_GCONV_NOCONV;
}
