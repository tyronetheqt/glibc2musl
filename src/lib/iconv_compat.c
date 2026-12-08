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
 * LP64 layout.  No GNU C Library source was copied: the parser below is a
 * fresh implementation of the documented charset-triplet syntax.
 *
 * Honest limits (see also the function comments):
 *
 *   - musl's iconv_t is opaque and has no name/flag accessors, so iconvctl()
 *     keeps its options in a small side table keyed by the descriptor.  The
 *     table entry cannot be reclaimed when iconv_close() is called (we do not
 *     interpose iconv_close), so a later descriptor reusing the same address
 *     would inherit stale options.  Descriptors are also only validated
 *     against the NULL/(iconv_t)-1 sentinels; an arbitrary dangling pointer
 *     cannot be checked without dereferencing it.
 *   - glibc gconv modules are loadable ELF objects that expect glibc's
 *     internal ABI; they cannot run in a musl process.  __gconv_open()
 *     therefore reports __GCONV_NOCONV instead of pretending to succeed.
 *   - There is no gconv cache, module database or alias database in this
 *     process, so the three getters return NULL.
 *   - There is no transliteration database, so __gconv_transliterate()
 *     reports illegal input without touching the buffers.
 */
#include "g2m.h"

#include <ctype.h>
#include <errno.h>
#include <iconv.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wchar.h>

/* ------------------------------------------------------------------ */
/* gconv ABI (glibc 2.41 <gconv.h>)                                    */
/* ------------------------------------------------------------------ */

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
_Static_assert(sizeof(struct g2m_gconv_step) == 104,
	       "glibc __gconv_step size changed");
_Static_assert(offsetof(struct g2m_gconv_step, __from_name) == 24,
	       "glibc __gconv_step.__from_name offset changed");
_Static_assert(offsetof(struct g2m_gconv_step, __to_name) == 32,
	       "glibc __gconv_step.__to_name offset changed");
_Static_assert(offsetof(struct g2m_gconv_step, __fct) == 40,
	       "glibc __gconv_step.__fct offset changed");
_Static_assert(offsetof(struct g2m_gconv_step, __data) == 96,
	       "glibc __gconv_step.__data offset changed");
_Static_assert(sizeof(struct g2m_gconv_step_data) == 48,
	       "glibc __gconv_step_data size changed");
_Static_assert(offsetof(struct g2m_gconv_step_data, __flags) == 16,
	       "glibc __gconv_step_data.__flags offset changed");
_Static_assert(offsetof(struct g2m_gconv_step_data, __statep) == 32,
	       "glibc __gconv_step_data.__statep offset changed");
_Static_assert(offsetof(struct g2m_gconv_step_data, __state) == 40,
	       "glibc __gconv_step_data.__state offset changed");
_Static_assert(sizeof(struct g2m_gconv_info) == 16,
	       "glibc __gconv_info size changed");
_Static_assert(sizeof(struct g2m_gconv_spec) == 24,
	       "glibc gconv_spec size changed");
_Static_assert(offsetof(struct g2m_gconv_spec, tocode) == 8,
	       "glibc gconv_spec.tocode offset changed");
_Static_assert(offsetof(struct g2m_gconv_spec, translit) == 16,
	       "glibc gconv_spec.translit offset changed");
_Static_assert(offsetof(struct g2m_gconv_spec, ignore) == 17,
	       "glibc gconv_spec.ignore offset changed");

/* ------------------------------------------------------------------ */
/* iconvctl                                                            */
/* ------------------------------------------------------------------ */

/* Request numbers from GNU libiconv's <iconv.h>.  glibc's header does not
 * declare them (glibc never implemented iconvctl), so guard each one in
 * case a future header does. */
#ifndef ICONV_TRIVIALP
#define ICONV_TRIVIALP 0
#endif
#ifndef ICONV_GET_TRANSLITERATE
#define ICONV_GET_TRANSLITERATE 1
#endif
#ifndef ICONV_SET_TRANSLITERATE
#define ICONV_SET_TRANSLITERATE 2
#endif
#ifndef ICONV_GET_DISCARD_ILSEQ
#define ICONV_GET_DISCARD_ILSEQ 3
#endif
#ifndef ICONV_SET_DISCARD_ILSEQ
#define ICONV_SET_DISCARD_ILSEQ 4
#endif
#ifndef ICONV_GET_ILSEQ_INVALID
#define ICONV_GET_ILSEQ_INVALID 5
#endif
#ifndef ICONV_SET_ILSEQ_INVALID
#define ICONV_SET_ILSEQ_INVALID 6
#endif

/*
 * Side table for the per-descriptor iconvctl options.  musl's iconv_t is an
 * opaque pointer into a descriptor that we do not own and cannot extend, and
 * iconv_open/iconv_close are not interposed, so the options are kept here.
 * SET requests allocate an entry on first use; GET requests return the
 * documented default (0) when no entry exists.  Entries are never freed
 * because we never see iconv_close(); see the file comment.
 */
#define G2M_ICONV_SLOTS 64

struct g2m_iconv_options {
	iconv_t cd;
	int transliterate;
	int discard_ilseq;
	int ilseq_invalid;
};

static struct g2m_iconv_options g2m_iconv_options[G2M_ICONV_SLOTS];
static pthread_mutex_t g2m_iconv_lock = PTHREAD_MUTEX_INITIALIZER;

static struct g2m_iconv_options *g2m_iconv_find(iconv_t cd)
{
	size_t i;

	for (i = 0; i < G2M_ICONV_SLOTS; i++)
		if (g2m_iconv_options[i].cd == cd)
			return &g2m_iconv_options[i];
	return NULL;
}

static struct g2m_iconv_options *g2m_iconv_alloc(iconv_t cd)
{
	struct g2m_iconv_options *opts = g2m_iconv_find(cd);
	size_t i;

	if (opts)
		return opts;
	for (i = 0; i < G2M_ICONV_SLOTS; i++) {
		if (g2m_iconv_options[i].cd == NULL) {
			g2m_iconv_options[i].cd = cd;
			g2m_iconv_options[i].transliterate = 0;
			g2m_iconv_options[i].discard_ilseq = 0;
			g2m_iconv_options[i].ilseq_invalid = 0;
			return &g2m_iconv_options[i];
		}
	}
	return NULL;
}

static int g2m_iconv_usable(iconv_t cd)
{
	/* The only descriptors we can reject without dereferencing an
	 * unknown pointer are the conventional invalid values. */
	return cd != NULL && cd != (iconv_t)-1;
}

G2M_EXPORT int iconvctl(iconv_t cd, int request, void *argument)
{
	struct g2m_iconv_options *opts;
	int *arg = argument;
	int ret = 0;

	if (!g2m_iconv_usable(cd)) {
		errno = EBADF;
		return -1;
	}

	/* ICONV_TRIVIALP has no descriptor state to consult: musl does not
	 * expose the source/target names of an open descriptor, so we cannot
	 * tell whether the conversion is a no-op.  Report "not trivial"
	 * rather than guessing. */
	if (request == ICONV_TRIVIALP) {
		if (!arg) {
			errno = EINVAL;
			return -1;
		}
		*arg = 0;
		return 0;
	}

	if (request != ICONV_GET_TRANSLITERATE &&
	    request != ICONV_SET_TRANSLITERATE &&
	    request != ICONV_GET_DISCARD_ILSEQ &&
	    request != ICONV_SET_DISCARD_ILSEQ &&
	    request != ICONV_GET_ILSEQ_INVALID &&
	    request != ICONV_SET_ILSEQ_INVALID) {
		errno = EINVAL;
		return -1;
	}
	if (!arg) {
		errno = EINVAL;
		return -1;
	}

	pthread_mutex_lock(&g2m_iconv_lock);
	switch (request) {
	case ICONV_SET_TRANSLITERATE:
	case ICONV_SET_DISCARD_ILSEQ:
	case ICONV_SET_ILSEQ_INVALID:
		opts = g2m_iconv_alloc(cd);
		if (!opts) {
			ret = -1;
			errno = ENOMEM;
			break;
		}
		if (request == ICONV_SET_TRANSLITERATE)
			opts->transliterate = !!*arg;
		else if (request == ICONV_SET_DISCARD_ILSEQ)
			opts->discard_ilseq = !!*arg;
		else
			opts->ilseq_invalid = !!*arg;
		break;
	default:
		opts = g2m_iconv_find(cd);
		if (request == ICONV_GET_TRANSLITERATE)
			*arg = opts ? opts->transliterate : 0;
		else if (request == ICONV_GET_DISCARD_ILSEQ)
			*arg = opts ? opts->discard_ilseq : 0;
		else
			*arg = opts ? opts->ilseq_invalid : 0;
		break;
	}
	pthread_mutex_unlock(&g2m_iconv_lock);

	return ret;
}

/* ------------------------------------------------------------------ */
/* gconv charset specifications                                        */
/* ------------------------------------------------------------------ */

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
			/* fall through */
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

/* ------------------------------------------------------------------ */
/* gconv database getters                                              */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* gconv transliteration                                               */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* gconv open                                                          */
/* ------------------------------------------------------------------ */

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
