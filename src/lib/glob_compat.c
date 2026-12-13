/*
 * glob_compat.c -- glibc's glob() extensions on top of musl's matcher.
 *
 * glibc's glob() implements several GNU extensions that musl ignores:
 * GLOB_BRACE, GLOB_NOMAGIC, GLOB_ONLYDIR, GLOB_ALTDIRFUNC and GLOB_MAGCHAR.
 * GNU make, for example, passes GLOB_BRACE.  This file interposes glob()
 * (and globfree(), see below) and, instead of reimplementing the matcher:
 *
 *   - expands brace expressions itself (nested braces, escaped braces and
 *     commas, comma alternatives, GLOB_NOESCAPE),
 *   - forwards every expanded (or ordinary) pattern to musl's glob()
 *     resolved with dlsym(RTLD_NEXT), with the flags musl understands,
 *   - merges the matches into the caller's glibc-layout glob_t,
 *   - implements GLOB_NOCHECK, GLOB_NOMAGIC, GLOB_ONLYDIR, GLOB_APPEND,
 *     GLOB_DOOFFS and the GLOB_MAGCHAR output flag around the forward.
 *
 * GLOB_ALTDIRFUNC is deliberately not supported: musl's glob() has no
 * directory-accessor interface and would silently use the real filesystem
 * instead of the caller's callbacks, so glob() reports GLOB_NOSYS rather
 * than ignoring the flag.  Unknown flag bits are rejected like glibc, with
 * -1/EINVAL.
 *
 * ABI bridge
 * ----------
 * glibc's glob_t (posix/glob.h in 2.41) is:
 *
 *     size_t gl_pathc; char **gl_pathv; size_t gl_offs; int gl_flags;
 *     void (*gl_closedir)(void *);
 *     struct dirent *(*gl_readdir)(void *);
 *     void *(*gl_opendir)(const char *);
 *     int (*gl_lstat)(const char *, struct stat *);
 *     int (*gl_stat)(const char *, struct stat *);
 *
 * which is 64 bytes on x86-64.  musl's public glob_t has the same size and
 * the same first three fields, with the remaining words opaque, so the
 * caller's object is addressed through struct g2m_glob_t below.  The
 * private glob_t passed to musl is musl's own.
 *
 * Ownership
 * ---------
 * Results are stored as one malloc'd block: the gl_offs reserved slots kept
 * from the caller's previous vector, then gl_pathc NUL-terminated strings,
 * then a final NULL.  gl_pathv points at the block and the strings live
 * inside it.  musl's globfree() is NOT compatible with it: musl stores each
 * name inside a "struct match" and subtracts the offset of the name member
 * before free().  This file therefore also interposes globfree() and frees
 * the block.  Every glob_t that reaches the caller's globfree() comes from
 * this file (the glob64()/globfree64() wrappers in largefile.c call
 * glob()/globfree()), so the interposed globfree() is the matching one.
 * Calls to musl's globfree() for the private musl glob_t go through
 * RTLD_NEXT.  One block instead of one allocation per name matters on
 * musl's allocator, where a large match set spends most of its time in
 * malloc/free.
 *
 * With GLOB_APPEND the previous strings are copied into the new block and
 * the old block is freed; the caller must reuse the same GLOB_DOOFFS
 * setting and gl_offs, as glibc requires.  On an error nothing new is
 * added: a non-append call leaves an empty, globfree-safe object and an
 * append call leaves the previous results untouched.
 *
 * Known differences from glibc, all deliberate:
 *   - GLOB_ONLYDIR filters every result by stat()/S_ISDIR.  glibc only
 *     filters directory entries while scanning, so it can return a
 *     non-directory for a literal pattern; this shim keeps the documented
 *     promise ("return only directories").
 *   - GLOB_TILDE/GLOB_TILDE_CHECK are forwarded to musl, which expands
 *     both like glibc's GLOB_TILDE_CHECK: an unknown user is an error even
 *     for plain GLOB_TILDE (glibc leaves the pattern literal there).
 *   - Sorting is musl's strcmp order per forwarded pattern; glibc sorts
 *     each appended region with strcoll.  Brace alternatives therefore
 *     remain grouped in expansion order, as they do in glibc.
 *
 * Brace expansion is capped (G2M_BRACE_MAX_DEPTH nesting,
 * G2M_BRACE_MAX_EXPANSIONS generated patterns, and
 * G2M_BRACE_MAX_BYTES total expanded pattern bytes) so hostile input
 * cannot exhaust the stack or memory without bound; exceeding a cap
 * reports GLOB_NOSPACE (depth overflow falls back to a literal pattern).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <glob.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/*
 * glibc-only flag bits.  musl's <glob.h> agrees with glibc on every flag
 * value it defines (the low eight bits plus GLOB_TILDE and
 * GLOB_TILDE_CHECK), so only the glibc extensions are named here.  Values
 * are from glibc 2.41 posix/glob.h.
 */
#define G2M_GLOB_MAGCHAR	(1 << 8)
#define G2M_GLOB_ALTDIRFUNC	(1 << 9)
#define G2M_GLOB_BRACE		(1 << 10)
#define G2M_GLOB_NOMAGIC	(1 << 11)
#define G2M_GLOB_ONLYDIR	(1 << 13)

#define G2M_GLOB_KNOWN_FLAGS						\
	(GLOB_ERR | GLOB_MARK | GLOB_NOSORT | GLOB_DOOFFS | GLOB_NOCHECK	\
	 | GLOB_APPEND | GLOB_NOESCAPE | GLOB_PERIOD | GLOB_TILDE	\
	 | GLOB_TILDE_CHECK | G2M_GLOB_ALTDIRFUNC | G2M_GLOB_BRACE	\
	 | G2M_GLOB_NOMAGIC | G2M_GLOB_ONLYDIR)

/* Flags musl's matcher understands; everything else is handled here. */
#define G2M_GLOB_FORWARD_FLAGS						\
	(GLOB_ERR | GLOB_MARK | GLOB_NOSORT | GLOB_NOESCAPE | GLOB_PERIOD	\
	 | GLOB_TILDE | GLOB_TILDE_CHECK)

/* glibc's public glob_t layout, for reading/writing the caller's object. */
struct g2m_glob_t {
	size_t gl_pathc;
	char **gl_pathv;
	size_t gl_offs;
	int gl_flags;
	void (*gl_closedir)(void *);
	struct dirent *(*gl_readdir)(void *);
	void *(*gl_opendir)(const char *);
	int (*gl_lstat)(const char *, struct stat *);
	int (*gl_stat)(const char *, struct stat *);
};

_Static_assert(sizeof(struct g2m_glob_t) == sizeof(glob_t),
	       "glob_compat: glob_t size does not match musl's");
_Static_assert(offsetof(struct g2m_glob_t, gl_pathc)
	       == offsetof(glob_t, gl_pathc),
	       "glob_compat: gl_pathc offset changed");
_Static_assert(offsetof(struct g2m_glob_t, gl_pathv)
	       == offsetof(glob_t, gl_pathv),
	       "glob_compat: gl_pathv offset changed");
_Static_assert(offsetof(struct g2m_glob_t, gl_offs)
	       == offsetof(glob_t, gl_offs),
	       "glob_compat: gl_offs offset changed");

/* ------------------------------------------------------------------ */
/* Owned string vector                                                */
/* ------------------------------------------------------------------ */

struct g2m_strvec {
	char **v;
	size_t n;
	size_t cap;
};

static void g2m_vec_free(struct g2m_strvec *vec)
{
	size_t i;

	for (i = 0; i < vec->n; i++)
		free(vec->v[i]);
	free(vec->v);
	vec->v = NULL;
	vec->n = 0;
	vec->cap = 0;
}

static int g2m_vec_push(struct g2m_strvec *vec, char *s)
{
	size_t cap;
	char **nv;

	if (vec->n == vec->cap) {
		cap = vec->cap ? vec->cap * 2 : 16;
		if (cap < vec->cap || cap > SIZE_MAX / sizeof(*nv))
			return -1;
		nv = realloc(vec->v, cap * sizeof(*nv));
		if (!nv)
			return -1;
		vec->v = nv;
		vec->cap = cap;
	}
	vec->v[vec->n++] = s;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Real musl entry points                                             */
/* ------------------------------------------------------------------ */

/*
 * RTLD_NEXT starts after this DSO in the global scope, so these are musl's
 * functions rather than our interposers.
 */
typedef int (*g2m_glob_fn)(const char *, int,
			  int (*)(const char *, int), glob_t *);
typedef void (*g2m_globfree_fn)(glob_t *);

static void *g2m_glob_sym;
static void *g2m_globfree_sym;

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

static int g2m_musl_glob(const char *pattern, int flags,
			int (*errfunc)(const char *, int), glob_t *g)
{
	union {
		void *obj;
		g2m_glob_fn fn;
	} u;

	u.obj = g2m_next_sym(&g2m_glob_sym, "glob");
	if (!u.obj)
		return GLOB_NOSYS;
	return u.fn(pattern, flags, errfunc, g);
}

static void g2m_musl_globfree(glob_t *g)
{
	union {
		void *obj;
		g2m_globfree_fn fn;
	} u;

	u.obj = g2m_next_sym(&g2m_globfree_sym, "globfree");
	if (u.obj)
		u.fn(g);
}

/* ------------------------------------------------------------------ */
/* Pattern classification (mirrors glibc's __glob_pattern_type)        */
/* ------------------------------------------------------------------ */

enum {
	G2M_PAT_NONE = 0,
	G2M_PAT_SPECIAL = 1,
	G2M_PAT_BACKSLASH = 2,
	G2M_PAT_BRACKET = 4
};

static int g2m_pattern_type(const char *pattern, int quote)
{
	const char *p;
	int ret = G2M_PAT_NONE;

	for (p = pattern; *p; p++) {
		switch (*p) {
		case '?':
		case '*':
			return G2M_PAT_SPECIAL;
		case '\\':
			if (quote) {
				if (p[1])
					p++;
				ret |= G2M_PAT_BACKSLASH;
			}
			break;
		case '[':
			ret |= G2M_PAT_BRACKET;
			break;
		case ']':
			if (ret & G2M_PAT_BRACKET)
				return G2M_PAT_SPECIAL;
			break;
		}
	}
	return ret;
}

/* ------------------------------------------------------------------ */
/* Brace expansion                                                    */
/* ------------------------------------------------------------------ */

#define G2M_BRACE_MAX_DEPTH	256
#define G2M_BRACE_MAX_EXPANSIONS	(1u << 17)
/* Expanded patterns are full copies; cap their total size as well. */
#define G2M_BRACE_MAX_BYTES	(4u << 20)

/* First '{' not quoted by a backslash (unless GLOB_NOESCAPE). */
static const char *g2m_brace_open(const char *p, int noescape)
{
	for (; *p; p++) {
		if (!noescape && *p == '\\' && p[1]) {
			p++;
			continue;
		}
		if (*p == '{')
			return p;
	}
	return NULL;
}

/* Matching '}' for the '{' just before P, honouring nesting and quotes. */
static const char *g2m_brace_close(const char *p, int noescape)
{
	size_t depth = 0;

	for (; *p; p++) {
		if (!noescape && *p == '\\') {
			if (p[1])
				p++;
			continue;
		}
		if (*p == '{') {
			depth++;
		} else if (*p == '}') {
			if (depth == 0)
				return p;
			depth--;
		}
	}
	return NULL;
}

static char *g2m_join(const char *prefix, size_t plen,
		      const char *alt, size_t alen, const char *suffix)
{
	size_t slen = strlen(suffix);
	char *s;

	if (plen > SIZE_MAX - alen || plen + alen > SIZE_MAX - slen - 1)
		return NULL;
	s = malloc(plen + alen + slen + 1);
	if (!s)
		return NULL;
	memcpy(s, prefix, plen);
	memcpy(s + plen, alt, alen);
	memcpy(s + plen + alen, suffix, slen + 1);
	return s;
}

static int g2m_push_literal(const char *pattern, struct g2m_strvec *out,
			   size_t *bytes)
{
	size_t len = strlen(pattern) + 1;
	char *copy;

	/*
	 * Cap accumulated expansion output.  The first pattern is the
	 * caller's own input (already in memory), so it is always allowed;
	 * everything after it is growth.
	 */
	if (out->n > 0 && (*bytes > G2M_BRACE_MAX_BYTES
			  || len > G2M_BRACE_MAX_BYTES - *bytes))
		return GLOB_NOSPACE;
	copy = strdup(pattern);
	if (!copy)
		return GLOB_NOSPACE;
	if (g2m_vec_push(out, copy) != 0) {
		free(copy);
		return GLOB_NOSPACE;
	}
	*bytes += len;
	return 0;
}

static int g2m_brace_expand(const char *pattern, int noescape,
			   struct g2m_strvec *out, size_t *bytes,
			   unsigned depth, int *had)
{
	const char *open, *close, *alt, *end;
	size_t plen;
	int rc;

	if (depth > G2M_BRACE_MAX_DEPTH)
		return g2m_push_literal(pattern, out, bytes);

	open = g2m_brace_open(pattern, noescape);
	if (!open)
		return g2m_push_literal(pattern, out, bytes);
	close = g2m_brace_close(open + 1, noescape);
	if (!close)
		/* An unmatched '{' is literal, as in glibc. */
		return g2m_push_literal(pattern, out, bytes);

	*had = 1;
	plen = (size_t)(open - pattern);
	alt = open + 1;
	for (;;) {
		size_t nested = 0;
		char *sub;

		/* Find the next top-level ',' (or the closing brace). */
		end = alt;
		while (end < close) {
			if (!noescape && *end == '\\') {
				end += end[1] ? 2 : 1;
				continue;
			}
			if (*end == '{')
				nested++;
			else if (*end == '}' && nested)
				nested--;
			else if (*end == ',' && nested == 0)
				break;
			end++;
		}

		if (out->n >= G2M_BRACE_MAX_EXPANSIONS)
			return GLOB_NOSPACE;
		sub = g2m_join(pattern, plen, alt, (size_t)(end - alt),
			       close + 1);
		if (!sub)
			return GLOB_NOSPACE;
		rc = g2m_brace_expand(sub, noescape, out, bytes, depth + 1,
				      had);
		free(sub);
		if (rc)
			return rc;
		if (end == close)
			break;
		alt = end + 1;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Forwarding and merging                                             */
/* ------------------------------------------------------------------ */

static int g2m_is_dir(const char *path)
{
	struct stat st;

	return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/*
 * Did DIRNAME match at least one directory?  Only needed for the
 * GLOB_NOCHECK fallback: glibc's __glob() sets GLOB_MAGCHAR after
 * recursively globbing a metacharacter directory part, but only if that
 * recursion found something.  It drops GLOB_BRACE/GLOB_TILDE there and
 * keeps only directories.
 */
static int g2m_dirname_matches(const char *dirname, int flags)
{
	glob_t g;
	size_t i;
	int matched = 0;
	int save_errno = errno;

	memset(&g, 0, sizeof(g));
	if (g2m_musl_glob(dirname,
			 (flags & (GLOB_ERR | GLOB_NOESCAPE)) | GLOB_NOSORT,
			 NULL, &g) == 0) {
		for (i = 0; i < g.gl_pathc; i++)
			if (g2m_is_dir(g.gl_pathv[g.gl_offs + i])) {
				matched = 1;
				break;
			}
	}
	g2m_musl_globfree(&g);
	errno = save_errno;
	return matched;
}

/*
 * The GLOB_MAGCHAR bit glibc's glob() would leave in gl_flags for
 * PATTERN.  FOUND says whether the forwarded call returned any names.
 *
 * glibc does not set it merely because the pattern has metacharacters.
 * glob_in_dir() sets it when it opens a directory to scan the last path
 * component, and __glob() adds it for the GLOB_NOCHECK fallback after a
 * metacharacter directory part was globbed.  So a star directory followed
 * by "/x" leaves it clear (the literal "x" exists, nothing is scanned for
 * it), while a magic last component sets it.
 */
static int g2m_glibc_mag(const char *pattern, int flags, int found)
{
	int quote = !(flags & GLOB_NOESCAPE);
	const char *slash = strrchr(pattern, '/');
	const char *file = slash ? slash + 1 : pattern;
	char *dirname = NULL;
	int dmeta, fmeta, mag = 0;

	if (!*pattern)
		return 0;

	if (!slash) {
		/* A bare "~" with tilde expansion is a directory name. */
		if ((flags & (GLOB_TILDE | GLOB_TILDE_CHECK))
		    && pattern[0] == '~')
			return 0;
	} else if (slash != pattern) {
		size_t len = (size_t)(slash - pattern);

		dirname = malloc(len + 1);
		if (!dirname)
			return 0;
		memcpy(dirname, pattern, len);
		dirname[len] = '\0';
	}

	fmeta = g2m_pattern_type(file, quote) != G2M_PAT_NONE;
	dmeta = dirname && (g2m_pattern_type(dirname, quote)
			    & (G2M_PAT_SPECIAL | G2M_PAT_BRACKET));

	if (!dmeta) {
		const char *dir = dirname ? dirname : (slash ? "/" : ".");

		mag = fmeta && g2m_is_dir(dir)
			&& (found || (flags & GLOB_NOCHECK));
	} else if (found) {
		mag = fmeta;
	} else if (flags & GLOB_NOCHECK) {
		mag = g2m_dirname_matches(dirname, flags);
	}
	/* else: GLOB_NOMATCH; glibc never assigned gl_flags. */

	free(dirname);
	return mag;
}

/*
 * Forwarded musl glob results.  Keeping musl's own glob_t objects alive
 * until the caller's vector is built means each matched name is copied
 * exactly once, into the final block.  The previous code strdup'd every
 * name and freed it again, which on musl's allocator cost more than the
 * directory scan for large matches.
 */
struct g2m_glob_ent {
	glob_t g;
	const char *magpat;	/* pattern this entry was matched for */
	size_t nfound;		/* entries kept after the GLOB_ONLYDIR filter */
};

struct g2m_globset {
	struct g2m_glob_ent *v;
	size_t n;
	size_t cap;
};

static void g2m_globset_free(struct g2m_globset *set)
{
	size_t i;

	for (i = 0; i < set->n; i++)
		g2m_musl_globfree(&set->v[i].g);
	free(set->v);
	memset(set, 0, sizeof(*set));
}

/* Count entries of E that pass the GLOB_ONLYDIR filter. */
static size_t g2m_count_entry(struct g2m_glob_ent *e, int flags)
{
	size_t j, found = 0;

	for (j = 0; j < e->g.gl_pathc; j++) {
		const char *name = e->g.gl_pathv[e->g.gl_offs + j];

		if ((flags & G2M_GLOB_ONLYDIR) && !g2m_is_dir(name))
			continue;
		found++;
	}
	e->nfound = found;
	return found;
}

/*
 * Run one pattern through musl's glob and keep its result in SET.
 * Returns 0, GLOB_NOMATCH, or a glob error.  Every musl glob_t is
 * released with musl's own globfree.
 */
static int g2m_forward(struct g2m_globset *set, const char *pattern,
		       const char *magpat, int flags,
		       int (*errfunc)(const char *, int))
{
	glob_t g;
	int rc;

	memset(&g, 0, sizeof(g));
	rc = g2m_musl_glob(pattern, flags & G2M_GLOB_FORWARD_FLAGS,
			  errfunc, &g);
	if (rc == GLOB_NOMATCH)
		return GLOB_NOMATCH;	/* musl allocated nothing */
	if (rc != 0) {
		g2m_musl_globfree(&g);
		return rc;
	}
	if (set->n == set->cap) {
		size_t cap = set->cap ? set->cap * 2 : 8;
		struct g2m_glob_ent *nv;

		if (cap < set->cap || cap > SIZE_MAX / sizeof(*nv)) {
			g2m_musl_globfree(&g);
			return GLOB_NOSPACE;
		}
		nv = realloc(set->v, cap * sizeof(*nv));
		if (!nv) {
			g2m_musl_globfree(&g);
			return GLOB_NOSPACE;
		}
		set->v = nv;
		set->cap = cap;
	}
	set->v[set->n].g = g;
	set->v[set->n].magpat = magpat;
	set->v[set->n].nfound = 0;
	set->n++;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Public entry points                                                */
/* ------------------------------------------------------------------ */

G2M_EXPORT int glob(const char *pattern, int flags,
		    int (*errfunc)(const char *, int), glob_t *pglob)
{
	struct g2m_glob_t *pg = (struct g2m_glob_t *)pglob;
	struct g2m_strvec patterns = { NULL, 0, 0 };
	struct g2m_globset set = { NULL, 0, 0 };
	char **old_pathv = NULL;
	size_t old_pathc = 0, offs, i, j, total, nmatch = 0, bytes = 0;
	size_t pattern_bytes = 0;
	const char *fallback = NULL;
	int had_brace = 0, magic = 0, rc;

	if (pattern == NULL || pglob == NULL
	    || (flags & ~G2M_GLOB_KNOWN_FLAGS)) {
		errno = EINVAL;
		return -1;
	}

	offs = (flags & GLOB_DOOFFS) ? pg->gl_offs : 0;
	if (flags & GLOB_APPEND) {
		if (!(flags & GLOB_DOOFFS))
			pg->gl_offs = 0;
		offs = pg->gl_offs;
		old_pathv = pg->gl_pathv;
		old_pathc = old_pathv ? pg->gl_pathc : 0;
	} else {
		/* Make a failed call globfree-safe, like glibc. */
		pg->gl_pathc = 0;
		pg->gl_pathv = NULL;
		pg->gl_offs = offs;
	}

	if (flags & G2M_GLOB_ALTDIRFUNC) {
		/*
		 * musl cannot use the caller's directory accessors; it
		 * would silently walk the real filesystem instead.
		 */
		return GLOB_NOSYS;
	}

	if (flags & G2M_GLOB_BRACE) {
		rc = g2m_brace_expand(pattern, !!(flags & GLOB_NOESCAPE),
				      &patterns, &pattern_bytes, 0,
				      &had_brace);
		if (rc)
			goto fail;
	} else {
		char *copy = strdup(pattern);

		if (!copy || g2m_vec_push(&patterns, copy)) {
			free(copy);
			rc = GLOB_NOSPACE;
			goto fail;
		}
	}

	for (i = 0; i < patterns.n; i++) {
		rc = g2m_forward(&set, patterns.v[i], patterns.v[i],
				 flags, errfunc);
		if (rc == GLOB_NOMATCH)
			continue;
		if (rc)
			goto fail;
		nmatch += g2m_count_entry(&set.v[set.n - 1], flags);
	}

	/*
	 * glibc retries the unexpanded pattern when a brace expression
	 * produced nothing, so a file literally named "{a,b}" can match.
	 */
	if (had_brace && nmatch == 0) {
		rc = g2m_forward(&set, pattern, pattern, flags, errfunc);
		if (rc && rc != GLOB_NOMATCH)
			goto fail;
		if (rc == 0)
			nmatch += g2m_count_entry(&set.v[set.n - 1], flags);
	}

	/* Each successful pattern overwrites gl_flags, as glibc's
	 * recursive calls do. */
	for (i = 0; i < set.n; ) {
		const char *mp = set.v[i].magpat;
		size_t found = 0;

		while (i < set.n && set.v[i].magpat == mp)
			found += set.v[i++].nfound;
		magic = g2m_glibc_mag(mp, flags, found > 0);
	}

	if (nmatch == 0) {
		int want_pattern = 0;

		if (flags & GLOB_NOCHECK)
			want_pattern = 1;
		else if ((flags & G2M_GLOB_NOMAGIC)
			 && g2m_pattern_type(pattern,
					     !(flags & GLOB_NOESCAPE))
			    == G2M_PAT_NONE)
			want_pattern = 1;
		if (!want_pattern) {
			rc = GLOB_NOMATCH;
			goto fail;
		}
		fallback = pattern;
		nmatch = 1;
		/* The NOCHECK fallback assigns gl_flags itself. */
		magic = g2m_glibc_mag(pattern, flags, 0);
	}

	if (offs > SIZE_MAX - old_pathc
	    || offs + old_pathc > SIZE_MAX - nmatch
	    || offs + old_pathc + nmatch
	       > SIZE_MAX / sizeof(char *) - 1) {
		rc = GLOB_NOSPACE;
		goto fail;
	}
	total = offs + old_pathc + nmatch;
	{
		size_t si, k = offs;
		char **newv;
		char *str;

		/* Pessimistic byte count: filtered names only waste tail
		 * space, which keeps the GLOB_ONLYDIR stat out of this
		 * pass. */
		for (si = 0; si < set.n; si++)
			for (j = 0; j < set.v[si].g.gl_pathc; j++) {
				size_t l = strlen(set.v[si].g.gl_pathv
						 [set.v[si].g.gl_offs + j]) + 1;

				if (l > SIZE_MAX - bytes) {
					rc = GLOB_NOSPACE;
					goto fail;
				}
				bytes += l;
			}
		if (fallback) {
			size_t l = strlen(fallback) + 1;

			if (l > SIZE_MAX - bytes) {
				rc = GLOB_NOSPACE;
				goto fail;
			}
			bytes += l;
		}
		for (i = 0; i < old_pathc; i++) {
			size_t l = strlen(old_pathv[offs + i]) + 1;

			if (l > SIZE_MAX - bytes) {
				rc = GLOB_NOSPACE;
				goto fail;
			}
			bytes += l;
		}
		if (bytes > SIZE_MAX - (total + 1) * sizeof(char *)) {
			rc = GLOB_NOSPACE;
			goto fail;
		}
		newv = malloc((total + 1) * sizeof(*newv) + bytes);
		if (!newv) {
			rc = GLOB_NOSPACE;
			goto fail;
		}
		str = (char *)(newv + total + 1);
		/* Reserved slots belong to the caller: keep its pointers. */
		for (i = 0; i < offs; i++)
			newv[i] = old_pathv ? old_pathv[i] : NULL;
		for (i = 0; i < old_pathc; i++) {
			size_t l = strlen(old_pathv[offs + i]) + 1;

			memcpy(str, old_pathv[offs + i], l);
			newv[k++] = str;
			str += l;
		}
		for (si = 0; si < set.n; si++)
			for (j = 0; j < set.v[si].g.gl_pathc; j++) {
				const char *name =
					set.v[si].g.gl_pathv
						[set.v[si].g.gl_offs + j];
				size_t l;

				/* Strict directory filter; see the header
				 * comment. */
				if ((flags & G2M_GLOB_ONLYDIR)
				    && !g2m_is_dir(name))
					continue;
				l = strlen(name) + 1;
				memcpy(str, name, l);
				newv[k++] = str;
				str += l;
			}
		if (fallback) {
			size_t l = strlen(fallback) + 1;

			memcpy(str, fallback, l);
			newv[k++] = str;
			str += l;
		}
		newv[total] = NULL;

		free(old_pathv);
		pg->gl_pathv = newv;
		pg->gl_pathc = total - offs;
		pg->gl_offs = offs;
		pg->gl_flags = flags | (magic ? G2M_GLOB_MAGCHAR : 0);
	}

	g2m_globset_free(&set);
	g2m_vec_free(&patterns);
	return 0;

fail:
	g2m_globset_free(&set);
	g2m_vec_free(&patterns);
	return rc;
}

/*
 * Free the block this file returns.  Our names are not separately
 * allocated: glob() packs the pointer vector and every matched string into
 * one allocation.  musl's globfree cannot be used because its names are
 * interior pointers into private match objects (see the header comment).
 */
G2M_EXPORT void globfree(glob_t *pglob)
{
	struct g2m_glob_t *pg = (struct g2m_glob_t *)pglob;

	if (pg == NULL)
		return;
	free(pg->gl_pathv);
	pg->gl_pathc = 0;
	pg->gl_pathv = NULL;
}
