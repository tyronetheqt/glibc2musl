/*
 * POSIX regular-expression ABI bridge between glibc-compiled callers and
 * musl's regex implementation.
 *
 * glibc and musl both use 64-byte regex_t objects on x86-64 (32 bytes on
 * i386), but the fields (and regmatch_t: two 32-bit ints in glibc, two
 * word-sized regoff_t in musl) are incompatible.  The shim is preloaded
 * into a musl process, so it interposes
 * regcomp/regexec/regerror/regfree for every caller in the process:
 *
 *   - A musl caller (musl libc itself, musl-linked host DSOs, this shim's own
 *     rpmatch) is forwarded to musl's implementation unchanged.
 *   - A glibc caller is identified from the ELF object containing its return
 *     address.  That object is treated as glibc when its own DT_NEEDED list
 *     names libc.so.6.  For such a caller the shim keeps a private musl
 *     regex_t and stores a handle (private pointer plus two magic words) at
 *     glibc's field offsets, translates match arrays, and never lets musl
 *     write into the caller's glibc-layout storage.
 *
 * Caller identification does not use the process libc or a wild guess: it
 * walks the loaded objects with dl_iterate_phdr, finds the object containing
 * the return address, and reads that object's in-memory dynamic section.
 * Code from an unknown mapping (for example a JIT) is treated as musl, the
 * process's native ABI.
 *
 * REG_STARTEND is emulated over NUL-free ranges.  Offsets are reported
 * relative to the full string, as glibc does.  A range containing (or
 * extending past) a NUL byte is rejected explicitly with REG_BADPAT because
 * musl's engine is NUL-terminated and cannot represent it faithfully.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <regex.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef REG_STARTEND
#define REG_STARTEND (1 << 2)
#endif

/* glibc's public regex_t layout (struct re_pattern_buffer).  Every field is
 * pointer-sized (__re_long_size_t and reg_syntax_t are unsigned long, the
 * bitfields are an unsigned int), so the same declaration is 64 bytes on
 * x86-64 and 32 bytes on i386. */
struct g2m_glibc_regex {
	void *buffer;
	unsigned long allocated;
	unsigned long used;
	unsigned long syntax;
	char *fastmap;
	unsigned char *translate;
	size_t re_nsub;
	unsigned int flags;
};

/* glibc's public regmatch_t layout (regoff_t is int for applications). */
struct g2m_glibc_match {
	int rm_so;
	int rm_eo;
};

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct g2m_glibc_regex) == 64,
	       "glibc x86-64 regex_t layout changed");
_Static_assert(offsetof(struct g2m_glibc_regex, re_nsub) == 48,
	       "glibc x86-64 re_nsub offset changed");
#else
/* i386: posix/regex.h struct re_pattern_buffer - seven 4-byte words plus
 * the 4-byte bitfield word, so re_nsub (after translate) is at 24. */
_Static_assert(sizeof(struct g2m_glibc_regex) == 32,
	       "glibc i386 regex_t layout changed");
_Static_assert(offsetof(struct g2m_glibc_regex, re_nsub) == 24,
	       "glibc i386 re_nsub offset changed");
#endif
_Static_assert(sizeof(struct g2m_glibc_match) == 8,
	       "glibc regmatch_t layout changed");

/*
 * The handle words live in glibc's `unsigned long allocated/used' fields,
 * which are 32 bits on i386.  Use a word-sized magic there so a 32-bit field
 * is never compared against a 64-bit constant (which can never match).
 */
#if G2M_WORDSIZE == 64
#define G2M_RE_MAGIC UINT64_C(0x67326d7265676578) /* "g2mregex" */
#define G2M_RE_MAGIC_XOR UINT64_C(0x9e3779b97f4a7c15)
#else
#define G2M_RE_MAGIC UINT32_C(0x67326d72) /* "g2mr" */
#define G2M_RE_MAGIC_XOR UINT32_C(0x9e3779b9)
#endif

/*
 * Real musl entry points.  RTLD_NEXT starts after this DSO in the global
 * scope, so these are musl's functions rather than our interposers.
 */
static void *g2m_regcomp_sym;
static void *g2m_regexec_sym;
static void *g2m_regfree_sym;
static void *g2m_regerror_sym;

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

static int g2m_call_regcomp(regex_t *preg, const char *pattern, int cflags)
{
	union {
		void *obj;
		int (*fn)(regex_t *, const char *, int);
	} u;

	u.obj = g2m_next_sym(&g2m_regcomp_sym, "regcomp");
	if (!u.obj)
		return REG_ESPACE;
	return u.fn(preg, pattern, cflags);
}

static int g2m_call_regexec(const regex_t *preg, const char *string,
			    size_t nmatch, regmatch_t *pmatch, int eflags)
{
	union {
		void *obj;
		int (*fn)(const regex_t *, const char *, size_t,
			  regmatch_t *, int);
	} u;

	u.obj = g2m_next_sym(&g2m_regexec_sym, "regexec");
	if (!u.obj)
		return REG_ESPACE;
	return u.fn(preg, string, nmatch, pmatch, eflags);
}

static void g2m_call_regfree(regex_t *preg)
{
	union {
		void *obj;
		void (*fn)(regex_t *);
	} u;

	u.obj = g2m_next_sym(&g2m_regfree_sym, "regfree");
	if (u.obj)
		u.fn(preg);
}

static size_t g2m_call_regerror(int errcode, const regex_t *preg,
				char *buf, size_t size)
{
	union {
		void *obj;
		size_t (*fn)(int, const regex_t *, char *, size_t);
	} u;

	u.obj = g2m_next_sym(&g2m_regerror_sym, "regerror");
	if (!u.obj)
		return 0;
	return u.fn(errcode, preg, buf, size);
}

/* ---- caller ABI identification --------------------------------------- */

struct g2m_caller {
	uintptr_t address;
	int glibc;
};

/*
 * Does the object's dynamic section list libc.so.6 among DT_NEEDED?
 * glibc-linked objects do; musl-linked objects list libc.so (or nothing).
 * DT_STRTAB is absolute on glibc and a vaddr on musl, so accept whichever
 * value falls inside the object's PT_LOAD range.
 */
static int g2m_object_needs_glibc(struct dl_phdr_info *info,
				 const ElfW(Phdr) *dynph,
				 uintptr_t lo, uintptr_t hi)
{
	const ElfW(Dyn) *dyn, *d;
	ElfW(Addr) strtab = 0;
	ElfW(Xword) strsz = 0;
	uintptr_t st;

	if (!dynph)
		return 0;

	dyn = (const ElfW(Dyn) *)((uintptr_t)info->dlpi_addr + dynph->p_vaddr);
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
		if (st > UINTPTR_MAX - (uintptr_t)info->dlpi_addr)
			return 0;
		st += (uintptr_t)info->dlpi_addr;
		if (st < lo || st >= hi)
			return 0;
	}

	for (d = dyn; d->d_tag != DT_NULL; d++) {
		uintptr_t at;
		size_t avail;

		if (d->d_tag != DT_NEEDED)
			continue;
		if (strsz && d->d_un.d_val >= strsz)
			continue;
		if (d->d_un.d_val > hi - st)
			continue;
		at = st + (uintptr_t)d->d_un.d_val;
		/* The string must be NUL-terminated inside the object's
		 * own load range before strcmp may read it. */
		avail = (size_t)(hi - at);
		if (memchr((const void *)at, 0, avail) == NULL)
			continue;
		if (strcmp((const char *)at, "libc.so.6") == 0)
			return 1;
	}
	return 0;
}

static int g2m_phdr_callback(struct dl_phdr_info *info, size_t size, void *data)
{
	struct g2m_caller *caller = data;
	const ElfW(Phdr) *dynph = NULL;
	uintptr_t lo = UINTPTR_MAX, hi = 0;
	int inside = 0;

	(void)size;
	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];

		if (ph->p_type == PT_LOAD) {
			uintptr_t start = (uintptr_t)info->dlpi_addr + ph->p_vaddr;
			uintptr_t end = start + ph->p_memsz;

			if (end < start)
				end = UINTPTR_MAX;
			if (caller->address >= start && caller->address < end)
				inside = 1;
			if (start < lo)
				lo = start;
			if (end > hi)
				hi = end;
		} else if (ph->p_type == PT_DYNAMIC) {
			dynph = ph;
		}
	}
	if (!inside)
		return 0;

	caller->glibc = g2m_object_needs_glibc(info, dynph, lo, hi);
	return 1;
}

static int g2m_caller_is_glibc(uintptr_t address)
{
	struct g2m_caller caller = { .address = address };

	if (!address)
		return 0;
	dl_iterate_phdr(g2m_phdr_callback, &caller);
	return caller.glibc;
}

/* ---- glibc-layout handles -------------------------------------------- */

/*
 * Private state behind a glibc-layout handle.  REG_NOSUB is deliberately
 * not passed to musl: the bridge still needs match offsets to implement
 * REG_STARTEND, and glibc callers that asked for NOSUB simply get no match
 * vector written back.
 */
struct g2m_regex_state {
	regex_t re;
	int cflags;
};

static uintptr_t g2m_handle_magic2(const void *priv)
{
	return (uintptr_t)G2M_RE_MAGIC ^ (uintptr_t)priv ^
	       (uintptr_t)G2M_RE_MAGIC_XOR;
}

static struct g2m_regex_state *g2m_glibc_private(const regex_t *preg)
{
	const struct g2m_glibc_regex *h = (const void *)preg;
	uintptr_t priv;

	if (h->allocated != G2M_RE_MAGIC)
		return NULL;
	priv = (uintptr_t)h->buffer;
	if (!priv || (priv & 7) != 0)
		return NULL;
	if (h->used != g2m_handle_magic2((const void *)priv))
		return NULL;
	return (struct g2m_regex_state *)priv;
}

static void g2m_set_glibc_handle(regex_t *preg, struct g2m_regex_state *state,
				int cflags)
{
	struct g2m_glibc_regex *h = (void *)preg;

	memset(h, 0, sizeof *h);
	state->cflags = cflags;
	h->buffer = state;
	h->allocated = G2M_RE_MAGIC;
	h->used = g2m_handle_magic2(state);
	h->re_nsub = state->re.re_nsub;
	h->flags = ((cflags & REG_NOSUB) ? (1u << 4) : 0) |
		   ((cflags & REG_NEWLINE) ? (1u << 7) : 0);
}

static void g2m_clear_glibc_handle(regex_t *preg)
{
	memset(preg, 0, sizeof(struct g2m_glibc_regex));
}

/*
 * Copy musl's word-sized match offsets into glibc's 32-bit regmatch_t array.
 * DELTA maps a slice-relative match back to the full string.  All entries
 * are validated before any caller storage is written.
 */
static int g2m_copy_matches(size_t nmatch, const regmatch_t *src,
			    struct g2m_glibc_match *dst, long delta)
{
	size_t i;

	for (i = 0; i < nmatch; i++) {
		long long so = (long long)src[i].rm_so;
		long long eo = (long long)src[i].rm_eo;

		if (so == -1 && eo == -1)
			continue;
		if (so < 0 || eo < so)
			return REG_ESPACE;
		if (eo > INT_MAX - delta)
			return REG_ESPACE;
	}
	for (i = 0; i < nmatch; i++) {
		long long so = (long long)src[i].rm_so;
		long long eo = (long long)src[i].rm_eo;

		if (so == -1) {
			dst[i].rm_so = -1;
			dst[i].rm_eo = -1;
		} else {
			dst[i].rm_so = (int)(so + delta);
			dst[i].rm_eo = (int)(eo + delta);
		}
	}
	return 0;
}

/* Match vectors up to this size need no heap allocation. */
#define G2M_REGMATCH_STACK 8

static int g2m_glibc_regexec(struct g2m_regex_state *state, const char *string,
			    size_t nmatch, struct g2m_glibc_match *pmatch,
			    int eflags)
{
	regex_t *priv = &state->re;
	int nosub = state->cflags & REG_NOSUB;
	regmatch_t stack_matches[G2M_REGMATCH_STACK];
	regmatch_t *matches = NULL;
	char *buf = NULL;
	size_t alloc_nmatch = nosub ? 0 : nmatch;
	int matches_on_stack = 0;
	int rc;

	if (eflags & ~(REG_NOTBOL | REG_NOTEOL | REG_STARTEND))
		return REG_BADPAT;
	if ((eflags & REG_STARTEND) && !pmatch)
		return REG_BADPAT;
	if (!nosub && nmatch && !pmatch)
		return REG_BADPAT;
	/*
	 * REG_STARTEND needs pmatch[0] as input and at least one output slot
	 * to decide where the match began, even when nmatch is zero.
	 */
	if (eflags & REG_STARTEND)
		alloc_nmatch = nmatch ? nmatch : 1;
	if (alloc_nmatch > SIZE_MAX / sizeof(*matches))
		return REG_ESPACE;
	if (alloc_nmatch) {
		if (alloc_nmatch <= G2M_REGMATCH_STACK) {
			matches = stack_matches;
			matches_on_stack = 1;
		} else {
			matches = malloc(alloc_nmatch * sizeof(*matches));
			if (!matches)
				return REG_ESPACE;
		}
		/* musl fills unused entries, but do not trust it with
		 * uninitialised storage if it ever stops doing so. */
		memset(matches, 0xff, alloc_nmatch * sizeof(*matches));
	}

	if (!(eflags & REG_STARTEND)) {
		rc = g2m_call_regexec(priv, string, alloc_nmatch, matches,
				      eflags);
		if (rc == 0 && !nosub)
			rc = g2m_copy_matches(nmatch, matches, pmatch, 0);
		goto out;
	}

	/*
	 * glibc: rm_so is the search start, rm_eo is the end of the string
	 * as far as the engine is concerned.  Offsets are full-string
	 * relative.  musl has no equivalent, so first try the whole
	 * [0, rm_eo) prefix (which keeps anchors and word boundaries
	 * correct); if the leftmost match begins before rm_so, retry on the
	 * slice with the preceding character as context.
	 */
	{
		int so = pmatch[0].rm_so;
		int eo = pmatch[0].rm_eo;
		size_t i;

		if (so < 0 || eo < so) {
			rc = REG_BADPAT;
			goto out;
		}
		/*
		 * musl's engine is NUL-terminated.  Stop at the first NUL so
		 * a bogus rm_eo cannot read past the caller's string, and
		 * reject any range that is not NUL-free.
		 */
		for (i = 0; i < (size_t)eo; i++) {
			if (string[i] == '\0') {
				rc = REG_BADPAT;
				goto out;
			}
		}
		if (so == eo) {
			/*
			 * glibc searches the zero-length range at SO inside
			 * the [0, EO) subject: only an empty match at SO can
			 * succeed.  Probing the empty slice directly avoids
			 * the prefix search returning an earlier match.
			 */
			int flags = eflags & ~REG_STARTEND;
			int bol = (so == 0 && !(flags & REG_NOTBOL)) ||
				  ((state->cflags & REG_NEWLINE) && so > 0 &&
				   string[so - 1] == '\n');
			int eol = !(flags & REG_NOTEOL);
			int probe = (bol ? 0 : REG_NOTBOL) |
				    (eol ? 0 : REG_NOTEOL);

			memset(matches, 0xff,
			       alloc_nmatch * sizeof(*matches));
			rc = g2m_call_regexec(priv, "", alloc_nmatch,
					      matches, probe);
			if (rc != 0 && !bol && eol) {
				/*
				 * musl drops empty alternatives after a
				 * leading ^ when REG_NOTBOL is set.  Retry
				 * with BOL allowed, but accept only when the
				 * pattern can match empty without needing
				 * end-of-string.
				 */
				regmatch_t m;

				memset(matches, 0xff,
				       alloc_nmatch * sizeof(*matches));
				rc = g2m_call_regexec(priv, "", alloc_nmatch,
						      matches,
						      REG_NOTEOL);
				if (rc == 0) {
					int rc2 = g2m_call_regexec(priv, "x",
								  1, &m,
								  REG_NOTEOL);

					if (rc2 != 0 || m.rm_so != 0 ||
					    m.rm_eo != 0)
						rc = REG_NOMATCH;
				}
			}
			if (rc == 0 && !nosub)
				rc = g2m_copy_matches(nmatch, matches,
						      pmatch, so);
			goto out;
		}
		buf = malloc((size_t)eo + 1);
		if (!buf) {
			rc = REG_ESPACE;
			goto out;
		}
		memcpy(buf, string, (size_t)eo);
		buf[eo] = '\0';

		rc = g2m_call_regexec(priv, buf, alloc_nmatch, matches,
				      eflags & ~REG_STARTEND);
		if (rc == 0 && matches[0].rm_so >= so) {
			if (!nosub)
				rc = g2m_copy_matches(nmatch, matches, pmatch,
						      0);
			goto out;
		}
		if (rc != 0)
			goto out;

		if (so > 0) {
			memset(matches, 0xff,
			       alloc_nmatch * sizeof(*matches));
			rc = g2m_call_regexec(priv, buf + so - 1, alloc_nmatch,
					      matches,
					      (eflags & ~REG_STARTEND) |
						      REG_NOTBOL);
			if (rc == 0 && matches[0].rm_so >= 1) {
				if (!nosub)
					rc = g2m_copy_matches(nmatch, matches,
							      pmatch,
							      (long)so - 1);
				goto out;
			}
			if (rc != 0)
				goto out;
		}

		/* Preceding context was itself matched (or so == 0):
		 * fall back to the plain slice. */
		memset(matches, 0xff, alloc_nmatch * sizeof(*matches));
		rc = g2m_call_regexec(priv, buf + so, alloc_nmatch, matches,
				      (eflags & ~REG_STARTEND) |
					      (so > 0 ? REG_NOTBOL : 0));
		if (rc == 0 && !nosub)
			rc = g2m_copy_matches(nmatch, matches, pmatch,
					      (long)so);
	}
out:
	free(buf);
	if (!matches_on_stack)
		free(matches);
	return rc;
}

/* ---- interposed entry points ----------------------------------------- */

G2M_EXPORT int regcomp(regex_t *restrict preg, const char *restrict pattern,
		       int cflags)
{
	uintptr_t ra = (uintptr_t)__builtin_return_address(0);
	int saved_errno = errno;
	struct g2m_regex_state *priv;
	int rc;

	if (!preg || !pattern) {
		rc = REG_BADPAT;
		goto out;
	}
	if (!g2m_caller_is_glibc(ra)) {
		rc = g2m_call_regcomp(preg, pattern, cflags);
		goto out;
	}

	priv = calloc(1, sizeof *priv);
	if (!priv) {
		rc = REG_ESPACE;
		goto out;
	}
	rc = g2m_call_regcomp(&priv->re, pattern, cflags & ~REG_NOSUB);
	if (rc != 0) {
		free(priv);
		g2m_clear_glibc_handle(preg);
	} else {
		g2m_set_glibc_handle(preg, priv, cflags);
	}
out:
	errno = saved_errno;
	return rc;
}

G2M_EXPORT int regexec(const regex_t *restrict preg,
		       const char *restrict string, size_t nmatch,
		       regmatch_t *restrict pmatch, int eflags)
{
	uintptr_t ra = (uintptr_t)__builtin_return_address(0);
	int saved_errno = errno;
	struct g2m_glibc_match *glibc_match = (void *)pmatch;
	struct g2m_regex_state *priv;
	int rc;

	if (!preg || !string) {
		rc = REG_BADPAT;
		goto out;
	}
	priv = g2m_glibc_private(preg);
	if (priv) {
		rc = g2m_glibc_regexec(priv, string, nmatch, glibc_match,
				       eflags);
	} else if (g2m_caller_is_glibc(ra)) {
		/* A glibc-layout handle we did not create: refusing is
		 * safer than letting musl interpret glibc fields. */
		rc = REG_BADPAT;
	} else {
		rc = g2m_call_regexec(preg, string, nmatch, pmatch, eflags);
	}
out:
	errno = saved_errno;
	return rc;
}

G2M_EXPORT void regfree(regex_t *preg)
{
	uintptr_t ra = (uintptr_t)__builtin_return_address(0);
	int saved_errno = errno;
	struct g2m_regex_state *priv;

	if (!preg)
		goto out;
	priv = g2m_glibc_private(preg);
	if (priv) {
		g2m_call_regfree(&priv->re);
		free(priv);
		g2m_clear_glibc_handle(preg);
	} else if (g2m_caller_is_glibc(ra)) {
		/* Never hand glibc-layout storage to musl's regfree. */
		g2m_clear_glibc_handle(preg);
	} else {
		g2m_call_regfree(preg);
	}
out:
	errno = saved_errno;
}

G2M_EXPORT size_t regerror(int errcode, const regex_t *restrict preg,
			   char *restrict buf, size_t size)
{
	uintptr_t ra = (uintptr_t)__builtin_return_address(0);
	int saved_errno = errno;
	struct g2m_regex_state *priv;
	size_t rc;

	if (!buf && size) {
		rc = 0;
		goto out;
	}
	priv = preg ? g2m_glibc_private(preg) : NULL;
	if (priv) {
		rc = g2m_call_regerror(errcode, &priv->re, buf, size);
	} else if (g2m_caller_is_glibc(ra)) {
		/* musl's regerror does not inspect the pattern. */
		rc = g2m_call_regerror(errcode, NULL, buf, size);
	} else {
		rc = g2m_call_regerror(errcode, preg, buf, size);
	}
out:
	errno = saved_errno;
	return rc;
}
