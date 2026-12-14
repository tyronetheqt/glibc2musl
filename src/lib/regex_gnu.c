/*
 * GNU regex compatibility API on top of the musl regex engine.
 *
 * Programs such as coreutils use the GNU interface (re_compile_pattern,
 * re_search, re_match, re_compile_fastmap, re_set_registers) together with
 * the public struct re_pattern_buffer layout from glibc's <regex.h>.  This
 * file implements that interface by compiling into a private musl regex_t
 * and storing a handle in the caller's glibc-layout buffer.
 *
 * The handle format intentionally matches src/lib/regex_compat.c: offset 0
 * points at a heap state whose first member is a musl regex_t, offset 8 holds
 * G2M_RE_MAGIC and offset 16 a pointer-dependent check word.  That lets the
 * already-interposed regfree free a GNU-compiled buffer (expr does exactly
 * that) without knowing about this file.  The second word of the state is
 * the same int cflags field regex_compat expects; a following kind word
 * distinguishes GNU state from POSIX state.
 *
 * Nothing here copies glibc's regex engine.  Syntax bits are mapped to
 * musl's regcomp flags conservatively, and constructs whose meaning musl
 * cannot reproduce are rejected with an error string (compile time) or -2
 * (match time) rather than being matched with different semantics.
 *
 * Ownership: after a successful compile, bufp->buffer/allocated/used are
 * owned by this bridge and must be released with regfree (which expr and
 * other GNU callers already do).  bufp->fastmap and bufp->translate remain
 * caller-owned; translate must be NULL.  Match register arrays allocated by
 * re_search/re_match in the REGS_UNALLOCATED case are caller-owned, matching
 * glibc's documented re_registers rules.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <regex.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* glibc's public struct re_pattern_buffer layout.  Every field is
 * pointer-sized, so the same declaration is 64 bytes on x86-64 and 32 on
 * i386. */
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

/* glibc's public regmatch_t (regoff_t is int for applications). */
struct g2m_glibc_match {
	int rm_so;
	int rm_eo;
};

/* glibc's public struct re_registers (__re_size_t is unsigned int). */
struct g2m_glibc_registers {
	unsigned int num_regs;
	int *start;
	int *end;
};

/* Application-visible regoff_t for the GNU API is glibc's 32-bit int. */
typedef int g2m_regoff_t;

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct g2m_glibc_regex) == 64,
	       "glibc x86-64 re_pattern_buffer layout changed");
_Static_assert(offsetof(struct g2m_glibc_regex, re_nsub) == 48,
	       "glibc x86-64 re_nsub offset changed");
_Static_assert(sizeof(struct g2m_glibc_match) == 8,
	       "glibc x86-64 regmatch_t layout changed");
_Static_assert(sizeof(struct g2m_glibc_registers) == 24,
	       "glibc x86-64 re_registers layout changed");
#else
/* i386: posix/regex.h - all fields are 4 bytes, re_nsub at 24; regmatch_t
 * is two ints; struct re_registers is { unsigned int num_regs; int *start;
 * int *end; } = 12 bytes with start at 4 and end at 8. */
_Static_assert(sizeof(struct g2m_glibc_regex) == 32,
	       "glibc i386 re_pattern_buffer layout changed");
_Static_assert(offsetof(struct g2m_glibc_regex, re_nsub) == 24,
	       "glibc i386 re_nsub offset changed");
_Static_assert(sizeof(struct g2m_glibc_match) == 8,
	       "glibc i386 regmatch_t layout changed");
_Static_assert(sizeof(struct g2m_glibc_registers) == 12,
	       "glibc i386 re_registers layout changed");
_Static_assert(offsetof(struct g2m_glibc_registers, start) == 4,
	       "glibc i386 re_registers.start offset changed");
_Static_assert(offsetof(struct g2m_glibc_registers, end) == 8,
	       "glibc i386 re_registers.end offset changed");
#endif

/* Must stay in sync with src/lib/regex_compat.c.  The handle words are
 * glibc's 32-bit `unsigned long' fields on i386, so the magic is
 * word-sized there. */
#if G2M_WORDSIZE == 64
#define G2M_RE_MAGIC UINT64_C(0x67326d7265676578) /* "g2mregex" */
#define G2M_RE_MAGIC_XOR UINT64_C(0x9e3779b97f4a7c15)
#else
#define G2M_RE_MAGIC UINT32_C(0x67326d72) /* "g2mr" */
#define G2M_RE_MAGIC_XOR UINT32_C(0x9e3779b9)
#endif

#define G2M_GNU_KIND UINT32_C(0x47324d57) /* "G2MW" */

struct g2m_gnu_state {
	regex_t re;		/* must remain first (regfree compatibility) */
	int cflags;		/* must remain second (same offset) */
	unsigned int kind;
	unsigned long syntax;
	int dot_newline_mismatch;
	int neg_newline_mismatch;
	int word_ops;
	int caret;
	int first_byte;		/* required first byte, or -1 */
};

/* glibc reg_syntax_t bits (public ABI from <regex.h>). */
#define G2M_RE_BACKSLASH_ESCAPE_IN_LISTS (1UL << 0)
#define G2M_RE_BK_PLUS_QM (1UL << 1)
#define G2M_RE_CHAR_CLASSES (1UL << 2)
#define G2M_RE_CONTEXT_INDEP_ANCHORS (1UL << 3)
#define G2M_RE_CONTEXT_INDEP_OPS (1UL << 4)
#define G2M_RE_CONTEXT_INVALID_OPS (1UL << 5)
#define G2M_RE_DOT_NEWLINE (1UL << 6)
#define G2M_RE_DOT_NOT_NULL (1UL << 7)
#define G2M_RE_HAT_LISTS_NOT_NEWLINE (1UL << 8)
#define G2M_RE_INTERVALS (1UL << 9)
#define G2M_RE_LIMITED_OPS (1UL << 10)
#define G2M_RE_NEWLINE_ALT (1UL << 11)
#define G2M_RE_NO_BK_BRACES (1UL << 12)
#define G2M_RE_NO_BK_PARENS (1UL << 13)
#define G2M_RE_NO_BK_REFS (1UL << 14)
#define G2M_RE_NO_BK_VBAR (1UL << 15)
#define G2M_RE_NO_EMPTY_RANGES (1UL << 16)
#define G2M_RE_UNMATCHED_RIGHT_PAREN_ORD (1UL << 17)
#define G2M_RE_NO_POSIX_BACKTRACKING (1UL << 18)
#define G2M_RE_NO_GNU_OPS (1UL << 19)
#define G2M_RE_DEBUG (1UL << 20)
#define G2M_RE_INVALID_INTERVAL_ORD (1UL << 21)
#define G2M_RE_ICASE (1UL << 22)
#define G2M_RE_CARET_ANCHORS_HERE (1UL << 23)
#define G2M_RE_CONTEXT_INVALID_DUP (1UL << 24)
#define G2M_RE_NO_SUB (1UL << 25)

/* re_pattern_buffer bitfield bits (offset 56). */
#define G2M_FLAG_REGS_MASK (3u << 1)
#define G2M_FLAG_REGS_UNALLOCATED (0u << 1)
#define G2M_FLAG_REGS_REALLOCATE (1u << 1)
#define G2M_FLAG_REGS_FIXED (2u << 1)
#define G2M_FLAG_FASTMAP_ACCURATE (1u << 3)
#define G2M_FLAG_NO_SUB (1u << 4)
#define G2M_FLAG_NOT_BOL (1u << 5)
#define G2M_FLAG_NOT_EOL (1u << 6)
#define G2M_FLAG_NEWLINE_ANCHOR (1u << 7)

/* The 8-byte object glibc programs read and write directly. */
G2M_EXPORT unsigned long re_syntax_options;

/*
 * Historical <regexp.h> globals, kept by glibc as compatibility data.
 * LOC1/LOC2 bracket the last match (start and one past its end) and LOCS is
 * the start of the string that was searched.  re_exec sets all three; step
 * and advance only update the ones their glibc counterparts update.  They
 * are NULL until the first successful match.
 */
G2M_EXPORT char *loc1;
G2M_EXPORT char *loc2;
G2M_EXPORT char *locs;

/*
 * Obsolete failure-count knob kept for source and ABI compatibility.  musl's
 * engine has no equivalent, so the value is only stored.  glibc's default is
 * 2000, kept here so programs that read it see the familiar value.
 */
G2M_EXPORT int re_max_failures = 2000;

/* ---- real musl entry points ------------------------------------------ */

static void *g2m_regcomp_sym;
static void *g2m_regexec_sym;
static void *g2m_regfree_sym;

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

static int g2m_musl_regcomp(regex_t *preg, const char *pattern, int cflags)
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

static int g2m_musl_regexec(const regex_t *preg, const char *string,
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

static void g2m_musl_regfree(regex_t *preg)
{
	union {
		void *obj;
		void (*fn)(regex_t *);
	} u;

	u.obj = g2m_next_sym(&g2m_regfree_sym, "regfree");
	if (u.obj)
		u.fn(preg);
}

/* ---- pattern feature scan -------------------------------------------- */

struct g2m_pattern {
	int dot;
	int neglist;
	int bracket_backslash;
	int class_syntax;
	int interval_syntax;
	int newline;
	int raw_plus, raw_qmark, raw_bar;
	int esc_plus, esc_qmark, esc_bar;
	int bk_digit;
	int gnu_supported;	/* \b \B \< \> \w \W \s \S */
	int gnu_unsupported;	/* \` \' */
	int musl_macro;		/* \t \n \r \f \a \e \d \D \x */
	int word_ops;		/* \b \B \< \> */
	int caret;
};

/*
 * Skip a bracket expression starting at P[I] == '['.  Returns the index just
 * past it (or LEN when it is unterminated).  This only needs to find the end
 * reliably enough to classify the constructs we reject; an early close is
 * conservative, a late close could hide a following construct.
 */
static size_t g2m_skip_bracket(const char *p, size_t len, size_t i,
			      int escapes_in_lists, int *neglist,
			      int *bracket_backslash, int *class_syntax)
{
	size_t j = i + 1;
	int first = 1;

	if (j < len && p[j] == '^') {
		if (neglist)
			*neglist = 1;
		j++;
	}
	for (; j < len; j++) {
		if (p[j] == '\\' && escapes_in_lists) {
			if (bracket_backslash)
				*bracket_backslash = 1;
			j++;
			first = 0;
			continue;
		}
		if (p[j] == ']' && !first)
			return j + 1;
		if (p[j] == '[' && j + 1 < len &&
		    (p[j + 1] == ':' || p[j + 1] == '.' || p[j + 1] == '=')) {
			char kind = p[j + 1];

			if (kind == ':' && class_syntax)
				*class_syntax = 1;
			j += 2;
			while (j + 1 < len &&
			       !(p[j] == kind && p[j + 1] == ']'))
				j++;
			if (j + 1 < len)
				j++;
			first = 0;
			continue;
		}
		first = 0;
	}
	return len;
}

static void g2m_scan_pattern(const char *p, size_t len, int ere,
			     unsigned long syntax, struct g2m_pattern *f)
{
	int escapes_in_lists = !!(syntax & G2M_RE_BACKSLASH_ESCAPE_IN_LISTS);
	size_t i = 0;

	while (i < len) {
		unsigned char c = (unsigned char)p[i];

		if (c == '[') {
			i = g2m_skip_bracket(p, len, i, escapes_in_lists,
					     &f->neglist,
					     &f->bracket_backslash,
					     &f->class_syntax);
			continue;
		}
		if (c == '\\' && i + 1 < len) {
			unsigned char e = (unsigned char)p[i + 1];

			switch (e) {
			case 'b': case 'B': case '<': case '>':
				f->gnu_supported = 1;
				f->word_ops = 1;
				break;
			case 'w': case 'W': case 's': case 'S':
				f->gnu_supported = 1;
				break;
			case '`': case '\'':
				f->gnu_unsupported = 1;
				break;
			case 't': case 'n': case 'r': case 'f':
			case 'a': case 'e': case 'd': case 'D':
			case 'x':
				f->musl_macro = 1;
				break;
			case '1': case '2': case '3': case '4':
			case '5': case '6': case '7': case '8':
			case '9':
				f->bk_digit = 1;
				break;
			case '+':
				f->esc_plus = 1;
				break;
			case '?':
				f->esc_qmark = 1;
				break;
			case '|':
				f->esc_bar = 1;
				break;
			case '{':
				if (!ere)
					f->interval_syntax = 1;
				break;
			default:
				break;
			}
			i += 2;
			continue;
		}
		switch (c) {
		case '.':
			f->dot = 1;
			break;
		case '^':
			f->caret = 1;
			break;
		case '\n':
			f->newline = 1;
			break;
		case '+':
			f->raw_plus = 1;
			break;
		case '?':
			f->raw_qmark = 1;
			break;
		case '|':
			f->raw_bar = 1;
			break;
		case '{':
			if (ere)
				f->interval_syntax = 1;
			break;
		default:
			break;
		}
		i++;
	}
}

/*
 * glibc treats ^ as an anchor only at the start, after '(' or after '|'
 * unless RE_CONTEXT_INDEP_ANCHORS is set; musl always treats it as an
 * anchor.  Likewise $ is an anchor only at the end or before ')' or '|'.
 * Return nonzero when the pattern uses one of those literal-context cases.
 */
static int g2m_anchor_context_mismatch(const char *p, size_t len, int ere,
				      unsigned long syntax)
{
	int at_start = 1, after_open = 0, after_alt = 0;
	int escapes_in_lists = !!(syntax & G2M_RE_BACKSLASH_ESCAPE_IN_LISTS);
	size_t i = 0;

	if (syntax & (G2M_RE_CONTEXT_INDEP_ANCHORS |
		      G2M_RE_CARET_ANCHORS_HERE))
		return 0;

	while (i < len) {
		unsigned char c = (unsigned char)p[i];

		if (c == '[') {
			i = g2m_skip_bracket(p, len, i, escapes_in_lists,
					     NULL, NULL, NULL);
			at_start = after_open = after_alt = 0;
			continue;
		}
		if (c == '\\' && i + 1 < len) {
			unsigned char e = (unsigned char)p[i + 1];

			if (!ere && e == '(') {
				after_open = 1;
				after_alt = 0;
			} else if (!ere && e == '|') {
				after_alt = 1;
				after_open = 0;
			} else {
				after_open = after_alt = 0;
			}
			at_start = 0;
			i += 2;
			continue;
		}
		if (ere && c == '(') {
			after_open = 1;
			after_alt = 0;
			at_start = 0;
			i++;
			continue;
		}
		if (ere && c == '|') {
			after_alt = 1;
			after_open = 0;
			at_start = 0;
			i++;
			continue;
		}
		if (ere && c == ')') {
			after_open = after_alt = 0;
			at_start = 0;
			i++;
			continue;
		}
		if (c == '^') {
			if (!at_start && !after_open && !after_alt)
				return 1;
			at_start = after_open = after_alt = 0;
			i++;
			continue;
		}
		if (c == '$') {
			size_t j = i + 1;
			int anchor = 0;

			if (j >= len)
				anchor = 1;
			else if (ere && (p[j] == ')' || p[j] == '|'))
				anchor = 1;
			else if (!ere && p[j] == '\\' && j + 1 < len &&
				 (p[j + 1] == ')' || p[j + 1] == '|'))
				anchor = 1;
			if (!anchor)
				return 1;
			at_start = after_open = after_alt = 0;
			i++;
			continue;
		}
		at_start = after_open = after_alt = 0;
		i++;
	}
	return 0;
}

/*
 * The first byte every match must consume, or -1 when that is not certain.
 * Used only as a prefilter, so the analysis is deliberately conservative:
 * it requires a leading ASCII alphanumeric that is not quantified and no
 * alternation anywhere (which could change the first byte).
 */
static int g2m_first_literal(const char *p, size_t len, int icase)
{
	size_t i;

	if (icase || len == 0)
		return -1;
	if (!((p[0] >= 'a' && p[0] <= 'z')
	      || (p[0] >= 'A' && p[0] <= 'Z')
	      || (p[0] >= '0' && p[0] <= '9')))
		return -1;
	if (len > 1) {
		char q = p[1];

		if (q == '*' || q == '+' || q == '?' || q == '{')
			return -1;
		if (q == '\\' && len > 2
		    && (p[2] == '{' || p[2] == '+' || p[2] == '?'))
			return -1;
	}
	for (i = 0; i < len; i++) {
		if (p[i] == '\\') {
			if (i + 1 < len && p[i + 1] == '|')
				return -1;
			i++;
			continue;
		}
		if (p[i] == '|')
			return -1;
	}
	return (unsigned char)p[0];
}

static const char *g2m_regerror_string(int code){
	switch (code) {
	case REG_OK: return "No error";
	case REG_NOMATCH: return "No match";
	case REG_BADPAT: return "Invalid regular expression";
	case REG_ECOLLATE: return "Invalid collation character";
	case REG_ECTYPE: return "Invalid character class name";
	case REG_EESCAPE: return "Trailing backslash";
	case REG_ESUBREG: return "Invalid back reference";
	case REG_EBRACK: return "Unmatched [, [^, [:, [., or [=";
	case REG_EPAREN: return "Unmatched ( or \\(";
	case REG_EBRACE: return "Unmatched \\{";
	case REG_BADBR: return "Invalid content of \\{\\}";
	case REG_ERANGE: return "Invalid range end";
	case REG_ESPACE: return "Memory exhausted";
	case REG_BADRPT: return "Invalid preceding regular expression";
	default: return "Unknown regex error";
	}
}

/*
 * Map glibc syntax bits to musl regcomp flags.  Returns 0 on success, -1
 * with *error set when the syntax cannot be represented faithfully.
 */
static int g2m_map_syntax(unsigned long syntax, const char *pattern,
			  size_t length, int *cflags_out,
			  int *dot_mismatch, int *neg_mismatch,
			  int *word_ops_out, int *caret_out,
			  const char **error)
{
	struct g2m_pattern f;
	int ere = 0;
	int cflags = REG_NEWLINE;
	int no_parens, no_vbar, no_braces;

	memset(&f, 0, sizeof f);
	no_parens = !!(syntax & G2M_RE_NO_BK_PARENS);
	no_vbar = !!(syntax & G2M_RE_NO_BK_VBAR);
	no_braces = !!(syntax & G2M_RE_NO_BK_BRACES);
	if (no_parens || no_vbar || no_braces) {
		if (!(no_parens && no_vbar && no_braces)) {
			*error = "hybrid BRE/ERE syntax is not supported";
			return -1;
		}
		ere = 1;
	}
	g2m_scan_pattern(pattern, length, ere, syntax, &f);

	/*
	 * RE_NO_POSIX_BACKTRACKING is accepted and ignored.  glibc defines the
	 * bit but its engine never reads it: re_search is always leftmost-longest,
	 * so there is no different behaviour to reproduce.  Do not map it to
	 * REG_NOSUB or rewrite the pattern.
	 */
	if (syntax & G2M_RE_CARET_ANCHORS_HERE) {
		*error = "RE_CARET_ANCHORS_HERE is not supported";
		return -1;
	}
	if ((syntax & G2M_RE_NEWLINE_ALT) && f.newline) {
		*error = "RE_NEWLINE_ALT is not supported";
		return -1;
	}
	if (!(syntax & G2M_RE_CHAR_CLASSES) && f.class_syntax) {
		*error = "character classes require RE_CHAR_CLASSES";
		return -1;
	}
	if (!(syntax & G2M_RE_INTERVALS) && f.interval_syntax) {
		*error = "interval syntax requires RE_INTERVALS";
		return -1;
	}
	if ((syntax & G2M_RE_BACKSLASH_ESCAPE_IN_LISTS) &&
	    f.bracket_backslash) {
		*error = "backslash escapes in bracket expressions are not supported";
		return -1;
	}
	if (syntax & G2M_RE_NO_GNU_OPS) {
		if (f.gnu_supported || f.gnu_unsupported) {
			*error = "GNU operators are not supported in this syntax";
			return -1;
		}
	} else if (f.gnu_unsupported) {
		*error = "GNU buffer anchors \\` and \\' are not supported";
		return -1;
	}
	if (f.musl_macro) {
		*error = "C-style escape macros are not supported";
		return -1;
	}
	if (f.bk_digit) {
		if ((ere && !(syntax & G2M_RE_NO_BK_REFS)) ||
		    (!ere && (syntax & G2M_RE_NO_BK_REFS))) {
			*error = "back-reference syntax is not supported";
			return -1;
		}
	}

	if (ere) {
		if ((syntax & G2M_RE_BK_PLUS_QM) &&
		    (f.raw_plus || f.raw_qmark ||
		     f.esc_plus || f.esc_qmark)) {
			*error = "RE_BK_PLUS_QM in ERE is not supported";
			return -1;
		}
	} else if (!(syntax & G2M_RE_BK_PLUS_QM) &&
		   (f.raw_plus || f.raw_qmark ||
		    f.esc_plus || f.esc_qmark)) {
		*error = "BRE plus/question syntax is not supported";
		return -1;
	}

	if (syntax & G2M_RE_LIMITED_OPS) {
		int mismatch;

		if (ere)
			mismatch = f.raw_plus || f.raw_qmark || f.raw_bar;
		else
			mismatch = f.esc_plus || f.esc_qmark || f.esc_bar;
		if (mismatch) {
			*error = "RE_LIMITED_OPS is not supported for this pattern";
			return -1;
		}
	}

	if (g2m_anchor_context_mismatch(pattern, length, ere, syntax)) {
		*error = "context-dependent anchors are not supported";
		return -1;
	}

	if (syntax & G2M_RE_ICASE)
		cflags |= REG_ICASE;
	if (syntax & G2M_RE_NO_SUB)
		cflags |= REG_NOSUB;
	if (ere)
		cflags |= REG_EXTENDED;

	/*
	 * glibc's GNU interface always anchors ^/$ at newlines, which is
	 * musl's REG_NEWLINE.  With a newline in the input, REG_NEWLINE also
	 * changes '.' and negated lists; remember where glibc differs so the
	 * match entry points can fail closed instead of returning a match
	 * with different semantics.
	 */
	*dot_mismatch = f.dot && !!(syntax & G2M_RE_DOT_NEWLINE);
	*neg_mismatch = f.neglist &&
			!(syntax & G2M_RE_HAT_LISTS_NOT_NEWLINE);
	*word_ops_out = f.word_ops;
	*caret_out = f.caret;
	*cflags_out = cflags;
	return 0;
}

/* ---- glibc-layout handles -------------------------------------------- */

static uintptr_t g2m_handle_magic2(const void *priv)
{
	return (uintptr_t)G2M_RE_MAGIC ^ (uintptr_t)priv ^
	       (uintptr_t)G2M_RE_MAGIC_XOR;
}

static struct g2m_gnu_state *g2m_gnu_state(const struct g2m_glibc_regex *h)
{
	uintptr_t priv;
	struct g2m_gnu_state *state;

	if (h->allocated != G2M_RE_MAGIC)
		return NULL;
	priv = (uintptr_t)h->buffer;
	if (!priv || (priv & 7) != 0)
		return NULL;
	if (h->used != g2m_handle_magic2((const void *)priv))
		return NULL;
	state = (struct g2m_gnu_state *)priv;
	/* The kind word is within the smaller POSIX state too. */
	if (state->kind != G2M_GNU_KIND)
		return NULL;
	return state;
}

static void g2m_install_handle(struct g2m_glibc_regex *h,
			      struct g2m_gnu_state *state)
{
	unsigned int flags = h->flags;

	h->buffer = state;
	h->allocated = G2M_RE_MAGIC;
	h->used = g2m_handle_magic2(state);
	h->syntax = state->syntax;
	h->re_nsub = state->re.re_nsub;
	flags &= ~(G2M_FLAG_REGS_MASK | G2M_FLAG_FASTMAP_ACCURATE |
		   G2M_FLAG_NO_SUB | G2M_FLAG_NEWLINE_ANCHOR);
	flags |= (state->cflags & REG_NOSUB) ? G2M_FLAG_NO_SUB : 0;
	flags |= G2M_FLAG_NEWLINE_ANCHOR;
	h->flags = flags;
}

static void g2m_clear_handle_fields(struct g2m_glibc_regex *h)
{
	h->buffer = NULL;
	h->allocated = 0;
	h->used = 0;
	h->re_nsub = 0;
	h->syntax = 0;
	h->flags = 0;
}

/*
 * Drop a handle already present in BUFP before compiling a replacement.
 * Never lets an unknown buffer reach musl's regfree.
 */
static void g2m_discard_handle(struct g2m_glibc_regex *h)
{
	uintptr_t priv;
	struct g2m_gnu_state *state;

	if (h->allocated != G2M_RE_MAGIC)
		return;
	priv = (uintptr_t)h->buffer;
	if (!priv || (priv & 7) != 0)
		return;
	if (h->used != g2m_handle_magic2((const void *)priv))
		return;
	state = (struct g2m_gnu_state *)priv;
	if (state->kind == G2M_GNU_KIND) {
		g2m_musl_regfree(&state->re);
		free(state);
		g2m_clear_handle_fields(h);
	} else {
		/* A POSIX handle from regex_compat: its regfree knows it. */
		regfree((regex_t *)h);
	}
}

/* ---- anchored matching ----------------------------------------------- */

/*
 * Match anchored at POS in the NUL-free buffer BUF of LENGTH bytes.
 * Returns 1 on match (M filled, offsets absolute), 0 for no match, -1 when
 * the answer is ambiguous or the engine failed.
 *
 * When the result is 0 and NEXTP is non-NULL, *NEXTP is set to the earliest
 * position at or after POS that could still match (SIZE_MAX when the engine
 * found no match anywhere in the suffix): the caller can skip the positions
 * in between because regexec returns the leftmost match.
 *
 * musl has no "start at offset" parameter.  For POS == 0 the whole buffer is
 * used.  For POS > 0, the suffix beginning at the previous byte is already
 * NUL-terminated, so matching it with REG_NOTBOL gives the correct anchor
 * and word-boundary context for POS.  A leftmost match at the previous byte
 * itself is ambiguous (another match could start at POS), hence -1.
 */
static int g2m_match_at(struct g2m_gnu_state *state, const char *buf,
			size_t length, size_t pos, regmatch_t *m,
			size_t nmatch, int not_bol, int not_eol,
			size_t *nextp)
{
	const char *subject;
	size_t base = 0;
	size_t want;
	int flags = not_eol ? REG_NOTEOL : 0;
	int rc;
	size_t i;

	if (nextp)
		*nextp = SIZE_MAX;
	if (pos > length)
		return 0;
	if (pos == 0) {
		subject = buf;
		flags |= not_bol ? REG_NOTBOL : 0;
	} else {
		subject = buf + pos - 1;
		base = pos - 1;
		flags |= REG_NOTBOL;
	}
	want = pos - base;

	rc = g2m_musl_regexec(&state->re, subject, nmatch, m, flags);
	if (rc == REG_NOMATCH)
		return 0;
	if (rc != 0)
		return -1;
	if (m[0].rm_so != (regoff_t)want) {
		if (m[0].rm_so > (regoff_t)want) {
			/* Leftmost match starts after POS: every position in
			 * between has no match. */
			if (nextp)
				*nextp = base + (size_t)m[0].rm_so;
			return 0;
		}
		if (want == 0 || m[0].rm_so != 0)
			return 0;
		/*
		 * Ambiguous: the leftmost match starts one byte before POS.
		 * The suffix at POS has the same context except for word
		 * assertions (previous byte wordness) and ^ (previous byte
		 * newline), so its answer is exact when those cannot differ.
		 */
		{
			int prev = (unsigned char)buf[pos - 1];
			int prev_word = isalnum(prev) || prev == '_';
			int prev_nl = prev == '\n';

			rc = g2m_musl_regexec(&state->re, buf + pos, nmatch,
					      m, flags);
			if (rc == REG_NOMATCH) {
				if ((prev_word && state->word_ops) ||
				    (prev_nl && state->caret))
					return -1;
				return 0;
			}
			if (rc != 0)
				return -1;
			if (m[0].rm_so != 0) {
				if (nextp)
					*nextp = pos + (size_t)m[0].rm_so;
				return 0;
			}
			if (prev_word && state->word_ops)
				return -1;
			for (i = 0; i < nmatch; i++) {
				if (m[i].rm_so < 0 || m[i].rm_eo < 0)
					continue;
				m[i].rm_so += (regoff_t)pos;
				m[i].rm_eo += (regoff_t)pos;
			}
			return 1;
		}
	}
	if (base) {
		for (i = 0; i < nmatch; i++) {
			if (m[i].rm_so < 0 || m[i].rm_eo < 0)
				continue;
			m[i].rm_so += (regoff_t)base;
			m[i].rm_eo += (regoff_t)base;
		}
	}
	return 1;
}

/*
 * Copy match results into the caller's GNU re_registers, following glibc's
 * allocation rules.  Returns 0 on success, -1 on failure.
 */
static int g2m_copy_registers(struct g2m_glibc_regex *h,
			     struct g2m_glibc_registers *regs,
			     const regmatch_t *m, size_t nmatched)
{
	unsigned int alloc = (h->flags & G2M_FLAG_REGS_MASK) >> 1;
	size_t need = h->re_nsub + 1;
	size_t ncopy, i;

	if (need < nmatched)
		need = nmatched;
	if (need > (size_t)INT_MAX)
		return -1;
	if (need + 1 > SIZE_MAX / sizeof(int))
		return -1;

	if (alloc == 0) {
		size_t n = need + 1;
		int *start = malloc(n * sizeof(*start));
		int *end = malloc(n * sizeof(*end));

		if (!start || !end) {
			free(start);
			free(end);
			return -1;
		}
		regs->start = start;
		regs->end = end;
		regs->num_regs = (unsigned int)n;
		h->flags = (h->flags & ~G2M_FLAG_REGS_MASK) |
			   G2M_FLAG_REGS_REALLOCATE;
	} else if (alloc == 1) {
		size_t n = need + 1;
		int *start, *end;

		if (regs->num_regs < n) {
			start = realloc(regs->start, n * sizeof(*start));
			if (!start)
				return -1;
			end = realloc(regs->end, n * sizeof(*end));
			if (!end) {
				regs->start = start;
				return -1;
			}
			regs->start = start;
			regs->end = end;
			regs->num_regs = (unsigned int)n;
		}
	} else if (alloc == 2) {
		if (!regs->start || !regs->end || regs->num_regs == 0)
			return 0;
	} else {
		return -1;
	}

	if (!regs->start || !regs->end)
		return -1;
	ncopy = need;
	if (ncopy > regs->num_regs)
		ncopy = regs->num_regs;
	for (i = 0; i < ncopy; i++) {
		regs->start[i] = (int)m[i].rm_so;
		regs->end[i] = (int)m[i].rm_eo;
	}
	for (; i < regs->num_regs; i++)
		regs->start[i] = regs->end[i] = -1;
	return 0;
}

/* ---- exported GNU API ------------------------------------------------ */

G2M_EXPORT unsigned long re_set_syntax(unsigned long syntax)
{
	unsigned long old = re_syntax_options;

	re_syntax_options = syntax;
	return old;
}

G2M_EXPORT const char *re_compile_pattern(const char *pattern, size_t length,
					 struct g2m_glibc_regex *bufp)
{
	int cflags, dot_mismatch, neg_mismatch;
	int word_ops = 0, caret = 0;
	const char *error = NULL;
	struct g2m_gnu_state *state;
	char *copy;
	int rc;

	if (!bufp)
		return "invalid pattern buffer";
	if (length && !pattern)
		return "invalid pattern";
	if (length == SIZE_MAX)
		return g2m_regerror_string(REG_ESPACE);
	if (pattern && memchr(pattern, '\0', length))
		return "embedded NUL in pattern";
	if (bufp->translate)
		return "translation tables are not supported";

	if (g2m_map_syntax(re_syntax_options, pattern ? pattern : "", length,
			   &cflags, &dot_mismatch, &neg_mismatch,
			   &word_ops, &caret, &error))
		return error;

	g2m_discard_handle(bufp);

	copy = malloc(length + 1);
	if (!copy)
		return g2m_regerror_string(REG_ESPACE);
	if (length)
		memcpy(copy, pattern, length);
	copy[length] = '\0';

	state = calloc(1, sizeof(*state));
	if (!state) {
		free(copy);
		return g2m_regerror_string(REG_ESPACE);
	}
	state->kind = G2M_GNU_KIND;
	state->syntax = re_syntax_options;
	state->cflags = cflags;
	state->dot_newline_mismatch = dot_mismatch;
	state->neg_newline_mismatch = neg_mismatch;
	state->word_ops = word_ops;
	state->caret = caret;
	state->first_byte = g2m_first_literal(copy, length,
					      (cflags & REG_ICASE) != 0);

	rc = g2m_musl_regcomp(&state->re, copy, cflags & ~REG_NOSUB);
	free(copy);
	if (rc != 0) {
		free(state);
		g2m_clear_handle_fields(bufp);
		return g2m_regerror_string(rc);
	}

	g2m_install_handle(bufp, state);
	return NULL;
}

G2M_EXPORT int re_compile_fastmap(struct g2m_glibc_regex *bufp)
{
	struct g2m_gnu_state *state;

	if (!bufp)
		return -2;
	state = g2m_gnu_state(bufp);
	if (!state || !bufp->fastmap)
		return -2;
	/*
	 * A conservative fastmap: every byte may start a match.  musl has no
	 * fastmap interface, and claiming fewer starts could skip real ones.
	 */
	memset(bufp->fastmap, 1, 256);
	bufp->flags |= G2M_FLAG_FASTMAP_ACCURATE;
	return 0;
}

G2M_EXPORT g2m_regoff_t re_search(struct g2m_glibc_regex *bufp,
				 const char *string, g2m_regoff_t length,
				 g2m_regoff_t start, g2m_regoff_t range,
				 struct g2m_glibc_registers *regs)
{
	struct g2m_gnu_state *state;
	regmatch_t *m;
	regmatch_t stackm[8];
	char *buf;
	char stackbuf[256];
	int buf_heap;
	size_t nmatch, len;
	int not_bol, not_eol, no_sub;
	g2m_regoff_t last, pos;
	int rc = -1;

	if (!bufp || (length && !string))
		return -2;
	state = g2m_gnu_state(bufp);
	if (!state)
		return -2;
	if (bufp->translate)
		return -2;
	if (length < 0)
		return -2;
	if (start < 0 || start > length)
		return -1;
	if (range < 0)
		return -2;	/* backward search is not supported */

	len = (size_t)length;
	if (len && memchr(string, '\0', len))
		return -2;
	if ((state->dot_newline_mismatch || state->neg_newline_mismatch) &&
	    len > (size_t)start &&
	    memchr(string + start, '\n', len - (size_t)start))
		return -2;

	last = range > length - start ? length : start + range;

	/* A required first byte lets us reject a miss before copying the
	 * subject.  The caller supplies exactly LENGTH bytes, not a C string. */
	if (state->first_byte >= 0) {
		const char *hit;
		size_t stop = last == length ? len : (size_t)last + 1;

		if ((size_t)start >= stop)
			return -1;
		hit = memchr(string + start, (unsigned char)state->first_byte,
			     stop - (size_t)start);
		if (!hit)
			return -1;
		start = (g2m_regoff_t)(hit - string);
	}

	/*
	 * Short subjects are the common case (command lines, file names):
	 * keep the NUL-terminated copy and the match vector on the stack
	 * instead of paying two malloc/free pairs per call.
	 */
	if (len + 1 <= sizeof stackbuf) {
		buf = stackbuf;
		buf_heap = 0;
	} else {
		buf = malloc(len + 1);
		if (!buf)
			return -2;
		buf_heap = 1;
	}
	if (len)
		memcpy(buf, string, len);
	buf[len] = '\0';

	no_sub = !!(bufp->flags & G2M_FLAG_NO_SUB);
	not_bol = !!(bufp->flags & G2M_FLAG_NOT_BOL);
	not_eol = !!(bufp->flags & G2M_FLAG_NOT_EOL);
	nmatch = state->re.re_nsub + 1;
	if (nmatch > (size_t)INT_MAX || nmatch > SIZE_MAX / sizeof(*m)) {
		if (buf_heap)
			free(buf);
		return -2;
	}
	m = nmatch <= sizeof stackm / sizeof stackm[0]
		? stackm : malloc(nmatch * sizeof(*m));
	if (!m) {
		if (buf_heap)
			free(buf);
		return -2;
	}

	/*
	 * From the start of the buffer, regexec's leftmost match is exactly
	 * what re_search must return; accept it without re-verifying the
	 * anchored context at its position.
	 */
	if (start == 0) {
		int flags = not_eol ? REG_NOTEOL : 0;

		if (not_bol)
			flags |= REG_NOTBOL;
		rc = g2m_musl_regexec(&state->re, buf, nmatch, m, flags);
		if (rc == REG_NOMATCH) {
			rc = -1;
		} else if (rc != 0) {
			rc = -2;
		} else if (m[0].rm_so > (regoff_t)last) {
			rc = -1;
		} else {
			rc = (int)m[0].rm_so;
			if (regs && !no_sub) {
				if (g2m_copy_registers(bufp, regs, m,
						       nmatch) != 0)
					rc = -2;
			}
		}
		goto out;
	}

	for (pos = start;;) {
		size_t next = SIZE_MAX;
		int hit = g2m_match_at(state, buf, len, (size_t)pos, m,
				       nmatch, not_bol, not_eol, &next);

		if (hit < 0) {
			rc = -2;
			goto out;
		}
		if (hit > 0) {
			rc = (int)pos;
			if (regs && !no_sub) {
				if (g2m_copy_registers(bufp, regs, m,
						       nmatch) != 0)
					rc = -2;
			}
			break;
		}
		if (pos >= last)
			break;
		/* Skip positions the engine proved cannot start a match;
		 * SIZE_MAX means no match exists in the rest of the subject. */
		if (next == SIZE_MAX || next > (size_t)last)
			break;
		pos = (g2m_regoff_t)next;
	}
out:
	if (m != stackm)
		free(m);
	if (buf_heap)
		free(buf);
	return rc;
}

G2M_EXPORT g2m_regoff_t re_match(struct g2m_glibc_regex *bufp,
				const char *string, g2m_regoff_t length,
				g2m_regoff_t start,
				struct g2m_glibc_registers *regs)
{
	struct g2m_gnu_state *state;
	regmatch_t *m;
	regmatch_t stackm[8];
	char *buf;
	char stackbuf[256];
	int buf_heap;
	size_t nmatch, len;
	int not_bol, not_eol, no_sub;
	int hit, rc;

	if (!bufp || (length && !string))
		return -2;
	state = g2m_gnu_state(bufp);
	if (!state)
		return -2;
	if (bufp->translate)
		return -2;
	if (length < 0)
		return -2;
	if (start < 0 || start > length)
		return -1;

	len = (size_t)length;
	if (len && memchr(string, '\0', len))
		return -2;
	if ((state->dot_newline_mismatch || state->neg_newline_mismatch) &&
	    len > (size_t)start &&
	    memchr(string + start, '\n', len - (size_t)start))
		return -2;

	/* A required first byte rejects most non-matching starts without
	 * entering the regex engine. */
	if (state->first_byte >= 0 &&
	    ((size_t)start >= len ||
	     (unsigned char)string[start] != (unsigned char)state->first_byte))
		return -1;

	if (len + 1 <= sizeof stackbuf) {
		buf = stackbuf;
		buf_heap = 0;
	} else {
		buf = malloc(len + 1);
		if (!buf)
			return -2;
		buf_heap = 1;
	}
	if (len)
		memcpy(buf, string, len);
	buf[len] = '\0';

	no_sub = !!(bufp->flags & G2M_FLAG_NO_SUB);
	not_bol = !!(bufp->flags & G2M_FLAG_NOT_BOL);
	not_eol = !!(bufp->flags & G2M_FLAG_NOT_EOL);
	nmatch = state->re.re_nsub + 1;
	if (nmatch > (size_t)INT_MAX || nmatch > SIZE_MAX / sizeof(*m)) {
		if (buf_heap)
			free(buf);
		return -2;
	}
	m = nmatch <= sizeof stackm / sizeof stackm[0]
		? stackm : malloc(nmatch * sizeof(*m));
	if (!m) {
		if (buf_heap)
			free(buf);
		return -2;
	}

	hit = g2m_match_at(state, buf, len, (size_t)start, m, nmatch,
			   not_bol, not_eol, NULL);
	if (hit < 0) {
		rc = -2;
	} else if (hit == 0) {
		rc = -1;
	} else {
		rc = (int)(m[0].rm_eo - start);
		if (regs && !no_sub) {
			if (g2m_copy_registers(bufp, regs, m, nmatch) != 0)
				rc = -2;
		}
	}
	if (m != stackm)
		free(m);
	if (buf_heap)
		free(buf);
	return rc;
}

G2M_EXPORT void re_set_registers(struct g2m_glibc_regex *bufp,
				 struct g2m_glibc_registers *regs,
				 unsigned int num_regs, int *starts,
				 int *ends)
{
	if (!bufp || !regs)
		return;
	if (num_regs) {
		/*
		 * glibc documents STARTS/ENDS as caller-owned malloc'ed
		 * arrays but callers (and the original glibc path) also pass
		 * NULL to mean "allocate for me".  Allocate whichever array
		 * is missing; a failure leaves it NULL and the next match
		 * reports an error rather than writing through it.
		 */
		if (!starts)
			{
				size_t bytes;

				if (!__builtin_mul_overflow((size_t)num_regs,
							   sizeof(*starts),
							   &bytes))
					starts = malloc(bytes);
			}
		if (!ends)
			{
				size_t bytes;

				if (!__builtin_mul_overflow((size_t)num_regs,
							   sizeof(*ends),
							   &bytes))
					ends = malloc(bytes);
			}
		bufp->flags = (bufp->flags & ~G2M_FLAG_REGS_MASK) |
			      G2M_FLAG_REGS_REALLOCATE;
		regs->num_regs = num_regs;
		regs->start = starts;
		regs->end = ends;
	} else {
		bufp->flags &= ~G2M_FLAG_REGS_MASK;
		regs->num_regs = 0;
		regs->start = regs->end = NULL;
	}
}

/* ---- two-string entry points ----------------------------------------- */

/*
 * Concatenate STRING1[0,LENGTH1) and STRING2[0,LENGTH2) into a fresh
 * NUL-terminated buffer and report its length in *TOTAL.  A zero-length
 * piece may have a NULL pointer.  Returns NULL on invalid arguments or
 * allocation failure; callers map that to -2.
 */
static char *g2m_join(const char *string1, g2m_regoff_t length1,
		      const char *string2, g2m_regoff_t length2, size_t *total)
{
	size_t l1, l2;
	size_t total_len;
	char *buf;

	if (length1 < 0 || length2 < 0)
		return NULL;
	if ((length1 && !string1) || (length2 && !string2))
		return NULL;
	l1 = (size_t)length1;
	l2 = (size_t)length2;
	if (__builtin_add_overflow(l1, l2, &total_len) ||
	    total_len == SIZE_MAX)
		return NULL;
	buf = malloc(total_len + 1);
	if (!buf)
		return NULL;
	if (l1)
		memcpy(buf, string1, l1);
	if (l2)
		memcpy(buf + l1, string2, l2);
	buf[total_len] = '\0';
	*total = total_len;
	return buf;
}

/*
 * STOP bounds the part of the concatenation the engine may consider.  The
 * bridge implements that by truncating the subject: a match may then neither
 * start nor end past STOP.  (glibc keeps the full string and only stops the
 * matcher, so a word-boundary or '$' exactly at STOP can differ; the
 * truncation is the conservative reading of "no match exceeding STOP".)
 */
G2M_EXPORT g2m_regoff_t re_match_2(struct g2m_glibc_regex *bufp,
				  const char *string1, g2m_regoff_t length1,
				  const char *string2, g2m_regoff_t length2,
				  g2m_regoff_t start,
				  struct g2m_glibc_registers *regs,
				  g2m_regoff_t stop)
{
	char *buf;
	size_t total, limit;
	g2m_regoff_t rc;

	if (stop < 0)
		return -2;
	buf = g2m_join(string1, length1, string2, length2, &total);
	if (!buf)
		return -2;
	limit = total;
	if ((size_t)stop < limit)
		limit = (size_t)stop;
	if (limit > (size_t)INT_MAX) {
		free(buf);
		return -2;
	}
	rc = re_match(bufp, buf, (g2m_regoff_t)limit, start, regs);
	free(buf);
	return rc;
}

G2M_EXPORT g2m_regoff_t re_search_2(struct g2m_glibc_regex *bufp,
				   const char *string1, g2m_regoff_t length1,
				   const char *string2, g2m_regoff_t length2,
				   g2m_regoff_t start, g2m_regoff_t range,
				   struct g2m_glibc_registers *regs,
				   g2m_regoff_t stop)
{
	char *buf;
	size_t total, limit;
	g2m_regoff_t rc;

	if (stop < 0)
		return -2;
	buf = g2m_join(string1, length1, string2, length2, &total);
	if (!buf)
		return -2;
	limit = total;
	if ((size_t)stop < limit)
		limit = (size_t)stop;
	if (limit > (size_t)INT_MAX) {
		free(buf);
		return -2;
	}
	rc = re_search(bufp, buf, (g2m_regoff_t)limit, start, range, regs);
	free(buf);
	return rc;
}

/* ---- 4.2 BSD re_comp/re_exec ----------------------------------------- */

/*
 * BSD has one static pattern buffer.  It is compiled with the current
 * re_syntax_options, like re_compile_pattern, and freed on the next compile.
 * glibc is not thread-safe here either.
 */
static struct g2m_glibc_regex g2m_re_comp_buf;

G2M_EXPORT char *re_comp(const char *regex)
{
	const char *error;

	if (!regex) {
		if (!g2m_gnu_state(&g2m_re_comp_buf))
			return (char *)(uintptr_t)"No previous regular expression";
		return NULL;
	}

	g2m_discard_handle(&g2m_re_comp_buf);
	memset(&g2m_re_comp_buf, 0, sizeof g2m_re_comp_buf);

	error = re_compile_pattern(regex, strlen(regex), &g2m_re_comp_buf);
	return (char *)(uintptr_t)error;
}

G2M_EXPORT int re_exec(const char *string)
{
	struct g2m_glibc_registers regs = { 0, NULL, NULL };
	g2m_regoff_t rc;
	size_t len;

	if (!string || !g2m_gnu_state(&g2m_re_comp_buf))
		return -1;
	len = strlen(string);
	if (len > (size_t)INT_MAX)
		return -1;
	rc = re_search(&g2m_re_comp_buf, string, (g2m_regoff_t)len, 0,
		       (g2m_regoff_t)len, &regs);
	if (rc >= 0) {
		/*
		 * glibc's historical re_exec recorded the match and the
		 * searched string here.  Fall back to the search position
		 * when registers were suppressed (RE_NO_SUB).
		 */
		if (regs.start && regs.end && regs.num_regs > 0) {
			loc1 = (char *)(uintptr_t)string + regs.start[0];
			loc2 = (char *)(uintptr_t)string + regs.end[0];
		} else {
			loc1 = loc2 = (char *)(uintptr_t)string + rc;
		}
		locs = (char *)(uintptr_t)string;
	}
	free(regs.start);
	free(regs.end);
	return rc >= 0 ? 1 : (rc == -1 ? 0 : -1);
}

/* ---- ancient <regexp.h> entry points ---------------------------------- */

/*
 * glibc's compatibility implementation of step/advance takes EXPBUF as a
 * compiled pattern buffer, aligns it up to a regex_t and runs regexec on it.
 * We do the same.  EXPBUF may therefore be any glibc-layout handle our
 * regcomp/re_compile_pattern produced (the common case) or a raw musl
 * regex_t.  Return 1 on a match, 0 otherwise, like glibc.
 */
static const regex_t *g2m_expbuf_regex(const char *expbuf)
{
	const char *p = expbuf;
	size_t align = _Alignof(regex_t *);

	p += align;
	p -= (uintptr_t)p % align;
	return (const regex_t *)p;
}

static int g2m_expbuf_is_handle(const regex_t *re)
{
	const struct g2m_glibc_regex *h = (const void *)re;
	uintptr_t priv;

	if (h->allocated != G2M_RE_MAGIC)
		return 0;
	priv = (uintptr_t)h->buffer;
	if (!priv || (priv & 7) != 0)
		return 0;
	return h->used == g2m_handle_magic2((const void *)priv);
}

/*
 * Match at STRING with EXPBUF and report the whole-match offsets through SO
 * and EO.  Returns the regexec result code.
 *
 * The private state behind any of our glibc-layout handles begins with the
 * musl regex_t, so both handle kinds and a raw musl regex_t can be matched
 * directly.  This deliberately avoids calling the interposed regexec: a
 * call from inside the shim could bind to glibc's regexec, which would
 * misinterpret our handle.
 */
static int g2m_expbuf_exec(const char *string, const char *expbuf,
			  int *so, int *eo)
{
	const regex_t *re = g2m_expbuf_regex(expbuf);
	regmatch_t m;
	int rc;

	*so = *eo = -1;
	if (g2m_expbuf_is_handle(re))
		re = (const regex_t *)((const struct g2m_glibc_regex *)re)->buffer;
	m.rm_so = m.rm_eo = -1;
	rc = g2m_musl_regexec(re, string, 1, &m, REG_NOTEOL);
	*so = (int)m.rm_so;
	*eo = (int)m.rm_eo;
	return rc;
}

G2M_EXPORT int step(const char *string, const char *expbuf)
{
	int so, eo;

	if (!string || !expbuf)
		return 0;
	if (g2m_expbuf_exec(string, expbuf, &so, &eo) != 0)
		return 0;
	loc1 = (char *)(uintptr_t)string + so;
	loc2 = (char *)(uintptr_t)string + eo;
	return 1;
}

G2M_EXPORT int advance(const char *string, const char *expbuf)
{
	int so, eo;

	if (!string || !expbuf)
		return 0;
	if (g2m_expbuf_exec(string, expbuf, &so, &eo) != 0 || so != 0)
		return 0;
	loc2 = (char *)(uintptr_t)string + eo;
	return 1;
}

/* glibc keeps this as an empty compatibility symbol; nothing to break on. */
G2M_EXPORT void tr_break(void)
{
}
