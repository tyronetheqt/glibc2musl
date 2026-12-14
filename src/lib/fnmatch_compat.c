/*
 * fnmatch_compat.c -- glibc's FNM_EXTMATCH on top of musl's fnmatch().
 *
 * musl has no ksh-style extglob matching.  This interposes fnmatch():
 * calls without FNM_EXTMATCH, and patterns without a complete extglob
 * group, are forwarded to musl's fnmatch() unchanged.  Otherwise the
 * pattern is parsed into a token tree (literal runs and groups) and
 * matched with bounded backtracking; literal runs, including their
 * wildcards, bracket expressions and escapes, are still matched by musl
 * on the corresponding substring, so ordinary glob semantics come from
 * musl and only the group structure is implemented here.
 *
 * FNM_EXTMATCH is stripped before a pattern is handed to musl (musl
 * would ignore it).  FNM_CASEFOLD is forwarded: musl supports it
 * (ASCII/C-locale folding, as glibc does in the C locale), including
 * inside extglob alternatives.
 *
 * FNM_PERIOD: glibc only protects a leading '.' at the start of the whole
 * match or, with FNM_PATHNAME, at the start of a path component.  When a
 * literal run starts in the middle of a component, musl would treat the
 * run's first character as a component start, so such a run is matched
 * with a harmless non-'.' sentinel prepended to both pattern and string.
 * Without FNM_PATHNAME, FNM_PERIOD is cleared for runs after the first
 * character of the match, mirroring glibc's extmatch code.
 *
 * Parsing and matching are bounded so hostile patterns cannot exhaust
 * the stack or run for unbounded time: G2M_FN_MAX_DEPTH nested groups,
 * capped matching recursion, and a per-call step budget with memoisation
 * of (token, string offset, limit) states.  The budget is charged for
 * node visits, every delegated musl fnmatch byte span, repetition
 * closure cells, and the per-state reach table, so nested loops that do
 * not themselves recurse cannot run quadratically on hostile input.
 * Exceeding the budget reports FNM_NOMATCH.
 *
 * Known differences from glibc 2.41, all deliberate:
 *   - glibc's extglob parser ignores backslashes while splitting a group
 *     into alternatives, so "@(a\|b)" is two alternatives in glibc.
 *     This implementation treats a backslash as quoting the next
 *     character (unless FNM_NOESCAPE), the documented glob meaning.
 *   - A trailing backslash in a literal run is musl's literal backslash;
 *     glibc's matcher treats it as a failed match.  That difference
 *     already exists for plain fnmatch without FNM_EXTMATCH.
 *   - FNM_LEADING_DIR is honoured at the end of the whole pattern, not at
 *     the end of an individual extglob alternative.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <fnmatch.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* glibc's FNM_EXTMATCH; musl's <fnmatch.h> does not define it. */
#define G2M_FNM_EXTMATCH	(1 << 5)

/* Resource bounds; see the header comment. */
#define G2M_FN_MAX_DEPTH	64
#define G2M_FN_MAX_STEPS	(1u << 20)
#define G2M_FN_MAX_CALL_DEPTH	4096
#define G2M_FN_MEMO_INIT	32
#define G2M_FN_MEMO_MAX		(1u << 18)
/* Stack scratch for one literal run / reach table in typical matches. */
#define G2M_FN_STACK_BUF	512
/* Only shallow recursion uses stack scratch; deep hostile patterns keep the
 * pre-existing heap behaviour so the call-depth limit stays affordable. */
#define G2M_FN_STACK_DEPTH	32
/* Bounded parse arena for typical patterns; larger ones use the heap. */
#define G2M_FN_ARENA		4096

#define G2M_FN_NONE	((size_t)-1)

typedef int (*g2m_fnmatch_fn)(const char *, const char *, int);

static void *g2m_fnmatch_sym;

static int g2m_musl_fnmatch(const char *pattern, const char *string, int flags)
{
	union {
		void *obj;
		g2m_fnmatch_fn fn;
	} u;

	u.obj = __atomic_load_n(&g2m_fnmatch_sym, __ATOMIC_ACQUIRE);
	if (!u.obj) {
		u.obj = dlsym(RTLD_NEXT, "fnmatch");
		if (u.obj)
			__atomic_store_n(&g2m_fnmatch_sym, u.obj,
					 __ATOMIC_RELEASE);
	}
	if (!u.obj)
		return FNM_NOMATCH;
	return u.fn(pattern, string, flags);
}

enum g2m_fn_kind {
	G2M_FN_LITERAL,
	G2M_FN_GROUP
};

struct g2m_fn_node {
	unsigned char kind;
	unsigned char op;	/* group operator */
	unsigned char leading;	/* sequence is the whole pattern */
	size_t next;		/* next node in the sequence, or NONE */
	char *lit;		/* literal run (NUL-terminated, owned) */
	size_t alt_first;	/* group alternatives in comp->alts */
	size_t alt_count;
};

struct g2m_fn_comp {
	struct g2m_fn_node *nodes;
	size_t nnodes, capnodes;
	size_t *alts;		/* alternative sequence ids */
	size_t nalts, capalts;
	size_t *seqs;		/* sequence id -> first node id */
	size_t nseqs, capseqs;
	const char *pat;	/* pattern the pair table indexes into */
	struct g2m_fn_pair *pairs; /* opener/closer offsets, by opener */
	size_t npairs, cappairs;
	char *arena;		/* bounded scratch for typical patterns */
	size_t arena_used, arena_cap;
	int oom;
};

/*
 * Allocate from the per-call arena while it lasts, then the heap.  The
 * arena is a fixed stack buffer: allocations from it are never freed
 * individually and are reclaimed when fnmatch() returns.
 */
static void *g2m_fn_alloc(struct g2m_fn_comp *c, size_t size)
{
	size_t aligned;

	if (size > (size_t)-1 - 15)
		return NULL;
	aligned = (size + 15) & ~(size_t)15;
	if (c->arena && aligned <= c->arena_cap - c->arena_used) {
		void *p = c->arena + c->arena_used;

		c->arena_used += aligned;
		return p;
	}
	return malloc(size);
}

static int g2m_fn_in_arena(const struct g2m_fn_comp *c, const void *p)
{
	return c->arena && (uintptr_t)p - (uintptr_t)c->arena < c->arena_cap;
}

static void g2m_fn_release(struct g2m_fn_comp *c, void *p)
{
	if (p && !g2m_fn_in_arena(c, p))
		free(p);
}

static char *g2m_fn_strndup(struct g2m_fn_comp *c, const char *s, size_t n)
{
	char *d;

	if (n == (size_t)-1)
		return NULL;
	d = g2m_fn_alloc(c, n + 1);
	if (!d)
		return NULL;
	memcpy(d, s, n);
	d[n] = 0;
	return d;
}

/*
 * Heap-only growth for arrays outside the arena.  PTRP is the
 * address of a pointer of some element type; it is accessed through memcpy
 * so growing a `struct foo *` array does not type-pun it through `void **`.
 */
static int g2m_fn_grow_raw(void *ptrp, size_t *cap, size_t need, size_t size)
{
	size_t ncap = *cap ? *cap : 8;
	void *ptr, *np;

	memcpy(&ptr, ptrp, sizeof ptr);
	while (ncap < need) {
		if (ncap > ((size_t)-1) / 2)
			return -1;
		ncap *= 2;
	}
	if (size != 0 && ncap > ((size_t)-1) / size)
		return -1;
	np = realloc(ptr, ncap * size);
	if (!np)
		return -1;
	memcpy(ptrp, &np, sizeof np);
	*cap = ncap;
	return 0;
}

/*
 * Grow a compilation array.  An array that currently lives in the arena is
 * copied to fresh space (arena or heap) because the arena never relocates
 * and its old space is simply abandoned until the call returns.
 */
static int g2m_fn_grow(struct g2m_fn_comp *c, void *ptrp, size_t *cap,
		       size_t need, size_t size)
{
	size_t ncap = *cap ? *cap : 8;
	void *ptr, *np;

	memcpy(&ptr, ptrp, sizeof ptr);
	if (!c->arena || (ptr && !g2m_fn_in_arena(c, ptr)))
		return g2m_fn_grow_raw(ptrp, cap, need, size);
	while (ncap < need) {
		if (ncap > ((size_t)-1) / 2)
			return -1;
		ncap *= 2;
	}
	if (size != 0 && ncap > ((size_t)-1) / size)
		return -1;
	np = g2m_fn_alloc(c, ncap * size);
	if (!np)
		return -1;
	if (ptr)
		memcpy(np, ptr, *cap * size);
	memcpy(ptrp, &np, sizeof np);
	*cap = ncap;
	return 0;
}

static size_t g2m_fn_new_node(struct g2m_fn_comp *c)
{
	struct g2m_fn_node *n;

	if (c->nnodes == c->capnodes &&
	    g2m_fn_grow(c, &c->nodes, &c->capnodes, c->nnodes + 1,
			sizeof(*c->nodes)))
		return G2M_FN_NONE;
	n = &c->nodes[c->nnodes];
	memset(n, 0, sizeof(*n));
	n->next = G2M_FN_NONE;
	return c->nnodes++;
}

static size_t g2m_fn_new_seq(struct g2m_fn_comp *c, size_t first)
{
	if (c->nseqs == c->capseqs &&
	    g2m_fn_grow(c, &c->seqs, &c->capseqs, c->nseqs + 1,
			sizeof(*c->seqs)))
		return G2M_FN_NONE;
	c->seqs[c->nseqs] = first;
	return c->nseqs++;
}

static int g2m_fn_add_alt(struct g2m_fn_comp *c, size_t seq)
{
	if (c->nalts == c->capalts &&
	    g2m_fn_grow(c, &c->alts, &c->capalts, c->nalts + 1,
			sizeof(*c->alts)))
		return -1;
	c->alts[c->nalts++] = seq;
	return 0;
}

static void g2m_fn_link(struct g2m_fn_comp *c, size_t *first, size_t *tail,
			size_t nid)
{
	if (*tail == G2M_FN_NONE)
		*first = nid;
	else
		c->nodes[*tail].next = nid;
	*tail = nid;
}

/*
 * End of the bracket expression at P (which points at '['), or NULL when
 * it is unterminated and therefore literal.  This mirrors the bracket
 * scanner in musl's fnmatch(), so the extglob parser and the delegated
 * matcher agree about where a bracket ends.
 */
static const char *g2m_fn_bracket_end(const char *p, const char *end)
{
	const char *q = p + 1;

	if (q < end && (*q == '^' || *q == '!'))
		q++;
	if (q < end && *q == ']')
		q++;
	while (q < end && *q != ']') {
		if (q[0] == '[' && q + 1 < end
		    && (q[1] == ':' || q[1] == '.' || q[1] == '=')) {
			char kind = q[1];

			q += 2;
			if (q < end)
				q++;
			while (q < end && (q[-1] != kind || *q != ']'))
				q++;
			if (q == end)
				return NULL;
		}
		q++;
	}
	if (q == end)
		return NULL;
	return q + 1;
}

/* An extglob opener: one of ?*+@! immediately followed by '('. */
static int g2m_fn_is_opener(const char *p, const char *end)
{
	if (p + 1 >= end || p[1] != '(')
		return 0;
	switch (*p) {
	case '?':
	case '*':
	case '+':
	case '@':
	case '!':
		return 1;
	}
	return 0;
}

/*
 * Matching ')' for every extglob opener, computed in one stack pass over
 * the pattern.  Brackets and escapes are skipped exactly as the matcher
 * does.  Recording all pairs up front keeps parsing linear even for
 * hostile patterns full of unclosed "?(".
 */
struct g2m_fn_pair {
	size_t open, close;
};

static int g2m_fn_pair_cmp(const void *a, const void *b)
{
	const struct g2m_fn_pair *pa = a;
	const struct g2m_fn_pair *pb = b;

	if (pa->open < pb->open)
		return -1;
	if (pa->open > pb->open)
		return 1;
	return 0;
}

static int g2m_fn_build_pairs(struct g2m_fn_comp *c, const char *pat,
			      size_t len, int flags)
{
	size_t *stack = NULL;
	size_t nstack = 0, capstack = 0;
	size_t q = 0;
	int rc = -1;

	c->pat = pat;
	while (q < len) {
		if (!(flags & FNM_NOESCAPE) && pat[q] == '\\' && q + 1 < len) {
			q += 2;
			continue;
		}
		if (pat[q] == '[') {
			const char *b = g2m_fn_bracket_end(pat + q, pat + len);

			q = b ? (size_t)(b - pat) : q + 1;
			continue;
		}
		if (g2m_fn_is_opener(pat + q, pat + len)) {
			if (nstack == capstack
			    && g2m_fn_grow(c, &stack, &capstack,
					   nstack + 1, sizeof(*stack)))
				goto out;
			stack[nstack++] = q;
			q += 2;
			continue;
		}
		if (pat[q] == ')' && nstack) {
			struct g2m_fn_pair *pr;

			if (c->npairs == c->cappairs
			    && g2m_fn_grow(c, &c->pairs, &c->cappairs,
					   c->npairs + 1, sizeof(*c->pairs)))
				goto out;
			pr = &c->pairs[c->npairs++];
			pr->open = stack[--nstack];
			pr->close = q;
		}
		q++;
	}
	if (c->npairs > 1)
		qsort(c->pairs, c->npairs, sizeof(*c->pairs),
		      g2m_fn_pair_cmp);
	rc = 0;
out:
	g2m_fn_release(c, stack);
	return rc;
}

static const char *g2m_fn_group_close(const struct g2m_fn_comp *c,
				     const char *p)
{
	size_t key = (size_t)(p - c->pat);
	size_t lo = 0, hi = c->npairs;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;

		if (c->pairs[mid].open < key)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo < c->npairs && c->pairs[lo].open == key)
		return c->pat + c->pairs[lo].close;
	return NULL;
}

static size_t g2m_fn_parse_seq(struct g2m_fn_comp *c, const char *p,
			      const char *end, int flags, unsigned depth);

static size_t g2m_fn_parse_group(struct g2m_fn_comp *c, char op,
				const char *p, const char *close,
				int flags, unsigned depth)
{
	size_t *mine = NULL;
	size_t nmine = 0, capmine = 0;
	size_t alt_first, alt_count;
	size_t nid, i;
	const char *seg = p;

	for (;;) {
		const char *q = seg;
		const char *stop = close;
		unsigned nest = 0;

		/* Find the next '|' at this group's own level. */
		while (q < close) {
			if (!(flags & FNM_NOESCAPE) && *q == '\\'
			    && q + 1 < close) {
				q += 2;
				continue;
			}
			if (*q == '[') {
				const char *b = g2m_fn_bracket_end(q, close);

				if (b) {
					q = b;
					continue;
				}
				q++;
				continue;
			}
			if (g2m_fn_is_opener(q, close)) {
				nest++;
				q += 2;
				continue;
			}
			if (*q == ')') {
				if (nest)
					nest--;
				q++;
				continue;
			}
			if (*q == '|' && nest == 0) {
				stop = q;
				break;
			}
			q++;
		}

		{
			size_t seq = g2m_fn_parse_seq(c, seg, stop, flags,
						     depth + 1);

			if (seq == G2M_FN_NONE)
				goto oom;
			/* Alternatives of nested groups were appended in
			 * between, so keep ours aside until all segments
			 * have been parsed. */
			if (nmine == capmine &&
			    g2m_fn_grow(c, &mine, &capmine, nmine + 1,
					sizeof(*mine)))
				goto oom;
			mine[nmine++] = seq;
		}
		if (stop == close)
			break;
		seg = stop + 1;
	}

	alt_first = c->nalts;
	alt_count = nmine;
	for (i = 0; i < nmine; i++)
		if (g2m_fn_add_alt(c, mine[i]))
			goto oom;
	g2m_fn_release(c, mine);
	mine = NULL;

	nid = g2m_fn_new_node(c);
	if (nid == G2M_FN_NONE)
		goto oom;
	c->nodes[nid].kind = G2M_FN_GROUP;
	c->nodes[nid].op = (unsigned char)op;
	c->nodes[nid].alt_first = alt_first;
	c->nodes[nid].alt_count = alt_count;
	c->nodes[nid].leading = depth == 0;
	return nid;

oom:
	g2m_fn_release(c, mine);
	c->oom = 1;
	return G2M_FN_NONE;
}

static size_t g2m_fn_parse_seq(struct g2m_fn_comp *c, const char *p,
			      const char *end, int flags, unsigned depth)
{
	size_t first = G2M_FN_NONE, tail = G2M_FN_NONE;
	const char *lit = p;

	while (p < end) {
		if (!(flags & FNM_NOESCAPE) && *p == '\\' && p + 1 < end) {
			p += 2;
			continue;
		}
		if (*p == '[') {
			const char *b = g2m_fn_bracket_end(p, end);

			p = b ? b : p + 1;
			continue;
		}
		if (g2m_fn_is_opener(p, end)) {
			const char *close = NULL;

			if (depth < G2M_FN_MAX_DEPTH)
				close = g2m_fn_group_close(c, p);
			if (close) {
				size_t nid;

				if (p > lit) {
					nid = g2m_fn_new_node(c);
					if (nid == G2M_FN_NONE)
						goto oom;
					c->nodes[nid].kind = G2M_FN_LITERAL;
					c->nodes[nid].lit = g2m_fn_strndup(c, lit,
								   (size_t)(p - lit));
					if (!c->nodes[nid].lit)
						goto oom;
					c->nodes[nid].leading = depth == 0;
					g2m_fn_link(c, &first, &tail, nid);
				}
				nid = g2m_fn_parse_group(c, *p, p + 2, close,
							flags, depth);
				if (nid == G2M_FN_NONE)
					goto oom;
				g2m_fn_link(c, &first, &tail, nid);
				p = close + 1;
				lit = p;
				continue;
			}
			/* Unclosed group: the operator is an ordinary char. */
			p++;
			continue;
		}
		p++;
	}

	if (p > lit) {
		size_t nid = g2m_fn_new_node(c);

		if (nid == G2M_FN_NONE)
			goto oom;
		c->nodes[nid].kind = G2M_FN_LITERAL;
		c->nodes[nid].lit = g2m_fn_strndup(c, lit, (size_t)(p - lit));
		if (!c->nodes[nid].lit)
			goto oom;
		c->nodes[nid].leading = depth == 0;
		g2m_fn_link(c, &first, &tail, nid);
	}

	return g2m_fn_new_seq(c, first);

oom:
	c->oom = 1;
	return G2M_FN_NONE;
}

static void g2m_fn_free(struct g2m_fn_comp *c)
{
	size_t i;

	for (i = 0; i < c->nnodes; i++)
		g2m_fn_release(c, c->nodes[i].lit);
	g2m_fn_release(c, c->nodes);
	g2m_fn_release(c, c->alts);
	g2m_fn_release(c, c->seqs);
	g2m_fn_release(c, c->pairs);
	memset(c, 0, sizeof(*c));
}

struct g2m_fn_memo {
	size_t node, pos, end;
	unsigned char value;
	unsigned char used;
};

struct g2m_fn_match {
	const struct g2m_fn_comp *comp;
	const char *str;
	size_t len;
	int flags;
	struct g2m_fn_memo *memo;
	size_t memo_cap, memo_n;
	int memo_heap;
	unsigned long steps;
	unsigned depth;
	int exhausted;
};

static uint64_t g2m_fn_hash(size_t node, size_t pos, size_t end)
{
	uint64_t h = (uint64_t)node * UINT64_C(0x9e3779b97f4a7c15);

	h ^= (uint64_t)pos * UINT64_C(0xc2b2ae3d27d4eb4f);
	h ^= (uint64_t)end * UINT64_C(0x165667b19e3779f9);
	h ^= h >> 29;
	h *= UINT64_C(0xbf58476d1ce4e5b9);
	h ^= h >> 32;
	return h;
}

static int g2m_fn_memo_get(struct g2m_fn_match *m, size_t node, size_t pos,
			   size_t end, int *value)
{
	size_t mask, i;

	if (m->memo_cap == 0)
		return 0;
	mask = m->memo_cap - 1;
	i = (size_t)g2m_fn_hash(node, pos, end) & mask;
	for (;;) {
		struct g2m_fn_memo *e = &m->memo[i];

		if (!e->used)
			return 0;
		if (e->node == node && e->pos == pos && e->end == end) {
			*value = e->value;
			return 1;
		}
		i = (i + 1) & mask;
	}
}

static void g2m_fn_memo_insert(struct g2m_fn_match *m,
			       const struct g2m_fn_memo *entry)
{
	size_t mask = m->memo_cap - 1;
	size_t i = (size_t)g2m_fn_hash(entry->node, entry->pos, entry->end)
		   & mask;

	while (m->memo[i].used)
		i = (i + 1) & mask;
	m->memo[i] = *entry;
	m->memo[i].used = 1;
	m->memo_n++;
}

static void g2m_fn_memo_grow(struct g2m_fn_match *m)
{
	struct g2m_fn_memo *old = m->memo;
	size_t oldcap = m->memo_cap;
	size_t ncap = oldcap ? oldcap * 4 : G2M_FN_MEMO_INIT;
	size_t i;

	if (ncap > G2M_FN_MEMO_MAX)
		ncap = G2M_FN_MEMO_MAX;
	if (ncap <= oldcap)
		return;
	m->memo = calloc(ncap, sizeof(*m->memo));
	if (!m->memo) {
		m->memo = old;
		return;
	}
	m->memo_cap = ncap;
	m->memo_n = 0;
	for (i = 0; i < oldcap; i++)
		if (old[i].used)
			g2m_fn_memo_insert(m, &old[i]);
	if (m->memo_heap)
		free(old);
	m->memo_heap = 1;
}

static void g2m_fn_memo_put(struct g2m_fn_match *m, size_t node, size_t pos,
			    size_t end, int value)
{
	struct g2m_fn_memo entry;

	if (m->memo_cap == 0 || (m->memo_n + 1) * 4 > m->memo_cap * 3)
		g2m_fn_memo_grow(m);
	if (m->memo_cap == 0 || (m->memo_n + 1) * 4 > m->memo_cap * 3)
		return;		/* table full: correctness, not speed */
	entry.node = node;
	entry.pos = pos;
	entry.end = end;
	entry.value = (unsigned char)(value != 0);
	entry.used = 0;
	g2m_fn_memo_insert(m, &entry);
}

static int g2m_fn_tick(struct g2m_fn_match *m)
{
	if (++m->steps > G2M_FN_MAX_STEPS) {
		m->exhausted = 1;
		return 0;
	}
	return 1;
}

/*
 * Charge COST units of work against the same budget.  Inner loops use
 * this so their work is bounded even when they do not recurse through
 * g2m_fn_match_node().
 */
static int g2m_fn_charge(struct g2m_fn_match *m, size_t cost)
{
	if (m->exhausted)
		return 0;
	if (cost > G2M_FN_MAX_STEPS - m->steps) {
		m->steps = G2M_FN_MAX_STEPS + 1;
		m->exhausted = 1;
		return 0;
	}
	m->steps += cost;
	return 1;
}

static int g2m_fn_match_node(struct g2m_fn_match *m, size_t nid, size_t pos,
			    size_t end);

static int g2m_fn_match_seq(struct g2m_fn_match *m, size_t seq, size_t pos,
			   size_t end)
{
	size_t first = m->comp->seqs[seq];

	if (first == G2M_FN_NONE)
		return pos == end;
	return g2m_fn_match_node(m, first, pos, end);
}

/*
 * Match the continuation of NODE's sequence at POS.  At the end of the
 * whole pattern FNM_LEADING_DIR accepts a trailing "/...".
 */
static int g2m_fn_rest(struct g2m_fn_match *m, const struct g2m_fn_node *node,
		       size_t pos, size_t end)
{
	if (node->next != G2M_FN_NONE)
		return g2m_fn_match_node(m, node->next, pos, end);
	if (pos == end)
		return 1;
	return node->leading && (m->flags & FNM_LEADING_DIR)
	       && pos < end && m->str[pos] == '/';
}

/*
 * A literal run without metacharacters can be compared byte by byte:
 * musl's fnmatch would only run its wildcard and escape machinery on it.
 * FNM_PERIOD needs no special case here: a leading '.' is rejected exactly
 * when the pattern's first byte is not '.', which byte equality already
 * decides.  musl folds with tolower(), which is ASCII-only, so folding
 * here gives the same FNM_CASEFOLD result.
 */
static int g2m_fn_lit_simple(const char *lit)
{
	for (; *lit; lit++)
		if (*lit == '*' || *lit == '?' || *lit == '[' || *lit == '\\')
			return 0;
	return 1;
}

static int g2m_fn_fold(int c, int fold)
{
	if (fold && c >= 'A' && c <= 'Z')
		return c + ('a' - 'A');
	return c;
}

/*
 * Match one literal run against [POS, END).  The run is tried against
 * every prefix, and the rest of the sequence decides how much it must
 * consume.
 */
static int g2m_fn_match_lit(struct g2m_fn_match *m,
			    const struct g2m_fn_node *node, size_t pos,
			    size_t end)
{
	int f = m->flags & (FNM_PATHNAME | FNM_NOESCAPE | FNM_CASEFOLD);
	int sentinel = 0;
	size_t plen = strlen(node->lit);
	size_t span = end - pos;
	size_t off = 0;
	char *pat = node->lit;
	char *buf;
	size_t k;
	int pat_heap = 0, buf_heap = 0;
	int rc = 0;

	/*
	 * Plain literal: no buffer copies and no delegated calls are needed.
	 * The prefix comparison is incremental, so the whole loop is linear
	 * in the string span instead of one musl fnmatch per prefix.
	 */
	if (g2m_fn_lit_simple(node->lit)) {
		int fold = (m->flags & FNM_CASEFOLD) != 0;

		for (k = 0; k <= span && k <= plen; k++) {
			if (k > 0
			    && g2m_fn_fold((unsigned char)node->lit[k - 1],
					   fold)
			       != g2m_fn_fold((unsigned char)m->str[pos + k - 1],
					      fold))
				break;
			/* A shorter prefix cannot match: musl compares the
			 * whole literal against the shorter string and fails. */
			if (k != plen)
				continue;
			if (node->next == G2M_FN_NONE && k != span
			    && !(node->leading && (m->flags & FNM_LEADING_DIR)
				 && m->str[pos + k] == '/'))
				continue;
			if (!g2m_fn_charge(m, plen + k + 1))
				break;
			if (g2m_fn_rest(m, node, pos + k, end))
				return 1;
			if (m->exhausted)
				break;
		}
		return 0;
	}

	if (m->flags & FNM_PERIOD) {
		if (pos == 0)
			f |= FNM_PERIOD;
		else if ((m->flags & FNM_PATHNAME) && m->str[pos - 1] == '/')
			f |= FNM_PERIOD;
		else if (m->flags & FNM_PATHNAME)
			sentinel = 1;	/* first component is not leading */
	}

	if (sentinel) {
		if (m->depth < G2M_FN_STACK_DEPTH
		    && plen + 2 <= G2M_FN_STACK_BUF) {
			pat = __builtin_alloca(plen + 2);
		} else {
			pat = malloc(plen + 2);
			if (!pat)
				return 0;
			pat_heap = 1;
		}
		pat[0] = 'x';
		memcpy(pat + 1, node->lit, plen + 1);
		off = 1;
	}

	if (m->depth < G2M_FN_STACK_DEPTH
	    && span + 1 + off <= G2M_FN_STACK_BUF) {
		buf = __builtin_alloca(span + 1 + off);
	} else {
		buf = malloc(span + 1 + off);
		if (!buf) {
			if (pat_heap)
				free(pat);
			return 0;
		}
		buf_heap = 1;
	}
	if (off)
		buf[0] = 'x';
	memcpy(buf + off, m->str + pos, span);

	for (k = 0; k <= span; k++) {
		if (node->next == G2M_FN_NONE && k != span
		    && !(node->leading && (m->flags & FNM_LEADING_DIR)
			 && m->str[pos + k] == '/'))
			continue;
		/* The buffer copy above and the delegated call are both
		 * proportional to the pattern and prefix lengths. */
		if (!g2m_fn_charge(m, plen + k + 1))
			break;
		if (!g2m_fn_rest(m, node, pos + k, end)) {
			if (m->exhausted)
				break;
			continue;
		}
		buf[off + k] = '\0';
		rc = g2m_musl_fnmatch(pat, buf, f) == 0;
		buf[off + k] = m->str[pos + k];
		if (rc)
			break;
	}

	if (buf_heap)
		free(buf);
	if (pat_heap)
		free(pat);
	return rc;
}

/*
 * A sequence that is exactly one plain literal run.  Matching it against a
 * span is a byte comparison, and only the span equal to its length can
 * match, so the reach closure below does not have to try every length.
 */
static int g2m_fn_seq_literal(const struct g2m_fn_comp *c, size_t seq,
			      const char **litp, size_t *lenp)
{
	size_t first = c->seqs[seq];
	const struct g2m_fn_node *n;

	if (first == G2M_FN_NONE)
		return 0;
	n = &c->nodes[first];
	if (n->kind != G2M_FN_LITERAL || n->next != G2M_FN_NONE
	    || !g2m_fn_lit_simple(n->lit))
		return 0;
	*litp = n->lit;
	*lenp = strlen(n->lit);
	return 1;
}

static int g2m_fn_lit_eq(const char *lit, size_t len, const char *s, int fold)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (g2m_fn_fold((unsigned char)lit[i], fold)
		    != g2m_fn_fold((unsigned char)s[i], fold))
			return 0;
	return 1;
}

/*
 * Match a repetition group.  REACH[r] records that the group can consume
 * exactly [POS, POS+r); repetitions are then a closure over the
 * alternatives, so an alternative that matches the empty string cannot
 * loop forever.
 */
static int g2m_fn_match_repeat(struct g2m_fn_match *m,
			       const struct g2m_fn_node *node, size_t pos,
			       size_t end)
{
	size_t span = end - pos;
	unsigned char *reach;
	size_t r, e, i;
	int reach_heap = 0;
	int rc = 0;
	int fold = (m->flags & FNM_CASEFOLD) != 0;
	const char *lit;
	size_t llen;

	/* The reach table is one byte per possible consumed length. */
	if (!g2m_fn_charge(m, span + 1))
		return 0;
	if (m->depth < G2M_FN_STACK_DEPTH
	    && span + 1 <= G2M_FN_STACK_BUF) {
		reach = __builtin_alloca(span + 1);
		memset(reach, 0, span + 1);
	} else {
		reach = calloc(span + 1, 1);
		if (!reach) {
			m->exhausted = 1;
			return 0;
		}
		reach_heap = 1;
	}
	if (node->op == '*') {
		reach[0] = 1;
	} else {
		for (i = 0; i < node->alt_count; i++) {
			size_t seq = m->comp->alts[node->alt_first + i];

			if (g2m_fn_seq_literal(m->comp, seq, &lit, &llen)) {
				if (!g2m_fn_charge(m, 1))
					break;
				if (llen <= span
				    && g2m_fn_lit_eq(lit, llen, m->str + pos,
						     fold))
					reach[llen] = 1;
				continue;
			}
			for (e = 0; e <= span; e++) {
				if (!g2m_fn_charge(m, 1))
					break;
				if (g2m_fn_match_seq(m, seq, pos, pos + e))
					reach[e] = 1;
			}
			if (m->exhausted)
				break;
		}
	}
	for (r = 0; r <= span; r++) {
		if (!reach[r])
			continue;
		for (i = 0; i < node->alt_count; i++) {
			size_t seq = m->comp->alts[node->alt_first + i];

			if (g2m_fn_seq_literal(m->comp, seq, &lit, &llen)) {
				size_t ne = r + llen;

				if (!g2m_fn_charge(m, 1))
					break;
				if (ne <= span && !reach[ne]
				    && g2m_fn_lit_eq(lit, llen,
						     m->str + pos + r, fold))
					reach[ne] = 1;
				continue;
			}
			for (e = r; e <= span; e++) {
				if (!g2m_fn_charge(m, 1))
					break;
				if (!reach[e]
				    && g2m_fn_match_seq(m, seq, pos + r,
							pos + e))
					reach[e] = 1;
			}
			if (m->exhausted)
				break;
		}
		if (m->exhausted)
			break;
	}
	for (r = 0; r <= span; r++)
		if (reach[r] && g2m_fn_rest(m, node, pos + r, end)) {
			rc = 1;
			break;
		}
	if (reach_heap)
		free(reach);
	return rc;
}

static int g2m_fn_match_group(struct g2m_fn_match *m,
			      const struct g2m_fn_node *node, size_t pos,
			      size_t end)
{
	size_t i, k;

	switch (node->op) {
	case '?':
		if (g2m_fn_rest(m, node, pos, end))
			return 1;
		__attribute__((fallthrough));
	case '@':
		for (i = 0; i < node->alt_count; i++) {
			size_t seq = m->comp->alts[node->alt_first + i];
			const char *lit;
			size_t llen;

			/* A plain literal alternative can only match at its
			 * exact length, so skip the other end positions. */
			if (g2m_fn_seq_literal(m->comp, seq, &lit, &llen)) {
				if (!g2m_fn_charge(m, 1))
					return 0;
				if (pos + llen <= end
				    && g2m_fn_lit_eq(lit, llen, m->str + pos,
						     (m->flags & FNM_CASEFOLD)
						     != 0)
				    && g2m_fn_rest(m, node, pos + llen, end))
					return 1;
				continue;
			}
			for (k = pos; k <= end; k++) {
				if (!g2m_fn_charge(m, 1))
					return 0;
				if (g2m_fn_match_seq(m, seq, pos, k)
				    && g2m_fn_rest(m, node, k, end))
					return 1;
				if (m->exhausted)
					return 0;
			}
		}
		return 0;
	case '!':
		/* Without a continuation or a leading-directory match, no
		 * proper prefix can succeed.  Test only the whole span. */
		k = node->next == G2M_FN_NONE
		    && !(node->leading && (m->flags & FNM_LEADING_DIR))
		    ? end : pos;
		for (; k <= end; k++) {
			int blocked = 0;

			for (i = 0; i < node->alt_count; i++) {
				if (!g2m_fn_charge(m, 1))
					return 0;
				if (g2m_fn_match_seq(m,
					m->comp->alts[node->alt_first + i],
					pos, k)) {
					blocked = 1;
					break;
				}
			}
			if (!blocked && g2m_fn_rest(m, node, k, end))
				return 1;
			if (m->exhausted)
				return 0;
		}
		return 0;
	case '*':
	case '+':
		return g2m_fn_match_repeat(m, node, pos, end);
	}
	return 0;
}

static int g2m_fn_match_node(struct g2m_fn_match *m, size_t nid, size_t pos,
			    size_t end)
{
	const struct g2m_fn_node *node;
	int value;

	if (pos > end || end > m->len)
		return 0;
	if (m->depth >= G2M_FN_MAX_CALL_DEPTH || !g2m_fn_tick(m)) {
		m->exhausted = 1;
		return 0;
	}
	if (g2m_fn_memo_get(m, nid, pos, end, &value))
		return value;

	m->depth++;
	node = &m->comp->nodes[nid];
	if (node->kind == G2M_FN_LITERAL)
		value = g2m_fn_match_lit(m, node, pos, end);
	else
		value = g2m_fn_match_group(m, node, pos, end);
	m->depth--;

	g2m_fn_memo_put(m, nid, pos, end, value);
	return value;
}

/*
 * Compiled-pattern cache.
 *
 * Parsing an extglob pattern costs far more than matching it, and callers
 * commonly match one pattern against many strings (every directory entry of
 * a glob, every word of a shell case).  Entries are immutable once published
 * and are never evicted, so readers need no lock and can keep using an entry
 * for as long as they like: the cache fills up to G2M_FN_CACHE_SLOTS distinct
 * patterns and then stops caching.  Memory is bounded by the pattern-length
 * cap and the fixed slot count; entries live until process exit, which keeps
 * them reachable (not leaked) and avoids an exit-time free racing a thread.
 */
#define G2M_FN_CACHE_SLOTS	8
#define G2M_FN_CACHE_MAX_PAT	512

struct g2m_fn_cached {
	size_t plen;
	int flags;
	size_t top;
	struct g2m_fn_comp comp;
	char pattern[];		/* comp.pat points here */
};

static struct g2m_fn_cached *g2m_fn_cache[G2M_FN_CACHE_SLOTS];

static struct g2m_fn_cached *g2m_fn_cache_find(const char *pattern,
					       size_t plen, int flags,
					       struct g2m_fn_cached ***empty)
{
	int i;

	for (i = 0; i < G2M_FN_CACHE_SLOTS; i++) {
		struct g2m_fn_cached *e =
			__atomic_load_n(&g2m_fn_cache[i], __ATOMIC_ACQUIRE);

		if (!e) {
			/* Writers only publish to the first empty slot. */
			*empty = &g2m_fn_cache[i];
			break;
		}
		if (e->plen == plen && e->flags == flags
		    && memcmp(e->pattern, pattern, plen) == 0)
			return e;
	}
	return NULL;
}

/* Take ownership of a heap-backed compilation on successful publication. */
static int g2m_fn_cache_publish(struct g2m_fn_cached **slot,
			       struct g2m_fn_comp *comp, size_t top,
			       const char *pattern, size_t plen, int flags)
{
	struct g2m_fn_cached *e = malloc(sizeof(*e) + plen + 1);
	struct g2m_fn_cached *expected = NULL;

	if (!e)
		return 0;
	e->plen = plen;
	e->flags = flags;
	e->top = top;
	e->comp = *comp;
	memcpy(e->pattern, pattern, plen + 1);
	e->comp.pat = e->pattern;
	if (__atomic_compare_exchange_n(slot, &expected, e, 0,
					__ATOMIC_RELEASE, __ATOMIC_RELAXED))
		return 1;
	free(e);
	return 0;
}

static int g2m_fn_exec(const struct g2m_fn_comp *comp, size_t top,
		       const char *string, int flags)
{
	struct g2m_fn_match match;
	struct g2m_fn_memo memo_stack[G2M_FN_MEMO_INIT];
	int rc;

	memset(&match, 0, sizeof(match));
	memset(memo_stack, 0, sizeof(memo_stack));
	match.memo = memo_stack;
	match.memo_cap = G2M_FN_MEMO_INIT;
	match.comp = comp;
	match.str = string;
	match.len = strlen(string);
	match.flags = flags;
	rc = g2m_fn_match_seq(&match, top, 0, match.len) ? 0 : FNM_NOMATCH;
	if (match.memo_heap)
		free(match.memo);
	return rc;
}

static __attribute__((noinline)) int
g2m_fn_compile_exec(const char *pattern, size_t plen, const char *string,
		    int flags, struct g2m_fn_cached **slot)
{
	struct g2m_fn_comp comp = {0};
	_Alignas(16) char arena[G2M_FN_ARENA];
	size_t top;
	int rc;

	/* Only compilations that can be cached need to outlive this call. */
	if (!slot) {
		comp.arena = arena;
		comp.arena_cap = sizeof(arena);
	}
	if (g2m_fn_build_pairs(&comp, pattern, plen, flags))
		goto compile_failed;
	if (comp.npairs == 0) {
		/* No complete extglob group: ordinary fnmatch. */
		g2m_fn_free(&comp);
		return g2m_musl_fnmatch(pattern, string, flags);
	}
	top = g2m_fn_parse_seq(&comp, pattern, pattern + plen, flags, 0);
	if (comp.oom || top == G2M_FN_NONE)
		goto compile_failed;

	rc = g2m_fn_exec(&comp, top, string, flags);
	if (!slot || !g2m_fn_cache_publish(slot, &comp, top, pattern, plen, flags))
		g2m_fn_free(&comp);
	return rc;

compile_failed:
	g2m_fn_free(&comp);
	/* A cache candidate may still compile with the stack arena. */
	if (slot)
		return g2m_fn_compile_exec(pattern, plen, string, flags, NULL);
	return FNM_NOMATCH;
}

G2M_EXPORT int fnmatch(const char *pattern, const char *string, int flags)
{
	struct g2m_fn_cached **slot = NULL;
	size_t plen;

	if (!(flags & G2M_FNM_EXTMATCH) || pattern == NULL || string == NULL)
		return g2m_musl_fnmatch(pattern, string, flags);

	plen = strlen(pattern);
	/* No '(' means there cannot be an extglob opener. */
	if (!memchr(pattern, '(', plen))
		return g2m_musl_fnmatch(pattern, string, flags);

	if (plen <= G2M_FN_CACHE_MAX_PAT) {
		struct g2m_fn_cached *e =
			g2m_fn_cache_find(pattern, plen, flags, &slot);

		if (e)
			return g2m_fn_exec(&e->comp, e->top, string, flags);
	}
	return g2m_fn_compile_exec(pattern, plen, string, flags, slot);
}
