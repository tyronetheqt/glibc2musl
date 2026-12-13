/* SPDX-License-Identifier: LGPL-3.0-or-later */

/* argp -- glibc's hierarchical command line parser. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <argp.h>
#include "g2m.h"

/* program_invocation_short_name comes from <errno.h> (musl provides it as
 * a weak alias) and from the shim's start module. */

/* Exit status used for command line errors (EX_USAGE). */
#define ARGP_EX_USAGE 64

/* Keys for the options argp adds itself. */
#define OPT_PROGNAME	(-2)
#define OPT_USAGE	(-3)
#define OPT_HANG	(-4)

/* The glibc ABI stores these strings as char *, but they are never
   modified.  Cast through uintptr_t to keep the const intent visible. */
#define G2M_STR_MUTABLE(s) ((char *)(uintptr_t)(s))


G2M_EXPORT G2M_WEAK const char *argp_program_version;
G2M_EXPORT G2M_WEAK void (*argp_program_version_hook)(FILE *,
						     struct argp_state *);
G2M_EXPORT G2M_WEAK const char *argp_program_bug_address;
G2M_EXPORT G2M_WEAK error_t argp_err_exit_status = ARGP_EX_USAGE;


static const char *short_program_name(void)
{
	return program_invocation_short_name ? program_invocation_short_name
					     : "";
}

static const char *base_name(const char *path)
{
	const char *slash;

	if (!path)
		return "";
	slash = strrchr(path, '/');
	return slash ? slash + 1 : path;
}

static int option_is_short(const struct argp_option *opt)
{
	if (opt->flags & OPTION_DOC)
		return 0;
	return opt->key > 0 && opt->key <= UCHAR_MAX &&
	       isprint((unsigned char)opt->key);
}

static int option_is_end(const struct argp_option *opt)
{
	return !opt->key && !opt->name && !opt->doc && !opt->group;
}


static const struct argp_option argp_default_options[] = {
	{ "help", '?', NULL, 0, "Give this help list", -1 },
	{ "usage", OPT_USAGE, NULL, 0, "Give a short usage message", 0 },
	{ "program-name", OPT_PROGNAME, "NAME", OPTION_HIDDEN,
	  "Set the program name", 0 },
	{ "HANG", OPT_HANG, "SECS", OPTION_ARG_OPTIONAL | OPTION_HIDDEN,
	  "Hang for SECS seconds (default 3600)", 0 },
	{ NULL, 0, NULL, 0, NULL, 0 }
};

static error_t default_parser(int key, char *arg, struct argp_state *state)
{
	switch (key) {
	case '?':
		argp_state_help(state, state->out_stream, ARGP_HELP_STD_HELP);
		break;
	case OPT_USAGE:
		argp_state_help(state, state->out_stream,
				ARGP_HELP_USAGE | ARGP_HELP_EXIT_OK);
		break;
	case OPT_PROGNAME:
		state->name = G2M_STR_MUTABLE(base_name(arg));
		if ((state->flags & (ARGP_PARSE_ARGV0 | ARGP_NO_ERRS)) ==
		    ARGP_PARSE_ARGV0)
			state->argv[0] = arg;
		break;
	case OPT_HANG: {
		long secs = arg ? strtol(arg, NULL, 10) : 3600;
		while (secs-- > 0)
			sleep(1);
		break;
	}
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static const struct argp argp_default_argp = {
	argp_default_options, default_parser, NULL, NULL, NULL, NULL, NULL
};

static const struct argp_option argp_version_options[] = {
	{ "version", 'V', NULL, 0, "Print program version", -1 },
	{ NULL, 0, NULL, 0, NULL, 0 }
};

static error_t version_parser(int key, char *arg, struct argp_state *state)
{
	(void)arg;
	switch (key) {
	case 'V':
		if (argp_program_version_hook)
			argp_program_version_hook(state->out_stream, state);
		else if (argp_program_version)
			fprintf(state->out_stream, "%s\n",
				argp_program_version);
		else
			argp_error(state,
				   "(PROGRAM ERROR) No version known!?");
		if (!(state->flags & ARGP_NO_EXIT))
			exit(0);
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static const struct argp argp_version_argp = {
	argp_version_options, version_parser, NULL, NULL, NULL, NULL, NULL
};


/* One group per argp structure in the tree that has options or a
   parser.  Groups hold the state that is swapped into struct
   argp_state while that group's parser runs.  */
struct group {
	argp_parser_t parser;
	const struct argp *argp;
	struct group *parent;
	unsigned parent_index;
	void *input;
	void **child_inputs;
	void *hook;
	unsigned args_processed;
};

struct short_opt {
	int key;
	int has_arg;		/* 0 none, 1 required, 2 optional */
	struct group *group;
};

struct long_opt {
	const char *name;
	int has_arg;
	int key;
	struct group *group;
};

enum ordering {
	ORDER_REQUIRE,
	ORDER_PERMUTE,
	ORDER_RETURN
};

struct parser {
	struct group *groups;
	size_t ngroups;
	void **child_inputs;

	struct short_opt *short_opts;
	size_t nshort;
	char *short_chars;
	struct long_opt *long_opts;
	size_t nlong;

	void *arena;		/* one block backing the arrays above */
	char arena_buf[512];	/* stack backing for typical argp trees */

	struct argp_state state;

	/* getopt-like scan state. */
	int optind;
	int start_optind;
	char *nextchar;
	int first_nonopt, last_nonopt;
	enum ordering ordering;
	int long_only;
	int opterr;
	int try_getopt;

	char *optarg;
	int optopt;
	int long_option;
	struct group *opt_group;
	int opt_key;
};

static size_t count_tree(const struct argp *argp, size_t *nslots)
{
	size_t n = (argp->options || argp->parser) ? 1 : 0;
	const struct argp_child *child = argp->children;

	if (child) {
		size_t nchildren = 0;
		while (child[nchildren].argp)
			nchildren++;
		*nslots += nchildren;
		for (; child->argp; child++)
			n += count_tree(child->argp, nslots);
	}
	return n;
}

/* Fill the group array in pre-order.  Returns the next free group. */
static struct group *fill_groups(const struct argp *argp,
				 struct group *parent, unsigned parent_index,
				 struct group *g, void ***child_slot)
{
	const struct argp_child *child = argp->children;

	/* COUNT_TREE guarantees one slot per group; stay defensive anyway. */
	if (g == NULL)
		return NULL;

	if (argp->options || argp->parser) {
		g->argp = argp;
		g->parser = argp->parser;
		g->parent = parent;
		g->parent_index = parent_index;
		g->input = NULL;
		g->hook = NULL;
		g->args_processed = 0;
		g->child_inputs = NULL;
		if (child) {
			size_t nchildren = 0;
			while (child[nchildren].argp)
				nchildren++;
			/* CHILD_INPUTS came from calloc(): already zeroed. */
			g->child_inputs = *child_slot;
			*child_slot += nchildren;
		}
		parent = g;
		g++;
	} else {
		parent = NULL;
	}

	if (child) {
		unsigned i = 0;
		for (; child->argp; child++, i++)
			g = fill_groups(child->argp, parent, i, g, child_slot);
	}
	return g;
}

static size_t count_options(const struct argp *argp)
{
	size_t n = 0;
	const struct argp_option *opt;

	if (argp->options)
		for (opt = argp->options; !option_is_end(opt); opt++)
			n++;
	if (argp->children) {
		const struct argp_child *child;
		for (child = argp->children; child->argp; child++)
			n += count_options(child->argp);
	}
	return n;
}

static struct short_opt *find_short(struct parser *p, int key)
{
	size_t i;
	for (i = 0; i < p->nshort; i++)
		if (p->short_opts[i].key == key)
			return &p->short_opts[i];
	return NULL;
}

static struct long_opt *find_long_exact(struct parser *p, const char *name)
{
	size_t i;
	for (i = 0; i < p->nlong; i++)
		if (!strcmp(p->long_opts[i].name, name))
			return &p->long_opts[i];
	return NULL;
}

static void build_options(struct parser *p)
{
	struct group *g;

	p->nshort = 0;
	p->nlong = 0;
	p->short_chars[p->nshort] = '\0';
	if (p->ngroups == 0)
		return;

	for (g = p->groups; g < p->groups + p->ngroups; g++) {
		const struct argp_option *opt, *real;

		if (!g->argp)
			continue;
		if (!g->argp->options)
			continue;
		real = g->argp->options;
		for (opt = real; !option_is_end(opt); opt++) {
			if (!(opt->flags & OPTION_ALIAS))
				real = opt;
			if (real->flags & OPTION_DOC)
				continue;

			if (option_is_short(opt) && !find_short(p, opt->key)) {
				struct short_opt *so =
					&p->short_opts[p->nshort++];
				so->key = opt->key;
				so->has_arg = real->arg
					? ((real->flags & OPTION_ARG_OPTIONAL)
					   ? 2 : 1) : 0;
				so->group = g;
				p->short_chars[p->nshort - 1] = opt->key;
				p->short_chars[p->nshort] = '\0';
			}

			if (opt->name && !find_long_exact(p, opt->name)) {
				struct long_opt *lo =
					&p->long_opts[p->nlong++];
				lo->name = opt->name;
				lo->has_arg = real->arg
					? ((real->flags & OPTION_ARG_OPTIONAL)
					   ? 2 : 1) : 0;
				lo->key = opt->key ? opt->key : real->key;
				lo->group = g;
			}
		}
	}
}

/* Call GROUP's parser with KEY/ARG, swapping group state in and out. */
static error_t group_parse(struct group *group, struct argp_state *state,
			   int key, char *arg)
{
	error_t err;

	if (!group->parser)
		return ARGP_ERR_UNKNOWN;
	state->hook = group->hook;
	state->input = group->input;
	state->child_inputs = group->child_inputs;
	state->arg_num = group->args_processed;
	err = group->parser(key, arg, state);
	group->hook = state->hook;
	return err;
}


/* Rotate argv[first..optind) so the non-options at [first,last) end
   up after the options at [last,optind).  */
static void exchange(struct parser *p, char **argv)
{
	int first = p->first_nonopt;
	int last = p->last_nonopt;
	int end = p->optind;
	int lo, hi;
	char *tmp;

	for (lo = first, hi = last - 1; lo < hi; lo++, hi--) {
		tmp = argv[lo];
		argv[lo] = argv[hi];
		argv[hi] = tmp;
	}
	for (lo = last, hi = end - 1; lo < hi; lo++, hi--) {
		tmp = argv[lo];
		argv[lo] = argv[hi];
		argv[hi] = tmp;
	}
	for (lo = first, hi = end - 1; lo < hi; lo++, hi--) {
		tmp = argv[lo];
		argv[lo] = argv[hi];
		argv[hi] = tmp;
	}

	p->first_nonopt += p->optind - p->last_nonopt;
	p->last_nonopt = p->optind;
}

#define NONOPTION(p) \
	((p)->state.argv[(p)->optind][0] != '-' || \
	 (p)->state.argv[(p)->optind][1] == '\0')

static int scan_long(struct parser *p);
static int scan_short(struct parser *p);

/* Return the next option key, 1 for a non-option (in order mode), or
   -1 at the end of options.  '?' is returned for errors.  */
static int scan_next(struct parser *p)
{
	char **argv = p->state.argv;
	int argc = p->state.argc;

	p->optarg = NULL;
	p->optopt = -1;
	p->opt_group = NULL;
	p->long_option = 0;

	/*
	 * OPTIND 0 is the "getopt not initialized" sentinel (start_optind
	 * itself is 0 only for an empty vector).  Reinitialize unless a
	 * short-option cluster is in progress: OPTIND only moves on once
	 * the whole cluster has been consumed.
	 */
	if (p->optind == 0 && p->nextchar == NULL) {
		p->optind = p->start_optind;
		p->first_nonopt = p->last_nonopt = p->optind;
		p->nextchar = NULL;
	}

	if (p->nextchar == NULL || *p->nextchar == '\0') {
		if (p->last_nonopt > p->optind)
			p->last_nonopt = p->optind;
		if (p->first_nonopt > p->optind)
			p->first_nonopt = p->optind;

		if (p->ordering == ORDER_PERMUTE) {
			if (p->first_nonopt != p->last_nonopt &&
			    p->last_nonopt != p->optind)
				exchange(p, argv);
			else if (p->last_nonopt != p->optind)
				p->first_nonopt = p->optind;
			while (p->optind < argc && NONOPTION(p))
				p->optind++;
			p->last_nonopt = p->optind;
		}

		if (p->optind != argc && !strcmp(argv[p->optind], "--")) {
			p->optind++;
			if (p->first_nonopt != p->last_nonopt &&
			    p->last_nonopt != p->optind)
				exchange(p, argv);
			else if (p->first_nonopt == p->last_nonopt)
				p->first_nonopt = p->optind;
			p->last_nonopt = argc;
			p->optind = argc;
		}

		if (p->optind == argc) {
			if (p->first_nonopt != p->last_nonopt)
				p->optind = p->first_nonopt;
			return -1;
		}

		if (NONOPTION(p)) {
			if (p->ordering == ORDER_REQUIRE)
				return -1;
			p->optarg = argv[p->optind++];
			return 1;
		}

		p->nextchar = argv[p->optind] + 1;
		if (argv[p->optind][1] == '-')
			p->nextchar++;
	}

	if (argv[p->optind][1] == '-' ||
	    (p->long_only &&
	     (argv[p->optind][2] ||
	      !strchr(p->short_chars, argv[p->optind][1])))) {
		int r = scan_long(p);
		if (r != -1)
			return r;
		/* long_only fallback to a short option */
	}
	return scan_short(p);
}

/* Try to parse the current argument as a long option.  Returns -1 if
   it wasn't a long option after all (long-only mode).  */
static int scan_long(struct parser *p)
{
	char **argv = p->state.argv;
	const char *prefix = argv[p->optind][1] == '-' ? "--" : "-";
	/* With ARGP_PARSE_ARGV0+ARGP_NO_ERRS the vector is shifted back one
	   slot (see parser_init), so argv[0] must not be read; it is only
	   used in the diagnostics below, which OPTERR disables.  */
	const char *prog = p->opterr && argv[0] ? argv[0] : "";
	char *nameend;
	size_t namelen, i;
	struct long_opt *found = NULL;
	int ambiguous = 0;

	for (nameend = p->nextchar; *nameend && *nameend != '='; nameend++)
		;
	namelen = (size_t)(nameend - p->nextchar);

	for (i = 0; i < p->nlong; i++) {
		const char *name = p->long_opts[i].name;
		if (strlen(name) == namelen &&
		    !strncmp(name, p->nextchar, namelen)) {
			found = &p->long_opts[i];
			break;
		}
	}

	if (!found) {
		for (i = 0; i < p->nlong; i++) {
			struct long_opt *lo = &p->long_opts[i];
			if (strncmp(lo->name, p->nextchar, namelen))
				continue;
			if (!found)
				found = lo;
			else if (p->long_only ||
				 found->has_arg != lo->has_arg ||
				 found->key != lo->key)
				ambiguous = 1;
		}

		if (ambiguous) {
			if (p->opterr) {
				fprintf(stderr,
					"%s: option '%s%.*s' is ambiguous; possibilities:",
					prog, prefix, (int)namelen,
					p->nextchar);
				for (i = 0; i < p->nlong; i++)
					if (!strncmp(p->long_opts[i].name,
						     p->nextchar, namelen))
						fprintf(stderr,
							" '%s%s'", prefix,
							p->long_opts[i].name);
				fputc('\n', stderr);
			}
			p->nextchar += strlen(p->nextchar);
			p->optind++;
			p->optopt = 0;
			return '?';
		}
	}

	if (!found) {
		if (p->long_only && argv[p->optind][1] != '-' &&
		    strchr(p->short_chars, *p->nextchar))
			return -1;

		if (p->opterr)
			fprintf(stderr, "%s: unrecognized option '%s%s'\n",
				prog, prefix, p->nextchar);
		p->nextchar = NULL;
		p->optind++;
		p->optopt = 0;
		return '?';
	}

	p->optind++;
	p->nextchar = NULL;
	if (*nameend) {
		if (found->has_arg) {
			p->optarg = nameend + 1;
		} else {
			if (p->opterr)
				fprintf(stderr,
					"%s: option '%s%s' doesn't allow an argument\n",
					prog, prefix, found->name);
			p->optopt = found->key;
			return '?';
		}
	} else if (found->has_arg == 1) {
		if (p->optind < p->state.argc) {
			p->optarg = argv[p->optind++];
		} else {
			if (p->opterr)
				fprintf(stderr,
					"%s: option '%s%s' requires an argument\n",
					prog, prefix, found->name);
			p->optopt = found->key;
			return '?';
		}
	}

	p->opt_group = found->group;
	p->opt_key = found->key;
	p->long_option = 1;
	return found->key;
}

static int scan_short(struct parser *p)
{
	char **argv = p->state.argv;
	int c = (unsigned char)*p->nextchar++;
	struct short_opt *so;

	if (*p->nextchar == '\0')
		p->optind++;

	so = find_short(p, c);

	if (!so) {
		p->optopt = c;
		if (p->opterr)
			fprintf(stderr, "%s: invalid option -- '%c'\n",
				argv[0] ? argv[0] : "", c);
		return '?';
	}

	if (so->has_arg) {
		if (so->has_arg == 2) {
			if (*p->nextchar != '\0') {
				p->optarg = p->nextchar;
				p->optind++;
			} else {
				p->optarg = NULL;
			}
			p->nextchar = NULL;
		} else {
			if (*p->nextchar != '\0') {
				p->optarg = p->nextchar;
				p->optind++;
			} else if (p->optind == p->state.argc) {
				p->optopt = c;
				if (p->opterr)
					fprintf(stderr,
						"%s: option requires an argument -- '%c'\n",
						argv[0] ? argv[0] : "", c);
				return '?';
			} else {
				p->optarg = argv[p->optind++];
			}
			p->nextchar = NULL;
		}
	}

	p->opt_group = so->group;
	p->opt_key = c;
	p->long_option = 0;
	return c;
}


static error_t parser_parse_arg(struct parser *p, char *val)
{
	int index = --p->state.next;
	error_t err = ARGP_ERR_UNKNOWN;
	struct group *group;
	int key = 0;

	for (group = p->groups; group < p->groups + p->ngroups &&
	     err == ARGP_ERR_UNKNOWN; group++) {
		p->state.next++;
		key = ARGP_KEY_ARG;
		err = group_parse(group, &p->state, key, val);
		if (err == ARGP_ERR_UNKNOWN) {
			p->state.next--;
			key = ARGP_KEY_ARGS;
			err = group_parse(group, &p->state, key, NULL);
		}
	}

	if (!err) {
		if (key == ARGP_KEY_ARGS)
			p->state.next = p->state.argc;
		if (p->state.next > index)
			(--group)->args_processed +=
				(unsigned)(p->state.next - index);
		else
			p->try_getopt = 1;
	}
	return err;
}

static error_t parser_parse_opt(struct parser *p)
{
	error_t err = ARGP_ERR_UNKNOWN;

	if (p->opt_group)
		err = group_parse(p->opt_group, &p->state, p->opt_key,
				  p->optarg);

	if (err == ARGP_ERR_UNKNOWN) {
		if (p->long_option) {
			const char *name = "???";
			size_t i;
			for (i = 0; i < p->nlong; i++)
				if (p->long_opts[i].group == p->opt_group &&
				    p->long_opts[i].key == p->opt_key) {
					name = p->long_opts[i].name;
					break;
				}
			argp_error(&p->state, "--%s: %s", name,
				   "(PROGRAM ERROR) Option should have been recognized!?");
		} else {
			argp_error(&p->state, "-%c: %s", p->opt_key,
				   "(PROGRAM ERROR) Option should have been recognized!?");
		}
	}
	return err;
}

static error_t parser_parse_next(struct parser *p, int *arg_ebadkey)
{
	error_t err = 0;
	int key;

	if (p->state.quoted && p->state.next < p->state.quoted)
		p->state.quoted = 0;

	if (p->try_getopt && !p->state.quoted) {
		p->optind = p->state.next;
		key = scan_next(p);
		p->state.next = p->optind;

		if (key == -1) {
			p->try_getopt = 0;
			if (p->state.next > 1 &&
			    !strcmp(p->state.argv[p->state.next - 1], "--"))
				p->state.quoted = p->state.next;
		} else if (key == '?' && p->optopt != -1) {
			*arg_ebadkey = 0;
			return ARGP_ERR_UNKNOWN;
		}
	} else {
		key = -1;
	}

	if (key == -1) {
		if (p->state.next >= p->state.argc ||
		    (p->state.flags & ARGP_NO_ARGS)) {
			*arg_ebadkey = 1;
			return ARGP_ERR_UNKNOWN;
		}
		key = 1;
		p->optarg = p->state.argv[p->state.next++];
	}

	if (key == 1)
		err = parser_parse_arg(p, p->optarg);
	else
		err = parser_parse_opt(p);

	if (err == ARGP_ERR_UNKNOWN)
		*arg_ebadkey = (key == -1 || key == 1);
	return err;
}

static void parser_free(struct parser *p)
{
	if (p->arena != p->arena_buf)
		free(p->arena);
	memset(p, 0, sizeof(*p));
}

/* Round OFF up to the alignment of TYPE; 0 on overflow. */
static int arena_place(size_t *off, size_t count, size_t size, size_t align,
		       size_t *at)
{
	size_t start = (*off + align - 1) & ~(align - 1);
	size_t bytes;

	if (start < *off || __builtin_mul_overflow(count, size, &bytes)
	    || __builtin_add_overflow(start, bytes, off))
		return -1;
	*at = start;
	return 0;
}

/*
 * getenv("POSIXLY_CORRECT") without paying musl's strlen + strncmp for
 * every environment entry: the first byte rejects almost all of them.
 */
extern char **environ;
static int posixly_correct(void)
{
	char *const *e;

	for (e = environ; *e; e++) {
		const char *s = *e;

		if (s[0] == 'P' && !strncmp(s, "POSIXLY_CORRECT", 15)
		    && s[15] == '=')
			return 1;
	}
	return 0;
}

static error_t parser_init(struct parser *p, const struct argp *argp,
			   int argc, char **argv, unsigned flags, void *input)
{
	size_t nslots = 0;
	size_t maxopts;
	void **child_slot;
	struct group *g;
	error_t err = 0;
	size_t groups_at, child_at, short_at, long_at, chars_at, total;

	memset(p, 0, sizeof(*p));

	p->ngroups = argp ? count_tree(argp, &nslots) : 0;

	maxopts = argp ? count_options(argp) : 0;
	if (maxopts == SIZE_MAX)
		return ENOMEM;

	/*
	 * One allocation for all parser arrays.  musl's allocator makes
	 * five separate malloc/free pairs a measurable share of an
	 * argp_parse of a handful of options.
	 */
	total = 0;
	if (arena_place(&total, p->ngroups, sizeof(*p->groups),
			_Alignof(struct group), &groups_at)
	    || arena_place(&total, nslots, sizeof(void *),
			   _Alignof(void *), &child_at)
	    || arena_place(&total, maxopts + 1, sizeof(*p->short_opts),
			   _Alignof(struct short_opt), &short_at)
	    || arena_place(&total, maxopts + 1, sizeof(*p->long_opts),
			   _Alignof(struct long_opt), &long_at)
	    || arena_place(&total, maxopts + 1, 1, 1, &chars_at))
		return ENOMEM;
	if (total <= sizeof(p->arena_buf)) {
		p->arena = p->arena_buf;
		memset(p->arena, 0, total);
	} else {
		p->arena = calloc(1, total);
	}
	if (!p->arena)
		return ENOMEM;
	p->groups = (struct group *)((char *)p->arena + groups_at);
	p->child_inputs = (void **)((char *)p->arena + child_at);
	p->short_opts = (struct short_opt *)((char *)p->arena + short_at);
	p->long_opts = (struct long_opt *)((char *)p->arena + long_at);
	p->short_chars = (char *)p->arena + chars_at;

	child_slot = p->child_inputs;
	if (argp)
		fill_groups(argp, NULL, 0, p->groups, &child_slot);
	build_options(p);

	memset(&p->state, 0, sizeof(p->state));
	p->state.root_argp = argp;
	p->state.argc = argc;
	p->state.argv = argv;
	p->state.flags = flags;
	p->state.err_stream = stderr;
	p->state.out_stream = stdout;
	p->state.next = 0;
	p->state.pstate = p;
	p->state.name = argv && argv[0] ? G2M_STR_MUTABLE(base_name(argv[0]))
				       : G2M_STR_MUTABLE(short_program_name());

	if (flags & ARGP_IN_ORDER)
		p->ordering = ORDER_RETURN;
	else if (flags & ARGP_NO_ARGS)
		p->ordering = ORDER_REQUIRE;
	else if (posixly_correct())
		p->ordering = ORDER_REQUIRE;
	else
		p->ordering = ORDER_PERMUTE;
	p->long_only = (flags & ARGP_LONG_ONLY) != 0;
	p->opterr = !(flags & ARGP_NO_ERRS);
	p->try_getopt = 1;

	if (p->ngroups)
		p->groups[0].input = input;
	for (g = p->groups; p->ngroups && g < p->groups + p->ngroups &&
	     (!err || err == ARGP_ERR_UNKNOWN); g++) {
		if (g->parent)
			g->input = g->parent->child_inputs[g->parent_index];
		if (!g->parser && g->argp && g->argp->children &&
		    g->argp->children->argp)
			g->child_inputs[0] = g->input;
		err = group_parse(g, &p->state, ARGP_KEY_INIT, NULL);
	}
	if (err == ARGP_ERR_UNKNOWN)
		err = 0;

	/*
	 * getopt always skips ARGV[0].  With ARGP_PARSE_ARGV0 (and no error
	 * messages) glibc shifts the vector back one slot so argv[0] is
	 * parsed as an ordinary argument as well; state->argc grows with it
	 * and state->next keeps glibc's numbering.  Do the same.
	 */
	if ((flags & (ARGP_PARSE_ARGV0 | ARGP_NO_ERRS)) ==
	    (ARGP_PARSE_ARGV0 | ARGP_NO_ERRS) && argv) {
		p->state.argv--;
		p->state.argc++;
	}

	p->start_optind = 1;
	/* argc == 0 has no argv[0] to skip; never start past the vector.  */
	if (p->start_optind > p->state.argc)
		p->start_optind = p->state.argc;

	if (err)
		parser_free(p);
	return err;
}

static error_t parser_finalize(struct parser *p, error_t err,
			       int arg_ebadkey, int *end_index)
{
	struct group *group;

	if (err == ARGP_ERR_UNKNOWN && arg_ebadkey)
		err = 0;

	if (!err) {
		if (p->state.next == p->state.argc) {
			for (group = p->groups;
			     group < p->groups + p->ngroups &&
			     (!err || err == ARGP_ERR_UNKNOWN); group++)
				if (group->args_processed == 0)
					err = group_parse(group, &p->state,
							  ARGP_KEY_NO_ARGS,
							  NULL);
			for (group = p->groups + p->ngroups;
			     group > p->groups &&
			     (!err || err == ARGP_ERR_UNKNOWN); )
				{
					group--;
					err = group_parse(group, &p->state,
							  ARGP_KEY_END, NULL);
				}
			if (err == ARGP_ERR_UNKNOWN)
				err = 0;
			if (end_index)
				*end_index = p->state.next;
		} else if (end_index) {
			*end_index = p->state.next;
		} else {
			if (!(p->state.flags & ARGP_NO_ERRS) &&
			    p->state.err_stream)
				fprintf(p->state.err_stream,
					"%s: Too many arguments\n",
					p->state.name);
			err = ARGP_ERR_UNKNOWN;
		}
	}

	if (err) {
		if (err == ARGP_ERR_UNKNOWN)
			argp_state_help(&p->state, p->state.err_stream,
					ARGP_HELP_STD_ERR);
		for (group = p->groups; group < p->groups + p->ngroups;
		     group++)
			group_parse(group, &p->state, ARGP_KEY_ERROR, NULL);
	} else {
		for (group = p->groups + p->ngroups;
		     group > p->groups && (!err || err == ARGP_ERR_UNKNOWN); )
			{
				group--;
				err = group_parse(group, &p->state,
						  ARGP_KEY_SUCCESS, NULL);
			}
		if (err == ARGP_ERR_UNKNOWN)
			err = 0;
	}

	for (group = p->groups + p->ngroups; group > p->groups; )
		{
			group--;
			group_parse(group, &p->state, ARGP_KEY_FINI, NULL);
		}

	parser_free(p);

	return err == ARGP_ERR_UNKNOWN ? EINVAL : err;
}

G2M_EXPORT error_t argp_parse(const struct argp *argp, int argc, char **argv,
			      unsigned flags, int *arg_index, void *input)
{
	struct parser parser;
	struct argp_child children[4];
	struct argp top;
	error_t err;
	int arg_ebadkey = 0;

	if (!(flags & ARGP_NO_HELP)) {
		int n = 0;
		memset(&top, 0, sizeof(top));
		memset(children, 0, sizeof(children));
		if (argp)
			children[n++].argp = argp;
		children[n++].argp = &argp_default_argp;
		if (argp_program_version || argp_program_version_hook)
			children[n++].argp = &argp_version_argp;
		children[n].argp = NULL;
		top.children = children;
		argp = &top;
	}

	err = parser_init(&parser, argp, argc, argv, flags, input);
	if (err)
		return err;

	while (!err)
		err = parser_parse_next(&parser, &arg_ebadkey);
	return parser_finalize(&parser, err, arg_ebadkey, arg_index);
}


struct hentry {
	const struct argp_option *opt;
	unsigned num;
	const struct argp *argp;
	int group;
	int has_cluster;
	int cluster;
	int cluster_index;
	const char *header;
	unsigned char *short_ok;
	unsigned char *long_ok;
};

struct hlist {
	struct hentry *entries;
	size_t n, cap;
	unsigned char short_used[256];
	const char **long_used;
	size_t nlong, caplong;
};

static void *argp_input(const struct argp *argp,
		       const struct argp_state *state)
{
	struct parser *p;
	struct group *g;

	if (!state || !state->pstate)
		return NULL;
	p = state->pstate;
	for (g = p->groups; g < p->groups + p->ngroups; g++)
		if (g->argp == argp)
			return g->input;
	return NULL;
}

static const char *filter_doc(const struct argp *argp,
			     const struct argp_state *state, int key,
			     const char *text, int *allocated)
{
	*allocated = 0;
	if (argp && argp->help_filter) {
		char *r = argp->help_filter(key, text, argp_input(argp, state));
		if (r != text) {
			*allocated = 1;
			return r;
		}
	}
	return text;
}

static int hlist_grow(struct hlist *h)
{
	size_t cap;
	struct hentry *e;

	if (h->n < h->cap)
		return 0;
	cap = h->cap ? h->cap * 2 : 16;
	if (cap < h->cap || cap > SIZE_MAX / sizeof(*e))
		return -1;
	e = realloc(h->entries, cap * sizeof(*e));
	if (!e)
		return -1;
	h->entries = e;
	h->cap = cap;
	return 0;
}

static int long_used(struct hlist *h, const char *name)
{
	size_t i;
	for (i = 0; i < h->nlong; i++)
		if (!strcmp(h->long_used[i], name))
			return 1;
	return 0;
}

static int add_long_used(struct hlist *h, const char *name)
{
	if (h->nlong == h->caplong) {
		size_t cap = h->caplong ? h->caplong * 2 : 16;
		const char **n;

		if (cap < h->caplong || cap > SIZE_MAX / sizeof(*n))
			return -1;
		n = realloc(h->long_used, cap * sizeof(*n));
		if (!n)
			return -1;
		h->long_used = n;
		h->caplong = cap;
	}
	h->long_used[h->nlong++] = name;
	return 0;
}

static int hlist_add(struct hlist *h, const struct argp_option *opt,
		     unsigned num, const struct argp *argp, int group,
		     int has_cluster, int cluster, int cluster_index,
		     const char *header)
{
	struct hentry *e;
	unsigned i;

	if (hlist_grow(h))
		return -1;
	e = &h->entries[h->n];
	memset(e, 0, sizeof(*e));
	e->opt = opt;
	e->num = num;
	e->argp = argp;
	e->group = group;
	e->has_cluster = has_cluster;
	e->cluster = cluster;
	e->cluster_index = cluster_index;
	e->header = header;
	e->short_ok = calloc(num, 1);
	e->long_ok = calloc(num, 1);
	if (!e->short_ok || !e->long_ok) {
		free(e->short_ok);
		free(e->long_ok);
		return -1;
	}
	for (i = 0; i < num; i++) {
		const struct argp_option *o = &opt[i];
		if (option_is_short(o) &&
		    !h->short_used[(unsigned char)o->key]) {
			h->short_used[(unsigned char)o->key] = 1;
			e->short_ok[i] = 1;
		}
		if (o->name && !long_used(h, o->name)) {
			if (add_long_used(h, o->name)) {
				free(e->short_ok);
				free(e->long_ok);
				e->short_ok = e->long_ok = NULL;
				return -1;
			}
			e->long_ok[i] = 1;
		}
	}
	h->n++;
	return 0;
}

static void hlist_collect(struct hlist *h, const struct argp *argp,
			  int has_cluster, int cluster, int cluster_index,
			  const char *header)
{
	const struct argp_option *opt = argp->options;
	int cur_group = 0;

	if (opt) {
		while (!option_is_end(opt)) {
			unsigned num = 1;
			int group;
			while (!option_is_end(opt + num) &&
			       (opt[num].flags & OPTION_ALIAS))
				num++;
			group = opt->group ? opt->group
				: ((!opt->name && !opt->key)
				   ? cur_group + 1 : cur_group);
			cur_group = group;
			if (hlist_add(h, opt, num, argp, group, has_cluster,
				      cluster, cluster_index, header))
				return;
			opt += num;
		}
	}

	if (argp->children) {
		const struct argp_child *child;
		int i;
		for (child = argp->children, i = 0; child->argp;
		     child++, i++) {
			if (child->group || child->header)
				hlist_collect(h, child->argp, 1,
					      child->group, i, child->header);
			else
				hlist_collect(h, child->argp, has_cluster,
					      cluster, cluster_index, header);
		}
	}
}

static void hlist_free(struct hlist *h)
{
	size_t i;
	for (i = 0; i < h->n; i++) {
		free(h->entries[i].short_ok);
		free(h->entries[i].long_ok);
	}
	free(h->entries);
	free(h->long_used);
	memset(h, 0, sizeof(*h));
}

/* Order groups 0,1,...,-1 last. */
static int group_cmp(int a, int b)
{
	if ((a < 0) == (b < 0))
		return a - b;
	return a < 0 ? 1 : -1;
}

static unsigned char entry_first(const struct hentry *e)
{
	unsigned i;
	for (i = 0; i < e->num; i++)
		if (e->short_ok[i] && option_is_short(&e->opt[i]) &&
		    !(e->opt[i].flags & OPTION_HIDDEN))
			return (unsigned char)e->opt[i].key;
	for (i = 0; i < e->num; i++)
		if (e->long_ok[i] && e->opt[i].name &&
		    !(e->opt[i].flags & OPTION_HIDDEN))
			return (unsigned char)e->opt[i].name[0];
	return 0;
}

/* The non-alias option governing entry J; aliases inherit its values. */
static const struct argp_option *real_option(const struct hentry *e, unsigned j)
{
	const struct argp_option *real = e->opt;
	unsigned k;

	for (k = 0; k <= j; k++)
		if (!(e->opt[k].flags & OPTION_ALIAS))
			real = &e->opt[k];
	return real;
}

static int entry_cmp(const void *av, const void *bv)
{
	const struct hentry *a = av;
	const struct hentry *b = bv;
	int ga = a->has_cluster ? a->cluster : a->group;
	int gb = b->has_cluster ? b->cluster : b->group;
	int c = group_cmp(ga, gb);
	unsigned char f1, f2;

	if (c)
		return c;
	c = (a->has_cluster ? 1 : 0) - (b->has_cluster ? 1 : 0);
	if (c)
		return c;
	if (a->has_cluster && a->cluster != b->cluster)
		return a->cluster_index - b->cluster_index;
	c = group_cmp(a->group, b->group);
	if (c)
		return c;
	f1 = entry_first(a);
	f2 = entry_first(b);
	c = tolower((unsigned char)f1) - tolower((unsigned char)f2);
	if (c)
		return c;
	c = f2 - f1;
	if (c)
		return c;
	return 0;
}

static void hlist_sort(struct hlist *h)
{
	if (h->n > 1)
		qsort(h->entries, h->n, sizeof(*h->entries), entry_cmp);
}

/* Force the entries containing --help and --version to the last group. */
static void hlist_set_group(struct hlist *h, const char *name, int group)
{
	size_t i;
	unsigned j;
	for (i = 0; i < h->n; i++)
		for (j = 0; j < h->entries[i].num; j++)
			if (h->entries[i].opt[j].name &&
			    !strcmp(h->entries[i].opt[j].name, name)) {
				h->entries[i].group = group;
				return;
			}
}

/* Print TEXT wrapped at RMARGIN, starting at column COL, continuing at
   indentation LM.  */
static void print_wrapped(FILE *stream, const char *text, int col, int lm,
			  int rm)
{
	const char *p = text;
	int line_started = 0;

	while (*p) {
		const char *word;
		size_t len;

		if (*p == '\n') {
			fputc('\n', stream);
			p++;
			col = 0;
			line_started = 0;
			continue;
		}
		if (*p == ' ' || *p == '\t' || *p == '\r') {
			p++;
			continue;
		}
		word = p;
		while (*p && *p != ' ' && *p != '\n' && *p != '\t' &&
		       *p != '\r')
			p++;
		len = (size_t)(p - word);

		if (!line_started) {
			if (col > lm && col + (int)len > rm) {
				fputc('\n', stream);
				col = 0;
			}
			while (col < lm) {
				fputc(' ', stream);
				col++;
			}
		} else if (col + 1 + (int)len > rm) {
			fputc('\n', stream);
			col = 0;
			while (col < lm) {
				fputc(' ', stream);
				col++;
			}
		} else {
			fputc(' ', stream);
			col++;
		}
		fwrite(word, 1, len, stream);
		col += (int)len;
		line_started = 1;
	}
}

/* A simple growable string used when composing the left help column. */
struct strbuf {
	char *s;
	size_t len, cap;
};

static int sb_add(struct strbuf *b, const char *s, size_t n)
{
	size_t need;

	if (__builtin_add_overflow(b->len, n, &need) ||
	    __builtin_add_overflow(need, (size_t)1, &need))
		return -1;
	if (need > b->cap) {
		size_t cap = b->cap ? b->cap : 64;
		char *p;

		while (cap < need) {
			if (cap > SIZE_MAX / 2) {
				cap = need;
				break;
			}
			cap *= 2;
		}
		p = realloc(b->s, cap);
		if (!p)
			return -1;
		b->s = p;
		b->cap = cap;
	}
	memcpy(b->s + b->len, s, n);
	b->len = need - 1;
	b->s[b->len] = '\0';
	return 0;
}

static int sb_puts(struct strbuf *b, const char *s)
{
	return sb_add(b, s, strlen(s));
}

static int sb_putc(struct strbuf *b, char c)
{
	return sb_add(b, &c, 1);
}

static void sb_comma(struct strbuf *b, int col, int *first)
{
	if (!*first)
		sb_puts(b, ", ");
	else
		*first = 0;
	while ((int)b->len < col)
		sb_putc(b, ' ');
}

/* Append an option argument in short-option form:  ARG or [ARG].  */
static void sb_short_arg(struct strbuf *b, const struct argp_option *real)
{
	if (!real->arg)
		return;
	if (real->flags & OPTION_ARG_OPTIONAL) {
		sb_putc(b, '[');
		sb_puts(b, real->arg);
		sb_putc(b, ']');
	} else {
		sb_putc(b, ' ');
		sb_puts(b, real->arg);
	}
}

/* Append an option argument in long-option form:  =ARG or [=ARG].  */
static void sb_long_arg(struct strbuf *b, const struct argp_option *real)
{
	if (!real->arg)
		return;
	if (real->flags & OPTION_ARG_OPTIONAL) {
		sb_putc(b, '[');
		sb_putc(b, '=');
		sb_puts(b, real->arg);
		sb_putc(b, ']');
	} else {
		sb_putc(b, '=');
		sb_puts(b, real->arg);
	}
}

static void print_help_options(FILE *stream, struct hlist *h,
			       const struct argp_state *state)
{
	size_t i;
	int printed_any = 0;
	int sep_groups = 0;
	int prev_group = 0;
	int prev_cluster = -1;
	int suppressed_dup_arg = 0;

	for (i = 0; i < h->n; i++) {
		struct hentry *e = &h->entries[i];
		unsigned j;
		int have_long_opt = 0;
		struct strbuf left = { NULL, 0, 0 };
		int first = 1;
		int allocated;
		const char *doc;
		int col;

		if (e->has_cluster && e->header &&
		    e->cluster_index != prev_cluster) {
			const char *f = filter_doc(e->argp, state,
						  ARGP_KEY_HELP_HEADER,
						  e->header, &allocated);
			if (f) {
				if (printed_any)
					fputc('\n', stream);
				if (*f)
					fprintf(stream, " %s\n", f);
				sep_groups = 1;
				prev_group = e->group;
			}
			if (allocated)
				free(G2M_STR_MUTABLE(f));
			prev_cluster = e->cluster_index;
		}

		/* A group header (an entry with neither name nor key).  */
		if (!e->opt->name && !e->opt->key) {
			if (e->opt->doc) {
				const char *f = filter_doc(e->argp, state,
							  ARGP_KEY_HELP_HEADER,
							  e->opt->doc,
							  &allocated);
				if (f) {
					if (printed_any)
						fputc('\n', stream);
					if (*f)
						fprintf(stream, " %s\n", f);
					sep_groups = 1;
					printed_any = 1;
				}
				if (allocated)
					free(G2M_STR_MUTABLE(f));
			}
			prev_group = e->group;
			continue;
		}

		for (j = 0; j < e->num; j++)
			if (e->long_ok[j] && e->opt[j].name &&
			    !(e->opt[j].flags & OPTION_HIDDEN))
				have_long_opt = 1;

		for (j = 0; j < e->num; j++) {
			const struct argp_option *o = &e->opt[j];
			const struct argp_option *real = real_option(e, j);
			if (!e->short_ok[j] || !option_is_short(o) ||
			    (o->flags & OPTION_HIDDEN))
				continue;
			sb_comma(&left, 2, &first);
			sb_putc(&left, '-');
			sb_putc(&left, o->key);
			if (real->arg && !have_long_opt)
				sb_short_arg(&left, real);
			else if (real->arg)
				suppressed_dup_arg = 1;
		}

		if (e->opt->flags & OPTION_DOC) {
			for (j = 0; j < e->num; j++) {
				const struct argp_option *o = &e->opt[j];
				if (!o->name || (o->flags & OPTION_HIDDEN) ||
				    !e->long_ok[j])
					continue;
				sb_comma(&left, 2, &first);
				sb_puts(&left, o->name);
			}
		} else {
			for (j = 0; j < e->num; j++) {
				const struct argp_option *o = &e->opt[j];
				const struct argp_option *real = real_option(e, j);
				if (!o->name || (o->flags & OPTION_HIDDEN) ||
				    !e->long_ok[j])
					continue;
				sb_comma(&left, 6, &first);
				sb_puts(&left, "--");
				sb_puts(&left, o->name);
				sb_long_arg(&left, real);
			}
		}

		if (!left.len) {
			free(left.s);
			continue;
		}

		if (sep_groups && printed_any && e->group != prev_group)
			fputc('\n', stream);

		fputs(left.s, stream);
		col = (int)left.len;

		doc = e->opt->doc;
		{
			const char *f = filter_doc(e->argp, state, e->opt->key,
						   doc, &allocated);
			doc = f;
			if (doc && *doc) {
				if (col > 32) {
					fputc('\n', stream);
					col = 0;
				} else if (col >= 29) {
					fputs("   ", stream);
					col += 3;
				}
				while (col < 29) {
					fputc(' ', stream);
					col++;
				}
				print_wrapped(stream, doc, col, 29, 79);
			}
			fputc('\n', stream);
			if (allocated)
				free(G2M_STR_MUTABLE(f));
		}

		free(left.s);
		printed_any = 1;
		prev_group = e->group;
	}

	if (suppressed_dup_arg) {
		/* glibc prints this through its fmtstream, so it is wrapped
		   at the same 79-column margin as everything else.  */
		static const char note[] =
			"Mandatory or optional arguments to long options are "
			"also mandatory or optional for any corresponding "
			"short options.";

		fputc('\n', stream);
		print_wrapped(stream, note, 0, 0, 79);
		fputc('\n', stream);
	}
}

struct lineout {
	FILE *stream;
	int col;
	int indent;
	int rmargin;
};

static void out_token(struct lineout *o, const char *tok)
{
	int len = (int)strlen(tok);

	if (o->col > o->indent && o->col + len > o->rmargin) {
		fputc('\n', o->stream);
		o->col = 0;
		while (o->col < o->indent) {
			fputc(' ', o->stream);
			o->col++;
		}
		/* The blank separating TOK from the previous text is the
		   one the line break replaced; glibc's fmtstream swallows
		   it, so the continuation starts exactly at the indent.  */
		while (*tok == ' ' || *tok == '\t') {
			tok++;
			len--;
		}
	}
	fputs(tok, o->stream);
	o->col += len;
}

static void print_usage_options(struct lineout *out, struct hlist *h)
{
	size_t i;
	unsigned j;
	char short_noarg[512];
	size_t snao = 0;

	for (i = 0; i < h->n; i++) {
		struct hentry *e = &h->entries[i];
		for (j = 0; j < e->num; j++) {
			const struct argp_option *o = &e->opt[j];
			const struct argp_option *real;
			int flags;
			if (!e->short_ok[j] || !option_is_short(o) ||
			    (o->flags & OPTION_HIDDEN))
				continue;
			real = real_option(e, j);
			flags = o->flags | real->flags;
			if (flags & OPTION_NO_USAGE)
				continue;
			if (!o->arg && !real->arg) {
				if (snao + 1 < sizeof(short_noarg))
					short_noarg[snao++] = o->key;
			}
		}
	}

	if (snao) {
		char buf[520];
		size_t k = 0;
		buf[k++] = ' ';
		buf[k++] = '[';
		buf[k++] = '-';
		memcpy(buf + k, short_noarg, snao);
		k += snao;
		buf[k++] = ']';
		buf[k] = '\0';
		out_token(out, buf);
	}

	for (i = 0; i < h->n; i++) {
		struct hentry *e = &h->entries[i];
		for (j = 0; j < e->num; j++) {
			const struct argp_option *o = &e->opt[j];
			const struct argp_option *real;
			const char *arg;
			int flags;
			char buf[512];
			if (!e->short_ok[j] || !option_is_short(o) ||
			    (o->flags & OPTION_HIDDEN))
				continue;
			real = real_option(e, j);
			flags = o->flags | real->flags;
			arg = o->arg ? o->arg : real->arg;
			if (!arg || (flags & OPTION_NO_USAGE))
				continue;
			if (flags & OPTION_ARG_OPTIONAL)
				snprintf(buf, sizeof(buf), " [-%c[%s]]",
					 o->key, arg);
			else
				snprintf(buf, sizeof(buf), " [-%c %s]",
					 o->key, arg);
			out_token(out, buf);
		}
	}

	for (i = 0; i < h->n; i++) {
		struct hentry *e = &h->entries[i];
		for (j = 0; j < e->num; j++) {
			const struct argp_option *o = &e->opt[j];
			const struct argp_option *real;
			const char *arg;
			int flags;
			char buf[512];
			if (!o->name || (o->flags & OPTION_HIDDEN) ||
			    !e->long_ok[j])
				continue;
			real = real_option(e, j);
			flags = o->flags | real->flags;
			arg = o->arg ? o->arg : real->arg;
			if (flags & OPTION_NO_USAGE)
				continue;
			if (!arg)
				snprintf(buf, sizeof(buf), " [--%s]", o->name);
			else if (flags & OPTION_ARG_OPTIONAL)
				snprintf(buf, sizeof(buf), " [--%s[=%s]]",
					 o->name, arg);
			else
				snprintf(buf, sizeof(buf), " [--%s=%s]",
					 o->name, arg);
			out_token(out, buf);
		}
	}
}

static size_t count_lines(const char *s)
{
	size_t n = 0;
	if (!s)
		return 0;
	n = 1;
	while ((s = strchr(s, '\n')) != NULL) {
		n++;
		s++;
	}
	return n;
}

static size_t max_args_lines(const struct argp *argp)
{
	size_t max = 0, n;
	const struct argp_child *child;

	if (argp->args_doc) {
		n = count_lines(argp->args_doc);
		if (n > max)
			max = n;
	}
	if (argp->children)
		for (child = argp->children; child->argp; child++) {
			n = max_args_lines(child->argp);
			if (n > max)
				max = n;
		}
	return max;
}

static void print_arg_line(FILE *stream, const char *s, size_t index)
{
	const char *start = s, *end;
	size_t i;

	for (i = 0; i < index; i++) {
		const char *nl = strchr(start, '\n');
		if (!nl)
			break;
		start = nl + 1;
	}
	end = strchr(start, '\n');
	if (!end)
		end = start + strlen(start);
	if (end > start)
		fprintf(stream, " %.*s", (int)(end - start), start);
}

static void print_args_pattern(FILE *stream, const struct argp *argp,
			       const struct argp_state *state, size_t pattern)
{
	const struct argp_child *child;

	if (argp->args_doc) {
		int allocated;
		const char *f = filter_doc(argp, state, ARGP_KEY_HELP_ARGS_DOC,
					  argp->args_doc, &allocated);
		if (f) {
			size_t n = count_lines(f);
			print_arg_line(stream, f, n ? pattern % n : 0);
		}
		if (allocated)
			free(G2M_STR_MUTABLE(f));
	}
	if (argp->children)
		for (child = argp->children; child->argp; child++)
			print_args_pattern(stream, child->argp, state,
					   pattern);
}

/* Print documentation strings from the argp tree (PRE or POST).  PRE_BLANK
   asks for a blank line before the first string.  Returns whether anything
   was printed.  */
static int print_docs(FILE *stream, const struct argp *argp,
		      const struct argp_state *state, int post, int pre_blank,
		      int first_only)
{
	const struct argp_child *child;
	const char *doc;
	int anything = 0;

	if (!argp)
		return 0;
	doc = argp->doc;

	if (doc) {
		const char *vt = strchr(doc, '\v');
		const char *in = post ? (vt ? vt + 1 : NULL) : doc;
		size_t limit = (!post && vt) ? (size_t)(vt - doc) : 0;
		int allocated;
		const char *text;
		char *copy = NULL;

		if (limit && argp->help_filter) {
			copy = malloc(limit + 1);
			if (copy) {
				memcpy(copy, in, limit);
				copy[limit] = '\0';
				text = filter_doc(argp, state,
						  post
						  ? ARGP_KEY_HELP_POST_DOC
						  : ARGP_KEY_HELP_PRE_DOC,
						  copy, &allocated);
			} else {
				text = NULL;
			}
		} else {
			text = filter_doc(argp, state,
					  post ? ARGP_KEY_HELP_POST_DOC
					       : ARGP_KEY_HELP_PRE_DOC,
					  in, &allocated);
		}

		if (text) {
			if (pre_blank)
				fputc('\n', stream);
			if (limit && text == in)
				fwrite(in, 1, limit, stream);
			else
				fputs(text, stream);
			fputc('\n', stream);
			anything = 1;
		}
		/* The filter may hand back COPY itself; free each owned
		   buffer exactly once. */
		if (text && allocated && text != copy)
			free(G2M_STR_MUTABLE(text));
		free(copy);
	}

	if (post && argp->help_filter) {
		char *text = argp->help_filter(ARGP_KEY_HELP_EXTRA, NULL,
					      argp_input(argp, state));
		if (text) {
			if (anything || pre_blank)
				fputc('\n', stream);
			fputs(text, stream);
			fputc('\n', stream);
			free(text);
			anything = 1;
		}
	}

	if (argp->children)
		for (child = argp->children; child->argp && !(first_only &&
							     anything);
		     child++)
			anything |= print_docs(stream, child->argp, state,
					       post, anything || pre_blank,
					       first_only);
	return anything;
}

/* The real help printer.  STATE is non-NULL when called while parsing.  */
static void help(const struct argp *argp, const struct argp_state *state,
		 FILE *stream, unsigned flags, const char *name)
{
	struct hlist h;
	int anything = 0;
	const char *prog = name ? name : short_program_name();

	if (!stream)
		return;

	memset(&h, 0, sizeof(h));
	if (argp)
		hlist_collect(&h, argp, 0, 0, -1, NULL);
	hlist_set_group(&h, "help", -1);
	hlist_set_group(&h, "version", -1);
	hlist_sort(&h);

	if (flags & (ARGP_HELP_USAGE | ARGP_HELP_SHORT_USAGE)) {
		size_t maxlines = argp ? max_args_lines(argp) : 0;
		size_t npatterns = maxlines ? maxlines : 1;
		size_t pattern;
		unsigned f = flags;

		for (pattern = 0; pattern < npatterns; pattern++) {
			struct lineout out;
			fprintf(stream, "%s %s",
				pattern ? "  or: " : "Usage:", prog);
			out.stream = stream;
			out.col = (int)((pattern ? 6 : 7) + strlen(prog));
			out.indent = 12;
			out.rmargin = 79;
			if (f & ARGP_HELP_SHORT_USAGE) {
				if (h.n > 0)
					out_token(&out, " [OPTION...]");
			} else {
				print_usage_options(&out, &h);
				f |= ARGP_HELP_SHORT_USAGE;
			}
			if (argp)
				print_args_pattern(stream, argp, state,
						   pattern);
			fputc('\n', stream);
			anything = 1;
		}
	}

	if (flags & ARGP_HELP_PRE_DOC)
		anything |= print_docs(stream, argp, state, 0, 0, 1);

	if (flags & ARGP_HELP_SEE) {
		fprintf(stream,
			"Try `%s --help' or `%s --usage' for more information.\n",
			prog, prog);
		anything = 1;
	}

	if (flags & ARGP_HELP_LONG) {
		if (h.n > 0) {
			if (anything)
				fputc('\n', stream);
			print_help_options(stream, &h, state);
			anything = 1;
		}
	}

	if (flags & ARGP_HELP_POST_DOC)
		anything |= print_docs(stream, argp, state, 1, anything, 0);

	if ((flags & ARGP_HELP_BUG_ADDR) && argp_program_bug_address) {
		if (anything)
			fputc('\n', stream);
		fprintf(stream, "Report bugs to %s.\n",
			argp_program_bug_address);
	}

	hlist_free(&h);
}

G2M_EXPORT void argp_help(const struct argp *argp, FILE *stream,
			 unsigned flags, char *name)
{
	help(argp, NULL, stream, flags, name);
}

G2M_EXPORT void argp_state_help(const struct argp_state *state,
			       FILE *stream, unsigned int flags)
{
	if ((!state || !(state->flags & ARGP_NO_ERRS)) && stream) {
		if (state && (state->flags & ARGP_LONG_ONLY))
			flags |= ARGP_HELP_LONG_ONLY;
		help(state ? state->root_argp : NULL, state, stream, flags,
		     state ? state->name : short_program_name());
		if (!state || !(state->flags & ARGP_NO_EXIT)) {
			if (flags & ARGP_HELP_EXIT_ERR)
				exit(argp_err_exit_status);
			if (flags & ARGP_HELP_EXIT_OK)
				exit(0);
		}
	}
}

G2M_EXPORT void argp_usage(const struct argp_state *state)
{
	argp_state_help(state, stderr, ARGP_HELP_STD_USAGE);
}

G2M_EXPORT void argp_error(const struct argp_state *state,
			  const char *fmt, ...)
{
	va_list ap;

	if (state && (state->flags & ARGP_NO_ERRS))
		return;
	{
		FILE *stream = state ? state->err_stream : stderr;
		if (!stream)
			return;
		fputs(state ? state->name : short_program_name(), stream);
		fputs(": ", stream);
		va_start(ap, fmt);
		vfprintf(stream, fmt, ap);
		va_end(ap);
		fputc('\n', stream);
		argp_state_help(state, stream, ARGP_HELP_STD_ERR);
	}
}

G2M_EXPORT void argp_failure(const struct argp_state *state, int status,
			     int errnum, const char *fmt, ...)
{
	va_list ap;

	if (state && (state->flags & ARGP_NO_ERRS))
		return;
	{
		FILE *stream = state ? state->err_stream : stderr;
		if (!stream)
			return;
		fputs(state ? state->name : short_program_name(), stream);
		if (fmt) {
			fputs(": ", stream);
			va_start(ap, fmt);
			vfprintf(stream, fmt, ap);
			va_end(ap);
		}
		if (errnum) {
			fputs(": ", stream);
			fputs(strerror(errnum), stream);
		}
		fputc('\n', stream);
		if (status && (!state || !(state->flags & ARGP_NO_EXIT)))
			exit(status);
	}
}
