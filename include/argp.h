/*
 * argp.h -- hierarchical command line parsing, glibc API.
 *
 * This is a glibc-compatible declaration of the argp interface for the
 * glibc2musl compatibility shim, adapted from the GNU C Library's
 * <argp/argp.h>.  The structure layouts and constants match glibc's
 * <argp.h> so that binaries built against glibc headers can be served by
 * the shim.
 *
 * Copyright (C) 1995-2025 Free Software Foundation, Inc.
 * Written by Miles Bader <miles@gnu.ai.mit.edu>.
 * Modified for glibc2musl on 2026-12-06.
 *
 * The GNU C Library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * The GNU C Library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with the GNU C Library; if not, see
 * <https://www.gnu.org/licenses/>.
 *
 * glibc2musl as a whole is distributed under LGPL-3.0-or-later; the
 * material adapted from the GNU C Library remains available under
 * LGPL-2.1-or-later.  See THIRD_PARTY_NOTICES.md in the source root.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef _ARGP_H
#define _ARGP_H

#include <stdio.h>
#include <ctype.h>
#include <getopt.h>
#include <limits.h>
#include <errno.h>

#ifdef __cplusplus
extern "C" {
#endif

/* error_t may or may not be available from errno.h. */
#ifndef __error_t_defined
#define __error_t_defined 1
typedef int error_t;
#endif

/* A description of a particular option.  An array of these is passed in
   the OPTIONS field of an argp structure.  Each entry can describe one
   long option and/or one short option; more names for the same option
   are added with the OPTION_ALIAS flag.  */
struct argp_option
{
	const char *name;	/* Long option name (or NULL).  */
	int key;		/* Value passed to the parser.  */
	const char *arg;	/* Name of the option's argument (or NULL).  */
	int flags;		/* OPTION_* flags.  */
	const char *doc;	/* Documentation string.  */
	int group;		/* Group number for help output.  */
};

/* The argument associated with this option is optional.  */
#define OPTION_ARG_OPTIONAL	0x1
/* This option is not displayed in help messages.  */
#define OPTION_HIDDEN		0x2
/* This option is an alias for the closest previous non-alias option.  */
#define OPTION_ALIAS		0x4
/* This is documentation, not an option.  */
#define OPTION_DOC		0x8
/* Don't include this option in long usage messages.  */
#define OPTION_NO_USAGE		0x10

struct argp;
struct argp_state;
struct argp_child;

/* The type of an argp parsing function.  */
typedef error_t (*argp_parser_t) (int key, char *arg,
				  struct argp_state *state);

/* Returned by a parser that does not recognize a key.  */
#define ARGP_ERR_UNKNOWN	E2BIG

/* Special keys passed to parsing functions.  */
#define ARGP_KEY_ARG		0
#define ARGP_KEY_ARGS		0x1000006
#define ARGP_KEY_END		0x1000001
#define ARGP_KEY_NO_ARGS	0x1000002
#define ARGP_KEY_INIT		0x1000003
#define ARGP_KEY_FINI		0x1000007
#define ARGP_KEY_SUCCESS	0x1000004
#define ARGP_KEY_ERROR		0x1000005

/* An argp structure contains a set of option declarations, a function
   to deal with parsing one, documentation strings, a vector of child
   argps, and perhaps a help output filter.  */
struct argp
{
	const struct argp_option *options;
	argp_parser_t parser;
	const char *args_doc;
	const char *doc;
	const struct argp_child *children;
	char *(*help_filter) (int key, const char *text, void *input);
	const char *argp_domain;
};

/* Possible KEY arguments to a help filter function.  */
#define ARGP_KEY_HELP_PRE_DOC		0x2000001
#define ARGP_KEY_HELP_POST_DOC		0x2000002
#define ARGP_KEY_HELP_HEADER		0x2000003
#define ARGP_KEY_HELP_EXTRA		0x2000004
#define ARGP_KEY_HELP_DUP_ARGS_NOTE	0x2000005
#define ARGP_KEY_HELP_ARGS_DOC		0x2000006

/* A subsidiary argp in an argp's CHILDREN vector.  */
struct argp_child
{
	const struct argp *argp;	/* The child parser.  */
	int flags;		/* Flags for this child.  */
	const char *header;	/* Optional header for help output.  */
	int group;		/* Group in which to place the child options.  */
};

/* Parsing state, passed to parsing functions.  */
struct argp_state
{
	const struct argp *root_argp;

	int argc;
	char **argv;
	int next;
	unsigned flags;
	unsigned arg_num;
	int quoted;

	void *input;
	void **child_inputs;
	void *hook;
	char *name;
	FILE *err_stream;
	FILE *out_stream;
	void *pstate;
};

/* Flags for argp_parse.  */
#define ARGP_PARSE_ARGV0	0x01
#define ARGP_NO_ERRS		0x02
#define ARGP_NO_ARGS		0x04
#define ARGP_IN_ORDER		0x08
#define ARGP_NO_HELP		0x10
#define ARGP_NO_EXIT		0x20
#define ARGP_LONG_ONLY		0x40
#define ARGP_SILENT	(ARGP_NO_EXIT | ARGP_NO_ERRS | ARGP_NO_HELP)

/* Parse ARGC/ARGV according to ARGP.  */
extern error_t argp_parse (const struct argp *argp, int argc, char **argv,
			   unsigned flags, int *arg_index, void *input);

/* Global variables the user program may set.  */
extern const char *argp_program_version;
extern void (*argp_program_version_hook) (FILE *stream,
					 struct argp_state *state);
extern const char *argp_program_bug_address;
extern error_t argp_err_exit_status;

/* Flags for argp_help.  */
#define ARGP_HELP_USAGE		0x01
#define ARGP_HELP_SHORT_USAGE	0x02
#define ARGP_HELP_SEE		0x04
#define ARGP_HELP_LONG		0x08
#define ARGP_HELP_PRE_DOC	0x10
#define ARGP_HELP_POST_DOC	0x20
#define ARGP_HELP_DOC		(ARGP_HELP_PRE_DOC | ARGP_HELP_POST_DOC)
#define ARGP_HELP_BUG_ADDR	0x40
#define ARGP_HELP_LONG_ONLY	0x80
#define ARGP_HELP_EXIT_ERR	0x100
#define ARGP_HELP_EXIT_OK	0x200

#define ARGP_HELP_STD_ERR	(ARGP_HELP_SEE | ARGP_HELP_EXIT_ERR)
#define ARGP_HELP_STD_USAGE \
	(ARGP_HELP_SHORT_USAGE | ARGP_HELP_SEE | ARGP_HELP_EXIT_ERR)
#define ARGP_HELP_STD_HELP \
	(ARGP_HELP_SHORT_USAGE | ARGP_HELP_LONG | ARGP_HELP_EXIT_OK \
	 | ARGP_HELP_DOC | ARGP_HELP_BUG_ADDR)

/* Output a help message for ARGP to STREAM.  */
extern void argp_help (const struct argp *argp, FILE *stream,
		       unsigned flags, char *name);

/* Help and error reporting from within a parser.  */
extern void argp_state_help (const struct argp_state *state, FILE *stream,
			    unsigned int flags);
extern void argp_usage (const struct argp_state *state);
extern void argp_error (const struct argp_state *state, const char *fmt, ...)
	__attribute__ ((__format__ (__printf__, 2, 3)));
extern void argp_failure (const struct argp_state *state, int status,
			 int errnum, const char *fmt, ...)
	__attribute__ ((__format__ (__printf__, 4, 5)));

#ifdef __cplusplus
}
#endif

#endif /* _ARGP_H */
