/*
 * nss_files.c - file-backed NSS / user-database compatibility.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * The line parsers and several of the legacy iteration APIs are adapted
 * from the GNU C Library 2.41 sources:
 *
 *   nss/nss_files/files-parse.c, files-pwd.c, files-grp.c, files-spwd.c,
 *   files-service.c, files-proto.c, files-network.c, files-rpc.c,
 *   files-sgrp.c, files-ethers.c, files-alias.c, nss/fgetpwent_r.c,
 *   nss/fgetgrent_r.c, nss/sgetspent_r.c, nss/fgetspent_r.c,
 *   nss/sgetsgent_r.c, nss/fgetsgent_r.c, nss/putsgent.c,
 *   misc/fstab.c and misc/getttyent.c.
 *
 * Copyright (C) 1996-2025 Free Software Foundation, Inc.
 * Copyright (c) 1980, 1989, 1993 The Regents of the University of California.
 *
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or (at
 * your option) any later version.
 *
 * This library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library; if not, see <https://www.gnu.org/licenses/>.
 *
 * Modification notes for glibc2musl: the glibc parser macros are expanded
 * here into ordinary C rather than being included through the nss_files
 * build machinery; the NSS database dispatch is replaced with direct reads
 * of the traditional /etc files; and musl's own getspent() stream is reused
 * for getspent_r() so that setspent()/endspent() stay coherent.
 */

#include "g2m.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <grp.h>
#include <mntent.h>
#include <netdb.h>
#include <netinet/ether.h>
#include <netinet/in.h>
#include <pthread.h>
#include <pwd.h>
#include <shadow.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>

/* ------------------------------------------------------------------ */
/* ABI structures musl does not provide                               */
/* ------------------------------------------------------------------ */

/* <aliases.h> */
struct aliasent {
	char *alias_name;
	size_t alias_members_len;
	char **alias_members;
	int alias_local;
};

/* <gshadow.h> */
struct sgrp {
	char *sg_namp;
	char *sg_passwd;
	char **sg_adm;
	char **sg_mem;
};

/* <rpc/netdb.h> (also declared privately in rpc_compat.c) */
struct rpcent {
	char *r_name;
	char **r_aliases;
	int r_number;
};

/* <fstab.h> */
struct fstab {
	char *fs_spec;
	char *fs_file;
	char *fs_vfstype;
	char *fs_mntops;
	const char *fs_type;
	int fs_freq;
	int fs_passno;
};

/* <ttyent.h> */
struct ttyent {
	char *ty_name;
	char *ty_getty;
	char *ty_type;
	int ty_status;
	char *ty_window;
	char *ty_comment;
};

/* nss_files internal ethers entry (glibc include/netinet/ether.h). */
struct etherent {
	const char *e_name;
	struct ether_addr e_addr;
};

#define	G2M_TTY_ON	0x01
#define	G2M_TTY_SECURE	0x02

/* Layouts checked against glibc 2.41: LP64 on x86-64, ILP32 on i386. */
#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct passwd) == 48, "glibc x86-64 passwd layout");
_Static_assert(offsetof(struct passwd, pw_gecos) == 24,
	       "glibc x86-64 passwd layout");
_Static_assert(sizeof(struct group) == 32, "glibc x86-64 group layout");
_Static_assert(sizeof(struct spwd) == 72, "glibc x86-64 spwd layout");
_Static_assert(sizeof(struct aliasent) == 32, "glibc x86-64 aliasent layout");
_Static_assert(offsetof(struct aliasent, alias_local) == 24,
	       "glibc x86-64 aliasent layout");
_Static_assert(sizeof(struct sgrp) == 32, "glibc x86-64 sgrp layout");
_Static_assert(sizeof(struct rpcent) == 24, "glibc x86-64 rpcent layout");
_Static_assert(sizeof(struct fstab) == 48, "glibc x86-64 fstab layout");
_Static_assert(offsetof(struct fstab, fs_freq) == 40,
	       "glibc x86-64 fstab layout");
_Static_assert(sizeof(struct ttyent) == 48, "glibc x86-64 ttyent layout");
_Static_assert(offsetof(struct ttyent, ty_comment) == 40,
	       "glibc x86-64 ttyent layout");
_Static_assert(sizeof(struct etherent) == 16,
	       "glibc x86-64 etherent layout");
_Static_assert(offsetof(struct etherent, e_addr) == 8,
	       "glibc x86-64 etherent layout");
#else
/*
 * i386: pointers, size_t and long are 4 bytes.  Sources: struct passwd
 * (nss/pwd.h), group (nss/grp.h), spwd (nss/shadow.h), aliasent
 * (nss/aliases.h), sgrp (nss/gshadow.h), rpcent (inet/rpc/netdb.h),
 * fstab (misc/fstab.h), ttyent (misc/ttyent.h) and etherent
 * (include/netinet/ether.h).  struct ether_addr is 6 bytes, so
 * etherent is padded to the 4-byte pointer alignment.
 */
_Static_assert(sizeof(struct passwd) == 28, "glibc i386 passwd layout");
_Static_assert(offsetof(struct passwd, pw_gecos) == 16,
	       "glibc i386 passwd layout");
_Static_assert(sizeof(struct group) == 16, "glibc i386 group layout");
_Static_assert(sizeof(struct spwd) == 36, "glibc i386 spwd layout");
_Static_assert(sizeof(struct aliasent) == 16, "glibc i386 aliasent layout");
_Static_assert(offsetof(struct aliasent, alias_local) == 12,
	       "glibc i386 aliasent layout");
_Static_assert(sizeof(struct sgrp) == 16, "glibc i386 sgrp layout");
_Static_assert(sizeof(struct rpcent) == 12, "glibc i386 rpcent layout");
_Static_assert(sizeof(struct fstab) == 28, "glibc i386 fstab layout");
_Static_assert(offsetof(struct fstab, fs_freq) == 20,
	       "glibc i386 fstab layout");
_Static_assert(sizeof(struct ttyent) == 24, "glibc i386 ttyent layout");
_Static_assert(offsetof(struct ttyent, ty_comment) == 20,
	       "glibc i386 ttyent layout");
_Static_assert(sizeof(struct etherent) == 12,
	       "glibc i386 etherent layout");
_Static_assert(offsetof(struct etherent, e_addr) == 4,
	       "glibc i386 etherent layout");
#endif

/* ------------------------------------------------------------------ */
/* Parser primitives (adapted from files-parse.c)                      */
/* ------------------------------------------------------------------ */

#define	G2M_ISCOLON(c)	((c) == ':')
#define	G2M_ISSLASH(c)	((c) == '/')
#define	G2M_FALSEP(arg)	0
#define	G2M_SPACE(c)	isspace((unsigned char)(c))

static int
g2m_isspace(int c)
{
	return isspace((unsigned char)c);
}

static int
g2m_comma(int c)
{
	return c == ',';
}

/* Match the 32-bit truncation glibc applies on LP64. */
static uint32_t
g2m_strtou32(const char *nptr, char **endptr, int base)
{
	unsigned long int val = strtoul(nptr, endptr, base);

	if (sizeof(long int) > 4 && val > 0xffffffffUL)
		val = 0xffffffffUL;
	return (uint32_t)val;
}

#define G2M_STRING_FIELD(variable, terminator_p, swallow)		\
	do {								\
		variable = line;					\
		while (*line != '\0' && !terminator_p(*line))		\
			++line;						\
		if (*line != '\0') {					\
			*line = '\0';					\
			do						\
				++line;					\
			while (swallow && terminator_p(*line));		\
		}							\
	} while (0)

#define G2M_INT_FIELD(variable, terminator_p, swallow, base, convert)	\
	do {								\
		char *endp;						\
		variable = convert(g2m_strtou32(line, &endp, base));	\
		if (endp == line)					\
			return 0;					\
		else if (terminator_p(*endp))				\
			do						\
				++endp;					\
			while (swallow && terminator_p(*endp));		\
		else if (*endp != '\0')					\
			return 0;					\
		line = endp;						\
	} while (0)

#define G2M_INT_FIELD_MAYBE_NULL(variable, terminator_p, swallow, base,	\
				 convert, dflt)				\
	do {								\
		char *endp;						\
		if (*line == '\0')					\
			return 0;					\
		variable = convert(g2m_strtou32(line, &endp, base));	\
		if (endp == line)					\
			variable = dflt;				\
		if (terminator_p(*endp))				\
			do						\
				++endp;					\
			while (swallow && terminator_p(*endp));		\
		else if (*endp != '\0')					\
			return 0;					\
		line = endp;						\
	} while (0)

/*
 * Store the comma/space separated tail of LINE in the caller buffer as a
 * NULL-terminated pointer vector.  EOL is the first usable byte, BUF_END
 * the end of the caller buffer.  Returns NULL with *ERRNOP = ERANGE when
 * the vector does not fit.
 */
static char **
g2m_parse_list(char **linep, char *eol, char *buf_end, int terminator_c,
	       int (*sep)(int), int *errnop)
{
	char *line = *linep;
	char **list, **p;

	eol += _Alignof(char *) - 1;
	eol -= ((uintptr_t)eol) % _Alignof(char *);
	list = (char **)eol;
	p = list;
	for (;;) {
		char *elt;
		char endc;

		if ((char *)(p + 2) > buf_end) {
			if (errnop)
				*errnop = ERANGE;
			return NULL;
		}
		if (*line == '\0')
			break;
		if (*line == terminator_c) {
			++line;
			break;
		}
		while (isspace((unsigned char)*line))
			++line;
		elt = line;
		for (;;) {
			if (*line == '\0' || *line == terminator_c
			    || sep((unsigned char)*line)) {
				if (line > elt)
					*p++ = elt;
				if (*line != '\0') {
					endc = *line;
					*line++ = '\0';
					if (endc == terminator_c)
						goto out;
				}
				break;
			}
			++line;
		}
	}
out:
	*p = NULL;
	*linep = line;
	return list;
}

/* Start of the scratch area used for pointer vectors. */
static char *
g2m_list_start(char *line, char *buffer, char *buf_end)
{
	if ((uintptr_t)line >= (uintptr_t)buffer
	    && (uintptr_t)line < (uintptr_t)buf_end)
		return strchr(line, '\0') + 1;
	return buffer;
}

/* ------------------------------------------------------------------ */
/* _nss_files_parse_* entry points                                    */
/* ------------------------------------------------------------------ */

/* Adapted from nss/fgetpwent_r.c.  */
G2M_EXPORT int
_nss_files_parse_pwent(char *line, struct passwd *result, char *buffer,
		       size_t buflen, int *errnop)
{
	char *p;

	(void)buffer;
	(void)buflen;
	(void)errnop;
	p = strpbrk(line, "\n");
	if (p != NULL)
		*p = '\0';

	G2M_STRING_FIELD(result->pw_name, G2M_ISCOLON, 0);
	if (line[0] == '\0'
	    && (result->pw_name[0] == '+' || result->pw_name[0] == '-')) {
		result->pw_passwd = NULL;
		result->pw_uid = 0;
		result->pw_gid = 0;
		result->pw_gecos = NULL;
		result->pw_dir = NULL;
		result->pw_shell = NULL;
	} else {
		G2M_STRING_FIELD(result->pw_passwd, G2M_ISCOLON, 0);
		if (result->pw_name[0] == '+' || result->pw_name[0] == '-') {
			G2M_INT_FIELD_MAYBE_NULL(result->pw_uid, G2M_ISCOLON,
						 0, 10, , 0);
			G2M_INT_FIELD_MAYBE_NULL(result->pw_gid, G2M_ISCOLON,
						 0, 10, , 0);
		} else {
			G2M_INT_FIELD(result->pw_uid, G2M_ISCOLON, 0, 10, );
			G2M_INT_FIELD(result->pw_gid, G2M_ISCOLON, 0, 10, );
		}
		G2M_STRING_FIELD(result->pw_gecos, G2M_ISCOLON, 0);
		G2M_STRING_FIELD(result->pw_dir, G2M_ISCOLON, 0);
		result->pw_shell = line;
	}
	return 1;
}

/* Adapted from nss/fgetgrent_r.c.  */
G2M_EXPORT int
_nss_files_parse_grent(char *line, struct group *result, char *buffer,
		       size_t buflen, int *errnop)
{
	char *buf_end = buffer + buflen;
	char *buf_start = g2m_list_start(line, buffer, buf_end);
	char *p;
	char **list;

	p = strpbrk(line, "\n");
	if (p != NULL)
		*p = '\0';

	G2M_STRING_FIELD(result->gr_name, G2M_ISCOLON, 0);
	if (line[0] == '\0'
	    && (result->gr_name[0] == '+' || result->gr_name[0] == '-')) {
		result->gr_passwd = NULL;
		result->gr_gid = 0;
	} else {
		G2M_STRING_FIELD(result->gr_passwd, G2M_ISCOLON, 0);
		if (result->gr_name[0] == '+' || result->gr_name[0] == '-')
			G2M_INT_FIELD_MAYBE_NULL(result->gr_gid, G2M_ISCOLON,
						 0, 10, , 0);
		else
			G2M_INT_FIELD(result->gr_gid, G2M_ISCOLON, 0, 10, );
	}

	list = g2m_parse_list(&line, buf_start, buf_end, '\0', g2m_comma,
			      errnop);
	if (list == NULL)
		return -1;
	result->gr_mem = list;
	return 1;
}

/* Adapted from nss/sgetspent_r.c.  */
G2M_EXPORT int
_nss_files_parse_spent(char *line, struct spwd *result, char *buffer,
		       size_t buflen, int *errnop)
{
	char *p;

	(void)buffer;
	(void)buflen;
	(void)errnop;
	p = strpbrk(line, "\n");
	if (p != NULL)
		*p = '\0';

	G2M_STRING_FIELD(result->sp_namp, G2M_ISCOLON, 0);
	if (line[0] == '\0'
	    && (result->sp_namp[0] == '+' || result->sp_namp[0] == '-')) {
		result->sp_pwdp = NULL;
		result->sp_lstchg = 0;
		result->sp_min = 0;
		result->sp_max = 0;
		result->sp_warn = -1L;
		result->sp_inact = -1L;
		result->sp_expire = -1L;
		result->sp_flag = ~0UL;
	} else {
		G2M_STRING_FIELD(result->sp_pwdp, G2M_ISCOLON, 0);
		G2M_INT_FIELD_MAYBE_NULL(result->sp_lstchg, G2M_ISCOLON,
					 0, 10, (long int)(int),
					 (long int)-1);
		G2M_INT_FIELD_MAYBE_NULL(result->sp_min, G2M_ISCOLON,
					 0, 10, (long int)(int),
					 (long int)-1);
		G2M_INT_FIELD_MAYBE_NULL(result->sp_max, G2M_ISCOLON,
					 0, 10, (long int)(int),
					 (long int)-1);
		while (isspace((unsigned char)*line))
			++line;
		if (*line == '\0') {
			/* The old form.  */
			result->sp_warn = -1L;
			result->sp_inact = -1L;
			result->sp_expire = -1L;
			result->sp_flag = ~0UL;
		} else {
			G2M_INT_FIELD_MAYBE_NULL(result->sp_warn, G2M_ISCOLON,
						 0, 10, (long int)(int),
						 (long int)-1);
			G2M_INT_FIELD_MAYBE_NULL(result->sp_inact, G2M_ISCOLON,
						 0, 10, (long int)(int),
						 (long int)-1);
			G2M_INT_FIELD_MAYBE_NULL(result->sp_expire, G2M_ISCOLON,
						 0, 10, (long int)(int),
						 (long int)-1);
			if (*line != '\0')
				G2M_INT_FIELD_MAYBE_NULL(result->sp_flag,
							 G2M_FALSEP, 0, 10,
							 (unsigned long int),
							 ~0UL);
			else
				result->sp_flag = ~0UL;
		}
	}
	return 1;
}

/* Adapted from nss/nss_files/files-service.c.  */
G2M_EXPORT int
_nss_files_parse_servent(char *line, struct servent *result, char *buffer,
			 size_t buflen, int *errnop)
{
	char *buf_end = buffer + buflen;
	char *buf_start = g2m_list_start(line, buffer, buf_end);
	char *p;
	char **list;

	p = strpbrk(line, "#\n");
	if (p != NULL)
		*p = '\0';

	G2M_STRING_FIELD(result->s_name, G2M_SPACE, 1);
	G2M_INT_FIELD(result->s_port, G2M_ISSLASH, 10, 0, htons);
	G2M_STRING_FIELD(result->s_proto, G2M_SPACE, 1);

	list = g2m_parse_list(&line, buf_start, buf_end, '\0', g2m_isspace,
			      errnop);
	if (list == NULL)
		return -1;
	result->s_aliases = list;
	return 1;
}

/* Adapted from nss/nss_files/files-proto.c.  */
G2M_EXPORT int
_nss_files_parse_protoent(char *line, struct protoent *result, char *buffer,
			  size_t buflen, int *errnop)
{
	char *buf_end = buffer + buflen;
	char *buf_start = g2m_list_start(line, buffer, buf_end);
	char *p;
	char **list;

	p = strpbrk(line, "#\n");
	if (p != NULL)
		*p = '\0';

	G2M_STRING_FIELD(result->p_name, G2M_SPACE, 1);
	G2M_INT_FIELD(result->p_proto, G2M_SPACE, 1, 10, );

	list = g2m_parse_list(&line, buf_start, buf_end, '\0', g2m_isspace,
			      errnop);
	if (list == NULL)
		return -1;
	result->p_aliases = list;
	return 1;
}

/* Adapted from nss/nss_files/files-network.c.  */
G2M_EXPORT int
_nss_files_parse_netent(char *line, struct netent *result, char *buffer,
			size_t buflen, int *errnop)
{
	char *buf_end = buffer + buflen;
	char *buf_start = g2m_list_start(line, buffer, buf_end);
	char *addr, *cp, *p;
	char **list;
	int n = 1;

	p = strpbrk(line, "#\n");
	if (p != NULL)
		*p = '\0';

	G2M_STRING_FIELD(result->n_name, G2M_SPACE, 1);
	G2M_STRING_FIELD(addr, G2M_SPACE, 1);

	/* inet_network() does not pad short network numbers.  */
	cp = strchr(addr, '.');
	if (cp != NULL) {
		++n;
		cp = strchr(cp + 1, '.');
		if (cp != NULL) {
			++n;
			cp = strchr(cp + 1, '.');
			if (cp != NULL)
				++n;
		}
	}
	if (n < 4) {
		char small[64];
		size_t len = strlen(addr) + (size_t)(4 - n) * 2 + 1;
		char *padded = len <= sizeof(small) ? small : malloc(len);

		if (padded == NULL) {
			if (errnop)
				*errnop = ENOMEM;
			return -1;
		}
		cp = stpcpy(padded, addr);
		do {
			*cp++ = '.';
			*cp++ = '0';
		} while (++n < 4);
		*cp = '\0';
		result->n_net = (uint32_t)inet_network(padded);
		if (padded != small)
			free(padded);
	} else {
		result->n_net = (uint32_t)inet_network(addr);
	}
	result->n_addrtype = AF_INET;

	list = g2m_parse_list(&line, buf_start, buf_end, '\0', g2m_isspace,
			      errnop);
	if (list == NULL)
		return -1;
	result->n_aliases = list;
	return 1;
}

/* Adapted from nss/nss_files/files-rpc.c.  */
G2M_EXPORT int
_nss_files_parse_rpcent(char *line, struct rpcent *result, char *buffer,
			size_t buflen, int *errnop)
{
	char *buf_end = buffer + buflen;
	char *buf_start = g2m_list_start(line, buffer, buf_end);
	char *p;
	char **list;

	p = strpbrk(line, "#\n");
	if (p != NULL)
		*p = '\0';

	G2M_STRING_FIELD(result->r_name, G2M_SPACE, 1);
	G2M_INT_FIELD(result->r_number, G2M_SPACE, 1, 10, );

	list = g2m_parse_list(&line, buf_start, buf_end, '\0', g2m_isspace,
			      errnop);
	if (list == NULL)
		return -1;
	result->r_aliases = list;
	return 1;
}

/* Adapted from nss/sgetsgent_r.c.  */
G2M_EXPORT int
_nss_files_parse_sgent(char *line, struct sgrp *result, char *buffer,
		       size_t buflen, int *errnop)
{
	char *buf_end = buffer + buflen;
	char *buf_start = g2m_list_start(line, buffer, buf_end);
	char *p;
	char **list;

	p = strpbrk(line, "\n");
	if (p != NULL)
		*p = '\0';

	G2M_STRING_FIELD(result->sg_namp, G2M_ISCOLON, 0);
	if (line[0] == '\0'
	    && (result->sg_namp[0] == '+' || result->sg_namp[0] == '-')) {
		result->sg_passwd = NULL;
		result->sg_adm = NULL;
		result->sg_mem = NULL;
	} else {
		G2M_STRING_FIELD(result->sg_passwd, G2M_ISCOLON, 0);

		list = g2m_parse_list(&line, buf_start, buf_end, ':',
				      g2m_comma, errnop);
		if (list == NULL)
			return -1;
		result->sg_adm = list;
		while (*list != NULL)
			++list;
		buf_start = (char *)(list + 1);
	}

	list = g2m_parse_list(&line, buf_start, buf_end, '\0', g2m_comma,
			      errnop);
	if (list == NULL)
		return -1;
	result->sg_mem = list;
	return 1;
}

/* Adapted from nss/nss_files/files-ethers.c.  */
G2M_EXPORT int
_nss_files_parse_etherent(char *line, struct etherent *result, char *buffer,
			  size_t buflen, int *errnop)
{
	char *p;
	size_t cnt;

	(void)buffer;
	(void)buflen;
	(void)errnop;
	p = strpbrk(line, "#\n");
	if (p != NULL)
		*p = '\0';

	for (cnt = 0; cnt < 6; ++cnt) {
		unsigned int number;

		if (cnt < 5)
			G2M_INT_FIELD(number, G2M_ISCOLON, 0, 16,
				      (unsigned int));
		else
			G2M_INT_FIELD(number, G2M_SPACE, 1, 16,
				      (unsigned int));

		if (number > 0xff)
			return 0;
		result->e_addr.ether_addr_octet[cnt] = (uint8_t)number;
	}
	G2M_STRING_FIELD(result->e_name, G2M_SPACE, 1);
	return 1;
}

/* --------------------------------------------------------------------- */
/* Stream parsing helper (equivalent of __nss_fgetent_r/__nss_readline)   */
/* --------------------------------------------------------------------- */

typedef int (*g2m_parse_fn)(char *, void *, char *, size_t, int *);

static int g2m_parse_spent_fn(char *line, void *result, char *buffer,
			     size_t buflen, int *errnop);
static int g2m_parse_sgent_fn(char *line, void *result, char *buffer,
			     size_t buflen, int *errnop);
static int g2m_parse_rpcent_fn(char *line, void *result, char *buffer,
			      size_t buflen, int *errnop);

static int
g2m_fgetent_r(FILE *fp, void *result, char *buffer, size_t buflen,
	      g2m_parse_fn parse, int *errnop)
{
	char *line = NULL;
	size_t cap = 0;
	int ret;

	if (fp == NULL || buffer == NULL || result == NULL || buflen < 3) {
		if (errnop)
			*errnop = buflen < 3 && fp != NULL ? ERANGE : EINVAL;
		return buflen < 3 && fp != NULL ? ERANGE : EINVAL;
	}

	flockfile(fp);
	for (;;) {
		long pos = ftell(fp);
		ssize_t n;
		char *p;

		n = getline(&line, &cap, fp);
		if (n < 0) {
			/* getline may fail without setting errno; never
			   report success for a failed read.  */
			ret = feof(fp) ? ENOENT : (errno != 0 ? errno : EIO);
			break;
		}
		p = line;
		while (isspace((unsigned char)*p))
			++p;
		if (*p == '\0' || *p == '#')
			continue;
		if (p != line)
			memmove(line, p, strlen(p) + 1);

		if (strlen(line) + 1 > buflen) {
			if (pos < 0 || fseek(fp, pos, SEEK_SET) != 0)
				ret = ESPIPE;
			else
				ret = ERANGE;
			break;
		}
		memcpy(buffer, line, strlen(line) + 1);
		ret = parse(buffer, result, buffer, buflen, errnop);
		if (ret == 0)
			/* Skip over malformed lines.  */
			continue;
		if (ret < 0) {
			if (pos < 0 || fseek(fp, pos, SEEK_SET) != 0)
				ret = ESPIPE;
			else
				ret = ERANGE;
		} else {
			ret = 0;
		}
		break;
	}
	free(line);
	if (ret != 0 && errnop)
		*errnop = ret;
	funlockfile(fp);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Small buffer pool for copying entries                              */
/* ------------------------------------------------------------------ */

struct g2m_pool {
	char *p;
	size_t left;
};

static char *
g2m_pool_put(struct g2m_pool *pool, const char *s)
{
	size_t l;
	char *r;

	if (s == NULL)
		s = "";
	l = strlen(s) + 1;
	if (l > pool->left)
		return NULL;
	r = pool->p;
	memcpy(r, s, l);
	pool->p += l;
	pool->left -= l;
	return r;
}

/* ------------------------------------------------------------------ */
/* Shadow (spwd)                                                      */
/* ------------------------------------------------------------------ */

G2M_EXPORT int
fgetspent_r(FILE *stream, struct spwd *result_buf, char *buffer,
	    size_t buflen, struct spwd **result)
{
	int ret;

	if (result == NULL)
		return EINVAL;
	ret = g2m_fgetent_r(stream, result_buf, buffer, buflen,
			    g2m_parse_spent_fn, &errno);
	*result = ret == 0 ? result_buf : NULL;
	return ret;
}

G2M_EXPORT int
sgetspent_r(const char *string, struct spwd *result_buf, char *buffer,
	    size_t buflen, struct spwd **result)
{
	char *sp;
	int parse_result;
	int parse_errno;
	int saved_errno;

	if (result == NULL)
		return EINVAL;
	if (buffer == NULL || buflen == 0)
		return ERANGE;

	if ((uintptr_t)string < (uintptr_t)buffer
	    || (uintptr_t)string >= (uintptr_t)buffer + buflen) {
		buffer[buflen - 1] = '\0';
		sp = strncpy(buffer, string, buflen);
		if (buffer[buflen - 1] != '\0')
			return ERANGE;
	} else {
		/* The parser splits the line in place, as glibc does.  */
		sp = (char *)(uintptr_t)string;
	}

	/* strtoul reports overflow through errno, so start from a clean
	   slate: a malformed line must not inherit a stale ERANGE.  */
	saved_errno = errno;
	errno = 0;
	parse_result = _nss_files_parse_spent(sp, result_buf, buffer, buflen,
					      &errno);
	parse_errno = errno;
	if (parse_result > 0 && parse_errno != ERANGE) {
		*result = result_buf;
		errno = saved_errno;
		return 0;
	}

	*result = NULL;
	/* An overflowing numeric field (ERANGE from strtoul) makes the line
	   malformed, as does any parse failure with no error of its own.
	   Report EINVAL rather than ERANGE: sgetspent() retries on ERANGE
	   with a larger buffer and would otherwise loop forever.  Genuine
	   errors such as ENOMEM are preserved.  */
	if (parse_errno == ERANGE || parse_errno == 0)
		parse_errno = EINVAL;
	errno = parse_errno;
	return parse_errno;
}

G2M_EXPORT struct spwd *
sgetspent(const char *string)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *buffer;
	static size_t buffer_size;
	static struct spwd resbuf;
	struct spwd *result;
	int save;

	pthread_mutex_lock(&lock);
	if (buffer == NULL) {
		buffer_size = 1024;
		buffer = malloc(buffer_size);
	}
	while (buffer != NULL
	       && sgetspent_r(string, &resbuf, buffer, buffer_size,
			      &result) == ERANGE) {
		char *new_buf;

		buffer_size += 1024;
		new_buf = realloc(buffer, buffer_size);
		if (new_buf == NULL) {
			save = errno;
			free(buffer);
			errno = save;
		}
		buffer = new_buf;
	}
	if (buffer == NULL)
		result = NULL;
	save = errno;
	pthread_mutex_unlock(&lock);
	errno = save;
	return result;
}

G2M_EXPORT int
getspent_r(struct spwd *result_buf, char *buffer, size_t buflen,
	   struct spwd **result)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	struct spwd *sp;
	struct g2m_pool pool;
	char *namp, *pwdp;
	int rc = 0;

	if (result_buf == NULL || buffer == NULL || result == NULL) {
		errno = EINVAL;
		return EINVAL;
	}
	*result = NULL;
	pthread_mutex_lock(&lock);
	sp = getspent();
	if (sp == NULL) {
		pthread_mutex_unlock(&lock);
		return ENOENT;
	}
	pool.p = buffer;
	pool.left = buflen;
	namp = g2m_pool_put(&pool, sp->sp_namp);
	pwdp = g2m_pool_put(&pool, sp->sp_pwdp);
	if (namp == NULL || pwdp == NULL) {
		rc = ERANGE;
	} else {
		result_buf->sp_namp = namp;
		result_buf->sp_pwdp = pwdp;
		result_buf->sp_lstchg = sp->sp_lstchg;
		result_buf->sp_min = sp->sp_min;
		result_buf->sp_max = sp->sp_max;
		result_buf->sp_warn = sp->sp_warn;
		result_buf->sp_inact = sp->sp_inact;
		result_buf->sp_expire = sp->sp_expire;
		result_buf->sp_flag = sp->sp_flag;
		*result = result_buf;
	}
	pthread_mutex_unlock(&lock);
	if (rc != 0)
		errno = rc;
	return rc;
}

G2M_EXPORT int
getspnam_r(const char *name, struct spwd *result_buf, char *buffer,
	   size_t buflen, struct spwd **result)
{
	FILE *fp;
	int ret;

	if (result != NULL)
		*result = NULL;
	if (name == NULL || result_buf == NULL || buffer == NULL
	    || result == NULL) {
		errno = EINVAL;
		return EINVAL;
	}
	fp = fopen("/etc/shadow", "re");
	if (fp == NULL)
		return errno;

	while ((ret = fgetspent_r(fp, result_buf, buffer, buflen, result)) == 0
	       && *result != NULL) {
		if (strcmp((*result)->sp_namp, name) == 0)
			break;
	}
	fclose(fp);
	if (ret == ENOENT) {
		*result = NULL;
		return 0;
	}
	return ret;
}

/* ------------------------------------------------------------------ */
/* Shadow group (sgrp)                                                */
/* ------------------------------------------------------------------ */

static FILE *g2m_sgent_fp;
static pthread_mutex_t g2m_sgent_lock = PTHREAD_MUTEX_INITIALIZER;

G2M_EXPORT void
setsgent(void)
{
	int save;

	pthread_mutex_lock(&g2m_sgent_lock);
	if (g2m_sgent_fp == NULL)
		g2m_sgent_fp = fopen("/etc/gshadow", "re");
	else
		rewind(g2m_sgent_fp);
	save = errno;
	pthread_mutex_unlock(&g2m_sgent_lock);
	errno = save;
}

G2M_EXPORT void
endsgent(void)
{
	pthread_mutex_lock(&g2m_sgent_lock);
	if (g2m_sgent_fp != NULL) {
		fclose(g2m_sgent_fp);
		g2m_sgent_fp = NULL;
	}
	pthread_mutex_unlock(&g2m_sgent_lock);
}

G2M_EXPORT int
fgetsgent_r(FILE *stream, struct sgrp *result_buf, char *buffer,
	    size_t buflen, struct sgrp **result)
{
	int ret;

	if (result == NULL)
		return EINVAL;
	ret = g2m_fgetent_r(stream, result_buf, buffer, buflen,
			    g2m_parse_sgent_fn, &errno);
	*result = ret == 0 ? result_buf : NULL;
	return ret;
}

G2M_EXPORT int
getsgent_r(struct sgrp *result_buf, char *buffer, size_t buflen,
	   struct sgrp **result)
{
	int ret;

	if (result == NULL)
		return EINVAL;
	*result = NULL;
	pthread_mutex_lock(&g2m_sgent_lock);
	if (g2m_sgent_fp == NULL)
		g2m_sgent_fp = fopen("/etc/gshadow", "re");
	if (g2m_sgent_fp == NULL) {
		pthread_mutex_unlock(&g2m_sgent_lock);
		return ENOENT;
	}
	ret = fgetsgent_r(g2m_sgent_fp, result_buf, buffer, buflen, result);
	pthread_mutex_unlock(&g2m_sgent_lock);
	return ret;
}

G2M_EXPORT int
getsgnam_r(const char *name, struct sgrp *result_buf, char *buffer,
	   size_t buflen, struct sgrp **result)
{
	FILE *fp;
	int ret;

	if (result != NULL)
		*result = NULL;
	if (name == NULL || result_buf == NULL || buffer == NULL
	    || result == NULL) {
		errno = EINVAL;
		return EINVAL;
	}
	fp = fopen("/etc/gshadow", "re");
	if (fp == NULL)
		return errno;

	while ((ret = fgetsgent_r(fp, result_buf, buffer, buflen, result)) == 0
	       && *result != NULL) {
		if (strcmp((*result)->sg_namp, name) == 0)
			break;
	}
	fclose(fp);
	if (ret == ENOENT) {
		*result = NULL;
		return 0;
	}
	return ret;
}

G2M_EXPORT struct sgrp *
fgetsgent(FILE *stream)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *buffer;
	static size_t buffer_size;
	static struct sgrp resbuf;
	struct sgrp *result;
	fpos_t pos;
	int save;

	if (fgetpos(stream, &pos) != 0)
		return NULL;

	pthread_mutex_lock(&lock);
	if (buffer == NULL) {
		buffer_size = 1024;
		buffer = malloc(buffer_size);
	}
	while (buffer != NULL
	       && fgetsgent_r(stream, &resbuf, buffer, buffer_size,
			      &result) == ERANGE) {
		char *new_buf;

		buffer_size += 1024;
		new_buf = realloc(buffer, buffer_size);
		if (new_buf == NULL) {
			save = errno;
			free(buffer);
			errno = save;
		}
		buffer = new_buf;
		if (fsetpos(stream, &pos) != 0) {
			save = errno;
			free(buffer);
			buffer = NULL;
			errno = save;
		}
	}
	if (buffer == NULL)
		result = NULL;
	save = errno;
	pthread_mutex_unlock(&lock);
	errno = save;
	return result;
}

G2M_EXPORT struct sgrp *
getsgent(void)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *buffer;
	static size_t buffer_size;
	static struct sgrp resbuf;
	struct sgrp *result;
	int save;

	pthread_mutex_lock(&lock);
	if (buffer == NULL) {
		buffer_size = 1024;
		buffer = malloc(buffer_size);
	}
	while (buffer != NULL
	       && getsgent_r(&resbuf, buffer, buffer_size, &result) == ERANGE) {
		char *new_buf;

		buffer_size += 1024;
		new_buf = realloc(buffer, buffer_size);
		if (new_buf == NULL) {
			save = errno;
			free(buffer);
			errno = save;
		}
		buffer = new_buf;
	}
	if (buffer == NULL)
		result = NULL;
	save = errno;
	pthread_mutex_unlock(&lock);
	errno = save;
	return result;
}

G2M_EXPORT struct sgrp *
getsgnam(const char *name)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *buffer;
	static size_t buffer_size;
	static struct sgrp resbuf;
	struct sgrp *result;
	int save;

	pthread_mutex_lock(&lock);
	if (buffer == NULL) {
		buffer_size = 1024;
		buffer = malloc(buffer_size);
	}
	while (buffer != NULL
	       && getsgnam_r(name, &resbuf, buffer, buffer_size,
			     &result) == ERANGE) {
		char *new_buf;

		buffer_size += 1024;
		new_buf = realloc(buffer, buffer_size);
		if (new_buf == NULL) {
			save = errno;
			free(buffer);
			errno = save;
		}
		buffer = new_buf;
	}
	if (buffer == NULL)
		result = NULL;
	save = errno;
	pthread_mutex_unlock(&lock);
	errno = save;
	return result;
}

static int
g2m_valid_field(const char *value)
{
	return value == NULL || strpbrk(value, ":\n") == NULL;
}

static int
g2m_valid_list_field(char **list)
{
	if (list == NULL)
		return 1;
	for (; *list != NULL; ++list)
		if (strpbrk(*list, ":\n,") != NULL)
			return 0;
	return 1;
}

G2M_EXPORT int
putsgent(const struct sgrp *g, FILE *stream)
{
	int errors = 0;
	int first;
	char **sp;

	if (g == NULL || stream == NULL || g->sg_namp == NULL
	    || !g2m_valid_field(g->sg_namp)
	    || !g2m_valid_field(g->sg_passwd)
	    || !g2m_valid_list_field(g->sg_adm)
	    || !g2m_valid_list_field(g->sg_mem)) {
		errno = EINVAL;
		return -1;
	}

	flockfile(stream);
	if (fprintf(stream, "%s:%s:", g->sg_namp,
		    g->sg_passwd ? g->sg_passwd : "") < 0)
		++errors;

	first = 1;
	sp = g->sg_adm;
	if (sp != NULL)
		while (*sp != NULL) {
			if (fprintf(stream, "%s%s", first ? "" : ",", *sp++)
			    < 0) {
				++errors;
				break;
			}
			first = 0;
		}
	if (putc_unlocked(':', stream) == EOF)
		++errors;

	first = 1;
	sp = g->sg_mem;
	if (sp != NULL)
		while (*sp != NULL) {
			if (fprintf(stream, "%s%s", first ? "" : ",", *sp++)
			    < 0) {
				++errors;
				break;
			}
			first = 0;
		}
	if (putc_unlocked('\n', stream) == EOF)
		++errors;
	funlockfile(stream);

	return errors ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/* Mail aliases                                                       */
/* ------------------------------------------------------------------ */

static FILE *g2m_alias_fp;
static pthread_mutex_t g2m_alias_lock = PTHREAD_MUTEX_INITIALIZER;

G2M_EXPORT void
setaliasent(void)
{
	int save;

	pthread_mutex_lock(&g2m_alias_lock);
	if (g2m_alias_fp == NULL)
		g2m_alias_fp = fopen("/etc/aliases", "re");
	else
		rewind(g2m_alias_fp);
	save = errno;
	pthread_mutex_unlock(&g2m_alias_lock);
	errno = save;
}

G2M_EXPORT void
endaliasent(void)
{
	pthread_mutex_lock(&g2m_alias_lock);
	if (g2m_alias_fp != NULL) {
		fclose(g2m_alias_fp);
		g2m_alias_fp = NULL;
	}
	pthread_mutex_unlock(&g2m_alias_lock);
}

/*
 * Read one alias entry (including continuation lines) from FP.  Strings
 * and the member vector are stored in BUFFER.  Returns 0 on success,
 * ENOENT at end of file, ERANGE when BUFFER is too small.
 */
static int
g2m_alias_next(FILE *fp, struct aliasent *result, char *buffer,
	       size_t buflen, int *errnop)
{
	char *line = NULL;
	size_t cap = 0;
	char *out = buffer;
	size_t left = buflen;
	char **members = NULL;
	size_t nmem = 0, memcap = 0;
	int ret = ENOENT;
	fpos_t start;
	int have_start;

	/* On ERANGE the entry just read must stay available: the caller
	 * retries with a larger buffer and expects the same entry, as with
	 * glibc's nss_files (the stream is required to be seekable). */
	have_start = fgetpos(fp, &start) == 0;

	for (;;) {
		ssize_t n;
		char *p, *colon;

		n = getline(&line, &cap, fp);
		if (n < 0)
			goto out;
		p = line;
		while (*p == ' ' || *p == '\t')
			++p;
		if (*p == '\0' || *p == '\n' || *p == '#')
			continue;
		if (p != line)
			/* Continuation with no preceding entry: skip.  */
			continue;
		colon = strchr(line, ':');
		if (colon == NULL)
			continue;
		*colon = '\0';
		if (left < strlen(line) + 1)
			goto range;
		strcpy(out, line);
		result->alias_name = out;
		out += strlen(out) + 1;
		left -= strlen(result->alias_name) + 1;
		/* Move past the colon and parse members below.  */
		memmove(line, colon + 1, strlen(colon + 1) + 1);
		break;
	}

	for (;;) {
		char *p = line;
		fpos_t pos;

		for (;;) {
			char *start;
			size_t len;

			while (*p == ' ' || *p == '\t' || *p == ',')
				++p;
			if (*p == '\0' || *p == '\n' || *p == '#')
				break;
			start = p;
			while (*p != '\0' && *p != '\n' && *p != ',')
				++p;
			len = (size_t)(p - start);
			if (len == 0)
				continue;
			if (left < len + 1)
				goto range;
			memcpy(out, start, len);
			out[len] = '\0';
			if (nmem == memcap) {
				size_t ncap = memcap ? memcap * 2 : 16;
				char **nm;

				if (ncap < memcap
				    || ncap > SIZE_MAX / sizeof(*nm))
					goto range;
				nm = realloc(members, ncap * sizeof(*nm));
				if (nm == NULL)
					goto range;
				members = nm;
				memcap = ncap;
			}
			members[nmem++] = out;
			out += len + 1;
			left -= len + 1;
		}

		/* Peek at the next line: whitespace starts a continuation. */
		if (fgetpos(fp, &pos) != 0)
			break;
		{
			ssize_t n = getline(&line, &cap, fp);

			if (n < 0)
				break;
			if (line[0] != ' ' && line[0] != '\t') {
				fsetpos(fp, &pos);
				break;
			}
		}
	}

	{
		char **vec;
		size_t align = _Alignof(char *);
		size_t pad = (align - (uintptr_t)out % align) % align;

		if (pad > left || nmem >= (left - pad) / sizeof(*vec))
			goto range;
		vec = (char **)(out + pad);
		if (nmem)
			memcpy(vec, members, nmem * sizeof(*vec));
		vec[nmem] = NULL;

		result->alias_members_len = nmem;
		result->alias_members = vec;
		result->alias_local = 1;
		ret = 0;
	}
	goto out;

range:
	if (have_start)
		fsetpos(fp, &start);
	if (errnop)
		*errnop = ERANGE;
	ret = ERANGE;
out:
	free(members);
	free(line);
	return ret;
}

G2M_EXPORT int
getaliasent_r(struct aliasent *result_buf, char *buffer, size_t buflen,
	      struct aliasent **result)
{
	int ret;

	if (result_buf == NULL || buffer == NULL || result == NULL) {
		errno = EINVAL;
		return EINVAL;
	}
	*result = NULL;
	pthread_mutex_lock(&g2m_alias_lock);
	if (g2m_alias_fp == NULL)
		g2m_alias_fp = fopen("/etc/aliases", "re");
	if (g2m_alias_fp == NULL) {
		pthread_mutex_unlock(&g2m_alias_lock);
		return ENOENT;
	}
	do {
		ret = g2m_alias_next(g2m_alias_fp, result_buf, buffer, buflen,
				    &errno);
	} while (ret == 0 && result_buf->alias_members_len == 0);
	pthread_mutex_unlock(&g2m_alias_lock);
	if (ret == 0)
		*result = result_buf;
	else if (ret != ENOENT)
		errno = ret;
	return ret;
}

G2M_EXPORT int
getaliasbyname_r(const char *name, struct aliasent *result_buf, char *buffer,
		 size_t buflen, struct aliasent **result)
{
	FILE *fp;
	int ret = ENOENT;

	if (result != NULL)
		*result = NULL;
	if (name == NULL || result_buf == NULL || buffer == NULL
	    || result == NULL) {
		errno = EINVAL;
		return EINVAL;
	}
	fp = fopen("/etc/aliases", "re");
	if (fp == NULL)
		return ENOENT;
	while ((ret = g2m_alias_next(fp, result_buf, buffer, buflen,
				     &errno)) == 0) {
		if (strcasecmp(result_buf->alias_name, name) == 0) {
			*result = result_buf;
			break;
		}
	}
	fclose(fp);
	if (ret == ENOENT)
		return 0;
	return ret;
}

G2M_EXPORT struct aliasent *
getaliasent(void)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *buffer;
	static size_t buffer_size;
	static struct aliasent resbuf;
	struct aliasent *result;
	int save;

	pthread_mutex_lock(&lock);
	if (buffer == NULL) {
		buffer_size = 1024;
		buffer = malloc(buffer_size);
	}
	while (buffer != NULL
	       && getaliasent_r(&resbuf, buffer, buffer_size,
				&result) == ERANGE) {
		char *new_buf;

		buffer_size += 1024;
		new_buf = realloc(buffer, buffer_size);
		if (new_buf == NULL) {
			save = errno;
			free(buffer);
			errno = save;
		}
		buffer = new_buf;
	}
	if (buffer == NULL)
		result = NULL;
	save = errno;
	pthread_mutex_unlock(&lock);
	errno = save;
	return result;
}

G2M_EXPORT struct aliasent *
getaliasbyname(const char *name)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *buffer;
	static size_t buffer_size;
	static struct aliasent resbuf;
	struct aliasent *result;
	int save;

	pthread_mutex_lock(&lock);
	if (buffer == NULL) {
		buffer_size = 1024;
		buffer = malloc(buffer_size);
	}
	while (buffer != NULL
	       && getaliasbyname_r(name, &resbuf, buffer, buffer_size,
				   &result) == ERANGE) {
		char *new_buf;

		buffer_size += 1024;
		new_buf = realloc(buffer, buffer_size);
		if (new_buf == NULL) {
			save = errno;
			free(buffer);
			errno = save;
		}
		buffer = new_buf;
	}
	if (buffer == NULL)
		result = NULL;
	save = errno;
	pthread_mutex_unlock(&lock);
	errno = save;
	return result;
}

/* ------------------------------------------------------------------ */
/* Sun RPC database                                                   */
/* ------------------------------------------------------------------ */

static FILE *g2m_rpc_fp;
static pthread_mutex_t g2m_rpc_lock = PTHREAD_MUTEX_INITIALIZER;

G2M_EXPORT void
setrpcent(int stayopen)
{
	int save;

	(void)stayopen;
	pthread_mutex_lock(&g2m_rpc_lock);
	if (g2m_rpc_fp == NULL)
		g2m_rpc_fp = fopen("/etc/rpc", "re");
	else
		rewind(g2m_rpc_fp);
	save = errno;
	pthread_mutex_unlock(&g2m_rpc_lock);
	errno = save;
}

G2M_EXPORT void
endrpcent(void)
{
	pthread_mutex_lock(&g2m_rpc_lock);
	if (g2m_rpc_fp != NULL) {
		fclose(g2m_rpc_fp);
		g2m_rpc_fp = NULL;
	}
	pthread_mutex_unlock(&g2m_rpc_lock);
}

G2M_EXPORT int
getrpcent_r(struct rpcent *result_buf, char *buffer, size_t buflen,
	    struct rpcent **result)
{
	int ret;

	if (result == NULL)
		return EINVAL;
	*result = NULL;
	pthread_mutex_lock(&g2m_rpc_lock);
	if (g2m_rpc_fp == NULL)
		g2m_rpc_fp = fopen("/etc/rpc", "re");
	if (g2m_rpc_fp == NULL) {
		pthread_mutex_unlock(&g2m_rpc_lock);
		return ENOENT;
	}
	ret = g2m_fgetent_r(g2m_rpc_fp, result_buf, buffer, buflen,
			    g2m_parse_rpcent_fn, &errno);
	if (ret == 0)
		*result = result_buf;
	pthread_mutex_unlock(&g2m_rpc_lock);
	return ret;
}

G2M_EXPORT int
getrpcbyname_r(const char *name, struct rpcent *result_buf, char *buffer,
	       size_t buflen, struct rpcent **result)
{
	FILE *fp;
	int ret = ENOENT;

	if (result != NULL)
		*result = NULL;
	if (name == NULL || result_buf == NULL || buffer == NULL
	    || result == NULL) {
		errno = EINVAL;
		return EINVAL;
	}
	fp = fopen("/etc/rpc", "re");
	if (fp == NULL)
		return errno;
	while ((ret = g2m_fgetent_r(fp, result_buf, buffer, buflen,
				   g2m_parse_rpcent_fn, &errno)) == 0) {
		char **ap;

		if (strcmp(result_buf->r_name, name) == 0)
			break;
		for (ap = result_buf->r_aliases; *ap != NULL; ++ap)
			if (strcmp(*ap, name) == 0)
				break;
		if (*ap != NULL)
			break;
	}
	fclose(fp);
	if (ret == 0)
		*result = result_buf;
	else if (ret == ENOENT)
		return 0;
	return ret;
}

G2M_EXPORT struct rpcent *
getrpcent(void)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *buffer;
	static size_t buffer_size;
	static struct rpcent resbuf;
	struct rpcent *result;
	int save;

	pthread_mutex_lock(&lock);
	if (buffer == NULL) {
		buffer_size = 1024;
		buffer = malloc(buffer_size);
	}
	while (buffer != NULL
	       && getrpcent_r(&resbuf, buffer, buffer_size,
			      &result) == ERANGE) {
		char *new_buf;

		buffer_size += 1024;
		new_buf = realloc(buffer, buffer_size);
		if (new_buf == NULL) {
			save = errno;
			free(buffer);
			errno = save;
		}
		buffer = new_buf;
	}
	if (buffer == NULL)
		result = NULL;
	save = errno;
	pthread_mutex_unlock(&lock);
	errno = save;
	return result;
}

G2M_EXPORT struct rpcent *
getrpcbyname(const char *name)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *buffer;
	static size_t buffer_size;
	static struct rpcent resbuf;
	struct rpcent *result;
	int save;

	pthread_mutex_lock(&lock);
	if (buffer == NULL) {
		buffer_size = 1024;
		buffer = malloc(buffer_size);
	}
	while (buffer != NULL
	       && getrpcbyname_r(name, &resbuf, buffer, buffer_size,
				 &result) == ERANGE) {
		char *new_buf;

		buffer_size += 1024;
		new_buf = realloc(buffer, buffer_size);
		if (new_buf == NULL) {
			save = errno;
			free(buffer);
			errno = save;
		}
		buffer = new_buf;
	}
	if (buffer == NULL)
		result = NULL;
	save = errno;
	pthread_mutex_unlock(&lock);
	errno = save;
	return result;
}

/* ------------------------------------------------------------------ */
/* fstab                                                              */
/* ------------------------------------------------------------------ */

#define G2M_FSTAB_PATH	"/etc/fstab"
#define G2M_FSTAB_BUFSIZE 0x1fc0

static FILE *g2m_fs_fp;
static char *g2m_fs_buffer;
static struct mntent g2m_fs_mnt;
static struct fstab g2m_fs_ret;
static pthread_mutex_t g2m_fs_lock = PTHREAD_MUTEX_INITIALIZER;

static int
g2m_fs_init(int rewind_stream)
{
	if (g2m_fs_buffer == NULL) {
		g2m_fs_buffer = malloc(G2M_FSTAB_BUFSIZE);
		if (g2m_fs_buffer == NULL)
			return 0;
	}
	if (g2m_fs_fp != NULL) {
		if (rewind_stream) {
			if (fseeko(g2m_fs_fp, 0, SEEK_SET) != 0)
				return 0;
			clearerr(g2m_fs_fp);
		}
	} else {
		g2m_fs_fp = setmntent(G2M_FSTAB_PATH, "r");
		if (g2m_fs_fp == NULL)
			return 0;
	}
	return 1;
}

static struct mntent *
g2m_fs_fetch(void)
{
	return getmntent_r(g2m_fs_fp, &g2m_fs_mnt, g2m_fs_buffer,
			   G2M_FSTAB_BUFSIZE);
}

static struct fstab *
g2m_fs_convert(void)
{
	struct mntent *m = &g2m_fs_mnt;
	struct fstab *f = &g2m_fs_ret;

	f->fs_spec = m->mnt_fsname;
	f->fs_file = m->mnt_dir;
	f->fs_vfstype = m->mnt_type;
	f->fs_mntops = m->mnt_opts;
	f->fs_type = hasmntopt(m, "rw") ? "rw"
		: hasmntopt(m, "rq") ? "rq"
		: hasmntopt(m, "ro") ? "ro"
		: hasmntopt(m, "sw") ? "sw"
		: hasmntopt(m, "xx") ? "xx"
		: "??";
	f->fs_freq = m->mnt_freq;
	f->fs_passno = m->mnt_passno;
	return f;
}

G2M_EXPORT int
setfsent(void)
{
	int r;

	pthread_mutex_lock(&g2m_fs_lock);
	r = g2m_fs_init(1);
	{
		int save = errno;

		pthread_mutex_unlock(&g2m_fs_lock);
		errno = save;
	}
	return r;
}

G2M_EXPORT void
endfsent(void)
{
	pthread_mutex_lock(&g2m_fs_lock);
	if (g2m_fs_fp != NULL) {
		endmntent(g2m_fs_fp);
		g2m_fs_fp = NULL;
	}
	pthread_mutex_unlock(&g2m_fs_lock);
}

G2M_EXPORT struct fstab *
getfsent(void)
{
	struct fstab *ret = NULL;

	pthread_mutex_lock(&g2m_fs_lock);
	if (g2m_fs_init(0) && g2m_fs_fetch() != NULL)
		ret = g2m_fs_convert();
	pthread_mutex_unlock(&g2m_fs_lock);
	return ret;
}

G2M_EXPORT struct fstab *
getfsspec(const char *name)
{
	struct fstab *ret = NULL;
	struct mntent *m;

	if (name == NULL)
		return NULL;
	pthread_mutex_lock(&g2m_fs_lock);
	if (g2m_fs_init(1))
		while ((m = g2m_fs_fetch()) != NULL)
			if (strcmp(m->mnt_fsname, name) == 0) {
				ret = g2m_fs_convert();
				break;
			}
	pthread_mutex_unlock(&g2m_fs_lock);
	return ret;
}

G2M_EXPORT struct fstab *
getfsfile(const char *name)
{
	struct fstab *ret = NULL;
	struct mntent *m;

	if (name == NULL)
		return NULL;
	pthread_mutex_lock(&g2m_fs_lock);
	if (g2m_fs_init(1))
		while ((m = g2m_fs_fetch()) != NULL)
			if (strcmp(m->mnt_dir, name) == 0) {
				ret = g2m_fs_convert();
				break;
			}
	pthread_mutex_unlock(&g2m_fs_lock);
	return ret;
}

/* ------------------------------------------------------------------ */
/* /etc/ttys                                                          */
/* ------------------------------------------------------------------ */

#define G2M_TTYS_PATH "/etc/ttys"

static FILE *g2m_tty_fp;
static char g2m_tty_zapchar;
static struct ttyent g2m_tty_ent;
static char g2m_tty_line[100];

static char *
g2m_tty_skip(char *p)
{
	char *t, *start = p;
	int c, q;

	for (q = 0, t = p; (c = *p) != '\0'; p++) {
		if (c == '"') {
			q ^= 1;
			continue;
		}
		if (q && *p == '\\' && *(p + 1) == '"')
			p++;
		*t++ = *p;
		if (q)
			continue;
		if (c == '#') {
			g2m_tty_zapchar = (char)c;
			*p = 0;
			break;
		}
		if (c == '\t' || c == ' ' || c == '\n') {
			g2m_tty_zapchar = (char)c;
			*p++ = 0;
			while ((c = *p) == '\t' || c == ' ' || c == '\n')
				p++;
			break;
		}
	}
	if (t != p) {
		/* t is the write cursor: it can still be the start of the
		 * token when the field was nothing but quotes, and stepping
		 * back would write before the caller's buffer. */
		if (t > start)
			--t;
		*t = '\0';
	}
	return p;
}

/*
 * Test hook (tests/nss_files.c): /etc/ttys cannot be redirected, so the
 * field splitter is reached directly with a caller-owned buffer.
 */
G2M_EXPORT char *
g2m_test_tty_skip(char *line)
{
	return g2m_tty_skip(line);
}

static char *
g2m_tty_value(char *p)
{
	p = strchr(p, '=');
	return p ? ++p : NULL;
}

G2M_EXPORT int
setttyent(void)
{
	if (g2m_tty_fp != NULL) {
		rewind(g2m_tty_fp);
		return 1;
	}
	g2m_tty_fp = fopen(G2M_TTYS_PATH, "re");
	if (g2m_tty_fp != NULL)
		return 1;
	return 0;
}

G2M_EXPORT int
endttyent(void)
{
	int rval;

	if (g2m_tty_fp != NULL) {
		rval = fclose(g2m_tty_fp) != EOF;
		g2m_tty_fp = NULL;
		return rval;
	}
	return 1;
}

G2M_EXPORT struct ttyent *
getttyent(void)
{
	int c;
	char *p;

	if (g2m_tty_fp == NULL && !setttyent())
		return NULL;
	flockfile(g2m_tty_fp);
	for (;;) {
		p = g2m_tty_line;
		if (fgets(p, sizeof(g2m_tty_line), g2m_tty_fp) == NULL) {
			funlockfile(g2m_tty_fp);
			return NULL;
		}
		if (strchr(p, '\n') == NULL) {
			while ((c = getc_unlocked(g2m_tty_fp)) != '\n'
			       && c != EOF)
				;
			continue;
		}
		while (isspace((unsigned char)*p))
			++p;
		if (*p && *p != '#')
			break;
	}

	g2m_tty_zapchar = 0;
	g2m_tty_ent.ty_name = p;
	p = g2m_tty_skip(p);
	g2m_tty_ent.ty_getty = p;
	if (!*p) {
		g2m_tty_ent.ty_getty = g2m_tty_ent.ty_type = NULL;
	} else {
		p = g2m_tty_skip(p);
		g2m_tty_ent.ty_type = p;
		if (!*p)
			g2m_tty_ent.ty_type = NULL;
		else
			p = g2m_tty_skip(p);
	}
	g2m_tty_ent.ty_status = 0;
	g2m_tty_ent.ty_window = NULL;

	for (; *p; p = g2m_tty_skip(p)) {
		if (!strncmp(p, "off", 3) && isspace((unsigned char)p[3]))
			g2m_tty_ent.ty_status &= ~G2M_TTY_ON;
		else if (!strncmp(p, "on", 2)
			 && isspace((unsigned char)p[2]))
			g2m_tty_ent.ty_status |= G2M_TTY_ON;
		else if (!strncmp(p, "secure", 6)
			 && isspace((unsigned char)p[6]))
			g2m_tty_ent.ty_status |= G2M_TTY_SECURE;
		else if (!strncmp(p, "window=", 7))
			g2m_tty_ent.ty_window = g2m_tty_value(p);
		else
			break;
	}
	funlockfile(g2m_tty_fp);

	if (g2m_tty_zapchar == '#' || *p == '#')
		while ((c = *++p) == ' ' || c == '\t')
			;
	g2m_tty_ent.ty_comment = p;
	if (*p == 0)
		g2m_tty_ent.ty_comment = NULL;
	p = strchr(p, '\n');
	if (p != NULL)
		*p = '\0';
	return &g2m_tty_ent;
}

G2M_EXPORT struct ttyent *
getttynam(const char *tty)
{
	struct ttyent *t;

	if (tty == NULL)
		return NULL;
	setttyent();
	while ((t = getttyent()) != NULL)
		if (strcmp(tty, t->ty_name) == 0)
			break;
	endttyent();
	return t;
}

/* ------------------------------------------------------------------ */
/* Internal parser adapters                                           */
/* ------------------------------------------------------------------ */

static int
g2m_parse_spent_fn(char *line, void *result, char *buffer, size_t buflen,
		   int *errnop)
{
	return _nss_files_parse_spent(line, result, buffer, buflen, errnop);
}

static int
g2m_parse_sgent_fn(char *line, void *result, char *buffer, size_t buflen,
		   int *errnop)
{
	return _nss_files_parse_sgent(line, result, buffer, buflen, errnop);
}

static int
g2m_parse_rpcent_fn(char *line, void *result, char *buffer, size_t buflen,
		    int *errnop)
{
	return _nss_files_parse_rpcent(line, result, buffer, buflen, errnop);
}
