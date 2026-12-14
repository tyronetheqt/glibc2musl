/*
 * nss_internal.c - glibc NSS internals for a musl-based system.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * Some of the code below is adapted from the GNU C Library 2.41:
 *
 *   nss/nss_files_data.c, nss/nss_files_fopen.c, nss/nss_readline.c,
 *   nss/nss_parse_line_result.c, nss/nss_hash.c, nss/digits_dots.c,
 *   nss/nsswitch.c, nss/nss_database.c, nss/nss_action.c,
 *   nss/nss_action_parse.c, nss/nss_files/files-netgrp.c and
 *   nss/netgroup.h.
 *
 * Copyright (C) 1996-2025 Free Software Foundation, Inc.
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
 * Modification notes for glibc2musl: musl has no nsswitch and no NSS
 * modules.  The database layer below parses /etc/nsswitch.conf only to
 * decide which of the shim's own "files" and "dns" backends to consult;
 * service names the shim cannot serve are ignored.  File streams are
 * ordinary musl FILE objects, locked with pthread mutexes.  Netgroup
 * support is implemented here because musl has no netgroup API at all.
 */

#include "g2m.h"

#include <ctype.h>
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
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
#include <sys/socket.h>
#include <sys/types.h>

#ifndef NETDB_INTERNAL
#define NETDB_INTERNAL -1
#endif
#ifndef NETDB_SUCCESS
#define NETDB_SUCCESS 0
#endif

/* ------------------------------------------------------------------ */
/* glibc ABI types not provided by musl                                */
/* ------------------------------------------------------------------ */

/* <nss.h> */
enum nss_status {
	NSS_STATUS_TRYAGAIN = -2,
	NSS_STATUS_UNAVAIL,
	NSS_STATUS_NOTFOUND,
	NSS_STATUS_SUCCESS,
	NSS_STATUS_RETURN
};

/* NSS action semantics (nss/nsswitch.h). */
enum g2m_lookup_actions {
	G2M_ACTION_CONTINUE,
	G2M_ACTION_RETURN,
	G2M_ACTION_MERGE
};

/* nss/nss_action.h: array element terminated by a NULL module. */
struct g2m_nss_module {
	const char *name;
};

struct nss_action {
	const struct g2m_nss_module *module;
	unsigned int action_bits;
};

typedef struct nss_action *nss_action_list;

#define G2M_STATUS_BIAS 2
#define G2M_BPL 2
#define G2M_BPL_MASK ((1 << G2M_BPL) - 1)

static int
g2m_action_index(enum nss_status status)
{
	return G2M_BPL * (G2M_STATUS_BIAS + (int)status);
}

static enum g2m_lookup_actions
g2m_action_get(const struct nss_action *action, enum nss_status status)
{
	if (action == NULL || status < NSS_STATUS_TRYAGAIN
	    || status > NSS_STATUS_RETURN)
		return G2M_ACTION_CONTINUE;
	return (enum g2m_lookup_actions)
		((action->action_bits >> g2m_action_index(status))
		 & G2M_BPL_MASK);
}

static void
g2m_action_set(struct nss_action *action, enum nss_status status,
	       enum g2m_lookup_actions value)
{
	int offset = g2m_action_index(status);
	unsigned int mask = G2M_BPL_MASK << offset;

	action->action_bits = ((action->action_bits & ~mask)
			       | ((unsigned int)value << offset));
}

static void
g2m_action_set_all(struct nss_action *action, enum g2m_lookup_actions value)
{
	unsigned int bits = (unsigned int)value & G2M_BPL_MASK;

	action->action_bits = (bits | (bits << (G2M_BPL * 1))
			       | (bits << (G2M_BPL * 2))
			       | (bits << (G2M_BPL * 3))
			       | (bits << (G2M_BPL * 4)));
}

/* include/nss_files.h: per-file stream state.  */
struct nss_files_per_file_data {
	FILE *stream;
	pthread_mutex_t lock;
};

enum nss_files_file {
	nss_file_aliasent,
	nss_file_etherent,
	nss_file_grent,
	nss_file_hostent,
	nss_file_netent,
	nss_file_protoent,
	nss_file_pwent,
	nss_file_rpcent,
	nss_file_servent,
	nss_file_sgent,
	nss_file_spent,
	nss_file_count
};

/* nss/netgroup.h */
struct name_list {
	struct name_list *next;
	char name[];
};

struct __netgrent {
	enum { triple_val, group_val } type;
	union {
		struct {
			const char *host;
			const char *user;
			const char *domain;
		} triple;
		const char *group;
	} val;
	char *data;
	size_t data_size;
	union {
		char *cursor;
		unsigned long int position;
	};
	int first;
	struct name_list *known_groups;
	struct name_list *needed_groups;
	nss_action_list nip;
};

/* nss_files ethers entry (glibc include/netinet/ether.h). */
struct etherent {
	const char *e_name;
	struct ether_addr e_addr;
};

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

/* Opaque traced-file handle passed to _nss_files_init. */
struct traced_file;

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct etherent) == 16,
	       "glibc x86-64 etherent layout");
_Static_assert(offsetof(struct etherent, e_addr) == 8,
	       "glibc x86-64 etherent layout");
_Static_assert(sizeof(struct aliasent) == 32,
	       "glibc x86-64 aliasent layout");
_Static_assert(sizeof(struct __netgrent) == 88,
	       "glibc x86-64 netgrent layout");
#else
/*
 * i386: pointers and size_t are 4 bytes (include/netinet/ether.h,
 * nss/aliases.h).  struct __netgrent is nss/netgroup.h: a 4-byte enum,
 * a 12-byte union (three pointers), the data pointer, a size_t, the
 * cursor union, int first, two list pointers and the nss_action_list.
 */
_Static_assert(sizeof(struct etherent) == 12,
	       "glibc i386 etherent layout");
_Static_assert(offsetof(struct etherent, e_addr) == 4,
	       "glibc i386 etherent layout");
_Static_assert(sizeof(struct aliasent) == 16,
	       "glibc i386 aliasent layout");
_Static_assert(sizeof(struct __netgrent) == 44,
	       "glibc i386 netgrent layout");
#endif

/* ------------------------------------------------------------------ */
/* nss_files data plumbing                                            */
/* ------------------------------------------------------------------ */

static struct nss_files_per_file_data
	g2m_nss_files_data[nss_file_count];
static pthread_once_t g2m_nss_files_once = PTHREAD_ONCE_INIT;

static void
g2m_nss_files_init_locks(void)
{
	int i;

	for (i = 0; i < nss_file_count; ++i)
		pthread_mutex_init(&g2m_nss_files_data[i].lock, NULL);
}

/*
 * Adapted from nss/nss_files_fopen.c.  musl's __fsetlocking does not
 * implement glibc's locking modes and it has no __fseeko64; seekability is
 * still required because callers re-read the same line after ERANGE, so it
 * is checked explicitly.
 */
G2M_EXPORT FILE *
__nss_files_fopen(const char *path)
{
	FILE *fp;

	fp = fopen(path, "re");
	if (fp == NULL)
		return NULL;
	if (fseeko(fp, 0, SEEK_SET) < 0) {
		fclose(fp);
		errno = ESPIPE;
		return NULL;
	}
	return fp;
}

static enum nss_status
g2m_files_data_get(struct nss_files_per_file_data **pdata,
		   enum nss_files_file file)
{
	if (file < 0 || file >= nss_file_count) {
		errno = EINVAL;
		return NSS_STATUS_UNAVAIL;
	}
	pthread_once(&g2m_nss_files_once, g2m_nss_files_init_locks);
	*pdata = &g2m_nss_files_data[file];
	pthread_mutex_lock(&(*pdata)->lock);
	return NSS_STATUS_SUCCESS;
}

/* Adapted from nss/nss_files_data.c. */
G2M_EXPORT enum nss_status
__nss_files_data_open(struct nss_files_per_file_data **pdata,
		      enum nss_files_file file, const char *path,
		      int *errnop, int *herrnop)
{
	enum nss_status status;
	int saved_errno;

	status = g2m_files_data_get(pdata, file);
	if (status != NSS_STATUS_SUCCESS) {
		if (errnop != NULL)
			*errnop = errno;
		if (herrnop != NULL)
			*herrnop = NETDB_INTERNAL;
		return NSS_STATUS_TRYAGAIN;
	}

	if ((*pdata)->stream == NULL) {
		saved_errno = errno;
		(*pdata)->stream = __nss_files_fopen(path);
		if ((*pdata)->stream == NULL) {
			int open_errno = errno;

			errno = saved_errno;
			if (errnop != NULL)
				*errnop = open_errno;
			if (herrnop != NULL)
				*herrnop = NETDB_INTERNAL;
			status = open_errno == EAGAIN ? NSS_STATUS_TRYAGAIN
						     : NSS_STATUS_UNAVAIL;
			pthread_mutex_unlock(&(*pdata)->lock);
			return status;
		}
		errno = saved_errno;
	}

	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT void
__nss_files_data_put(struct nss_files_per_file_data *data)
{
	if (data != NULL) {
		int save = errno;

		pthread_mutex_unlock(&data->lock);
		errno = save;
	}
}

G2M_EXPORT enum nss_status
__nss_files_data_setent(enum nss_files_file file, const char *path)
{
	struct nss_files_per_file_data *data;
	enum nss_status status;

	status = g2m_files_data_get(&data, file);
	if (status != NSS_STATUS_SUCCESS)
		return status;

	if (data->stream == NULL) {
		data->stream = __nss_files_fopen(path);
		if (data->stream == NULL)
			status = errno == EAGAIN ? NSS_STATUS_TRYAGAIN
						: NSS_STATUS_UNAVAIL;
	} else {
		rewind(data->stream);
	}

	__nss_files_data_put(data);
	return status;
}

G2M_EXPORT enum nss_status
__nss_files_data_endent(enum nss_files_file file)
{
	struct nss_files_per_file_data *data;

	if (file < 0 || file >= nss_file_count)
		return NSS_STATUS_UNAVAIL;
	pthread_once(&g2m_nss_files_once, g2m_nss_files_init_locks);
	data = &g2m_nss_files_data[file];
	pthread_mutex_lock(&data->lock);
	if (data->stream != NULL) {
		fclose(data->stream);
		data->stream = NULL;
	}
	pthread_mutex_unlock(&data->lock);
	return NSS_STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Line reading and parser result handling                            */
/* ------------------------------------------------------------------ */

/* Adapted from nss/nss_readline.c. */
G2M_EXPORT int
__nss_readline(FILE *fp, char *buf, size_t len, off_t *poffset)
{
	if (len < 3) {
		if (poffset != NULL)
			*poffset = -1;
		errno = ERANGE;
		return ERANGE;
	}

	for (;;) {
		char *p;

		if (poffset != NULL)
			*poffset = ftello(fp);

		buf[len - 1] = (char)0xff;	/* Truncation marker. */
		if (fgets_unlocked(buf, (int)len, fp) == NULL) {
			if (feof_unlocked(fp)) {
				errno = ENOENT;
				return ENOENT;
			}
			if (errno == ERANGE)
				errno = EINVAL;
			return errno;
		} else if ((unsigned char)buf[len - 1] != 0xff) {
			/* The line did not fit; re-read it on the next call. */
			if (poffset == NULL || *poffset < 0
			    || fseeko(fp, *poffset, SEEK_SET) < 0) {
				errno = ESPIPE;
				return ESPIPE;
			}
			errno = ERANGE;
			return ERANGE;
		}

		p = buf;
		while (isspace((unsigned char)*p))
			++p;
		if (*p == '\0' || *p == '#')
			continue;
		if (p != buf)
			memmove(buf, p, strlen(p) + 1);
		return 0;
	}
}

/* Adapted from nss/nss_parse_line_result.c. */
G2M_EXPORT int
__nss_parse_line_result(FILE *fp, off_t offset, int parse_line_result)
{
	int saved_errno;

	switch (parse_line_result) {
	case 1:
		return 0;
	case 0:
		errno = EINVAL;
		return EINVAL;
	case -1:
		if (offset < 0 || fseeko(fp, offset, SEEK_SET) < 0) {
			errno = ESPIPE;
			return ESPIPE;
		}
		errno = ERANGE;
		return ERANGE;
	default:
		saved_errno = errno;
		if (saved_errno == 0)
			saved_errno = EINVAL;
		errno = saved_errno;
		return saved_errno;
	}
}

/* ------------------------------------------------------------------ */
/* Hash                                                               */
/* ------------------------------------------------------------------ */

/* Adapted from nss/nss_hash.c (the sdbm hash used by glibc's NSS). */
G2M_EXPORT uint32_t
__nss_hash(const void *keyarg, size_t len)
{
	enum {
		HASH_CONST_P0 = 1,
		HASH_CONST_P1 = 65599,
		HASH_CONST_P2 = 8261505,
		HASH_CONST_P3 = 780587199,
		HASH_CONST_P4 = 1139564289
	};

	const unsigned char *key = keyarg;
	uint32_t h = 0;

#define G2M_HASHC h = *key++ + HASH_CONST_P1 * h

	if (len > 0) {
		switch (len & 3) {
		case 0:
			h = *key++;
			__attribute__((fallthrough));
		case 3:
			G2M_HASHC;
			__attribute__((fallthrough));
		case 2:
			G2M_HASHC;
			__attribute__((fallthrough));
		case 1:
			G2M_HASHC;
			break;
		}

		{
			uint32_t c0, c1, c2, c3;

			for (--len; len >= 4; len -= 4) {
				c0 = (unsigned char)*(key + 0);
				c1 = (unsigned char)*(key + 1);
				c2 = (unsigned char)*(key + 2);
				c3 = (unsigned char)*(key + 3);
				h = HASH_CONST_P4 * h + HASH_CONST_P3 * c0
				    + HASH_CONST_P2 * c1 + HASH_CONST_P1 * c2
				    + HASH_CONST_P0 * c3;
				key += 4;
			}
		}
	}
#undef G2M_HASHC
	return h;
}

/* ------------------------------------------------------------------ */
/* Numeric host name recognition (getaddrinfo/gethostbyname helper)   */
/* ------------------------------------------------------------------ */

/*
 * Adapted from nss/digits_dots.c.  The glibc version consults the
 * resolver context for RES_USE_INET6; the shim has no resolver options
 * state, so the default IPv4 behaviour is used when AF_UNSPEC is given.
 * __inet_aton_exact is replaced by inet_aton (musl).
 */
G2M_EXPORT int
__nss_hostname_digits_dots(const char *name, struct hostent *resbuf,
			  char **buffer, size_t *buffer_size, size_t buflen,
			  struct hostent **result, enum nss_status *status,
			  int af, int *h_errnop)
{
	int save;
	int addr_size;

#define G2M_ADDRSZ 16
#define G2M_INADDRSZ 4

	/*
	 * Disallow names consisting only of digits/dots, unless they end
	 * in a dot.
	 */
	if (isdigit((unsigned char)name[0]) || isxdigit((unsigned char)name[0])
	    || name[0] == ':') {
		const char *cp;
		char *hostname;
		unsigned char host_addr[G2M_ADDRSZ];
		char *h_addr_ptrs[2];
		char *h_alias_ptr[1];
		size_t size_needed;

		switch (af) {
		case AF_INET:
			addr_size = G2M_INADDRSZ;
			break;
		case AF_INET6:
			addr_size = G2M_ADDRSZ;
			break;
		default:
			af = AF_INET;
			addr_size = G2M_INADDRSZ;
			break;
		}

		size_needed = (sizeof(host_addr) + sizeof(h_addr_ptrs)
			       + sizeof(h_alias_ptr) + strlen(name) + 1);

		if (buffer_size == NULL) {
			if (buflen < size_needed) {
				*status = NSS_STATUS_TRYAGAIN;
				if (h_errnop != NULL)
					*h_errnop = NETDB_INTERNAL;
				errno = ERANGE;
				return 1;
			}
		} else if (*buffer_size < size_needed) {
			char *new_buf;

			*buffer_size = size_needed;
			new_buf = realloc(*buffer, *buffer_size);
			if (new_buf == NULL) {
				save = errno;
				free(*buffer);
				*buffer = NULL;
				*buffer_size = 0;
				errno = save;
				if (h_errnop != NULL)
					*h_errnop = NETDB_INTERNAL;
				*result = NULL;
				return 1;
			}
			*buffer = new_buf;
		}

		memset(*buffer, '\0', size_needed);

		{
			unsigned char *host_addr_p = (unsigned char *)*buffer;
			char **h_addr_ptrs_p =
				(char **)(host_addr_p + sizeof(host_addr));
			char **h_alias_p =
				(char **)((char *)h_addr_ptrs_p
					  + sizeof(h_addr_ptrs));

			hostname = (char *)h_alias_p + sizeof(h_alias_ptr);

			if (isdigit((unsigned char)name[0])) {
				for (cp = name;; ++cp) {
					if (*cp == '\0') {
						int ok;

						if (*--cp == '.')
							break;
						if (af == AF_INET)
							ok = inet_aton(name,
								(struct in_addr *)host_addr_p);
						else
							ok = inet_pton(af, name,
								      host_addr_p) > 0;
						if (!ok) {
							if (h_errnop != NULL)
								*h_errnop = HOST_NOT_FOUND;
							if (buffer_size == NULL)
								*status = NSS_STATUS_NOTFOUND;
							else
								*result = NULL;
							return 1;
						}
						resbuf->h_name = strcpy(hostname, name);
						h_alias_p[0] = NULL;
						resbuf->h_aliases = h_alias_p;
						h_addr_ptrs_p[0] = (char *)host_addr_p;
						h_addr_ptrs_p[1] = NULL;
						resbuf->h_addr_list = h_addr_ptrs_p;
						resbuf->h_addrtype = af;
						resbuf->h_length = addr_size;
						if (h_errnop != NULL)
							*h_errnop = NETDB_SUCCESS;
						if (buffer_size == NULL)
							*status = NSS_STATUS_SUCCESS;
						else
							*result = resbuf;
						return 1;
					}
					if (!isdigit((unsigned char)*cp)
					    && *cp != '.')
						break;
				}
			}

			if ((isxdigit((unsigned char)name[0])
			     && strchr(name, ':') != NULL) || name[0] == ':') {
				switch (af) {
				default:
				case AF_INET:
					/* Cannot represent IPv6 in struct in_addr. */
					if (h_errnop != NULL)
						*h_errnop = HOST_NOT_FOUND;
					if (buffer_size == NULL)
						*status = NSS_STATUS_NOTFOUND;
					else
						*result = NULL;
					return 1;
				case AF_INET6:
					addr_size = G2M_ADDRSZ;
					break;
				}

				for (cp = name;; ++cp) {
					if (!*cp) {
						if (*--cp == '.')
							break;
						if (inet_pton(AF_INET6, name,
							      host_addr_p) <= 0) {
							if (h_errnop != NULL)
								*h_errnop = HOST_NOT_FOUND;
							if (buffer_size == NULL)
								*status = NSS_STATUS_NOTFOUND;
							else
								*result = NULL;
							return 1;
						}
						resbuf->h_name = strcpy(hostname, name);
						h_alias_p[0] = NULL;
						resbuf->h_aliases = h_alias_p;
						h_addr_ptrs_p[0] = (char *)host_addr_p;
						h_addr_ptrs_p[1] = NULL;
						resbuf->h_addr_list = h_addr_ptrs_p;
						resbuf->h_addrtype = AF_INET6;
						resbuf->h_length = addr_size;
						if (h_errnop != NULL)
							*h_errnop = NETDB_SUCCESS;
						if (buffer_size == NULL)
							*status = NSS_STATUS_SUCCESS;
						else
							*result = resbuf;
						return 1;
					}
					if (!isxdigit((unsigned char)*cp)
					    && *cp != ':' && *cp != '.')
						break;
				}
			}
		}
	}
	return 0;
#undef G2M_ADDRSZ
#undef G2M_INADDRSZ
}

/* ------------------------------------------------------------------ */
/* Netgroup                                                           */
/* ------------------------------------------------------------------ */

#define G2M_NETGROUP_PATH "/etc/netgroup"

G2M_EXPORT enum nss_status _nss_files_endnetgrent(struct __netgrent *);

static const char *
g2m_netgroup_path(void)
{
	const char *path = secure_getenv("G2M_NETGROUP_FILE");

	return path != NULL && path[0] != '\0' ? path : G2M_NETGROUP_PATH;
}

/*
 * Adapted from nss/nss_files/files-netgrp.c.  The glibc function takes a
 * struct __netgrent (the ABI used by the public netgroup functions); the
 * task's shorter (host, user, domain) signature would not be ABI-compatible.
 */
/*
 * Grow RESULT->data by at least NEEDED bytes while keeping the cursor.
 * Returns 0 on allocation failure; like glibc's EXPAND, the old buffer is
 * released then so the caller can abandon the entry.
 */
static int g2m_netgrent_expand(struct __netgrent *result, size_t needed)
{
	size_t grow = needed > 512 / 2 ? 2 * needed : 512;
	size_t old_cursor = result->cursor != NULL && result->data != NULL
		? (size_t)(result->cursor - result->data) : 0;
	char *old_data = result->data;

	if (grow < needed || result->data_size > SIZE_MAX - grow)
		goto fail;
	result->data_size += grow;
	result->data = realloc(old_data, result->data_size);
	if (result->data == NULL)
		goto fail;
	result->cursor = result->data + old_cursor;
	return 1;
fail:
	free(old_data);
	result->data = NULL;
	return 0;
}

G2M_EXPORT enum nss_status
_nss_files_setnetgrent(const char *group, struct __netgrent *result)
{
	FILE *fp;
	enum nss_status status;

	if (group == NULL || group[0] == '\0')
		return NSS_STATUS_UNAVAIL;

	fp = __nss_files_fopen(g2m_netgroup_path());
	if (fp == NULL) {
		status = errno == EAGAIN ? NSS_STATUS_TRYAGAIN
					: NSS_STATUS_UNAVAIL;
	} else {
		char *line = NULL;
		size_t line_len = 0;
		size_t group_len = strlen(group);
		int read_error = 0;

		status = NSS_STATUS_NOTFOUND;
		result->cursor = result->data;

		while (!feof(fp)) {
			ssize_t curlen = getline(&line, &line_len, fp);
			int found;

			if (curlen < 0) {
				status = NSS_STATUS_NOTFOUND;
				break;
			}

			found = ((size_t)curlen > group_len
				 && strncmp(line, group, group_len) == 0
				 && isspace((unsigned char)line[group_len]));

			if (found) {
				size_t needed = (size_t)curlen - group_len;

				if (!g2m_netgrent_expand(result, needed)) {
					status = NSS_STATUS_UNAVAIL;
					goto the_end;
				}
				memcpy(result->cursor, &line[group_len + 1],
				       needed);
				result->cursor += needed - 1;
			}

			while (curlen > 1 && line[curlen - 1] == '\n'
			       && line[curlen - 2] == '\\') {
				if (found) {
					size_t used =
						(size_t)(result->cursor
							 - result->data);

					/* Drop at most what was appended:
					   needed can be 1 when the group
					   name itself ends in a
					   backslash. */
					result->cursor -= used < 2 ? used : 2;
				}
				curlen = getline(&line, &line_len, fp);
				if (curlen <= 0) {
					if (curlen < 0 && !feof(fp))
						read_error = 1;
					break;
				}
				if (found) {
					size_t needed = 1 + (size_t)curlen + 1;

					if (!g2m_netgrent_expand(result,
								needed)) {
						status = NSS_STATUS_UNAVAIL;
						goto the_end;
					}
					*result->cursor++ = ' ';
					memcpy(result->cursor, line,
					       (size_t)curlen + 1);
					result->cursor += curlen;
				}
			}

			/* A failed read cannot produce a complete entry. */
			if (read_error) {
				status = NSS_STATUS_UNAVAIL;
				break;
			}
			if (found) {
				status = NSS_STATUS_SUCCESS;
				*result->cursor = '\0';
				result->cursor = result->data;
				result->first = 1;
				break;
			}
		}
the_end:
		free(line);
		fclose(fp);
		if (status != NSS_STATUS_SUCCESS)
			_nss_files_endnetgrent(result);
	}

	return status;
}

G2M_EXPORT enum nss_status
_nss_files_endnetgrent(struct __netgrent *result)
{
	free(result->data);
	result->data = NULL;
	result->data_size = 0;
	result->cursor = NULL;
	return NSS_STATUS_SUCCESS;
}

static char *
g2m_strip_whitespace(char *str)
{
	char *cp = str;

	while (isspace((unsigned char)*cp))
		cp++;
	str = cp;
	while (*cp != '\0' && !isspace((unsigned char)*cp))
		cp++;
	*cp = '\0';
	return *str == '\0' ? NULL : str;
}

/* Adapted from nss/nss_files/files-netgrp.c. */
G2M_EXPORT enum nss_status
_nss_netgroup_parseline(char **cursor, struct __netgrent *result,
			char *buffer, size_t buflen, int *errnop)
{
	enum nss_status status;
	const char *host, *user, *domain;
	char *cp = *cursor;

	if (cp == NULL)
		return NSS_STATUS_NOTFOUND;

	while (isspace((unsigned char)*cp))
		++cp;

	if (*cp != '(') {
		char *name = cp;

		while (*cp != '\0' && !isspace((unsigned char)*cp))
			++cp;
		if (name != cp) {
			int last = *cp == '\0';

			result->type = group_val;
			result->val.group = name;
			*cp = '\0';
			if (!last)
				++cp;
			*cursor = cp;
			result->first = 0;
			return NSS_STATUS_SUCCESS;
		}
		return result->first ? NSS_STATUS_NOTFOUND
				    : NSS_STATUS_RETURN;
	}

	host = ++cp;
	while (*cp != ',')
		if (*cp++ == '\0')
			return result->first ? NSS_STATUS_NOTFOUND
					    : NSS_STATUS_RETURN;

	user = ++cp;
	while (*cp != ',')
		if (*cp++ == '\0')
			return result->first ? NSS_STATUS_NOTFOUND
					    : NSS_STATUS_RETURN;

	domain = ++cp;
	while (*cp != ')')
		if (*cp++ == '\0')
			return result->first ? NSS_STATUS_NOTFOUND
					    : NSS_STATUS_RETURN;
	++cp;

	if ((size_t)(cp - host) > buflen) {
		if (errnop != NULL)
			*errnop = ERANGE;
		status = NSS_STATUS_TRYAGAIN;
	} else {
		memcpy(buffer, host, (size_t)(cp - host));
		result->type = triple_val;

		buffer[(user - host) - 1] = '\0';
		result->val.triple.host = g2m_strip_whitespace(buffer);

		buffer[(domain - host) - 1] = '\0';
		result->val.triple.user =
			g2m_strip_whitespace(buffer + (user - host));

		buffer[(cp - host) - 1] = '\0';
		result->val.triple.domain =
			g2m_strip_whitespace(buffer + (domain - host));

		status = NSS_STATUS_SUCCESS;
		*cursor = cp;
		result->first = 0;
	}

	return status;
}

G2M_EXPORT enum nss_status
_nss_files_getnetgrent_r(struct __netgrent *result, char *buffer,
			 size_t buflen, int *errnop)
{
	return _nss_netgroup_parseline(&result->cursor, result, buffer, buflen,
				      errnop);
}

/* ------------------------------------------------------------------ */
/* Ethers                                                             */
/* ------------------------------------------------------------------ */

#define G2M_ETHERS_PATH "/etc/ethers"

extern int _nss_files_parse_etherent(char *, struct etherent *, char *,
				     size_t, int *);

static const char *
g2m_ethers_path(void)
{
	const char *path = secure_getenv("G2M_ETHERS_FILE");

	return path != NULL && path[0] != '\0' ? path : G2M_ETHERS_PATH;
}

G2M_EXPORT enum nss_status
_nss_files_setetherent(void)
{
	return __nss_files_data_setent(nss_file_etherent, g2m_ethers_path());
}

G2M_EXPORT enum nss_status
_nss_files_endetherent(void)
{
	return __nss_files_data_endent(nss_file_etherent);
}

G2M_EXPORT enum nss_status
_nss_files_getetherent_r(struct etherent *result, char *buffer,
			 size_t buflen, int *errnop)
{
	struct nss_files_per_file_data *data;
	enum nss_status status;
	int saved_errno = errno;

	status = __nss_files_data_open(&data, nss_file_etherent,
				       g2m_ethers_path(), errnop, NULL);
	if (status != NSS_STATUS_SUCCESS)
		return status;

	for (;;) {
		off_t offset;
		int ret = __nss_readline(data->stream, buffer, buflen,
					 &offset);

		if (ret == ENOENT) {
			status = NSS_STATUS_NOTFOUND;
			break;
		} else if (ret == 0) {
			int parse = _nss_files_parse_etherent(buffer, result,
							     buffer, buflen,
							     errnop);

			ret = __nss_parse_line_result(data->stream, offset,
						      parse);
			if (ret == 0) {
				status = NSS_STATUS_SUCCESS;
				break;
			} else if (ret == EINVAL) {
				continue;
			}
		}
		if (errnop != NULL)
			*errnop = ret;
		status = ret == ERANGE ? NSS_STATUS_TRYAGAIN
				       : NSS_STATUS_UNAVAIL;
		break;
	}

	__nss_files_data_put(data);
	errno = saved_errno;
	return status;
}

G2M_EXPORT enum nss_status
_nss_files_gethostton_r(const char *name, struct etherent *result,
			char *buffer, size_t buflen, int *errnop)
{
	enum nss_status status;
	struct etherent ent;
	int done = 0;

	if (name == NULL)
		return NSS_STATUS_NOTFOUND;
	status = _nss_files_setetherent();
	if (status != NSS_STATUS_SUCCESS)
		return status;
	while (!done) {
		status = _nss_files_getetherent_r(&ent, buffer, buflen,
						  errnop);
		if (status != NSS_STATUS_SUCCESS)
			break;
		if (strcasecmp(ent.e_name, name) == 0) {
			*result = ent;
			done = 1;
		}
	}
	_nss_files_endetherent();
	return done ? NSS_STATUS_SUCCESS : status;
}

G2M_EXPORT enum nss_status
_nss_files_getntohost_r(const struct ether_addr *addr, struct etherent *result,
			char *buffer, size_t buflen, int *errnop)
{
	enum nss_status status;
	struct etherent ent;
	int done = 0;

	if (addr == NULL)
		return NSS_STATUS_NOTFOUND;
	status = _nss_files_setetherent();
	if (status != NSS_STATUS_SUCCESS)
		return status;
	while (!done) {
		status = _nss_files_getetherent_r(&ent, buffer, buflen,
						  errnop);
		if (status != NSS_STATUS_SUCCESS)
			break;
		if (memcmp(&ent.e_addr, addr, sizeof(*addr)) == 0) {
			*result = ent;
			done = 1;
		}
	}
	_nss_files_endetherent();
	return done ? NSS_STATUS_SUCCESS : status;
}

/* ------------------------------------------------------------------ */
/* Remaining nss_files entry points                                   */
/* ------------------------------------------------------------------ */

/* Implemented by nss_files.c (its public shim counterparts). */
extern void setaliasent(void);
extern void endaliasent(void);
extern int getaliasent_r(struct aliasent *, char *, size_t,
			 struct aliasent **);
extern int getaliasbyname_r(const char *, struct aliasent *, char *, size_t,
			   struct aliasent **);
extern void setsgent(void);
extern void endsgent(void);
extern int getsgent_r(struct sgrp *, char *, size_t, struct sgrp **);
extern int getsgnam_r(const char *, struct sgrp *, char *, size_t,
		      struct sgrp **);
extern int getspent_r(struct spwd *, char *, size_t, struct spwd **);

static enum nss_status
g2m_status(int rc, int *errnop)
{
	if (rc == 0)
		return NSS_STATUS_SUCCESS;
	switch (rc) {
	case ENOENT:
	case ESRCH:
		return NSS_STATUS_NOTFOUND;
	case ERANGE:
		if (errnop != NULL)
			*errnop = ERANGE;
		return NSS_STATUS_TRYAGAIN;
	case EAGAIN:
		if (errnop != NULL)
			*errnop = EAGAIN;
		return NSS_STATUS_TRYAGAIN;
	default:
		if (errnop != NULL)
			*errnop = rc;
		return NSS_STATUS_UNAVAIL;
	}
}

G2M_EXPORT enum nss_status
_nss_files_setaliasent(void)
{
	setaliasent();
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endaliasent(void)
{
	endaliasent();
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_getaliasent_r(struct aliasent *result, char *buffer,
			 size_t buflen, int *errnop)
{
	struct aliasent *found = NULL;
	int rc = getaliasent_r(result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getaliasbyname_r(const char *name, struct aliasent *result,
			    char *buffer, size_t buflen, int *errnop)
{
	struct aliasent *found = NULL;
	int rc = getaliasbyname_r(name, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_setsgent(int stayopen)
{
	(void)stayopen;
	setsgent();
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endsgent(void)
{
	endsgent();
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_getsgent_r(struct sgrp *result, char *buffer, size_t buflen,
		      int *errnop)
{
	struct sgrp *found = NULL;
	int rc = getsgent_r(result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getsgnam_r(const char *name, struct sgrp *result, char *buffer,
		      size_t buflen, int *errnop)
{
	struct sgrp *found = NULL;
	int rc = getsgnam_r(name, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_setspent(int stayopen)
{
	(void)stayopen;
	setspent();
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endspent(void)
{
	endspent();
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_getspent_r(struct spwd *result, char *buffer, size_t buflen,
		      int *errnop)
{
	struct spwd *found = NULL;
	int rc = getspent_r(result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getspnam_r(const char *name, struct spwd *result, char *buffer,
		      size_t buflen, int *errnop)
{
	struct spwd *found = NULL;
	int rc = getspnam_r(name, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_status(rc, errnop);
}

/*
 * nscd is not available on a musl system, so there are no traced files to
 * register.  This entry point exists only so that glibc code which calls
 * _nss_files_init at startup links and runs.
 */
G2M_EXPORT void
_nss_files_init(void (*cb)(size_t, struct traced_file *))
{
	(void)cb;
}

/* ------------------------------------------------------------------ */
/* Database configuration (minimal nsswitch.conf)                     */
/* ------------------------------------------------------------------ */

/* Same order and values as glibc's nss/nss_database.h enum nss_database. */
enum nss_database {
	nss_database_aliases,
	nss_database_ethers,
	nss_database_group,
	nss_database_group_compat,
	nss_database_gshadow,
	nss_database_hosts,
	nss_database_initgroups,
	nss_database_netgroup,
	nss_database_networks,
	nss_database_passwd,
	nss_database_passwd_compat,
	nss_database_protocols,
	nss_database_publickey,
	nss_database_rpc,
	nss_database_services,
	nss_database_shadow,
	nss_database_shadow_compat,
	NSS_DATABASE_COUNT
};

static const char *const g2m_database_names[NSS_DATABASE_COUNT] = {
	"aliases", "ethers", "group", "group_compat", "gshadow", "hosts",
	"initgroups", "netgroup", "networks", "passwd", "passwd_compat",
	"protocols", "publickey", "rpc", "services", "shadow",
	"shadow_compat"
};

static const struct g2m_nss_module g2m_module_files = { "files" };
static const struct g2m_nss_module g2m_module_dns = { "dns" };

static int
g2m_database_index(const char *name)
{
	int i;

	if (name == NULL)
		return -1;
	for (i = 0; i < NSS_DATABASE_COUNT; ++i)
		if (strcmp(name, g2m_database_names[i]) == 0)
			return i;
	return -1;
}

static enum nss_status
g2m_parse_status(const char *name, size_t len)
{
	if (len == 7 && strncasecmp(name, "SUCCESS", 7) == 0)
		return NSS_STATUS_SUCCESS;
	if (len == 7 && strncasecmp(name, "UNAVAIL", 7) == 0)
		return NSS_STATUS_UNAVAIL;
	if (len == 8 && strncasecmp(name, "NOTFOUND", 8) == 0)
		return NSS_STATUS_NOTFOUND;
	if (len == 8 && strncasecmp(name, "TRYAGAIN", 8) == 0)
		return NSS_STATUS_TRYAGAIN;
	return NSS_STATUS_RETURN;
}

/*
 * Parse a service line ("files dns", "compat [NOTFOUND=return] files",
 * ...).  Only the services the shim can serve are retained: files (and
 * compat, which is file-backed without NIS) and dns.  Unknown services
 * are dropped, and bracket options attached to them are ignored.
 */
static nss_action_list
g2m_parse_actions(const char *line)
{
	struct nss_action *actions;
	size_t cap;
	size_t count = 0;
	int last = -1;
	const char *p = line;

	if (line == NULL)
		return NULL;
	cap = strlen(line) + 2;
	actions = calloc(cap, sizeof(*actions));
	if (actions == NULL)
		return NULL;

	while (*p != '\0') {
		const char *name;
		size_t len;

		while (isspace((unsigned char)*p))
			++p;
		if (*p == '\0')
			break;

		if (*p == '[') {
			++p;
			while (*p != '\0' && *p != ']') {
				int not;
				enum nss_status status;
				enum g2m_lookup_actions value;

				while (isspace((unsigned char)*p))
					++p;
				not = *p == '!';
				if (not)
					++p;
				name = p;
				while (*p != '\0' && !isspace((unsigned char)*p)
				       && *p != '=' && *p != ']')
					++p;
				len = (size_t)(p - name);
				status = g2m_parse_status(name, len);
				while (isspace((unsigned char)*p))
					++p;
				if (*p != '=')
					break;
				++p;
				while (isspace((unsigned char)*p))
					++p;
				name = p;
				while (*p != '\0' && !isspace((unsigned char)*p)
				       && *p != ']')
					++p;
				len = (size_t)(p - name);
				if (len == 6
				    && strncasecmp(name, "RETURN", 6) == 0)
					value = G2M_ACTION_RETURN;
				else if (len == 8
					 && strncasecmp(name, "CONTINUE", 8) == 0)
					value = G2M_ACTION_CONTINUE;
				else if (len == 5
					 && strncasecmp(name, "MERGE", 5) == 0)
					value = G2M_ACTION_MERGE;
				else
					break;
				if (last >= 0) {
					if (not) {
						enum g2m_lookup_actions save =
							g2m_action_get(&actions[last],
								       status);

						g2m_action_set_all(&actions[last],
								   value);
						g2m_action_set(&actions[last],
							       status, save);
					} else {
						g2m_action_set(&actions[last],
							       status, value);
					}
				}
			}
			if (*p == ']')
				++p;
			continue;
		}

		name = p;
		while (*p != '\0' && !isspace((unsigned char)*p) && *p != '[')
			++p;
		len = (size_t)(p - name);
		{
			const struct g2m_nss_module *module = NULL;

			if (len == 5 && strncmp(name, "files", 5) == 0)
				module = &g2m_module_files;
			else if (len == 6 && strncmp(name, "compat", 6) == 0)
				module = &g2m_module_files;
			else if (len == 3 && strncmp(name, "dns", 3) == 0)
				module = &g2m_module_dns;

			if (module != NULL) {
				actions[count].module = module;
				g2m_action_set_all(&actions[count],
						   G2M_ACTION_CONTINUE);
				g2m_action_set(&actions[count],
					       NSS_STATUS_SUCCESS,
					       G2M_ACTION_RETURN);
				g2m_action_set(&actions[count],
					       NSS_STATUS_RETURN,
					       G2M_ACTION_RETURN);
				last = (int)count;
				++count;
			} else {
				last = -1;
			}
		}
	}

	if (count == 0) {
		actions[0].module = &g2m_module_files;
		g2m_action_set_all(&actions[0], G2M_ACTION_CONTINUE);
		g2m_action_set(&actions[0], NSS_STATUS_SUCCESS,
			       G2M_ACTION_RETURN);
		g2m_action_set(&actions[0], NSS_STATUS_RETURN,
			       G2M_ACTION_RETURN);
		++count;
	}
	actions[count].module = NULL;
	actions[count].action_bits = 0;
	return actions;
}

static pthread_mutex_t g2m_database_lock = PTHREAD_MUTEX_INITIALIZER;
static nss_action_list g2m_database[NSS_DATABASE_COUNT];
static int g2m_database_loaded;

/*
 * After fork() only the calling thread survives, so a per-file or database
 * lock held by another thread at that moment would stay locked forever in
 * the child.  Reset the shim's own locks to their initial state in the
 * child; the parent's copies are untouched.  Streams are kept (their FILE
 * locks belong to musl and are not ours to reinitialize).
 */
static void g2m_nss_atfork_child(void)
{
	int i;

	for (i = 0; i < nss_file_count; i++)
		g2m_nss_files_data[i].lock =
			(pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
	g2m_database_lock = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
}

__attribute__((constructor))
static void g2m_nss_atfork_init(void)
{
	pthread_atfork(NULL, NULL, g2m_nss_atfork_child);
}

static void
g2m_database_load(void)
{
	FILE *fp;
	char *line = NULL;
	size_t line_size = 0;

	fp = fopen("/etc/nsswitch.conf", "r");
	if (fp != NULL) {
		while (getline(&line, &line_size, fp) >= 0) {
			char name[32];
			char *p = line;
			char *q;
			size_t len;
			int db;

			while (isspace((unsigned char)*p))
				++p;
			if (*p == '\0' || *p == '#')
				continue;
			q = p;
			while (*q != '\0' && *q != ':'
			       && !isspace((unsigned char)*q))
				++q;
			len = (size_t)(q - p);
			if (len == 0 || len >= sizeof(name))
				continue;
			memcpy(name, p, len);
			name[len] = '\0';
			while (*q != '\0' && (isspace((unsigned char)*q)
					     || *q == ':'))
				++q;
			db = g2m_database_index(name);
			if (db >= 0)
				g2m_database[db] = g2m_parse_actions(q);
		}
		free(line);
		fclose(fp);
	}

	/* Same aliasing rules as glibc's nss_database_reload. */
	if (g2m_database[nss_database_shadow] == NULL)
		g2m_database[nss_database_shadow] =
			g2m_database[nss_database_passwd];
	if (g2m_database[nss_database_shadow_compat] == NULL)
		g2m_database[nss_database_shadow_compat] =
			g2m_database[nss_database_passwd_compat];
	if (g2m_database[nss_database_gshadow] == NULL)
		g2m_database[nss_database_gshadow] =
			g2m_database[nss_database_group];

	for (int i = 0; i < NSS_DATABASE_COUNT; ++i) {
		if (g2m_database[i] != NULL)
			continue;
		if (i == nss_database_hosts || i == nss_database_networks)
			g2m_database[i] = g2m_parse_actions("files dns");
		else
			g2m_database[i] = g2m_parse_actions("files");
	}
}

static _Bool
g2m_database_get(int db, nss_action_list *actions)
{
	if (db < 0 || db >= NSS_DATABASE_COUNT) {
		if (actions != NULL)
			*actions = NULL;
		return 0;
	}
	pthread_mutex_lock(&g2m_database_lock);
	if (!g2m_database_loaded) {
		g2m_database_load();
		g2m_database_loaded = 1;
	}
	if (actions != NULL)
		*actions = g2m_database[db];
	pthread_mutex_unlock(&g2m_database_lock);
	return 1;
}

/*
 * The glibc compatibility symbol returned -1 unconditionally.  This
 * implementation actually resolves DATABASE (or ALTERNATE_NAME), falling
 * back to DEFCONFIG, and returns 0 on success and -1 on failure.
 */
G2M_EXPORT int
__nss_database_lookup(const char *database, const char *alternate_name,
		      const char *defconfig, nss_action_list *ni)
{
	int db;
	nss_action_list list = NULL;

	if (ni == NULL)
		return -1;
	db = g2m_database_index(database);
	if (db < 0)
		db = g2m_database_index(alternate_name);
	if (db >= 0) {
		if (!g2m_database_get(db, &list))
			return -1;
	} else if (defconfig != NULL) {
		list = g2m_parse_actions(defconfig);
	} else {
		return -1;
	}
	*ni = list;
	return list != NULL ? 0 : -1;
}

G2M_EXPORT _Bool
__nss_database_get(enum nss_database db, nss_action_list *actions)
{
	return g2m_database_get((int)db, actions);
}

G2M_EXPORT int
__nss_configure_lookup(const char *dbname, const char *service_line)
{
	int db = g2m_database_index(dbname);
	nss_action_list list;

	if (db < 0)
		return -1;
	/* Force the configuration to be read before overriding it. */
	if (!g2m_database_get(db, &list))
		return -1;
	list = g2m_parse_actions(service_line);
	if (list == NULL)
		return -1;
	pthread_mutex_lock(&g2m_database_lock);
	g2m_database[db] = list;
	pthread_mutex_unlock(&g2m_database_lock);
	return 0;
}

/* nscd does not exist on this system; nothing to disable. */
G2M_EXPORT void
__nss_disable_nscd(void (*cb)(size_t, struct traced_file *))
{
	(void)cb;
}

/* ------------------------------------------------------------------ */
/* Service/function dispatch                                          */
/* ------------------------------------------------------------------ */

/*
 * The shim's NSS entry points live in nss_backend.c, nss_files.c and this
 * file.  They are declared without full prototypes because only their
 * addresses are placed in the lookup table; callers cast them back to the
 * type described by glibc's nss/function.def.
 */
#define G2M_DECLARE(name) extern void name(void)

G2M_DECLARE(_nss_files_getpwnam_r);
G2M_DECLARE(_nss_files_getpwuid_r);
G2M_DECLARE(_nss_files_getpwent_r);
G2M_DECLARE(_nss_files_setpwent);
G2M_DECLARE(_nss_files_endpwent);
G2M_DECLARE(_nss_files_getgrnam_r);
G2M_DECLARE(_nss_files_getgrgid_r);
G2M_DECLARE(_nss_files_getgrent_r);
G2M_DECLARE(_nss_files_setgrent);
G2M_DECLARE(_nss_files_endgrent);
G2M_DECLARE(_nss_files_gethostbyname_r);
G2M_DECLARE(_nss_files_gethostbyname2_r);
G2M_DECLARE(_nss_files_gethostbyname3_r);
G2M_DECLARE(_nss_files_gethostbyname4_r);
G2M_DECLARE(_nss_files_gethostbyaddr_r);
G2M_DECLARE(_nss_files_gethostbyaddr2_r);
G2M_DECLARE(_nss_files_gethostent_r);
G2M_DECLARE(_nss_files_sethostent);
G2M_DECLARE(_nss_files_endhostent);
G2M_DECLARE(_nss_files_getservbyname_r);
G2M_DECLARE(_nss_files_getservbyport_r);
G2M_DECLARE(_nss_files_getservent_r);
G2M_DECLARE(_nss_files_setservent);
G2M_DECLARE(_nss_files_endservent);
G2M_DECLARE(_nss_files_getprotobyname_r);
G2M_DECLARE(_nss_files_getprotobynumber_r);
G2M_DECLARE(_nss_files_getprotoent_r);
G2M_DECLARE(_nss_files_setprotoent);
G2M_DECLARE(_nss_files_endprotoent);
G2M_DECLARE(_nss_files_getnetbyname_r);
G2M_DECLARE(_nss_files_getnetbyaddr_r);
G2M_DECLARE(_nss_files_getnetent_r);
G2M_DECLARE(_nss_files_setnetent);
G2M_DECLARE(_nss_files_endnetent);
G2M_DECLARE(_nss_files_getrpcbyname_r);
G2M_DECLARE(_nss_files_getrpcbynumber_r);
G2M_DECLARE(_nss_files_getrpcent_r);
G2M_DECLARE(_nss_files_setrpcent);
G2M_DECLARE(_nss_files_endrpcent);
G2M_DECLARE(_nss_files_initgroups_dyn);
G2M_DECLARE(_nss_dns_gethostbyname_r);
G2M_DECLARE(_nss_dns_gethostbyname2_r);
G2M_DECLARE(_nss_dns_gethostbyname3_r);
G2M_DECLARE(_nss_dns_gethostbyname4_r);
G2M_DECLARE(_nss_dns_gethostbyaddr_r);
G2M_DECLARE(_nss_dns_gethostbyaddr2_r);

#undef G2M_DECLARE

struct g2m_lookup_entry {
	const char *service;
	const char *name;
	void *function;
};

static const struct g2m_lookup_entry g2m_lookup_table[] = {
	{ "files", "getpwnam_r", (void *)&_nss_files_getpwnam_r },
	{ "files", "getpwuid_r", (void *)&_nss_files_getpwuid_r },
	{ "files", "getpwent_r", (void *)&_nss_files_getpwent_r },
	{ "files", "setpwent", (void *)&_nss_files_setpwent },
	{ "files", "endpwent", (void *)&_nss_files_endpwent },
	{ "files", "getgrnam_r", (void *)&_nss_files_getgrnam_r },
	{ "files", "getgrgid_r", (void *)&_nss_files_getgrgid_r },
	{ "files", "getgrent_r", (void *)&_nss_files_getgrent_r },
	{ "files", "setgrent", (void *)&_nss_files_setgrent },
	{ "files", "endgrent", (void *)&_nss_files_endgrent },
	{ "files", "gethostbyname_r", (void *)&_nss_files_gethostbyname_r },
	{ "files", "gethostbyname2_r", (void *)&_nss_files_gethostbyname2_r },
	{ "files", "gethostbyname3_r", (void *)&_nss_files_gethostbyname3_r },
	{ "files", "gethostbyname4_r", (void *)&_nss_files_gethostbyname4_r },
	{ "files", "gethostbyaddr_r", (void *)&_nss_files_gethostbyaddr_r },
	{ "files", "gethostbyaddr2_r", (void *)&_nss_files_gethostbyaddr2_r },
	{ "files", "gethostent_r", (void *)&_nss_files_gethostent_r },
	{ "files", "sethostent", (void *)&_nss_files_sethostent },
	{ "files", "endhostent", (void *)&_nss_files_endhostent },
	{ "files", "getservbyname_r", (void *)&_nss_files_getservbyname_r },
	{ "files", "getservbyport_r", (void *)&_nss_files_getservbyport_r },
	{ "files", "getservent_r", (void *)&_nss_files_getservent_r },
	{ "files", "setservent", (void *)&_nss_files_setservent },
	{ "files", "endservent", (void *)&_nss_files_endservent },
	{ "files", "getprotobyname_r", (void *)&_nss_files_getprotobyname_r },
	{ "files", "getprotobynumber_r", (void *)&_nss_files_getprotobynumber_r },
	{ "files", "getprotoent_r", (void *)&_nss_files_getprotoent_r },
	{ "files", "setprotoent", (void *)&_nss_files_setprotoent },
	{ "files", "endprotoent", (void *)&_nss_files_endprotoent },
	{ "files", "getnetbyname_r", (void *)&_nss_files_getnetbyname_r },
	{ "files", "getnetbyaddr_r", (void *)&_nss_files_getnetbyaddr_r },
	{ "files", "getnetent_r", (void *)&_nss_files_getnetent_r },
	{ "files", "setnetent", (void *)&_nss_files_setnetent },
	{ "files", "endnetent", (void *)&_nss_files_endnetent },
	{ "files", "getrpcbyname_r", (void *)&_nss_files_getrpcbyname_r },
	{ "files", "getrpcbynumber_r", (void *)&_nss_files_getrpcbynumber_r },
	{ "files", "getrpcent_r", (void *)&_nss_files_getrpcent_r },
	{ "files", "setrpcent", (void *)&_nss_files_setrpcent },
	{ "files", "endrpcent", (void *)&_nss_files_endrpcent },
	{ "files", "initgroups_dyn", (void *)&_nss_files_initgroups_dyn },
	{ "files", "getaliasent_r", (void *)&_nss_files_getaliasent_r },
	{ "files", "getaliasbyname_r", (void *)&_nss_files_getaliasbyname_r },
	{ "files", "setaliasent", (void *)&_nss_files_setaliasent },
	{ "files", "endaliasent", (void *)&_nss_files_endaliasent },
	{ "files", "getspent_r", (void *)&_nss_files_getspent_r },
	{ "files", "getspnam_r", (void *)&_nss_files_getspnam_r },
	{ "files", "setspent", (void *)&_nss_files_setspent },
	{ "files", "endspent", (void *)&_nss_files_endspent },
	{ "files", "getsgent_r", (void *)&_nss_files_getsgent_r },
	{ "files", "getsgnam_r", (void *)&_nss_files_getsgnam_r },
	{ "files", "setsgent", (void *)&_nss_files_setsgent },
	{ "files", "endsgent", (void *)&_nss_files_endsgent },
	{ "files", "getetherent_r", (void *)&_nss_files_getetherent_r },
	{ "files", "setetherent", (void *)&_nss_files_setetherent },
	{ "files", "endetherent", (void *)&_nss_files_endetherent },
	{ "files", "gethostton_r", (void *)&_nss_files_gethostton_r },
	{ "files", "getntohost_r", (void *)&_nss_files_getntohost_r },
	{ "files", "setnetgrent", (void *)&_nss_files_setnetgrent },
	{ "files", "getnetgrent_r", (void *)&_nss_files_getnetgrent_r },
	{ "files", "endnetgrent", (void *)&_nss_files_endnetgrent },
	{ "dns", "gethostbyname_r", (void *)&_nss_dns_gethostbyname_r },
	{ "dns", "gethostbyname2_r", (void *)&_nss_dns_gethostbyname2_r },
	{ "dns", "gethostbyname3_r", (void *)&_nss_dns_gethostbyname3_r },
	{ "dns", "gethostbyname4_r", (void *)&_nss_dns_gethostbyname4_r },
	{ "dns", "gethostbyaddr_r", (void *)&_nss_dns_gethostbyaddr_r },
	{ "dns", "gethostbyaddr2_r", (void *)&_nss_dns_gethostbyaddr2_r },
};

G2M_EXPORT void *
__nss_lookup_function(nss_action_list ni, const char *fct_name)
{
	size_t i;

	if (ni == NULL || ni->module == NULL || fct_name == NULL)
		return NULL;
	for (i = 0; i < sizeof(g2m_lookup_table) / sizeof(g2m_lookup_table[0]);
	     ++i)
		if (strcmp(ni->module->name, g2m_lookup_table[i].service) == 0
		    && strcmp(fct_name, g2m_lookup_table[i].name) == 0)
			return g2m_lookup_table[i].function;
	return NULL;
}

G2M_EXPORT int
__nss_lookup(struct nss_action **ni, const char *fct_name,
	     const char *fct2_name, void **fctp)
{
	if (ni == NULL || *ni == NULL) {
		if (fctp != NULL)
			*fctp = NULL;
		return -1;
	}
	*fctp = __nss_lookup_function(*ni, fct_name);
	if (*fctp == NULL && fct2_name != NULL)
		*fctp = __nss_lookup_function(*ni, fct2_name);

	while (*fctp == NULL
	       && g2m_action_get(*ni, NSS_STATUS_UNAVAIL) == G2M_ACTION_CONTINUE
	       && (*ni)[1].module != NULL) {
		++(*ni);
		*fctp = __nss_lookup_function(*ni, fct_name);
		if (*fctp == NULL && fct2_name != NULL)
			*fctp = __nss_lookup_function(*ni, fct2_name);
	}

	return *fctp != NULL ? 0 : ((*ni)[1].module == NULL ? 1 : -1);
}

G2M_EXPORT int
__nss_next2(struct nss_action **ni, const char *fct_name,
	     const char *fct2_name, void **fctp, int status, int all_values)
{
	if (ni == NULL || *ni == NULL) {
		if (fctp != NULL)
			*fctp = NULL;
		return -1;
	}
	if (all_values) {
		if (g2m_action_get(*ni, NSS_STATUS_TRYAGAIN) == G2M_ACTION_RETURN
		    && g2m_action_get(*ni, NSS_STATUS_UNAVAIL) == G2M_ACTION_RETURN
		    && g2m_action_get(*ni, NSS_STATUS_NOTFOUND) == G2M_ACTION_RETURN
		    && g2m_action_get(*ni, NSS_STATUS_SUCCESS) == G2M_ACTION_RETURN)
			return 1;
	} else {
		if (g2m_action_get(*ni, (enum nss_status)status)
		    == G2M_ACTION_RETURN)
			return 1;
	}

	if ((*ni)[1].module == NULL)
		return -1;

	do {
		++(*ni);
		*fctp = __nss_lookup_function(*ni, fct_name);
		if (*fctp == NULL && fct2_name != NULL)
			*fctp = __nss_lookup_function(*ni, fct2_name);
	} while (*fctp == NULL
		 && g2m_action_get(*ni, NSS_STATUS_UNAVAIL)
			== G2M_ACTION_CONTINUE
		 && (*ni)[1].module != NULL);

	return *fctp != NULL ? 0 : -1;
}

G2M_EXPORT int
__nss_next(struct nss_action **ni, const char *fct_name, void **fctp,
	   int status, int all_values)
{
	return __nss_next2(ni, fct_name, NULL, fctp, status, all_values);
}

static int
g2m_database_lookup2(enum nss_database db, struct nss_action **ni,
		     const char *fct_name, const char *fct2_name, void **fctp)
{
	nss_action_list list = NULL;

	if (!g2m_database_get((int)db, &list) || list == NULL)
		return -1;
	*ni = list;
	return __nss_lookup(ni, fct_name, fct2_name, fctp);
}

G2M_EXPORT int
__nss_passwd_lookup2(struct nss_action **ni, const char *fct_name,
		     const char *fct2_name, void **fctp)
{
	return g2m_database_lookup2(nss_database_passwd, ni, fct_name,
				   fct2_name, fctp);
}

G2M_EXPORT int
__nss_group_lookup2(struct nss_action **ni, const char *fct_name,
		    const char *fct2_name, void **fctp)
{
	return g2m_database_lookup2(nss_database_group, ni, fct_name,
				   fct2_name, fctp);
}

G2M_EXPORT int
__nss_hosts_lookup2(struct nss_action **ni, const char *fct_name,
		    const char *fct2_name, void **fctp)
{
	return g2m_database_lookup2(nss_database_hosts, ni, fct_name,
				   fct2_name, fctp);
}

G2M_EXPORT int
__nss_services_lookup2(struct nss_action **ni, const char *fct_name,
		       const char *fct2_name, void **fctp)
{
	return g2m_database_lookup2(nss_database_services, ni, fct_name,
				   fct2_name, fctp);
}

/* Legacy three-argument forms (glibc exported these as compat symbols). */
G2M_EXPORT int
__nss_passwd_lookup(struct nss_action **ni, const char *fct_name, void **fctp)
{
	return __nss_passwd_lookup2(ni, fct_name, NULL, fctp);
}

G2M_EXPORT int
__nss_group_lookup(struct nss_action **ni, const char *fct_name, void **fctp)
{
	return __nss_group_lookup2(ni, fct_name, NULL, fctp);
}

G2M_EXPORT int
__nss_hosts_lookup(struct nss_action **ni, const char *fct_name, void **fctp)
{
	return __nss_hosts_lookup2(ni, fct_name, NULL, fctp);
}
