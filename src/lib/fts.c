/*
 * fts.c -- file tree traversal with the glibc/BSD fts ABI.
 *
 * The walk is implemented as an explicit state machine over a linked
 * FTSENT hierarchy, in the style of the original 4.4BSD algorithm:
 * fts_read() returns directories twice (pre-order and post-order) and
 * fts_children() exposes the entries of the directory currently being
 * visited.
 *
 * Adapted from the GNU C Library's <io/fts.c>, which is itself derived
 * from BSD sources.  Modified for glibc2musl on 2026-12-06.
 *
 * Copyright (C) 1994-2025 Free Software Foundation, Inc.
 * This file is part of the GNU C Library.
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
 * The BSD-derived portions carry the following notice:
 *
 * Copyright (c) 1990, 1993, 1994
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 4. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * glibc2musl as a whole is distributed under LGPL-3.0-or-later.  See
 * THIRD_PARTY_NOTICES.md in the source root.
 * SPDX-License-Identifier: LGPL-2.1-or-later AND BSD-3-Clause
 */
#include "g2m.h"

/*
 * glibc's FTSENT on i386 uses a 32-bit ino_t even though musl's ino_t is
 * 64-bit; the field is part of the caller-visible layout, so pin it to the
 * glibc width.  On x86-64 the default (musl's ino_t) is already the glibc
 * type.
 */
#if G2M_WORDSIZE == 32
#define __fts_ino_t unsigned long
#endif

#include <fts.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if G2M_WORDSIZE == 32
/* musl's 276-byte dirent; the shim interposes the plain glibc 268-byte
   readdir, so internal callers must ask for the native one explicitly. */
extern struct dirent *g2m_readdir_native(DIR *)
	__attribute__((visibility("hidden")));
extern int g2m_stat_to_caller(const struct stat *, void *)
	__attribute__((visibility("hidden")));
#define G2M_READDIR(dirp) g2m_readdir_native(dirp)
#else
#define G2M_READDIR(dirp) readdir(dirp)
#endif

/*
 * On x86-64 glibc's FTS64 and FTSENT64 have the same layouts.  On i386
 * FTSENT64 embeds ino64_t and a struct stat64 pointer, so aliasing the
 * plain functions would hand callers a 32-bit-shaped entry; the time64
 * FTS64 entry points are left to glibc's own names instead.
 */
#if G2M_WORDSIZE == 64
extern __typeof__(fts_children) fts64_children
	__attribute__((alias("fts_children"), visibility("default")));
extern __typeof__(fts_close) fts64_close
	__attribute__((alias("fts_close"), visibility("default")));
extern __typeof__(fts_open) fts64_open
	__attribute__((alias("fts_open"), visibility("default")));
extern __typeof__(fts_read) fts64_read
	__attribute__((alias("fts_read"), visibility("default")));
extern __typeof__(fts_set) fts64_set
	__attribute__((alias("fts_set"), visibility("default")));
#endif

#define G2M_ISDOT(a) \
	((a)[0] == '.' && (!(a)[1] || ((a)[1] == '.' && !(a)[2])))

/* Length of the current path, ignoring a trailing slash. */
#define G2M_NAPPEND(p) \
	((p)->fts_pathlen > 0 && (p)->fts_path[(p)->fts_pathlen - 1] == '/' \
	 ? (p)->fts_pathlen - 1 : (p)->fts_pathlen)

#define G2M_ISSET(sp, opt) ((sp)->fts_options & (opt))
#define G2M_SET(sp, opt) ((sp)->fts_options |= (opt))
#define G2M_CLR(sp, opt) ((sp)->fts_options &= ~(opt))

#if G2M_WORDSIZE == 32
/* The caller-visible FTS/FTSENT layout of glibc i386. */
_Static_assert(sizeof(FTS) == 44, "glibc i386 FTS layout");
_Static_assert(sizeof(FTSENT) == 72, "glibc i386 FTSENT layout");
_Static_assert(offsetof(FTSENT, fts_number) == 12,
	       "glibc i386 FTSENT fts_number offset");
_Static_assert(offsetof(FTSENT, fts_ino) == 40,
	       "glibc i386 FTSENT fts_ino offset");
_Static_assert(offsetof(FTSENT, fts_statp) == 64,
	       "glibc i386 FTSENT fts_statp offset");
_Static_assert(offsetof(FTSENT, fts_name) == 68,
	       "glibc i386 FTSENT fts_name offset");
#endif

/* fts_build() modes. */
enum
{
	FTS_BUILD_CHILD = 1,	/* fts_children(), stat everything */
	FTS_BUILD_NAMES = 2,	/* fts_children(FTS_NAMEONLY) */
	FTS_BUILD_READ = 3	/* fts_read() descent */
};

static FTSENT *fts_alloc (FTS *, const char *, size_t);
static FTSENT *fts_build (FTS *, int);
static void fts_lfree (FTSENT *);
static void fts_load (FTS *, FTSENT *);
static void fts_padjust (FTS *, FTSENT *);
static int fts_growpath (FTS *, size_t);
static FTSENT *fts_sort (FTS *, FTSENT *, int);
static unsigned short fts_stat (FTS *, FTSENT *, int);
static int fts_safe_changedir (FTS *, FTSENT *, int, const char *);

static FTSENT *
fts_alloc (FTS *sp, const char *name, size_t namelen)
{
	size_t align = _Alignof (struct stat);
	size_t len = sizeof (FTSENT) + namelen;
	FTSENT *p;

	if (!G2M_ISSET (sp, FTS_NOSTAT))
		{
			if (len > SIZE_MAX - sizeof (struct stat) - align + 1)
				{
					errno = ENAMETOOLONG;
					return NULL;
				}
			len += sizeof (struct stat) + align - 1;
		}

	p = malloc (len);
	if (p == NULL)
		return NULL;

	memcpy (p->fts_name, name, namelen);
	p->fts_name[namelen] = '\0';

	p->fts_cycle = NULL;
	p->fts_parent = NULL;
	p->fts_link = NULL;
	p->fts_number = 0;
	p->fts_pointer = NULL;
	p->fts_accpath = NULL;
	p->fts_path = sp->fts_path;
	p->fts_errno = 0;
	p->fts_symfd = -1;
	p->fts_pathlen = 0;
	p->fts_namelen = (unsigned int) namelen;
	p->fts_ino = 0;
	p->fts_dev = 0;
	p->fts_nlink = 0;
	p->fts_level = 0;
	p->fts_info = 0;
	p->fts_flags = 0;
	p->fts_instr = FTS_NOINSTR;
	p->fts_statp = NULL;
	if (!G2M_ISSET (sp, FTS_NOSTAT))
		p->fts_statp = (struct stat *)
			(((uintptr_t) (p->fts_name + namelen + 1) + align - 1)
			 & ~(uintptr_t) (align - 1));
	return p;
}

static void
fts_lfree (FTSENT *head)
{
	while (head != NULL)
		{
			FTSENT *next = head->fts_link;
			free (head);
			head = next;
		}
}

static int
fts_growpath (FTS *sp, size_t more)
{
	unsigned int newlen;
	char *p;

	if (more > UINT_MAX - sp->fts_pathlen - 256)
		{
			errno = ENAMETOOLONG;
			return -1;
		}
	newlen = sp->fts_pathlen + (unsigned int) more + 256;
	if (newlen >= USHRT_MAX)
		{
			errno = ENAMETOOLONG;
			return -1;
		}

	p = realloc (sp->fts_path, newlen);
	if (p == NULL)
		return -1;
	sp->fts_path = p;
	sp->fts_pathlen = newlen;
	return 0;
}

/* The path buffer may move; fix every FTSENT that points into it. */
static void
fts_padjust (FTS *sp, FTSENT *head)
{
	FTSENT *p;
	char *addr = sp->fts_path;

#define G2M_ADJUST(p)							\
	do {								\
		if ((p)->fts_accpath != (p)->fts_name)			\
			(p)->fts_accpath =				\
				addr + ((p)->fts_accpath - (p)->fts_path); \
		(p)->fts_path = addr;					\
	} while (0)

	for (p = sp->fts_child; p != NULL; p = p->fts_link)
		G2M_ADJUST (p);

	if (head == NULL)
		return;
	for (p = head; p->fts_level >= FTS_ROOTLEVEL;)
		{
			G2M_ADJUST (p);
			p = p->fts_link != NULL ? p->fts_link : p->fts_parent;
		}
#undef G2M_ADJUST
}

static unsigned short
fts_stat (FTS *sp, FTSENT *p, int follow)
{
	struct stat sb;
#if G2M_WORDSIZE == 32
	/* Always stat into musl's struct; the caller's FTSENT carries the
	   88-byte glibc i386 layout and is only filled after a success.  */
	struct stat *sbp = &sb;
#else
	struct stat *sbp = G2M_ISSET (sp, FTS_NOSTAT) ? &sb : p->fts_statp;
#endif

	/* FTS_NOSTAT entries carry no stat buffer; the option is fixed for
	   the lifetime of SP, but stay safe for hand-built entries.  */
	if (sbp == NULL)
		sbp = &sb;

	if (G2M_ISSET (sp, FTS_LOGICAL) || follow)
		{
			if (stat (p->fts_accpath, sbp) != 0)
				{
					int saved = errno;
					if (lstat (p->fts_accpath, sbp) == 0)
						{
							errno = 0;
							return FTS_SLNONE;
						}
					p->fts_errno = saved;
					memset (sbp, 0, sizeof (*sbp));
					return FTS_NS;
				}
		}
	else if (lstat (p->fts_accpath, sbp) != 0)
		{
			p->fts_errno = errno;
			memset (sbp, 0, sizeof (*sbp));
			return FTS_NS;
		}

#if G2M_WORDSIZE == 32
	if (!G2M_ISSET (sp, FTS_NOSTAT) && p->fts_statp != NULL
	    && g2m_stat_to_caller (&sb, p->fts_statp) != 0)
		{
			p->fts_errno = errno;
			memset (p->fts_statp, 0, sizeof (struct stat));
			return FTS_NS;
		}
#endif

	if (S_ISDIR (sbp->st_mode))
		{
			dev_t dev = p->fts_dev = sbp->st_dev;
			ino_t ino = p->fts_ino = sbp->st_ino;
			FTSENT *t;

			p->fts_nlink = sbp->st_nlink;
			if (G2M_ISDOT (p->fts_name))
				return FTS_DOT;

			for (t = p->fts_parent; t->fts_level >= FTS_ROOTLEVEL;
			     t = t->fts_parent)
				if (ino == t->fts_ino && dev == t->fts_dev)
					{
						p->fts_cycle = t;
						return FTS_DC;
					}
			return FTS_D;
		}
	if (S_ISLNK (sbp->st_mode))
		return FTS_SL;
	if (S_ISREG (sbp->st_mode))
		return FTS_F;
	return FTS_DEFAULT;
}

static int
fts_compare (int (*compar) (const FTSENT **, const FTSENT **),
	     FTSENT *a, FTSENT *b)
{
	const FTSENT *pa = a;
	const FTSENT *pb = b;

	return compar (&pa, &pb);
}

/* In-place heapsort of an array of entries using the user comparator. */
static void
fts_sift (FTSENT **a, int root, int end,
	  int (*compar) (const FTSENT **, const FTSENT **))
{
	while (root * 2 + 1 <= end)
		{
			int child = root * 2 + 1;

			if (child + 1 <= end
			    && fts_compare (compar, a[child], a[child + 1]) < 0)
				child++;
			if (fts_compare (compar, a[root], a[child]) < 0)
				{
					FTSENT *tmp = a[root];
					a[root] = a[child];
					a[child] = tmp;
					root = child;
				}
			else
				return;
		}
}

static FTSENT *
fts_sort (FTS *sp, FTSENT *head, int nitems)
{
	FTSENT *p;
	int i;

	if ((unsigned int) nitems > sp->fts_nitems)
		{
			unsigned int want = (unsigned int) nitems + 40;
			FTSENT **a;
			size_t bytes;

			if (__builtin_mul_overflow((size_t) want,
						   sizeof (FTSENT *),
						   &bytes))
				return head;
			a = realloc (sp->fts_array, bytes);
			if (a == NULL)
				return head;
			sp->fts_array = a;
			sp->fts_nitems = want;
		}

	for (p = head, i = 0; p != NULL; p = p->fts_link)
		sp->fts_array[i++] = p;

	for (i = (nitems - 2) / 2; i >= 0; i--)
		fts_sift (sp->fts_array, i, nitems - 1, sp->fts_compar);
	for (i = nitems - 1; i > 0; i--)
		{
			FTSENT *tmp = sp->fts_array[0];
			sp->fts_array[0] = sp->fts_array[i];
			sp->fts_array[i] = tmp;
			fts_sift (sp->fts_array, 0, i - 1, sp->fts_compar);
		}

	for (i = 1; i < nitems; i++)
		sp->fts_array[i - 1]->fts_link = sp->fts_array[i];
	sp->fts_array[nitems - 1]->fts_link = NULL;
	return sp->fts_array[0];
}

static int
fts_safe_changedir (FTS *sp, FTSENT *p, int fd, const char *path)
{
	int ret, oerrno, newfd;
	struct stat sb;

	if (G2M_ISSET (sp, FTS_NOCHDIR))
		return 0;

	newfd = fd;
	if (fd < 0)
		{
			if (path == NULL)
				{
					errno = EFAULT;
					return -1;
				}
			if ((newfd = open (path, O_RDONLY)) < 0)
				return -1;
		}
	if (fstat (newfd, &sb) != 0)
		{
			ret = -1;
			goto bail;
		}
#if G2M_WORDSIZE == 32
	/* fts_ino is glibc's 32-bit ino_t; compare the same width. */
	if (p->fts_dev != sb.st_dev || p->fts_ino != (unsigned long)sb.st_ino)
#else
	if (p->fts_dev != sb.st_dev || p->fts_ino != sb.st_ino)
#endif
		{
			errno = ENOENT;	/* the directory moved */
			ret = -1;
			goto bail;
		}
	ret = fchdir (newfd);
bail:
	oerrno = errno;
	if (fd < 0)
		close (newfd);
	errno = oerrno;
	return ret;
}

static void
fts_load (FTS *sp, FTSENT *p)
{
	unsigned int len = p->fts_namelen;
	char *cp;

	p->fts_pathlen = len;
	memmove (sp->fts_path, p->fts_name, len + 1);

	cp = strrchr (p->fts_name, '/');
	if (cp != NULL && (cp != p->fts_name || cp[1] != '\0'))
		{
			len = (unsigned int) strlen (cp + 1);
			memmove (p->fts_name, cp + 1, len + 1);
			p->fts_namelen = len;
		}
	p->fts_accpath = p->fts_path = sp->fts_path;
	sp->fts_dev = p->fts_dev;
}

static int
fts_dirent_not_directory (const struct dirent *dp)
{
	/* Linux dirent always carries d_type; other systems advertise it
	   with _DIRENT_HAVE_D_TYPE.  DT_UNKNOWN means "stat it". */
#if defined DT_DIR && (defined _DIRENT_HAVE_D_TYPE || defined __linux__)
	return dp->d_type != DT_DIR && dp->d_type != DT_UNKNOWN;
#else
	(void) dp;
	return 0;
#endif
}

static FTSENT *
fts_build (FTS *sp, int type)
{
	FTSENT *cur = sp->fts_cur;
	FTSENT *head = NULL;
	FTSENT *tail = NULL;
	DIR *dirp;
	struct dirent *dp;
	int nitems = 0;
	int descend = 0;
	int nlinks;
	int nostat;
	int level;
	int doadjust = 0;
	size_t len;
	size_t maxlen;

	if ((dirp = opendir (cur->fts_accpath)) == NULL)
		{
			if (type == FTS_BUILD_READ)
				{
					cur->fts_info = FTS_DNR;
					cur->fts_errno = errno;
				}
			return NULL;
		}

	if (type == FTS_BUILD_NAMES)
		{
			nlinks = 0;
			nostat = 0;
		}
	else if (G2M_ISSET (sp, FTS_NOSTAT)
		 && G2M_ISSET (sp, FTS_PHYSICAL))
		{
			nlinks = (int) cur->fts_nlink
				- (G2M_ISSET (sp, FTS_SEEDOT) ? 0 : 2);
			nostat = 1;
		}
	else
		{
			nlinks = -1;
			nostat = 0;
		}

	/* Enter the directory unless we only need names. */
	if (nlinks != 0 || type == FTS_BUILD_READ)
		{
			if (fts_safe_changedir (sp, cur, dirfd (dirp), NULL) != 0)
				{
					if (nlinks != 0 && type == FTS_BUILD_READ)
						cur->fts_errno = errno;
					cur->fts_flags |= FTS_DONTCHDIR;
					descend = 0;
					closedir (dirp);
					dirp = NULL;
				}
			else
				descend = 1;
		}

	len = G2M_NAPPEND (cur);
	if (G2M_ISSET (sp, FTS_NOCHDIR))
		sp->fts_path[len] = '/';
	len++;
	maxlen = sp->fts_pathlen - len;
	level = cur->fts_level + 1;

	while (dirp != NULL && (dp = G2M_READDIR (dirp)) != NULL)
		{
			FTSENT *p;
			size_t namelen;

			if (!G2M_ISSET (sp, FTS_SEEDOT) && G2M_ISDOT (dp->d_name))
				continue;

			namelen = strlen (dp->d_name);
			p = fts_alloc (sp, dp->d_name, namelen);
			if (p == NULL)
				goto memfail;

			if (namelen >= maxlen)
				{
					char *old = sp->fts_path;
					if (fts_growpath (sp, namelen + len + 1) != 0)
						{
							free (p);
							goto memfail;
						}
					if (old != sp->fts_path)
						doadjust = 1;
					/* P was allocated before the realloc and
					   still points at the old buffer; fix it
					   before it is used below.  The older
					   entries are adjusted after the loop.  */
					p->fts_path = sp->fts_path;
					maxlen = sp->fts_pathlen - len;
				}

			if (len + namelen >= USHRT_MAX)
				{
					free (p);
					errno = ENAMETOOLONG;
					goto memfail;
				}

			p->fts_level = level;
			p->fts_parent = cur;
			p->fts_pathlen = (unsigned int) (len + namelen);

			if (nlinks == 0
			    || (nostat && fts_dirent_not_directory (dp)))
				{
					p->fts_accpath = G2M_ISSET (sp, FTS_NOCHDIR)
						? p->fts_path : p->fts_name;
					p->fts_info = FTS_NSOK;
				}
			else
				{
					if (G2M_ISSET (sp, FTS_NOCHDIR))
						{
							p->fts_accpath = p->fts_path;
							memmove (sp->fts_path + len,
								 p->fts_name,
								 p->fts_namelen + 1);
						}
					else
						p->fts_accpath = p->fts_name;
					p->fts_info = fts_stat (sp, p, 0);
					if (nlinks > 0
					    && (p->fts_info == FTS_D
						|| p->fts_info == FTS_DC
						|| p->fts_info == FTS_DOT))
						nlinks--;
				}

			p->fts_link = NULL;
			if (head == NULL)
				head = tail = p;
			else
				{
					tail->fts_link = p;
					tail = p;
				}
			nitems++;
		}
	if (dirp != NULL)
		closedir (dirp);

	/* The path buffer may have moved while the entries were built.
	   Adjust every entry that points into it (including the parent
	   chain and any children list) before they are handed out.  */
	if (doadjust)
		fts_padjust (sp, head);

	if (G2M_ISSET (sp, FTS_NOCHDIR))
		{
			char *end = sp->fts_path + len;

			if (len == sp->fts_pathlen || nitems == 0)
				--end;
			*end = '\0';
		}

	/* If we entered the directory but will not hand out its entries,
	   get back to where we came from. */
	if (descend && (type == FTS_BUILD_CHILD || nitems == 0)
	    && (cur->fts_level == FTS_ROOTLEVEL
		? (!G2M_ISSET (sp, FTS_NOCHDIR) && fchdir (sp->fts_rfd))
		: fts_safe_changedir (sp, cur->fts_parent, -1, "..")))
		{
			cur->fts_info = FTS_ERR;
			G2M_SET (sp, FTS_STOP);
			fts_lfree (head);
			return NULL;
		}

	if (nitems == 0)
		{
			if (type == FTS_BUILD_READ)
				cur->fts_info = FTS_DP;
			fts_lfree (head);
			return NULL;
		}

	if (sp->fts_compar != NULL && nitems > 1)
		head = fts_sort (sp, head, nitems);
	return head;

memfail:
	{
		int saved = errno;
		if (dirp != NULL)
			closedir (dirp);
		fts_lfree (head);
		cur->fts_info = FTS_ERR;
		G2M_SET (sp, FTS_STOP);
		errno = saved;
		return NULL;
	}
}

G2M_EXPORT FTS *
fts_open (char *const *argv, int options,
	  int (*compar) (const FTSENT **, const FTSENT **))
{
	FTS *sp;
	FTSENT *parent = NULL;
	FTSENT *root = NULL;
	FTSENT *tail = NULL;
	int nitems = 0;
	size_t maxarg = 1;

	if (options & ~FTS_OPTIONMASK)
		{
			errno = EINVAL;
			return NULL;
		}

	sp = calloc (1, sizeof (*sp));
	if (sp == NULL)
		return NULL;
	sp->fts_compar = compar;
	sp->fts_options = options;
	sp->fts_rfd = -1;

	/* A logical walk cannot rely on the current directory: symlinks
	   make ".." ambiguous. */
	if (G2M_ISSET (sp, FTS_LOGICAL))
		G2M_SET (sp, FTS_NOCHDIR);

	{
		char *const *a;
		for (a = argv; *a != NULL; a++)
			{
				size_t n = strlen (*a) + 1;
				if (n > maxarg)
					maxarg = n;
			}
	}
	if (maxarg < 1024)
		maxarg = 1024;
	if (fts_growpath (sp, maxarg) != 0)
		goto fail;

	if (*argv != NULL)
		{
			parent = fts_alloc (sp, "", 0);
			if (parent == NULL)
				goto fail;
			parent->fts_level = FTS_ROOTPARENTLEVEL;
		}

	for (; *argv != NULL; argv++, nitems++)
		{
			FTSENT *p;
			size_t len = strlen (*argv);

			if (len == 0)
				{
					errno = ENOENT;
					goto fail;
				}
			p = fts_alloc (sp, *argv, len);
			if (p == NULL)
				goto fail;
			p->fts_level = FTS_ROOTLEVEL;
			p->fts_parent = parent;
			p->fts_accpath = p->fts_name;
			p->fts_info = fts_stat (sp, p,
					       G2M_ISSET (sp, FTS_COMFOLLOW));
			if (p->fts_info == FTS_DOT)
				p->fts_info = FTS_D;

			if (compar != NULL)
				{
					p->fts_link = root;
					root = p;
				}
			else
				{
					p->fts_link = NULL;
					if (root == NULL)
						root = tail = p;
					else
						{
							tail->fts_link = p;
							tail = p;
						}
				}
		}

	if (compar != NULL && nitems > 1)
		root = fts_sort (sp, root, nitems);

	sp->fts_cur = fts_alloc (sp, "", 0);
	if (sp->fts_cur == NULL)
		goto fail;
	sp->fts_cur->fts_link = root;
	sp->fts_cur->fts_info = FTS_INIT;

	if (!G2M_ISSET (sp, FTS_NOCHDIR))
		{
			sp->fts_rfd = open (".", O_RDONLY);
			if (sp->fts_rfd < 0)
				G2M_SET (sp, FTS_NOCHDIR);
		}
	return sp;

fail:
	{
		int saved = errno;
		fts_lfree (root);
		free (parent);
		free (sp->fts_path);
		free (sp);
		errno = saved;
		return NULL;
	}
}

G2M_EXPORT int
fts_close (FTS *sp)
{
	FTSENT *p;
	FTSENT *freep;

	if (sp->fts_cur != NULL)
		{
			for (p = sp->fts_cur; p->fts_level >= FTS_ROOTLEVEL;)
				{
					freep = p;
					p = p->fts_link != NULL
						? p->fts_link : p->fts_parent;
					free (freep);
				}
			free (p);
		}
	if (sp->fts_child != NULL)
		fts_lfree (sp->fts_child);
	free (sp->fts_array);
	free (sp->fts_path);

	if (!G2M_ISSET (sp, FTS_NOCHDIR) && sp->fts_rfd >= 0)
		{
			int saved = fchdir (sp->fts_rfd) ? errno : 0;
			close (sp->fts_rfd);
			if (saved != 0)
				{
					free (sp);
					errno = saved;
					return -1;
				}
		}
	free (sp);
	return 0;
}

G2M_EXPORT FTSENT *
fts_read (FTS *sp)
{
	FTSENT *p;
	FTSENT *tmp;
	int instr;
	char *t;
	int saved_errno;

	if (sp->fts_cur == NULL || G2M_ISSET (sp, FTS_STOP))
		return NULL;

	p = sp->fts_cur;
	instr = p->fts_instr;
	p->fts_instr = FTS_NOINSTR;

	if (instr == FTS_AGAIN)
		{
			p->fts_info = fts_stat (sp, p, 0);
			return p;
		}

	if (instr == FTS_FOLLOW
	    && (p->fts_info == FTS_SL || p->fts_info == FTS_SLNONE))
		{
			p->fts_info = fts_stat (sp, p, 1);
			if (p->fts_info == FTS_D && !G2M_ISSET (sp, FTS_NOCHDIR))
				{
					if ((p->fts_symfd = open (".", O_RDONLY)) < 0)
						{
							p->fts_errno = errno;
							p->fts_info = FTS_ERR;
						}
					else
						p->fts_flags |= FTS_SYMFOLLOW;
				}
			return p;
		}

	if (p->fts_info == FTS_D)
		{
			if (instr == FTS_SKIP || instr == FTS_DEPTH
			    || (G2M_ISSET (sp, FTS_XDEV)
				&& p->fts_dev != sp->fts_dev))
				{
					if (p->fts_flags & FTS_SYMFOLLOW)
						close (p->fts_symfd);
					if (sp->fts_child != NULL)
						{
							fts_lfree (sp->fts_child);
							sp->fts_child = NULL;
						}
					p->fts_info = FTS_DP;
					return p;
				}

			if (sp->fts_child != NULL
			    && G2M_ISSET (sp, FTS_NAMEONLY))
				{
					G2M_CLR (sp, FTS_NAMEONLY);
					fts_lfree (sp->fts_child);
					sp->fts_child = NULL;
				}

			if (sp->fts_child != NULL)
				{
					FTSENT *child = sp->fts_child;

					if (fts_safe_changedir (sp, p, -1,
							       p->fts_accpath))
						{
							p->fts_errno = errno;
							p->fts_flags |= FTS_DONTCHDIR;
							for (p = child; p != NULL;
							     p = p->fts_link)
								p->fts_accpath =
									p->fts_parent->fts_accpath;
						}
					sp->fts_child = NULL;
					sp->fts_cur = child;
					p = child;
					goto name;
				}
			else if ((sp->fts_child = fts_build (sp, FTS_BUILD_READ))
				 == NULL)
				{
					if (G2M_ISSET (sp, FTS_STOP))
						return NULL;
					return p;
				}
			p = sp->fts_child;
			sp->fts_child = NULL;
			sp->fts_cur = p;
			goto name;
		}

next:
	tmp = p;
	if ((p = p->fts_link) != NULL)
		{
			sp->fts_cur = p;
			free (tmp);

			if (p->fts_level == FTS_ROOTLEVEL)
				{
					if (!G2M_ISSET (sp, FTS_NOCHDIR)
					    && fchdir (sp->fts_rfd))
						{
							G2M_SET (sp, FTS_STOP);
							return NULL;
						}
					fts_load (sp, p);
					return p;
				}

			if (p->fts_instr == FTS_SKIP
			    || p->fts_instr == FTS_DEPTH)
				goto next;
			if (p->fts_instr == FTS_FOLLOW)
				{
					p->fts_info = fts_stat (sp, p, 1);
					if (p->fts_info == FTS_D
					    && !G2M_ISSET (sp, FTS_NOCHDIR))
						{
							if ((p->fts_symfd =
							     open (".", O_RDONLY)) < 0)
								{
									p->fts_errno = errno;
									p->fts_info = FTS_ERR;
								}
							else
								p->fts_flags |= FTS_SYMFOLLOW;
						}
					p->fts_instr = FTS_NOINSTR;
				}

name:
			t = sp->fts_path + G2M_NAPPEND (p->fts_parent);
			*t++ = '/';
			memmove (t, p->fts_name, p->fts_namelen + 1);
			return p;
		}

	/* Move up to the parent. */
	p = tmp->fts_parent;
	free (tmp);
	sp->fts_cur = p;

	/* An empty argv leaves the initial entry without a parent.  */
	if (p == NULL)
		{
			errno = 0;
			return NULL;
		}

	if (p->fts_level == FTS_ROOTPARENTLEVEL)
		{
			free (p);
			sp->fts_cur = NULL;
			errno = 0;
			return NULL;
		}

	sp->fts_path[p->fts_pathlen] = '\0';

	if (p->fts_level == FTS_ROOTLEVEL)
		{
			if (!G2M_ISSET (sp, FTS_NOCHDIR)
			    && fchdir (sp->fts_rfd))
				{
					G2M_SET (sp, FTS_STOP);
					return NULL;
				}
		}
	else if (p->fts_flags & FTS_SYMFOLLOW)
		{
			if (!G2M_ISSET (sp, FTS_NOCHDIR)
			    && fchdir (p->fts_symfd))
				{
					saved_errno = errno;
					close (p->fts_symfd);
					errno = saved_errno;
					G2M_SET (sp, FTS_STOP);
					return NULL;
				}
			close (p->fts_symfd);
		}
	else if (!(p->fts_flags & FTS_DONTCHDIR)
		 && fts_safe_changedir (sp, p->fts_parent, -1, ".."))
		{
			G2M_SET (sp, FTS_STOP);
			return NULL;
		}
	p->fts_info = p->fts_errno ? FTS_ERR : FTS_DP;
	return p;
}

G2M_EXPORT FTSENT *
fts_children (FTS *sp, int instr)
{
	FTSENT *p;
	int fd;

	if (instr != 0 && instr != FTS_NAMEONLY)
		{
			errno = EINVAL;
			return NULL;
		}

	p = sp->fts_cur;
	errno = 0;

	if (p == NULL || G2M_ISSET (sp, FTS_STOP))
		return NULL;

	if (p->fts_info == FTS_INIT)
		return p->fts_link;

	if (p->fts_info != FTS_D)
		return NULL;

	if (sp->fts_child != NULL)
		{
			fts_lfree (sp->fts_child);
			/* fts_padjust() walks this list during the build;
			   a freed list must not stay reachable.  */
			sp->fts_child = NULL;
		}

	if (instr == FTS_NAMEONLY)
		{
			G2M_SET (sp, FTS_NAMEONLY);
			instr = FTS_BUILD_NAMES;
		}
	else
		instr = FTS_BUILD_CHILD;

	/* If this is a relative root and we have not entered it yet, we
	   must be able to get back to where we are now. */
	if (p->fts_level != FTS_ROOTLEVEL || p->fts_accpath[0] == '/'
	    || G2M_ISSET (sp, FTS_NOCHDIR))
		return sp->fts_child = fts_build (sp, instr);

	fd = open (".", O_RDONLY);
	if (fd < 0)
		return NULL;
	sp->fts_child = fts_build (sp, instr);
	if (fchdir (fd))
		{
			close (fd);
			return NULL;
		}
	close (fd);
	return sp->fts_child;
}

G2M_EXPORT int
fts_set (FTS *sp, FTSENT *p, int instr)
{
	(void) sp;

	if (instr != 0 && instr != FTS_AGAIN && instr != FTS_FOLLOW
	    && instr != FTS_NOINSTR && instr != FTS_SKIP
	    && instr != FTS_DEPTH)
		{
			errno = EINVAL;
			return 1;
		}
	p->fts_instr = (unsigned short) instr;
	return 0;
}
