/*
 * fts.h -- file tree traversal, matching the glibc public ABI for the
 * target architecture (x86-64 LP64 or i386 ILP32).
 *
 * The FTS/FTSENT layout follows the BSD-derived definition used by glibc.
 * Applications allocate neither structure themselves, but they do read the
 * FTSENT fields, so the layout is part of the ABI.
 *
 * Adapted from the GNU C Library's <io/fts.h>, which is itself derived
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
 * Copyright (c) 1989, 1993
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
#ifndef _FTS_H_
#define _FTS_H_

#include <stdint.h>
#include <sys/types.h>
#include <sys/stat.h>

#include "g2m-arch.h"

#ifndef __fts_stat_t
# define __fts_stat_t struct stat
#endif
#ifndef __fts_nlink_t
# define __fts_nlink_t nlink_t
#endif
#ifndef __fts_ino_t
# define __fts_ino_t ino_t
#endif
#ifndef __fts_length_t
# define __fts_length_t unsigned short
#endif
#ifndef __fts_number_t
/* glibc io/fts.h declares fts_number as long; on LP64 int64_t is the
   same 8-byte type, on ILP32 long is the ABI type (4 bytes). */
# if G2M_WORDSIZE == 64
#  define __fts_number_t int64_t
# else
#  define __fts_number_t long
# endif
#endif
#ifndef __fts_dev_t
# define __fts_dev_t dev_t
#endif
#ifndef __fts_level_t
# define __fts_level_t short
#endif

typedef struct
{
	struct _ftsent *fts_cur;	/* current node */
	struct _ftsent *fts_child;	/* linked list of children */
	struct _ftsent **fts_array;	/* sort array */
	dev_t fts_dev;			/* starting device number */
	char *fts_path;			/* path for this descent */
	int fts_rfd;			/* fd for the root */
	unsigned int fts_pathlen;	/* size of fts_path */
	unsigned int fts_nitems;	/* elements in the sort array */
	int (*fts_compar) (const struct _ftsent **,
			   const struct _ftsent **);	/* compare function */

#define FTS_COMFOLLOW	0x001	/* follow command-line symlinks */
#define FTS_LOGICAL	0x002	/* logical walk */
#define FTS_NOCHDIR	0x004	/* don't change directories */
#define FTS_NOSTAT	0x008	/* don't get stat information */
#define FTS_PHYSICAL	0x010	/* physical walk */
#define FTS_SEEDOT	0x020	/* return dot and dot-dot */
#define FTS_XDEV	0x040	/* don't cross devices */
#define FTS_WHITEOUT	0x080	/* return whiteout information */
#define FTS_OPTIONMASK	0x0ff	/* valid user option mask */

#define FTS_NAMEONLY	0x100	/* (private) child names only */
#define FTS_STOP	0x200	/* (private) unrecoverable error */
	int fts_options;		/* fts_open options, global flags */
} FTS;

typedef struct _ftsent
{
	struct _ftsent *fts_cycle;	/* cycle node */
	struct _ftsent *fts_parent;	/* parent directory */
	struct _ftsent *fts_link;	/* next file in directory */
	__fts_number_t fts_number;	/* local numeric value */
	void *fts_pointer;		/* local address value */
	char *fts_accpath;		/* access path */
	char *fts_path;			/* root path */
	int fts_errno;			/* errno for this node */
	int fts_symfd;			/* fd for symlink */
	__fts_length_t fts_pathlen;	/* strlen(fts_path) */
	__fts_length_t fts_namelen;	/* strlen(fts_name) */

	__fts_ino_t fts_ino;		/* inode */
	__fts_dev_t fts_dev;		/* device */
	__fts_nlink_t fts_nlink;		/* link count */

#define FTS_ROOTPARENTLEVEL	-1
#define FTS_ROOTLEVEL		0
	__fts_level_t fts_level;	/* depth (-1 to N) */

#define FTS_D		1		/* preorder directory */
#define FTS_DC		2		/* directory that causes cycles */
#define FTS_DEFAULT	3		/* none of the above */
#define FTS_DNR		4		/* unreadable directory */
#define FTS_DOT		5		/* dot or dot-dot */
#define FTS_DP		6		/* postorder directory */
#define FTS_ERR		7		/* error; errno is set */
#define FTS_F		8		/* regular file */
#define FTS_INIT	9		/* initialized only */
#define FTS_NS		10		/* stat(2) failed */
#define FTS_NSOK	11		/* no stat(2) requested */
#define FTS_SL		12		/* symbolic link */
#define FTS_SLNONE	13		/* symbolic link without target */
#define FTS_W		14		/* whiteout object */
	unsigned short fts_info;	/* user flags for FTSENT structure */

#define FTS_DONTCHDIR	0x01		/* don't chdir .. to the parent */
#define FTS_SYMFOLLOW	0x02		/* followed a symlink to get here */
#define FTS_ISW		0x04		/* this is a whiteout object */
	unsigned short fts_flags;	/* private flags for FTSENT structure */

#define FTS_AGAIN	1		/* read node again */
#define FTS_FOLLOW	2		/* follow symbolic link */
#define FTS_NOINSTR	3		/* no instructions */
#define FTS_SKIP	4		/* discard node */
/* Extension: stop descending at this node's depth (same effect as
   FTS_SKIP for a preorder directory). */
#define FTS_DEPTH	5
	unsigned short fts_instr;	/* fts_set() instructions */

	__fts_stat_t *fts_statp;	/* stat(2) information */
	char fts_name[1];		/* file name */
} FTSENT;

#ifdef __cplusplus
extern "C" {
#endif
FTSENT *fts_children (FTS *, int);
int fts_close (FTS *);
FTS *fts_open (char *const *, int,
	       int (*) (const FTSENT **, const FTSENT **));
FTSENT *fts_read (FTS *);
int fts_set (FTS *, FTSENT *, int);
#ifdef __cplusplus
}
#endif

#endif /* !_FTS_H_ */
