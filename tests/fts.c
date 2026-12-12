/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __i386__
/* glibc i386's caller-visible FTS/FTSENT layout (the shim asserts the same
   numbers on its side). */
_Static_assert(sizeof(FTS) == 44, "glibc i386 FTS");
_Static_assert(sizeof(FTSENT) == 72, "glibc i386 FTSENT");
_Static_assert(__builtin_offsetof(FTSENT, fts_number) == 12, "fts_number");
_Static_assert(__builtin_offsetof(FTSENT, fts_ino) == 40, "fts_ino");
_Static_assert(__builtin_offsetof(FTSENT, fts_statp) == 64, "fts_statp");
_Static_assert(__builtin_offsetof(FTSENT, fts_name) == 68, "fts_name");
#endif

#define DEEP_DEPTH 60

/* Does LIST contain exactly the COUNT expected names and nothing else? */
static int child_names(FTSENT *list, const char *const *expected, size_t count)
{
	FTSENT *p;
	size_t seen = 0;

	for (p = list; p; p = p->fts_link) {
		size_t i;

		for (i = 0; i < count; i++)
			if (strcmp(p->fts_name, expected[i]) == 0)
				break;
		if (i == count)
			return 0;
		seen++;
	}
	return seen == count;
}

/* Deep traversal in FTS_LOGICAL mode, with fts_children() in both its
 * name-only and stat'ing forms.  A symlink to a regular file must be reported
 * as a file, not as a symlink, and a dangling one as FTS_SLNONE. */
static int test_logical_deep(void)
{
	char root[] = "/tmp/g2m-fts-deep.XXXXXX";
	char deep[1024];
	char path[1200];
	char *paths[] = { root, NULL };
	const char *root_children[] = { "d00", "plain", "plain-link", "dangling" };
	FTS *ftsp = NULL;
	FTSENT *e;
	int fd, i, status = 1;
	int dirs = 0, files = 0, slnone = 0, max_level = -1;
	int names_only = 0, deep_children = 0, deep_leaf = 0;

	if (!mkdtemp(root)) {
		perror("mkdtemp deep");
		return 1;
	}
	strcpy(deep, root);
	for (i = 0; i < DEEP_DEPTH; i++) {
		size_t len = strlen(deep);

		if (snprintf(deep + len, sizeof deep - len, "/d%02d", i)
				>= (int)(sizeof deep - len)) {
			fprintf(stderr, "deep path does not fit\n");
			goto cleanup;
		}
		if (mkdir(deep, 0700) != 0) {
			perror("mkdir deep");
			goto cleanup;
		}
	}
	snprintf(path, sizeof path, "%s/leaf", deep);
	fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (fd < 0) {
		perror("create leaf");
		goto cleanup;
	}
	close(fd);
	snprintf(path, sizeof path, "%s/plain", root);
	fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (fd < 0) {
		perror("create plain");
		goto cleanup;
	}
	close(fd);
	snprintf(path, sizeof path, "%s/plain-link", root);
	if (symlink("plain", path) != 0) {
		perror("symlink plain");
		goto cleanup;
	}
	snprintf(path, sizeof path, "%s/dangling", root);
	if (symlink("missing", path) != 0) {
		perror("symlink dangling");
		goto cleanup;
	}

	ftsp = fts_open(paths, FTS_LOGICAL | FTS_NOCHDIR, NULL);
	if (!ftsp) {
		perror("fts_open logical");
		goto cleanup;
	}
	errno = 0;
	while ((e = fts_read(ftsp)) != NULL) {
		if (e->fts_pathlen != strlen(e->fts_path)) {
			fprintf(stderr, "logical pathlen mismatch at level %d\n",
				e->fts_level);
			goto cleanup;
		}
		if (e->fts_level > max_level)
			max_level = e->fts_level;
		switch (e->fts_info) {
		case FTS_D:
			dirs++;
			if (e->fts_level == FTS_ROOTLEVEL) {
				if (!child_names(fts_children(ftsp, FTS_NAMEONLY),
						 root_children, 4)) {
					fprintf(stderr, "unexpected root children (names only)\n");
					goto cleanup;
				}
				names_only = 1;
			}
			if (e->fts_level == DEEP_DEPTH) {
				FTSENT *c = fts_children(ftsp, 0);

				if (!c || c->fts_link ||
				    strcmp(c->fts_name, "leaf") != 0 ||
				    c->fts_info != FTS_F) {
					fprintf(stderr, "unexpected deep children\n");
					goto cleanup;
				}
				deep_children = 1;
			}
			break;
		case FTS_DP:
			dirs++;
			break;
		case FTS_F:
			files++;
			if (e->fts_level == DEEP_DEPTH + 1 &&
			    e->fts_pathlen > 256)
				deep_leaf = 1;
			break;
		case FTS_SLNONE:
			slnone++;
			break;
		default:
			fprintf(stderr, "unexpected logical entry type %u at level %d\n",
				e->fts_info, e->fts_level);
			goto cleanup;
		}
	}
	if (errno) {
		perror("fts_read logical");
		goto cleanup;
	}
	if (dirs != 2 * (DEEP_DEPTH + 1)) {
		fprintf(stderr, "logical dir count: got %d\n", dirs);
		goto cleanup;
	}
	if (files != 3 || slnone != 1) {
		fprintf(stderr, "logical file/symlink counts: files=%d slnone=%d\n",
			files, slnone);
		goto cleanup;
	}
	if (max_level != DEEP_DEPTH + 1) {
		fprintf(stderr, "logical max level: got %d\n", max_level);
		goto cleanup;
	}
	if (!names_only || !deep_children || !deep_leaf) {
		fprintf(stderr, "logical coverage: children=%d/%d deep-leaf=%d\n",
			names_only, deep_children, deep_leaf);
		goto cleanup;
	}
	status = 0;

cleanup:
	if (ftsp && fts_close(ftsp) != 0)
		status = 1;
	snprintf(path, sizeof path, "%s/plain", root);
	unlink(path);
	snprintf(path, sizeof path, "%s/plain-link", root);
	unlink(path);
	snprintf(path, sizeof path, "%s/dangling", root);
	unlink(path);
	snprintf(path, sizeof path, "%s/leaf", deep);
	unlink(path);
	while (strlen(deep) > strlen(root)) {
		char *slash;

		rmdir(deep);
		slash = strrchr(deep, '/');
		if (!slash)
			break;
		*slash = '\0';
	}
	rmdir(root);
	return status;
}

/* An empty argv is outside the documented contract, but it must not
 * crash: fts_read() ends the walk and fts_children() has nothing to
 * report once the cursor is gone. */
static int test_empty_argv(void)
{
	char *empty[] = { NULL };
	FTS *ftsp = fts_open(empty, FTS_PHYSICAL, NULL);

	if (!ftsp) {
		perror("fts_open empty");
		return 1;
	}
	if (fts_read(ftsp) != NULL) {
		fprintf(stderr, "fts_read on empty argv returned an entry\n");
		fts_close(ftsp);
		return 1;
	}
	if (fts_children(ftsp, 0) != NULL) {
		fprintf(stderr, "fts_children after end returned an entry\n");
		fts_close(ftsp);
		return 1;
	}
	if (fts_close(ftsp) != 0) {
		perror("fts_close empty");
		return 1;
	}
	return 0;
}

/*
 * nftw64 must hand the callback glibc's FTW_* values (FTW_D=1, FTW_F=0,
 * FTW_DP=5), not musl's (FTW_D=2, FTW_F=1, FTW_DP=6).  With musl's
 * numbering a directory is reported as glibc's FTW_F, which made
 * pressure-vessel's pv_cheap_tree_copy() abort with
 * `"<path>" is not a directory`.
 */
static struct {
	int d, f, dp, other;
} nftw_seen;

static int nftw_count_cb(const char *path, const struct stat64 *st, int flag,
			 struct FTW *info)
{
	(void)path;
	(void)st;
	(void)info;
	switch (flag) {
	case FTW_D:
		nftw_seen.d++;
		break;
	case FTW_F:
		nftw_seen.f++;
		break;
	case FTW_DP:
		nftw_seen.dp++;
		break;
	default:
		nftw_seen.other++;
		break;
	}
	return 0;
}

static int ftw_count_cb(const char *path, const struct stat64 *st, int flag)
{
	(void)path;
	(void)st;
	switch (flag) {
	case FTW_D:
		nftw_seen.d++;
		break;
	case FTW_F:
		nftw_seen.f++;
		break;
	case FTW_DP:
		nftw_seen.dp++;
		break;
	default:
		nftw_seen.other++;
		break;
	}
	return 0;
}

static int check_nftw_counts(const char *what, int d, int f, int dp)
{
	if (nftw_seen.d == d && nftw_seen.f == f && nftw_seen.dp == dp
	    && nftw_seen.other == 0)
		return 0;
	fprintf(stderr, "%s: D=%d F=%d DP=%d other=%d (want D=%d F=%d DP=%d)\n",
		what, nftw_seen.d, nftw_seen.f, nftw_seen.dp, nftw_seen.other,
		d, f, dp);
	return 1;
}

static int test_nftw_constants(void)
{
	char root[] = "/tmp/g2m-nftw.XXXXXX";
	char sub[sizeof root + sizeof "/sub"];
	char file[sizeof sub + sizeof "/file"];
	int fd, status = 1;

	if (!mkdtemp(root)) {
		perror("mkdtemp nftw");
		return 1;
	}
	snprintf(sub, sizeof sub, "%s/sub", root);
	snprintf(file, sizeof file, "%s/file", sub);
	if (mkdir(sub, 0700) != 0) {
		perror("mkdir nftw");
		goto cleanup;
	}
	fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (fd < 0) {
		perror("create nftw fixture");
		goto cleanup;
	}
	close(fd);

	memset(&nftw_seen, 0, sizeof nftw_seen);
	if (nftw64(root, nftw_count_cb, 10, FTW_PHYS) != 0) {
		perror("nftw64");
		goto cleanup;
	}
	if (check_nftw_counts("nftw64", 2, 1, 0))
		goto cleanup;

	memset(&nftw_seen, 0, sizeof nftw_seen);
	if (nftw64(root, nftw_count_cb, 10, FTW_PHYS | FTW_DEPTH) != 0) {
		perror("nftw64 depth");
		goto cleanup;
	}
	if (check_nftw_counts("nftw64 depth", 0, 1, 2))
		goto cleanup;

	memset(&nftw_seen, 0, sizeof nftw_seen);
	if (nftw(root,
		 (int (*)(const char *, const struct stat *, int, struct FTW *))
		 nftw_count_cb, 10, FTW_PHYS) != 0) {
		perror("nftw");
		goto cleanup;
	}
	if (check_nftw_counts("nftw", 2, 1, 0))
		goto cleanup;

	memset(&nftw_seen, 0, sizeof nftw_seen);
	if (ftw64(root, ftw_count_cb, 10) != 0) {
		perror("ftw64");
		goto cleanup;
	}
	if (check_nftw_counts("ftw64", 2, 1, 0))
		goto cleanup;

	status = 0;
cleanup:
	unlink(file);
	rmdir(sub);
	rmdir(root);
	return status;
}

int main(void)
{
	char root[] = "/tmp/g2m-fts.XXXXXX";
	char file[sizeof root + sizeof "/file"];
	char *paths[] = { root, NULL };
	const char *root_name = strrchr(root, '/') + 1;
	const char *names[] = { root_name, "file", root_name };
	const unsigned short types[] = { FTS_D, FTS_F, FTS_DP };
	const short levels[] = { FTS_ROOTLEVEL, FTS_ROOTLEVEL + 1, FTS_ROOTLEVEL };
	FTS *ftsp;
	FTSENT *e;
	int fd, status = 1;
	size_t n = 0;

	if (!mkdtemp(root)) {
		perror("mkdtemp");
		return 1;
	}
	snprintf(file, sizeof file, "%s/file", root);
	fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (fd < 0) {
		perror("create FTS fixture");
		goto cleanup;
	}
	close(fd);

	ftsp = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
	if (!ftsp) {
		perror("fts_open");
		goto cleanup;
	}
	errno = 0;
	while ((e = fts_read(ftsp)) != NULL) {
		if (n >= sizeof types / sizeof types[0] || e->fts_info != types[n] ||
		    e->fts_level != levels[n] || e->fts_pathlen != strlen(e->fts_path) ||
		    e->fts_namelen != strlen(names[n]) || strcmp(e->fts_name, names[n])) {
			fprintf(stderr, "unexpected FTS entry %zu: type=%u level=%d\n",
				n, e->fts_info, e->fts_level);
			break;
		}
		n++;
	}
	if (!e && errno)
		perror("fts_read");
	else if (!e && n == sizeof types / sizeof types[0])
		status = 0;
	else if (!e)
		fprintf(stderr, "short FTS traversal: %zu entries\n", n);
	if (fts_close(ftsp) != 0) {
		perror("fts_close");
		status = 1;
	}

cleanup:
	unlink(file);
	rmdir(root);
	if (status == 0)
		status = test_logical_deep();
	if (status == 0)
		status = test_empty_argv();
	if (status == 0)
		status = test_nftw_constants();
	if (status == 0)
		puts("fts OK");
	return status;
}
