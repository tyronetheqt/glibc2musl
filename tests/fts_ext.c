/*
 * glibc-linked checks for the FTS options and control paths of
 * src/lib/fts.c that tests/fts.c does not reach: invalid options, an empty
 * root, FTS_SEEDOT/FTS_NOSTAT/FTS_COMFOLLOW, the comparator, fts_set()
 * instructions, error entries (FTS_NS, FTS_DNR, FTS_DC) and restoring the
 * working directory on fts_close.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

static char root[PATH_MAX];

static void path_of(char *out, size_t size, const char *rel)
{
	snprintf(out, size, "%s/%s", root, rel);
}

static int make_file(const char *rel)
{
	char p[PATH_MAX];
	int fd;

	path_of(p, sizeof p, rel);
	fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0600);
	if (fd < 0)
		return -1;
	close(fd);
	return 0;
}

static int make_dir(const char *rel)
{
	char p[PATH_MAX];

	path_of(p, sizeof p, rel);
	return mkdir(p, 0700);
}

static int make_link(const char *rel, const char *target)
{
	char p[PATH_MAX];

	path_of(p, sizeof p, rel);
	return symlink(target, p);
}

/* Plain recursive removal, independent of the code under test. */
static void rm_tree(const char *path)
{
	struct stat st;

	if (lstat(path, &st) != 0)
		return;
	if (S_ISDIR(st.st_mode)) {
		DIR *d = opendir(path);
		struct dirent *de;

		if (d != NULL) {
			while ((de = readdir(d)) != NULL) {
				char child[PATH_MAX];

				if (strcmp(de->d_name, ".") == 0 ||
				    strcmp(de->d_name, "..") == 0)
					continue;
				snprintf(child, sizeof child, "%s/%s", path,
					 de->d_name);
				rm_tree(child);
			}
			closedir(d);
		}
		chmod(path, 0700);
		rmdir(path);
	} else {
		unlink(path);
	}
}

static int setup_tree(void)
{
	char tmpl[] = "/tmp/g2m-fts-ext.XXXXXX";

	if (mkdtemp(tmpl) == NULL)
		return -1;
	strncpy(root, tmpl, sizeof root - 1);
	if (make_dir("dirA") || make_dir("dirA/sub") ||
	    make_file("dirA/sub/inner") || make_file("fileB") ||
	    make_file("dirA/zz") || make_file("dirA/aa") ||
	    make_link("linkToDir", "dirA") || make_link("fileLink", "fileB"))
		return -1;
	return 0;
}

/* ---- option validation and simple option effects ---- */

static void test_open_options(void)
{
	char *paths[] = { root, NULL };
	char *empty[] = { (char *)"", NULL };

	errno = 0;
	CHECK(fts_open(paths, FTS_PHYSICAL | 0x4000, NULL) == NULL);
	CHECK(errno == EINVAL);

	errno = 0;
	CHECK(fts_open(empty, FTS_PHYSICAL, NULL) == NULL);
	CHECK(errno == ENOENT);
}

static void test_seedot_nostat(void)
{
	char *paths[] = { root, NULL };
	FTS *ftsp = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR | FTS_SEEDOT |
			    FTS_NOSTAT, NULL);
	FTSENT *e;
	int dots = 0, nsok = 0, dirs = 0;

	CHECK(ftsp != NULL);
	if (ftsp == NULL)
		return;
	while ((e = fts_read(ftsp)) != NULL) {
		switch (e->fts_info) {
		case FTS_DOT:
			dots++;
			break;
		case FTS_NSOK:
			nsok++;
			break;
		case FTS_D:
		case FTS_DP:
			dirs++;
			break;
		default:
			break;
		}
	}
	/* "." and ".." for root, dirA and dirA/sub. */
	CHECK(dots == 6);
	CHECK(nsok >= 3); /* fileB, zz, aa, inner, links */
	CHECK(dirs >= 6);
	CHECK(fts_close(ftsp) == 0);
}

static void test_comfollow(void)
{
	char link[PATH_MAX];
	char *paths[] = { link, NULL };
	FTS *ftsp;
	FTSENT *e;

	path_of(link, sizeof link, "linkToDir");

	/* Physical without COMFOLLOW: the root is a symlink and is not
	 * descended. */
	ftsp = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
	CHECK(ftsp != NULL);
	if (ftsp != NULL) {
		e = fts_read(ftsp);
		CHECK(e != NULL && e->fts_info == FTS_SL);
		CHECK(fts_read(ftsp) == NULL);
		CHECK(fts_close(ftsp) == 0);
	}

	/* FTS_COMFOLLOW follows the command-line symlink. */
	ftsp = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR | FTS_COMFOLLOW,
			NULL);
	CHECK(ftsp != NULL);
	if (ftsp != NULL) {
		int saw_sub = 0;

		while ((e = fts_read(ftsp)) != NULL)
			if (strcmp(e->fts_name, "sub") == 0)
				saw_sub = 1;
		CHECK(saw_sub);
		CHECK(fts_close(ftsp) == 0);
	}
}

static int by_name(const FTSENT **a, const FTSENT **b)
{
	return strcmp((*a)->fts_name, (*b)->fts_name);
}

static void test_comparator(void)
{
	char file[PATH_MAX], dir[PATH_MAX];
	char *paths[] = { file, dir, NULL };
	FTS *ftsp;
	FTSENT *e, *child;

	path_of(file, sizeof file, "fileB");
	path_of(dir, sizeof dir, "dirA");
	ftsp = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, by_name);
	CHECK(ftsp != NULL);
	if (ftsp == NULL)
		return;
	/* Roots are sorted by the comparator: dirA before fileB. */
	e = fts_read(ftsp);
	CHECK(e != NULL && strcmp(e->fts_name, "dirA") == 0);
	/* Children of a directory handed out sorted as well. */
	child = fts_children(ftsp, 0);
	CHECK(child != NULL && strcmp(child->fts_name, "aa") == 0);
	if (child != NULL && child->fts_link != NULL)
		CHECK(strcmp(child->fts_link->fts_name, "sub") == 0);

	/* Drain the walk. */
	while ((e = fts_read(ftsp)) != NULL)
		;
	CHECK(fts_close(ftsp) == 0);
}

/* ---- fts_set instructions ---- */

static void test_set(void)
{
	char *paths[] = { root, NULL };
	FTS *ftsp = fts_open(paths, FTS_PHYSICAL, NULL);
	FTSENT *e;
	int saw_inner = 0, again = 0, follow_dir = 0;

	CHECK(ftsp != NULL);
	if (ftsp == NULL)
		return;
	while ((e = fts_read(ftsp)) != NULL) {
		if (e->fts_info == FTS_D &&
		    strcmp(e->fts_name, "dirA") == 0) {
			CHECK(fts_set(ftsp, e, FTS_SKIP) == 0);
			continue;
		}
		if (e->fts_info == FTS_F &&
		    strcmp(e->fts_name, "fileB") == 0) {
			if (again == 0) {
				again = 1;
				CHECK(fts_set(ftsp, e, FTS_AGAIN) == 0);
			} else {
				again = 2;
			}
			continue;
		}
		if (e->fts_info == FTS_SL &&
		    strcmp(e->fts_name, "linkToDir") == 0 && !follow_dir) {
			follow_dir = 1;
			CHECK(fts_set(ftsp, e, FTS_FOLLOW) == 0);
			continue;
		}
		if (follow_dir == 1 &&
		    strcmp(e->fts_name, "linkToDir") == 0 &&
		    e->fts_info == FTS_D)
			follow_dir = 2;
		if (strcmp(e->fts_name, "inner") == 0)
			saw_inner = 1;
	}
	CHECK(again == 2); /* fileB was reported twice */
	CHECK(follow_dir == 2); /* the symlink was re-reported as a dir */
	CHECK(saw_inner); /* followed dir was descended */
	CHECK(fts_close(ftsp) == 0);

	/* dirA is skipped before its children when FTS_SKIP is honoured. */
	ftsp = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
	CHECK(ftsp != NULL);
	if (ftsp != NULL) {
		int skipped = 0, saw_child = 0;

		while ((e = fts_read(ftsp)) != NULL) {
			if (e->fts_info == FTS_D &&
			    strcmp(e->fts_name, "dirA") == 0) {
				CHECK(fts_set(ftsp, e, FTS_SKIP) == 0);
				skipped = 1;
				continue;
			}
			if (skipped && e->fts_level > 1 &&
			    strcmp(e->fts_parent->fts_name, "dirA") == 0)
				saw_child = 1;
		}
		CHECK(skipped && !saw_child);
		CHECK(fts_close(ftsp) == 0);
	}

	/* Invalid instructions are rejected without touching the entry. */
	ftsp = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
	CHECK(ftsp != NULL);
	if (ftsp != NULL) {
		e = fts_read(ftsp);
		CHECK(e != NULL);
		errno = 0;
		CHECK(fts_set(ftsp, e, 12345) == 1);
		CHECK(errno == EINVAL);
		CHECK(fts_close(ftsp) == 0);
	}
}

/* ---- error entries ---- */

static void test_errors(void)
{
	char missing[] = "/nonexistent/g2m-fts-ext";
	char *mpaths[] = { missing, NULL };
	char *paths[] = { root, NULL };
	FTS *ftsp;
	FTSENT *e;
	int errs = 0;

	ftsp = fts_open(mpaths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
	CHECK(ftsp != NULL);
	if (ftsp != NULL) {
		while ((e = fts_read(ftsp)) != NULL) {
			if (e->fts_info == FTS_NS) {
				errs++;
				CHECK(e->fts_errno == ENOENT);
			}
		}
		CHECK(errs == 1);
		CHECK(fts_close(ftsp) == 0);
	}

	/* An unreadable directory is reported as FTS_DNR. */
	{
		char p[PATH_MAX];

		path_of(p, sizeof p, "dirA/sub");
		CHECK(chmod(p, 0) == 0);
		ftsp = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
		CHECK(ftsp != NULL);
		if (ftsp != NULL) {
			int dnr = 0;

			while ((e = fts_read(ftsp)) != NULL) {
				if (e->fts_info == FTS_DNR) {
					dnr++;
					CHECK(e->fts_errno == EACCES);
				}
			}
			CHECK(dnr == 1);
			CHECK(fts_close(ftsp) == 0);
		}
		CHECK(chmod(p, 0700) == 0);
	}

	/* A symlink loop is reported as FTS_DC in logical mode. */
	{
		char loop[PATH_MAX];

		path_of(loop, sizeof loop, "dirA/sub/up");
		CHECK(symlink(root, loop) == 0);
		ftsp = fts_open(paths, FTS_LOGICAL, NULL);
		CHECK(ftsp != NULL);
		if (ftsp != NULL) {
			int dc = 0;

			while ((e = fts_read(ftsp)) != NULL)
				if (e->fts_info == FTS_DC)
					dc++;
			CHECK(dc >= 1);
			CHECK(fts_close(ftsp) == 0);
		}
		unlink(loop);
	}
}

/* A physical walk without FTS_NOCHDIR changes directory and restores it. */
static void test_cwd_restore(void)
{
	char before[PATH_MAX], after[PATH_MAX];
	char *paths[] = { root, NULL };
	FTS *ftsp;

	CHECK(getcwd(before, sizeof before) != NULL);
	ftsp = fts_open(paths, FTS_PHYSICAL, NULL);
	CHECK(ftsp != NULL);
	if (ftsp != NULL) {
		while (fts_read(ftsp) != NULL)
			;
		CHECK(fts_close(ftsp) == 0);
	}
	CHECK(getcwd(after, sizeof after) != NULL);
	CHECK(strcmp(before, after) == 0);
}

int main(void)
{
	if (setup_tree() != 0) {
		perror("setup fts fixture");
		return 1;
	}
	test_open_options();
	test_seedot_nostat();
	test_comfollow();
	test_comparator();
	test_set();
	test_errors();
	test_cwd_restore();
	rm_tree(root);

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("fts_ext OK");
	return 0;
}
