/*
 * glibc-linked checks for the FTS/Ftw paths of src/lib/fts.c that
 * tests/fts.c and tests/fts_ext.c do not reach:
 *
 *  - fts path-buffer growth and entry adjustment on a tree whose full paths
 *    exceed the initial buffer, in both chdir and FTS_NOCHDIR modes;
 *  - fts_sort with enough siblings to leave the small-list insertion sort;
 *  - fts_children() with and without the FTS_NOSTAT instruction;
 *  - logical-mode dangling symlinks and symlink loops;
 *  - nftw() argument validation, FTW_PHYS/FTW_DEPTH/FTW_ACTIONRETVAL,
 *    FTW_DNR/FTW_NS/FTW_SL/FTW_SLN classification, callback abort values,
 *    cycle cutting and trailing-slash stripping;
 *  - ftw()'s public wrapper.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <fts.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n",\
				__FILE__, __LINE__, #cond, errno,	\
				strerror(errno));			\
			failures++;					\
		}							\
	} while (0)

#define CHECK_EQ(what, got, want)					\
	do {								\
		long long g_ = (long long)(got), w_ = (long long)(want);	\
		if (g_ != w_) {						\
			fprintf(stderr,					\
				"FAIL %s:%d: %s: got %lld, want %lld\n",\
				__FILE__, __LINE__, what, g_, w_);	\
			failures++;					\
		}							\
	} while (0)

static char root[PATH_MAX];

static int make_root(void)
{
	snprintf(root, sizeof root, "/tmp/g2m-ftsxtra.XXXXXX");
	return mkdtemp(root) != NULL;
}

static void path_of(char *out, size_t size, const char *rel)
{
	snprintf(out, size, "%s/%s", root, rel);
}

static int make_dir(const char *rel)
{
	char p[PATH_MAX];

	path_of(p, sizeof p, rel);
	return mkdir(p, 0700);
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

static int make_link(const char *rel, const char *target)
{
	char p[PATH_MAX];

	path_of(p, sizeof p, rel);
	return symlink(target, p);
}

static void rm_tree(const char *path)
{
	struct stat st;

	if (lstat(path, &st) != 0)
		return;
	if (S_ISDIR(st.st_mode)) {
		DIR *d = opendir(path);
		struct dirent *de;

		if (d) {
			while ((de = readdir(d)) != NULL) {
				char child[PATH_MAX];

				if (!strcmp(de->d_name, ".") ||
				    !strcmp(de->d_name, ".."))
					continue;
				snprintf(child, sizeof child, "%s/%s", path,
					 de->d_name);
				rm_tree(child);
			}
			closedir(d);
		}
		rmdir(path);
	} else {
		unlink(path);
	}
}

static int by_name(const FTSENT **a, const FTSENT **b)
{
	return strcmp((*a)->fts_name, (*b)->fts_name);
}

static void test_fts_growth(void)
{
	char buf[PATH_MAX];
	char longname[201];
	char nested[PATH_MAX];
	char *paths[2];
	FTS *ftsp;
	FTSENT *e;
	int made = 0, i, entries = 0, saw_deep = 0;
	int nochdir_entries = 0;
	size_t len = 0;

	CHECK(make_root());
	memset(longname, 'd', sizeof longname - 1);
	longname[sizeof longname - 1] = 0;
	snprintf(nested, sizeof nested, "%s", root);
	for (i = 0; i < 14; i++) {
		snprintf(nested + strlen(nested),
			 sizeof nested - strlen(nested), "/%s", longname);
		if (mkdir(nested, 0700) != 0)
			break;
		made++;
	}
	CHECK_EQ("deep dirs made", made, 14);
	snprintf(buf, sizeof buf, "%s/file", nested);
	if (made == 14) {
		int fd = open(buf, O_CREAT | O_WRONLY, 0600);

		CHECK(fd >= 0);
		if (fd >= 0)
			close(fd);
	}

	/* Many siblings so fts_sort leaves the insertion-sort threshold. */
	for (i = 0; i < 48; i++) {
		char rel[32];

		snprintf(rel, sizeof rel, "sib%02d", i);
		CHECK(make_file(rel) == 0);
	}

	paths[0] = root;
	paths[1] = NULL;

	/* chdir mode: fts_accpath is relative, fts_path is absolute. */
	ftsp = fts_open(paths, FTS_PHYSICAL, by_name);
	CHECK(ftsp != NULL);
	if (ftsp) {
		char prev[256] = "";
		int sorted = 1;

		while ((e = fts_read(ftsp)) != NULL) {
			entries++;
			if (e->fts_info == FTS_F && e->fts_level == 1) {
				/* fts_name may not outlive the next
				   fts_read(), so compare a copy. */
				if (strcmp(prev, e->fts_name) > 0)
					sorted = 0;
				snprintf(prev, sizeof prev, "%s", e->fts_name);
			}
			if (e->fts_info == FTS_F && e->fts_level == 15) {
				len = strlen(e->fts_path);
				saw_deep = 1;
			}
			if (e->fts_path[0] != '/')
				CHECK(0);
		}
		CHECK_EQ("fts_close", fts_close(ftsp), 0);
		CHECK_EQ("sorted siblings", sorted, 1);
		CHECK_EQ("deep file seen", saw_deep, 1);
		CHECK(len > 2000);
	}
	CHECK(entries > 60);

	/* FTS_NOCHDIR mode: the same tree through the path-copy branch. */
	ftsp = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR | FTS_NOSTAT, NULL);
	CHECK(ftsp != NULL);
	if (ftsp) {
		while ((e = fts_read(ftsp)) != NULL) {
			nochdir_entries++;
			CHECK(e->fts_path[0] == '/');
			if (e->fts_info == FTS_F)
				CHECK(e->fts_statp != NULL
				      || e->fts_info == FTS_NSOK);
		}
		CHECK_EQ("fts_close nochdir", fts_close(ftsp), 0);
	}
	CHECK(nochdir_entries > 60);

	rm_tree(root);
}

static void test_fts_children_logical(void)
{
	char *paths[2];
	FTS *ftsp;
	FTSENT *e, *list, *p;
	int files = 0;

	CHECK(make_root());
	CHECK(make_dir("dir") == 0);
	CHECK(make_file("dir/a") == 0);
	CHECK(make_file("dir/b") == 0);
	CHECK(make_file("dir/c") == 0);
	/* dangling symlink and a symlink loop, followed logically */
	CHECK(make_link("dir/dangling", "/nonexistent/g2m") == 0);
	CHECK(make_link("dir/loop", "loop") == 0);
	CHECK(make_link("dir/selfdir", ".") == 0);

	paths[0] = root;
	paths[1] = NULL;
	ftsp = fts_open(paths, FTS_LOGICAL | FTS_NOCHDIR, NULL);
	CHECK(ftsp != NULL);
	if (ftsp) {
		int saw_slnone = 0, saw_dir = 0;

		while ((e = fts_read(ftsp)) != NULL) {
			if (e->fts_info == FTS_SLNONE)
				saw_slnone++;
			if (e->fts_info == FTS_D && e->fts_level == 2)
				saw_dir++;
			if (e->fts_info == FTS_D && e->fts_level == 1) {
				/* children of the first directory */
				list = fts_children(ftsp, 0);
				for (p = list; p; p = p->fts_link)
					if (p->fts_info == FTS_F
					    || p->fts_info == FTS_SL
					    || p->fts_info == FTS_SLNONE)
						files++;
				/* FTS_NAMEONLY skips the stat work. */
				list = fts_children(ftsp, FTS_NAMEONLY);
				CHECK(list != NULL);
				for (p = list; p; p = p->fts_link)
					CHECK(p->fts_info == FTS_NSOK);
				/* A second call with instr 0 rebuilds the
				   list after the FTS_NAMEONLY one. */
				CHECK(fts_children(ftsp, 0) != NULL);
			}
		}
		CHECK_EQ("fts_close logical", fts_close(ftsp), 0);
		/* glibc reports both the dangling link and the ELOOP loop as
		   FTS_SLNONE under FTS_LOGICAL. */
		CHECK_EQ("dangling symlink", saw_slnone, 2);
		/* The "." loop is cut: it is reported once, not walked. */
		CHECK(saw_dir <= 1);
		CHECK(files >= 3);
	}
	rm_tree(root);
}

/* nftw bookkeeping */
static int nftw_dirs, nftw_files, nftw_dp, nftw_sl, nftw_sln, nftw_ns;
static int nftw_dnr, nftw_aborts, nftw_maxlevel;
static int nftw_skip_subtree, nftw_skip_siblings, nftw_stop;
static int nftw_action_mode;
static int nftw_action_kind;
static int nftw_abort_mode;
static int nftw_hidden;
static int nftw_asib_files;

static int nftw_cb(const char *path, const struct stat *st, int flag,
		   struct FTW *info)
{
	(void)path;
	(void)st;
	if (info->level > nftw_maxlevel)
		nftw_maxlevel = info->level;
	switch (flag) {
	case FTW_D:
		nftw_dirs++;
		break;
	case FTW_DP:
		nftw_dp++;
		break;
	case FTW_F:
		nftw_files++;
		break;
	case FTW_SL:
		nftw_sl++;
		break;
	case FTW_SLN:
		nftw_sln++;
		break;
	case FTW_NS:
		nftw_ns++;
		break;
	case FTW_DNR:
		nftw_dnr++;
		break;
	default:
		break;
	}
	if (flag == FTW_F && strstr(path, "/askip/hidden"))
		nftw_hidden++;
	if (flag == FTW_F && strstr(path, "/asibs/"))
		nftw_asib_files++;
	if (nftw_action_mode) {
		if (nftw_action_kind == 1 && flag == FTW_D
		    && strstr(path, "/askip")) {
			nftw_skip_subtree++;
			return FTW_SKIP_SUBTREE;
		}
		if (nftw_action_kind == 2 && flag == FTW_F
		    && strstr(path, "/asibs/s1")) {
			nftw_skip_siblings++;
			return FTW_SKIP_SIBLINGS;
		}
		if (nftw_action_kind == 3 && flag == FTW_F
		    && strstr(path, "/astop/stopfile")) {
			nftw_stop++;
			return FTW_STOP;
		}
		return FTW_CONTINUE;
	}
	if (nftw_abort_mode && strstr(path, "/abort") && flag == FTW_F)
		return 42;
	return 0;
}

static void nftw_reset(void)
{
	nftw_dirs = nftw_files = nftw_dp = nftw_sl = nftw_sln = nftw_ns = 0;
	nftw_dnr = nftw_aborts = nftw_maxlevel = 0;
	nftw_skip_subtree = nftw_skip_siblings = nftw_stop = 0;
	nftw_action_mode = 0;
	nftw_action_kind = 0;
	nftw_abort_mode = 0;
	nftw_hidden = 0;
	nftw_asib_files = 0;
}

static int ftw_cb(const char *path, const struct stat *st, int flag)
{
	(void)path;
	(void)st;
	(void)flag;
	nftw_aborts++;
	return 0;
}

static void test_nftw(void)
{
	char p[PATH_MAX];
	struct stat st;
	int r;

	CHECK(make_root());
	CHECK(make_dir("d") == 0);
	CHECK(make_file("d/f") == 0);
	CHECK(make_dir("d/sub") == 0);
	CHECK(make_file("d/sub/g") == 0);
	CHECK(make_dir("skipme") == 0);
	CHECK(make_file("skipme/hidden") == 0);
	/* A dedicated subtree keeps the FTW_ACTIONRETVAL instructions from
	   cutting each other's walk short. */
	CHECK(make_dir("askip") == 0);
	CHECK(make_dir("askip/sub") == 0);
	CHECK(make_file("askip/hidden") == 0);
	CHECK(make_file("askip/sub/alsohidden") == 0);
	CHECK(make_dir("asibs") == 0);
	CHECK(make_file("asibs/s1") == 0);
	CHECK(make_file("asibs/s2") == 0);
	CHECK(make_file("asibs/s3") == 0);
	CHECK(make_dir("astop") == 0);
	CHECK(make_file("astop/stopfile") == 0);
	CHECK(make_file("sib0") == 0);
	CHECK(make_file("sib1") == 0);
	CHECK(make_file("sib2") == 0);
	CHECK(make_file("stop") == 0);
	CHECK(make_file("abort") == 0);
	CHECK(make_link("d/goodlink", "sub") == 0);
	CHECK(make_link("d/badlink", "/nonexistent/g2m") == 0);
	CHECK(make_link("d/loop", "loop") == 0);
	CHECK(make_dir("locked") == 0);
	CHECK(make_file("locked/secret") == 0);
	path_of(p, sizeof p, "locked");
	CHECK(chmod(p, 0) == 0);

	/* Argument validation. */
	errno = 0;
	CHECK_EQ("nftw(NULL)", nftw(NULL, nftw_cb, 8, 0), -1);
	CHECK_EQ("nftw(NULL) errno", errno, EFAULT);
	errno = 0;
	CHECK_EQ("nftw(empty)", nftw("", nftw_cb, 8, 0), -1);
	CHECK_EQ("nftw(empty) errno", errno, ENOENT);
	errno = 0;
	CHECK_EQ("nftw(bad flags)", nftw(root, nftw_cb, 8, 0x4000), -1);
	CHECK_EQ("nftw(bad flags) errno", errno, EINVAL);
	errno = 0;
	CHECK_EQ("nftw(missing)", nftw("/nonexistent/g2m", nftw_cb, 8, 0),
		 -1);
	CHECK_EQ("nftw(missing) errno", errno, ENOENT);

	/* Physical walk: symlinks are FTW_SL, unreadable dir is FTW_DNR. */
	nftw_reset();
	CHECK_EQ("nftw phys", nftw(root, nftw_cb, 8, FTW_PHYS), 0);
	CHECK_EQ("phys sl", nftw_sl, 3); /* goodlink, badlink, loop */
	CHECK_EQ("phys dnr", nftw_dnr, 1);
	CHECK(nftw_dirs >= 3);
	CHECK(nftw_files >= 8);

	/* Depth-first: directories are reported as FTW_DP after contents. */
	nftw_reset();
	CHECK_EQ("nftw depth", nftw(root, nftw_cb, 8, FTW_DEPTH),
		 0);
	CHECK_EQ("depth D", nftw_dirs, 0);
	CHECK(nftw_dp >= 3);

	/* Logical walk: dangling link is FTW_SLN, loop is FTW_NS. */
	nftw_reset();
	CHECK_EQ("nftw logical", nftw(root, nftw_cb, 8, 0), 0);
	CHECK_EQ("logical sln", nftw_sln, 1);
	CHECK(nftw_ns >= 1);

	/* Callback abort value stops the walk and is returned. */
	nftw_reset();
	nftw_abort_mode = 1;
	{
		char dir[] = "/tmp/g2m-nftw-abort.XXXXXX";

		CHECK(mkdtemp(dir) != NULL);
		snprintf(p, sizeof p, "%s/abort", dir);
		{
			int fd = open(p, O_CREAT | O_WRONLY, 0600);

			CHECK(fd >= 0);
			if (fd >= 0)
				close(fd);
		}
		CHECK_EQ("nftw abort", nftw(dir, nftw_cb, 8, 0), 42);
		unlink(p);
		rmdir(dir);
	}

	/* FTW_ACTIONRETVAL: each instruction in its own walk. */
	nftw_reset();
	nftw_action_mode = 1;
	nftw_action_kind = 1;
	CHECK_EQ("nftw action skip subtree",
		 nftw(root, nftw_cb, 8, FTW_ACTIONRETVAL), 0);
	CHECK_EQ("skip subtree returned", nftw_skip_subtree, 1);
	CHECK_EQ("skip subtree content", nftw_hidden, 0);
	nftw_reset();
	nftw_action_mode = 1;
	nftw_action_kind = 2;
	CHECK_EQ("nftw action skip siblings",
		 nftw(root, nftw_cb, 8, FTW_ACTIONRETVAL), 0);
	CHECK_EQ("skip siblings returned", nftw_skip_siblings, 1);
	CHECK_EQ("only one sibling visited", nftw_asib_files, 1);
	nftw_reset();
	nftw_action_mode = 1;
	nftw_action_kind = 3;
	CHECK_EQ("nftw action stop", nftw(root, nftw_cb, 8,
					FTW_ACTIONRETVAL), FTW_STOP);
	CHECK_EQ("stop returned", nftw_stop, 1);

	/* Trailing slashes are stripped before the root is reported. */
	nftw_reset();
	snprintf(p, sizeof p, "%s///", root);
	CHECK_EQ("nftw trailing slash", nftw(p, nftw_cb, 8, FTW_PHYS), 0);
	CHECK(nftw_dirs >= 1);

	/* ftw() is the public wrapper without flags. */
	nftw_reset();
	CHECK_EQ("ftw", ftw(root, ftw_cb, 8), 0);
	CHECK(nftw_aborts > 5);

	path_of(p, sizeof p, "locked");
	CHECK(chmod(p, 0700) == 0);
	rm_tree(root);
}

int main(void)
{
	test_fts_growth();
	test_fts_children_logical();
	test_nftw();

	printf("fts_nftw_extra: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
