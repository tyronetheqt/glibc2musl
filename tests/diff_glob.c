/*
 * Differential glob/fnmatch ABI check.
 *
 * A private directory tree is created under $TMPDIR and every glob() result
 * path is normalised by replacing the tree prefix with "$T", so the
 * transcript is deterministic.  fnmatch() cases cover the flag
 * combinations glibc defines.  The expected transcript was recorded from
 * glibc 2.41 on x86-64 in the C locale.
 *
 * GLOB_ALTDIRFUNC is a documented deliberate difference: the shim reports
 * GLOB_NOSYS because musl has no directory-accessor interface
 * (src/lib/glob_compat.c), so that case is waived.
 *
 * Run with --record to print the transcript.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fnmatch.h>
#include <glob.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_record;
static int g_shim;
static unsigned g_case;
static unsigned g_fail;
static unsigned g_xfail;

struct waiver {
	const char *glibc_prefix;
	const char *shim;
	const char *verdict;
};

static const char *const g_expected[] = {
/* BEGIN EXPECTED */
	"fnmatch(\"*\", \"\", 0x0) = 0",
	"fnmatch(\"*\", \"abc\", 0x0) = 0",
	"fnmatch(\"*\", \"a/b\", 0x0) = 0",
	"fnmatch(\"*\", \".x\", 0x0) = 0",
	"fnmatch(\"*\", \".x\", 0x4) = 1",
	"fnmatch(\"?\", \"\", 0x0) = 1",
	"fnmatch(\"?\", \"a\", 0x0) = 0",
	"fnmatch(\"??\", \"ab\", 0x0) = 0",
	"fnmatch(\"a?c\", \"abc\", 0x0) = 0",
	"fnmatch(\"a?c\", \"a/c\", 0x1) = 1",
	"fnmatch(\"a*c\", \"a/c\", 0x1) = 1",
	"fnmatch(\"a/*\", \"a/b/c\", 0x0) = 0",
	"fnmatch(\"a/*\", \"a/b/c\", 0x1) = 1",
	"fnmatch(\"a/*\", \"a/.x\", 0x5) = 1",
	"fnmatch(\"*\", \".x\", 0x5) = 1",
	"fnmatch(\"a\", \"a/b\", 0x8) = 0",
	"fnmatch(\"a/*\", \"a/b/c\", 0x8) = 0",
	"fnmatch(\"a\", \"ab\", 0x8) = 1",
	"fnmatch(\"[a-c]\", \"b\", 0x0) = 0",
	"fnmatch(\"[a-c]\", \"d\", 0x0) = 1",
	"fnmatch(\"[!a-c]\", \"b\", 0x0) = 1",
	"fnmatch(\"[!a-c]\", \"d\", 0x0) = 0",
	"fnmatch(\"[^a]\", \"b\", 0x0) = 0",
	"fnmatch(\"[^a]\", \"a\", 0x0) = 1",
	"fnmatch(\"[a-]\", \"-\", 0x0) = 0",
	"fnmatch(\"[]a]\", \"]\", 0x0) = 0",
	"fnmatch(\"[]a]\", \"a\", 0x0) = 0",
	"fnmatch(\"[\", \"[\", 0x0) = 0",
	"fnmatch(\"[a\", \"[a\", 0x0) = 0",
	"fnmatch(\"[!]\", \"!\", 0x0) = 1",
	"fnmatch(\"[]\", \"[]\", 0x0) = 0",
	"fnmatch(\"\\\\*\", \"*\", 0x0) = 0",
	"fnmatch(\"\\\\*\", \"x\", 0x0) = 1",
	"fnmatch(\"\\\\*\", \"*\", 0x2) = 1",
	"fnmatch(\"\\\\*\", \"\\\\x\", 0x2) = 0",
	"fnmatch(\"a\\\\\", \"a\\\\\", 0x0) = 1",
	"fnmatch(\"a\\\\\", \"a\", 0x0) = 1",
	"fnmatch(\"ABC\", \"abc\", 0x0) = 1",
	"fnmatch(\"ABC\", \"abc\", 0x10) = 0",
	"fnmatch(\"[A-Z]\", \"q\", 0x10) = 0",
	"fnmatch(\"@(a|b)\", \"a\", 0x20) = 0",
	"fnmatch(\"@(a|b)\", \"c\", 0x20) = 1",
	"fnmatch(\"@(a|b)\", \"a\", 0x0) = 1",
	"fnmatch(\"?(a)b\", \"b\", 0x20) = 0",
	"fnmatch(\"?(a)b\", \"ab\", 0x20) = 0",
	"fnmatch(\"?(a)b\", \"aab\", 0x20) = 1",
	"fnmatch(\"*(a|b)c\", \"ababc\", 0x20) = 0",
	"fnmatch(\"*(a|b)c\", \"abd\", 0x20) = 1",
	"fnmatch(\"+(a)b\", \"b\", 0x20) = 1",
	"fnmatch(\"+(a)b\", \"aaab\", 0x20) = 0",
	"fnmatch(\"!(a)\", \"b\", 0x20) = 0",
	"fnmatch(\"!(a)\", \"a\", 0x20) = 1",
	"fnmatch(\"!(a)\", \"\", 0x20) = 0",
	"fnmatch(\"@(a|@(b|c))d\", \"cd\", 0x20) = 0",
	"fnmatch(\"@(a|b\", \"@(a|b\", 0x20) = 0",
	"fnmatch(\"a@(|b)c\", \"ac\", 0x20) = 0",
	"fnmatch(\"a@(|b)c\", \"abc\", 0x20) = 0",
	"fnmatch(\"[[:alpha:]]\", \"a\", 0x0) = 0",
	"fnmatch(\"[[:alpha:]]\", \"1\", 0x0) = 1",
	"fnmatch(\"[[:digit:]]x\", \"7x\", 0x0) = 0",
	"fnmatch(\"[[:space:]]\", \" \", 0x0) = 0",
	"glob star: ret=0 errno=0 pathc=9 offs=0 mag=1 [0]=a.txt [1]=b.c [2]=br[1].txt [3]=brace{a,b} [4]=c [5]=dir1 [6]=emptydir [7]=sp ace.txt [8]=star*",
	"glob star period: ret=0 errno=0 pathc=12 offs=0 mag=1 [0]=. [1]=.. [2]=.hidden [3]=a.txt [4]=b.c [5]=br[1].txt [6]=brace{a,b} [7]=c [8]=dir1 [9]=emptydir [10]=sp ace.txt [11]=star*",
	"glob txt: ret=0 errno=0 pathc=3 offs=0 mag=1 [0]=a.txt [1]=br[1].txt [2]=sp ace.txt",
	"glob one char: ret=0 errno=0 pathc=1 offs=0 mag=1 [0]=b.c",
	"glob bracket: ret=0 errno=0 pathc=2 offs=0 mag=1 [0]=a.txt [1]=b.c",
	"glob neg bracket: ret=0 errno=0 pathc=8 offs=0 mag=1 [0]=b.c [1]=br[1].txt [2]=brace{a,b} [3]=c [4]=dir1 [5]=emptydir [6]=sp ace.txt [7]=star*",
	"glob dir: ret=0 errno=0 pathc=3 offs=0 mag=1 [0]=dir1/sub [1]=dir1/x [2]=dir1/y.txt",
	"glob dir deep: ret=0 errno=0 pathc=1 offs=0 mag=1 [0]=dir1/sub/z",
	"glob star slash x: ret=0 errno=2 pathc=1 offs=0 mag=0 [0]=dir1/x",
	"glob question dir: ret=0 errno=0 pathc=1 offs=0 mag=1 [0]=dir1",
	"glob trailing slash: ret=0 errno=0 pathc=1 offs=0 mag=0 [0]=dir1/",
	"glob mark: ret=0 errno=0 pathc=9 offs=0 mag=1 [0]=a.txt [1]=b.c [2]=br[1].txt [3]=brace{a,b} [4]=c [5]=dir1/ [6]=emptydir/ [7]=sp ace.txt [8]=star*",
	"glob mark dir: ret=0 errno=0 pathc=1 offs=0 mag=0 [0]=dir1/",
	"glob onlydir: ret=0 errno=0 pathc=2 offs=0 mag=1 [0]=dir1 [1]=emptydir",
	"glob onlydir nested: ret=0 errno=0 pathc=1 offs=0 mag=1 [0]=dir1/sub",
	"glob nomatch: ret=3 errno=0 pathc=0 offs=0 mag=0",
	"glob nocheck: ret=0 errno=0 pathc=1 offs=0 mag=1 [0]=no-such*",
	"glob nomagic: ret=3 errno=0 pathc=0 offs=0 mag=0",
	"glob nomagic magic: ret=0 errno=0 pathc=1 offs=0 mag=1 [0]=a.txt",
	"glob brace off: ret=3 errno=0 pathc=0 offs=0 mag=0",
	"glob brace on: ret=0 errno=0 pathc=2 offs=0 mag=1 [0]=a.txt [1]=b.c",
	"glob brace nested: ret=0 errno=2 pathc=1 offs=0 mag=0 [0]=c",
	"glob brace escaped: ret=3 errno=0 pathc=0 offs=0 mag=0",
	"glob brace escaped noesc: ret=3 errno=0 pathc=0 offs=0 mag=0",
	"glob brace no match: ret=3 errno=2 pathc=0 offs=0 mag=0",
	"glob brace nocheck: ret=0 errno=2 pathc=1 offs=0 mag=0 [0]={zz,yy}",
	"glob doffs: ret=0 errno=0 pathc=1 offs=2 mag=1 [0]=- [1]=- [2]=b.c",
	"glob doffs star: ret=0 errno=0 pathc=1 offs=3 mag=1 [0]=- [1]=- [2]=- [3]=a.txt",
	"glob tilde: ret=0 errno=0 pathc=1 offs=0 mag=0 [0]=/home/test",
	"glob tilde slash: ret=0 errno=2 pathc=1 offs=0 mag=0 [0]=~/x",
	"glob empty pattern: ret=3 errno=0 pathc=0 offs=0 mag=0",
	"glob bad bracket: ret=3 errno=0 pathc=0 offs=0 mag=0",
	"glob escaped star: ret=0 errno=0 pathc=1 offs=0 mag=1 [0]=star*",
	"glob escaped star noesc: ret=3 errno=0 pathc=0 offs=0 mag=0",
	"glob append two: ret=0 errno=0 pathc=4 offs=0 mag=1 [0]=b.c [1]=dir1/sub [2]=dir1/x [3]=dir1/y.txt",
	"glob altdirfunc: ret=0 errno=0 pathc=3 offs=0 mag=1 [0]=dir1/sub [1]=dir1/x [2]=dir1/y.txt",
/* END EXPECTED */
};

static const struct waiver g_waivers[] = {
/* BEGIN WAIVERS */
	{ "fnmatch(\"a\\\\\", \"a\\\\\", 0x0) = 1", "fnmatch(\"a\\\\\", \"a\\\\\", 0x0) = 0", "intentional: documented in src/lib/fnmatch_compat.c (musl treats trailing backslash literally)" },
	{ "glob star slash x: ret=0 errno=2 pathc=1 offs=0 mag=0 [0]=dir1/x", "glob star slash x: ret=0 errno=0 pathc=1 offs=0 mag=0 [0]=dir1/x", "errno after a successful glob is unspecified (musl leaves 0, glibc leaks ENOENT from an internal stat); GLOB_MAGCHAR now matches glibc" },
	{ "glob bad bracket: ret=3 errno=0 pathc=0 offs=0 mag=0", "glob bad bracket: ret=3 errno=2 pathc=0 offs=0 mag=0", "errno unspecified after GLOB_NOMATCH (musl sets ENOENT, glibc leaks the previous value)" },
	{ "glob altdirfunc: ret=0 errno=0 pathc=3 offs=0 mag=1 [0]=dir1/sub [1]=dir1/x [2]=dir1/y.txt", "glob altdirfunc: ret=4 errno=0 pathc=0 offs=0 mag=0", "intentional: GLOB_ALTDIRFUNC returns GLOB_NOSYS, documented in src/lib/glob_compat.c" },
/* END WAIVERS */
};

static const char *esc(const char *s)
{
	static char bufs[4][2048];
	static unsigned n;
	char *out = bufs[n++ & 3];
	size_t o = 0;

	for (; *s && o + 8 < sizeof bufs[0]; s++) {
		unsigned char c = (unsigned char)*s;

		if (c == '"' || c == '\\') {
			out[o++] = '\\';
			out[o++] = (char)c;
		} else if (c == '\n') {
			out[o++] = '\\';
			out[o++] = 'n';
		} else if (c == '\t') {
			out[o++] = '\\';
			out[o++] = 't';
		} else if (c >= 32 && c < 127) {
			out[o++] = (char)c;
		} else {
			o += (size_t)snprintf(out + o, sizeof bufs[0] - o,
					     "\\x%02x", c);
		}
	}
	out[o] = '\0';
	return out;
}

static void emit(const char *fmt, ...)
{
	char line[4096];
	va_list ap;
	size_t i;

	va_start(ap, fmt);
	vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);

	if (g_record) {
		puts(line);
		return;
	}
	if (!g_shim)
		return;
	if (g_case >= sizeof g_expected / sizeof g_expected[0]) {
		fprintf(stderr, "FAIL: unexpected case %u: %s\n", g_case, line);
		g_fail++;
	} else if (strcmp(line, g_expected[g_case]) != 0) {
		const struct waiver *w = NULL;

		for (i = 0; i < sizeof g_waivers / sizeof g_waivers[0]; i++) {
			const struct waiver *c = &g_waivers[i];
			size_t len;

			if (!c->glibc_prefix)
				continue;
			len = strlen(c->glibc_prefix);
			if (strncmp(g_expected[g_case], c->glibc_prefix, len))
				continue;
			if (c->shim && strcmp(line, c->shim))
				continue;
			w = c;
			break;
		}
		if (w) {
			g_xfail++;
			fprintf(stderr, "XFAIL (%s): %s\n", w->verdict, line);
		} else {
			g_fail++;
			fprintf(stderr,
				"FAIL: divergence at case %u\n"
				"  glibc: %s\n  shim : %s\n",
				g_case, g_expected[g_case], line);
		}
	}
	g_case++;
}

static void chk_fnmatch(const char *pat, const char *str, int flags)
{
	int rc;

	errno = 0;
	rc = fnmatch(pat, str, flags);
	emit("fnmatch(\"%s\", \"%s\", 0x%x) = %d", esc(pat), esc(str), flags,
	     rc);
}

static char g_root[PATH_MAX];
static size_t g_root_len;

static const char *norm(const char *path)
{
	static char bufs[4][PATH_MAX];
	static unsigned n;
	char *out = bufs[n++ & 3];

	if (g_root_len && strncmp(path, g_root, g_root_len) == 0)
		snprintf(out, PATH_MAX, "$T%s", path + g_root_len);
	else
		snprintf(out, PATH_MAX, "%s", path);
	return out;
}

static void mkfile(const char *rel)
{
	char path[PATH_MAX];
	FILE *f;

	snprintf(path, sizeof path, "%s/%s", g_root, rel);
	f = fopen(path, "w");
	if (!f) {
		fprintf(stderr, "cannot create %s\n", path);
		exit(2);
	}
	fputs("x", f);
	fclose(f);
}

static void mkdir_rel(const char *rel)
{
	char path[PATH_MAX];

	snprintf(path, sizeof path, "%s/%s", g_root, rel);
	if (mkdir(path, 0755) && errno != EEXIST) {
		fprintf(stderr, "cannot mkdir %s\n", path);
		exit(2);
	}
}

static void rm_rf(const char *path)
{
	struct stat st;
	DIR *d;
	struct dirent *e;

	if (lstat(path, &st))
		return;
	if (!S_ISDIR(st.st_mode)) {
		unlink(path);
		return;
	}
	d = opendir(path);
	if (d) {
		while ((e = readdir(d))) {
			char p[PATH_MAX];

			if (!strcmp(e->d_name, ".") ||
			    !strcmp(e->d_name, ".."))
				continue;
			snprintf(p, sizeof p, "%s/%s", path, e->d_name);
			rm_rf(p);
		}
		closedir(d);
	}
	rmdir(path);
}

static void setup_tree(void)
{
	const char *tmp = getenv("TMPDIR");

	if (!tmp || !*tmp)
		tmp = "/tmp";
	snprintf(g_root, sizeof g_root, "%s/g2m-glob-XXXXXX", tmp);
	if (!mkdtemp(g_root)) {
		fprintf(stderr, "mkdtemp failed\n");
		exit(2);
	}
	g_root_len = strlen(g_root);
	mkfile("a.txt");
	mkfile("b.c");
	mkfile("c");
	mkfile(".hidden");
	mkfile("sp ace.txt");
	mkfile("br[1].txt");
	mkfile("brace{a,b}");
	mkfile("star*");
	mkdir_rel("dir1");
	mkfile("dir1/x");
	mkfile("dir1/y.txt");
	mkdir_rel("dir1/sub");
	mkfile("dir1/sub/z");
	mkdir_rel("emptydir");
}

static void print_result(const char *label, glob_t *g, int ret, int err,
			 int offs)
{
	size_t i, n = g->gl_pathc + (size_t)offs;
	char paths[4096];
	size_t o = 0;

	paths[0] = '\0';
	for (i = 0; i < n && o + 128 < sizeof paths; i++) {
		const char *p = g->gl_pathv ? g->gl_pathv[i] : NULL;

		o += (size_t)snprintf(paths + o, sizeof paths - o, " [%zu]=%s",
				     i, p ? norm(p) : "-");
	}
	emit("glob %s: ret=%d errno=%d pathc=%zu offs=%d mag=%d%s", label,
	     ret, err, g->gl_pathc, offs,
	     (g->gl_flags & GLOB_MAGCHAR) ? 1 : 0, paths);
}

static void chk_glob(const char *label, const char *pat, int flags,
		     int offs)
{
	glob_t g;
	int ret, err;

	memset(&g, 0, sizeof g);
	g.gl_offs = (size_t)offs;
	errno = 0;
	ret = glob(pat, flags, NULL, &g);
	err = errno;
	print_result(label, &g, ret, err, offs);
	globfree(&g);
}

static void chk_glob_append(const char *label)
{
	glob_t g;
	int ret, err;

	memset(&g, 0, sizeof g);
	glob("b.*", 0, NULL, &g);
	errno = 0;
	ret = glob("dir1/*", GLOB_APPEND, NULL, &g);
	err = errno;
	print_result(label, &g, ret, err, 0);
	globfree(&g);
}

/* GLOB_ALTDIRFUNC callbacks, matching glibc's glob_t field types. */
static void *alt_opendir(const char *name)
{
	return opendir(name);
}

static struct dirent *alt_readdir(void *d)
{
	return readdir((DIR *)d);
}

static void alt_closedir(void *d)
{
	closedir((DIR *)d);
}

static int alt_stat(const char *name, struct stat *st)
{
	return stat(name, st);
}

static int alt_lstat(const char *name, struct stat *st)
{
	return lstat(name, st);
}

static void chk_glob_altdir(void)
{
	glob_t g;
	int ret, err;

	memset(&g, 0, sizeof g);
	g.gl_closedir = alt_closedir;
	g.gl_readdir = alt_readdir;
	g.gl_opendir = alt_opendir;
	g.gl_lstat = alt_lstat;
	g.gl_stat = alt_stat;
	errno = 0;
	ret = glob("dir1/*", GLOB_ALTDIRFUNC, NULL, &g);
	err = errno;
	print_result("altdirfunc", &g, ret, err, 0);
	globfree(&g);
}

static void run_fnmatch(void)
{
	static const struct {
		const char *pat;
		const char *str;
		int flags;
	} cases[] = {
		{ "*", "", 0 }, { "*", "abc", 0 }, { "*", "a/b", 0 },
		{ "*", ".x", 0 }, { "*", ".x", FNM_PERIOD },
		{ "?", "", 0 }, { "?", "a", 0 }, { "??", "ab", 0 },
		{ "a?c", "abc", 0 }, { "a?c", "a/c", FNM_PATHNAME },
		{ "a*c", "a/c", FNM_PATHNAME }, { "a/*", "a/b/c", 0 },
		{ "a/*", "a/b/c", FNM_PATHNAME },
		{ "a/*", "a/.x", FNM_PATHNAME | FNM_PERIOD },
		{ "*", ".x", FNM_PATHNAME | FNM_PERIOD },
		{ "a", "a/b", FNM_LEADING_DIR },
		{ "a/*", "a/b/c", FNM_LEADING_DIR },
		{ "a", "ab", FNM_LEADING_DIR },
		{ "[a-c]", "b", 0 }, { "[a-c]", "d", 0 },
		{ "[!a-c]", "b", 0 }, { "[!a-c]", "d", 0 },
		{ "[^a]", "b", 0 }, { "[^a]", "a", 0 },
		{ "[a-]", "-", 0 }, { "[]a]", "]", 0 },
		{ "[]a]", "a", 0 }, { "[", "[", 0 }, { "[a", "[a", 0 },
		{ "[!]", "!", 0 }, { "[]", "[]", 0 },
		{ "\\*", "*", 0 }, { "\\*", "x", 0 },
		{ "\\*", "*", FNM_NOESCAPE }, { "\\*", "\\x", FNM_NOESCAPE },
		{ "a\\", "a\\", 0 }, { "a\\", "a", 0 },
		{ "ABC", "abc", 0 }, { "ABC", "abc", FNM_CASEFOLD },
		{ "[A-Z]", "q", FNM_CASEFOLD },
		{ "@(a|b)", "a", FNM_EXTMATCH },
		{ "@(a|b)", "c", FNM_EXTMATCH },
		{ "@(a|b)", "a", 0 },
		{ "?(a)b", "b", FNM_EXTMATCH },
		{ "?(a)b", "ab", FNM_EXTMATCH },
		{ "?(a)b", "aab", FNM_EXTMATCH },
		{ "*(a|b)c", "ababc", FNM_EXTMATCH },
		{ "*(a|b)c", "abd", FNM_EXTMATCH },
		{ "+(a)b", "b", FNM_EXTMATCH },
		{ "+(a)b", "aaab", FNM_EXTMATCH },
		{ "!(a)", "b", FNM_EXTMATCH },
		{ "!(a)", "a", FNM_EXTMATCH },
		{ "!(a)", "", FNM_EXTMATCH },
		{ "@(a|@(b|c))d", "cd", FNM_EXTMATCH },
		{ "@(a|b", "@(a|b", FNM_EXTMATCH },
		{ "a@(|b)c", "ac", FNM_EXTMATCH },
		{ "a@(|b)c", "abc", FNM_EXTMATCH },
		{ "[[:alpha:]]", "a", 0 },
		{ "[[:alpha:]]", "1", 0 },
		{ "[[:digit:]]x", "7x", 0 },
		{ "[[:space:]]", " ", 0 },
	};
	size_t i;

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
		chk_fnmatch(cases[i].pat, cases[i].str, cases[i].flags);
}

static void run_glob(void)
{
	chk_glob("star", "*", 0, 0);
	chk_glob("star period", "*", GLOB_PERIOD, 0);
	chk_glob("txt", "*.txt", 0, 0);
	chk_glob("one char", "*.?", 0, 0);
	chk_glob("bracket", "[ab].*", 0, 0);
	chk_glob("neg bracket", "[!a]*", 0, 0);
	chk_glob("dir", "dir1/*", 0, 0);
	chk_glob("dir deep", "dir1/*/*", 0, 0);
	chk_glob("star slash x", "*/x", 0, 0);
	chk_glob("question dir", "?ir1", 0, 0);
	chk_glob("trailing slash", "dir1/", 0, 0);
	chk_glob("mark", "*", GLOB_MARK, 0);
	chk_glob("mark dir", "dir1", GLOB_MARK, 0);
	chk_glob("onlydir", "*", GLOB_ONLYDIR, 0);
	chk_glob("onlydir nested", "dir1/*", GLOB_ONLYDIR, 0);
	chk_glob("nomatch", "no-such*", 0, 0);
	chk_glob("nocheck", "no-such*", GLOB_NOCHECK, 0);
	chk_glob("nomagic", "no-such*", GLOB_NOMAGIC, 0);
	chk_glob("nomagic magic", "a*", GLOB_NOMAGIC, 0);
	chk_glob("brace off", "{a,b}.*", 0, 0);
	chk_glob("brace on", "{a,b}.*", GLOB_BRACE, 0);
	chk_glob("brace nested", "{a,{b,c}}", GLOB_BRACE, 0);
	chk_glob("brace escaped", "\\{a,b\\}*", GLOB_BRACE, 0);
	chk_glob("brace escaped noesc", "\\{a,b\\}*",
		 GLOB_BRACE | GLOB_NOESCAPE, 0);
	chk_glob("brace no match", "{zz,yy}", GLOB_BRACE, 0);
	chk_glob("brace nocheck", "{zz,yy}", GLOB_BRACE | GLOB_NOCHECK, 0);
	chk_glob("doffs", "*.c", GLOB_DOOFFS, 2);
	chk_glob("doffs star", "a.*", GLOB_DOOFFS, 3);
	chk_glob("tilde", "~", GLOB_TILDE | GLOB_NOCHECK, 0);
	chk_glob("tilde slash", "~/x", GLOB_TILDE | GLOB_NOCHECK, 0);
	chk_glob("empty pattern", "", 0, 0);
	chk_glob("bad bracket", "[", 0, 0);
	chk_glob("escaped star", "star\\*", 0, 0);
	chk_glob("escaped star noesc", "star\\*", GLOB_NOESCAPE, 0);
	chk_glob_append("append two");
	chk_glob_altdir();
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	g_record = argc > 1 && strcmp(argv[1], "--record") == 0;
	g_shim = dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL;

	setenv("HOME", "/home/test", 1);
	setenv("LC_ALL", "C", 1);
	setup_tree();
	if (chdir(g_root)) {
		fprintf(stderr, "cannot chdir to test tree\n");
		return 2;
	}
	run_fnmatch();
	run_glob();
	rm_rf(g_root);

	if (g_record)
		return 0;
	if (!g_shim)
		return 0;
	printf("diff_glob: %u cases, %u failed, %u waived\n", g_case, g_fail,
	       g_xfail);
	return g_fail ? 1 : 0;
}
