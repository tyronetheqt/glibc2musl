/*
 * glibc-linked checks for the GNU extensions in src/lib/gnu_util.c.
 *
 * The errno expectations below use the numeric x86-64 Linux values and the
 * names a real glibc 2.41 reports, so this also checks that musl's errno
 * macros agree with the glibc ABI rather than merely comparing two tables
 * built from the same headers.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <argz.h>
#include <envz.h>
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

static int failures;

static void check_int(const char *what, int got, int want)
{
	if (got != want) {
		printf("FAIL %s: got %d, want %d\n", what, got, want);
		failures++;
	}
}

static void check_str(const char *what, const char *got, const char *want)
{
	if ((!got || !want) ? got != want : strcmp(got, want) != 0) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

static void check_ptr(const char *what, const void *got, const void *want)
{
	if (got != want) {
		printf("FAIL %s: got %p, want %p\n", what, got, want);
		failures++;
	}
}

/* strerrorname_np(0..133) as reported by glibc 2.41 on x86-64. */
static const char *const expected_names[] = {
	[0] = "0", [1] = "EPERM", [2] = "ENOENT", [3] = "ESRCH",
	[4] = "EINTR", [5] = "EIO", [6] = "ENXIO", [7] = "E2BIG",
	[8] = "ENOEXEC", [9] = "EBADF", [10] = "ECHILD", [11] = "EAGAIN",
	[12] = "ENOMEM", [13] = "EACCES", [14] = "EFAULT", [15] = "ENOTBLK",
	[16] = "EBUSY", [17] = "EEXIST", [18] = "EXDEV", [19] = "ENODEV",
	[20] = "ENOTDIR", [21] = "EISDIR", [22] = "EINVAL", [23] = "ENFILE",
	[24] = "EMFILE", [25] = "ENOTTY", [26] = "ETXTBSY", [27] = "EFBIG",
	[28] = "ENOSPC", [29] = "ESPIPE", [30] = "EROFS", [31] = "EMLINK",
	[32] = "EPIPE", [33] = "EDOM", [34] = "ERANGE", [35] = "EDEADLK",
	[36] = "ENAMETOOLONG", [37] = "ENOLCK", [38] = "ENOSYS",
	[39] = "ENOTEMPTY", [40] = "ELOOP", [42] = "ENOMSG",
	[43] = "EIDRM", [44] = "ECHRNG", [45] = "EL2NSYNC",
	[46] = "EL3HLT", [47] = "EL3RST", [48] = "ELNRNG",
	[49] = "EUNATCH", [50] = "ENOCSI", [51] = "EL2HLT",
	[52] = "EBADE", [53] = "EBADR", [54] = "EXFULL", [55] = "ENOANO",
	[56] = "EBADRQC", [57] = "EBADSLT", [59] = "EBFONT",
	[60] = "ENOSTR", [61] = "ENODATA", [62] = "ETIME", [63] = "ENOSR",
	[64] = "ENONET", [65] = "ENOPKG", [66] = "EREMOTE",
	[67] = "ENOLINK", [68] = "EADV", [69] = "ESRMNT", [70] = "ECOMM",
	[71] = "EPROTO", [72] = "EMULTIHOP", [73] = "EDOTDOT",
	[74] = "EBADMSG", [75] = "EOVERFLOW", [76] = "ENOTUNIQ",
	[77] = "EBADFD", [78] = "EREMCHG", [79] = "ELIBACC",
	[80] = "ELIBBAD", [81] = "ELIBSCN", [82] = "ELIBMAX",
	[83] = "ELIBEXEC", [84] = "EILSEQ", [85] = "ERESTART",
	[86] = "ESTRPIPE", [87] = "EUSERS", [88] = "ENOTSOCK",
	[89] = "EDESTADDRREQ", [90] = "EMSGSIZE", [91] = "EPROTOTYPE",
	[92] = "ENOPROTOOPT", [93] = "EPROTONOSUPPORT",
	[94] = "ESOCKTNOSUPPORT", [95] = "EOPNOTSUPP",
	[96] = "EPFNOSUPPORT", [97] = "EAFNOSUPPORT",
	[98] = "EADDRINUSE", [99] = "EADDRNOTAVAIL", [100] = "ENETDOWN",
	[101] = "ENETUNREACH", [102] = "ENETRESET",
	[103] = "ECONNABORTED", [104] = "ECONNRESET", [105] = "ENOBUFS",
	[106] = "EISCONN", [107] = "ENOTCONN", [108] = "ESHUTDOWN",
	[109] = "ETOOMANYREFS", [110] = "ETIMEDOUT",
	[111] = "ECONNREFUSED", [112] = "EHOSTDOWN",
	[113] = "EHOSTUNREACH", [114] = "EALREADY",
	[115] = "EINPROGRESS", [116] = "ESTALE", [117] = "EUCLEAN",
	[118] = "ENOTNAM", [119] = "ENAVAIL", [120] = "EISNAM",
	[121] = "EREMOTEIO", [122] = "EDQUOT", [123] = "ENOMEDIUM",
	[124] = "EMEDIUMTYPE", [125] = "ECANCELED", [126] = "ENOKEY",
	[127] = "EKEYEXPIRED", [128] = "EKEYREVOKED",
	[129] = "EKEYREJECTED", [130] = "EOWNERDEAD",
	[131] = "ENOTRECOVERABLE", [132] = "ERFKILL", [133] = "EHWPOISON",
};

static void test_rawmemchr(void)
{
	const char s[] = "abc";
	char hole[] = { 'x', 0, 'y' };

	check_ptr("rawmemchr first", rawmemchr(s, 'a'), s);
	check_ptr("rawmemchr middle", rawmemchr(s, 'b'), s + 1);
	check_ptr("rawmemchr last", rawmemchr(s, 'c'), s + 2);
	check_ptr("rawmemchr terminator", rawmemchr(s, 0), s + 3);
	check_ptr("rawmemchr embedded nul", rawmemchr(hole, 0), hole + 1);
	/* The argument is converted to unsigned char. */
	check_ptr("rawmemchr high byte", rawmemchr(s, 'a' + 256), s);
	check_ptr("rawmemchr 256", rawmemchr(s, 256), s + 3);
}

static void test_rpmatch(void)
{
	static const struct {
		const char *answer;
		int expected;
	} cases[] = {
		{ "y", 1 }, { "Y", 1 }, { "yes", 1 }, { "Yes", 1 },
		{ "yikes", 1 }, { "n", 0 }, { "N", 0 }, { "no", 0 },
		{ "No", 0 }, { "never", 0 }, { "", -1 }, { "maybe", -1 },
		{ "0", -1 },
	};
	size_t i;

	if (!setlocale(LC_ALL, "C")) {
		puts("FAIL setlocale(C)");
		failures++;
		return;
	}
	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		char what[64];
		snprintf(what, sizeof what, "rpmatch(\"%s\")", cases[i].answer);
		check_int(what, rpmatch(cases[i].answer), cases[i].expected);
	}
}

static void test_strerrorname_np(void)
{
	size_t i;

	for (i = 0; i < sizeof expected_names / sizeof expected_names[0]; i++)
		check_str("strerrorname_np", strerrorname_np((int)i),
			  expected_names[i]);

	/* Unassigned values and out-of-range inputs have no name. */
	check_str("strerrorname_np(41)", strerrorname_np(41), NULL);
	check_str("strerrorname_np(58)", strerrorname_np(58), NULL);
	check_str("strerrorname_np(-1)", strerrorname_np(-1), NULL);
	check_str("strerrorname_np(134)", strerrorname_np(134), NULL);
	check_str("strerrorname_np(4096)", strerrorname_np(4096), NULL);
	check_str("strerrorname_np(INT_MAX)", strerrorname_np(INT_MAX), NULL);
	check_str("strerrorname_np(INT_MIN)", strerrorname_np(INT_MIN), NULL);

	/* Aliased values report glibc's canonical spelling. */
	check_str("EAGAIN canonical", strerrorname_np(EAGAIN), "EAGAIN");
	check_str("EDEADLK canonical", strerrorname_np(EDEADLK), "EDEADLK");
	check_str("EOPNOTSUPP canonical", strerrorname_np(EOPNOTSUPP),
		  "EOPNOTSUPP");
}

/* Whether GID appears in the process's group set, computed without
 * group_member() so the test does not check the implementation against
 * itself. */
static int process_has_gid(gid_t gid)
{
	gid_t *groups;
	int n, i;

	if (gid == getgid() || gid == getegid())
		return 1;
	n = getgroups(0, NULL);
	if (n <= 0)
		return 0;
	groups = malloc((size_t)n * sizeof *groups);
	if (!groups)
		return 0;
	n = getgroups(n, groups);
	for (i = 0; i < n; i++)
		if (groups[i] == gid)
			break;
	free(groups);
	return i < n;
}

static void test_group_member(void)
{
	gid_t groups[64];
	gid_t candidate;
	int n, i;

	check_int("group_member(egid)", group_member(getegid()) != 0, 1);
	check_int("group_member(gid)", group_member(getgid()) != 0, 1);

	n = getgroups(64, groups);
	if (n > 0) {
		for (i = 0; i < n; i++)
			check_int("group_member(supplementary)",
				  group_member(groups[i]) != 0, 1);
		/* A successful lookup leaves errno alone. */
		errno = EDOM;
		(void)group_member(groups[0]);
		check_int("group_member preserves errno", errno, EDOM);
	}

	/* Find a gid the process is definitely not a member of. */
	candidate = (gid_t)0x7ffffff0;
	while (process_has_gid(candidate))
		candidate--;
	check_int("group_member(absent)", group_member(candidate), 0);
}

/* Every entry in ARGZ must equal WANT[0..], which is NULL-terminated. */
static void check_argz(const char *what, const char *argz, size_t len,
		       const char *const *want)
{
	const char *entry = NULL;
	size_t i = 0;

	while ((entry = argz_next(argz, len, entry))) {
		if (!want[i] || strcmp(entry, want[i]) != 0) {
			printf("FAIL %s: entry %zu got \"%s\", want \"%s\"\n",
			       what, i, entry, want[i] ? want[i] : "(end)");
			failures++;
			return;
		}
		i++;
	}
	if (want[i]) {
		printf("FAIL %s: missing entry %zu (\"%s\")\n", what, i,
		       want[i]);
		failures++;
	}
}

static void test_argz(void)
{
	char one[] = "one", two[] = "two", empty[] = "";
	char sentinel[] = "sentinel", invalid[] = "x";
	char *argv_in[] = { one, two, empty, NULL };
	const char *const want_create[] = { "one", "two", "", NULL };
	const char *const want_sep[] = { "a", "b", "", NULL };
	const char *const want_mixed[] = { "a", "b", "c", "d", NULL };
	const char *const want_tail[] = { "a", "b", "c", "d", "tail", NULL };
	const char *const want_raw[] = { "a", "b", "c", "d", "tail", "raw",
					 NULL };
	const char *const want_head[] = { "head", "a", "b", "c", "d", "tail",
					  "raw", NULL };
	const char *const want_end[] = { "head", "a", "b", "c", "d", "tail",
					 "raw", "end", NULL };
	const char *const want_noraw[] = { "head", "a", "b", "c", "d", "tail",
					   "end", NULL };
	const char *const want_replaced[] = { "xxxxxx", "bxxxx", "c", NULL };
	char *argz = NULL, *entry;
	size_t len = 0;
	unsigned int count;

	check_int("argz_create rc", argz_create(argv_in, &argz, &len), 0);
	check_int("argz_create len", (long long)len, 9);
	check_int("argz_create count", (long long)argz_count(argz, len), 3);
	check_argz("argz_create", argz, len, want_create);
	{
		char **extract = malloc((argz_count(argz, len) + 1)
					* sizeof *extract);

		argz_extract(argz, len, extract);
		check_str("argz_extract 0", extract[0], "one");
		check_str("argz_extract 1", extract[1], "two");
		check_str("argz_extract 2", extract[2], "");
		check_ptr("argz_extract terminator", extract[3], NULL);
		free(extract);
	}
	free(argz);

	argv_in[0] = NULL;
	argz = sentinel;
	len = 1;
	check_int("argz_create empty rc", argz_create(argv_in, &argz, &len), 0);
	check_ptr("argz_create empty argz", argz, NULL);
	check_int("argz_create empty len", (long long)len, 0);

	/* Runs of separators collapse; a trailing one keeps one empty entry. */
	argz_create_sep("a::b:", ':', &argz, &len);
	check_int("argz_create_sep len", (long long)len, 5);
	check_argz("argz_create_sep", argz, len, want_sep);
	free(argz);
	argz_create_sep("::a", ':', &argz, &len);
	check_int("argz_create_sep leading len", (long long)len, 2);
	{
		const char *const want_a[] = { "a", NULL };
		check_argz("argz_create_sep leading", argz, len, want_a);
	}
	free(argz);
	argz_create_sep(":", ':', &argz, &len);
	check_int("argz_create_sep only sep len", (long long)len, 1);
	{
		const char *const want_empty[] = { "", NULL };
		check_argz("argz_create_sep only sep", argz, len, want_empty);
	}
	free(argz);
	check_int("argz_create_sep empty rc",
		  argz_create_sep("", ':', &argz, &len), 0);
	check_ptr("argz_create_sep empty argz", argz, NULL);
	check_int("argz_create_sep empty len", (long long)len, 0);

	argz_create_sep("a:b", ':', &argz, &len);
	check_int("argz_add_sep rc", argz_add_sep(&argz, &len, ":c::d", ':'), 0);
	check_argz("argz_add_sep", argz, len, want_mixed);
	check_int("argz_add rc", argz_add(&argz, &len, "tail"), 0);
	check_argz("argz_add", argz, len, want_tail);
	check_int("argz_append rc", argz_append(&argz, &len, "raw\0", 4), 0);
	check_argz("argz_append", argz, len, want_raw);
	check_int("argz_insert head rc",
		  argz_insert(&argz, &len, argz, "head"), 0);
	check_argz("argz_insert head", argz, len, want_head);
	check_int("argz_insert end rc",
		  argz_insert(&argz, &len, NULL, "end"), 0);
	check_argz("argz_insert end", argz, len, want_end);
	check_int("argz_insert invalid",
		  argz_insert(&argz, &len, argz + len + 3, "x"), EINVAL);

	entry = NULL;
	while ((entry = argz_next(argz, len, entry)) && strcmp(entry, "raw"))
		;
	check_int("argz_next found raw", entry != NULL, 1);
	argz_delete(&argz, &len, entry);
	check_argz("argz_delete", argz, len, want_noraw);
	check_int("argz_delete count", (long long)argz_count(argz, len), 7);

	argz_stringify(argz, len, '/');
	check_str("argz_stringify", argz, "head/a/b/c/d/tail/end");
	free(argz);

	/* Replace: glibc counts entries that changed, not occurrences. */
	argz_create_sep("aaa:baa:c", ':', &argz, &len);
	count = 0;
	check_int("argz_replace rc",
		  argz_replace(&argz, &len, "a", "xx", &count), 0);
	check_int("argz_replace count", count, 2);
	check_int("argz_replace len", (long long)len, 15);
	check_argz("argz_replace", argz, len, want_replaced);
	count = 7;
	check_int("argz_replace none rc",
		  argz_replace(&argz, &len, "zz", "q", &count), 0);
	check_int("argz_replace none count", count, 7);
	check_argz("argz_replace none", argz, len, want_replaced);

	/* Deleting every entry leaves a NULL, zero-length vector. */
	while ((entry = argz_next(argz, len, NULL)))
		argz_delete(&argz, &len, entry);
	check_ptr("argz_delete all argz", argz, NULL);
	check_int("argz_delete all len", (long long)len, 0);

	/* Inserting before a middle entry rewrites the same vector (the
	 * buffer may move in realloc), keeping every neighbour intact. */
	argz = NULL;
	len = 0;
	check_int("argz_create_sep mid rc",
		  argz_create_sep("aa:bb:cc", ':', &argz, &len), 0);
	entry = argz_next(argz, len, NULL);
	entry = argz_next(argz, len, entry);
	check_int("argz_insert middle rc",
		  argz_insert(&argz, &len, entry, "mid"), 0);
	{
		const char *const want_mid[] = { "aa", "mid", "bb", "cc", NULL };
		check_argz("argz_insert middle", argz, len, want_mid);
	}
	free(argz);
	argz = NULL;
	len = 0;

	/* NULL vectors and entries are ignored, not dereferenced. */
	argz_delete(&argz, &len, NULL);
	argz_delete(NULL, NULL, NULL);
	check_ptr("argz_delete NULL vector", argz, NULL);
	check_int("argz_insert NULL vector",
		  argz_insert(NULL, &len, invalid, "y"), EINVAL);
}

static void test_envz(void)
{
	char *envz = NULL, *envz2 = NULL;
	size_t len = 0, len2 = 0;

	check_int("envz_add A", envz_add(&envz, &len, "A", "1"), 0);
	check_int("envz_add B", envz_add(&envz, &len, "B", ""), 0);
	check_int("envz_add C", envz_add(&envz, &len, "C", NULL), 0);
	check_int("envz count", (long long)argz_count(envz, len), 3);
	check_str("envz_entry A", envz_entry(envz, len, "A"), "A=1");
	check_str("envz_get A", envz_get(envz, len, "A"), "1");
	check_str("envz_get B", envz_get(envz, len, "B"), "");
	check_ptr("envz_get C", envz_get(envz, len, "C"), NULL);
	check_ptr("envz_entry missing", envz_entry(envz, len, "D"), NULL);
	check_ptr("envz_entry NULL vector", envz_entry(NULL, 0, "A"), NULL);
	check_ptr("envz_entry NULL name", envz_entry(envz, len, NULL), NULL);
	/* NAME=... only compares the part before '='. */
	check_str("envz_entry with value", envz_entry(envz, len, "A=zzz"),
		  "A=1");

	check_int("envz_add B2", envz_add(&envz2, &len2, "B", "2"), 0);
	check_int("envz_add D", envz_add(&envz2, &len2, "D", "4"), 0);
	check_int("envz_merge keep rc",
		  envz_merge(&envz, &len, envz2, len2, 0), 0);
	check_str("envz_merge keep B", envz_get(envz, len, "B"), "");
	check_str("envz_merge add D", envz_get(envz, len, "D"), "4");
	check_int("envz_merge override rc",
		  envz_merge(&envz, &len, envz2, len2, 1), 0);
	check_str("envz_merge override B", envz_get(envz, len, "B"), "2");

	envz_remove(&envz, &len, "A");
	check_ptr("envz_remove A", envz_entry(envz, len, "A"), NULL);
	envz_strip(&envz, &len);
	check_ptr("envz_strip C", envz_entry(envz, len, "C"), NULL);
	check_int("envz count after strip", (long long)argz_count(envz, len),
		  2);
	free(envz);
	free(envz2);
}

extern char *__strdup(const char *);
extern char *__strndup(const char *, size_t);

static void test_strdup_alias(void)
{
	const char *s = "duplicate me";
	char *d = __strdup(s);

	check_int("__strdup distinct", d != s, 1);
	check_str("__strdup value", d, s);
	free(d);
}

static void test_strndup_alias(void)
{
	const char *s = "duplicate me";
	char *d = __strndup(s, 9);

	check_int("__strndup distinct", d != s, 1);
	check_str("__strndup bounded", d, "duplicate");
	check_int("__strndup terminated", d[9], 0);
	free(d);

	d = __strndup(s, 0);
	check_str("__strndup empty", d, "");
	free(d);

	d = __strndup(s, 100);
	check_str("__strndup overlong", d, s);
	free(d);
}

/*
 * Map LEN bytes ending exactly at a guard page, so any read past the
 * declared length faults instead of quietly landing in heap slack.
 * Returns the vector pointer and stores the mapping base in *BASE.
 */
static char *guard_vector(size_t len, void **base)
{
	long page = sysconf(_SC_PAGESIZE);
	char *p;

	if (page <= 0 || (size_t) page < len)
		return NULL;
	p = mmap(NULL, (size_t) page * 2, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		return NULL;
	if (mprotect(p + page, (size_t) page, PROT_NONE) != 0) {
		munmap(p, (size_t) page * 2);
		return NULL;
	}
	memset(p + page - len, 'A', len);
	*base = p;
	return p + page - len;
}

static void test_malformed_vectors(void)
{
	size_t page = (size_t) sysconf(_SC_PAGESIZE);
	void *base = NULL;
	char *v, *slot, *dst;
	size_t len, dlen = 1;
	unsigned int replaced = 0;
	/* <argz.h> may provide an extern inline argz_next; a volatile
	 * function pointer forces the shim's out-of-line symbol. */
	char *(*volatile next_fn)(const char *, size_t, const char *) =
		argz_next;

	v = guard_vector(1, &base);
	if (!v) {
		printf("FAIL guard vector mmap\n");
		failures++;
		return;
	}

	/* argz_next must stop at the declared length. */
	check_ptr("argz_next unterminated", next_fn(v, 1, v), NULL);

	/* argz_delete refuses an unterminated entry without moving it. */
	slot = v;
	len = 1;
	argz_delete(&slot, &len, slot);
	check_ptr("argz_delete unterminated vector", slot, v);
	check_int("argz_delete unterminated len", (long long) len, 1);

	/* argz_replace scans for STR inside the length bound (no match). */
	check_int("argz_replace unterminated",
		  argz_replace(&slot, &len, "Z", "B", &replaced), 0);
	check_int("argz_replace unterminated count", (int) replaced, 0);
	check_int("argz_replace unterminated len", (long long) len, 1);

	/* envz_entry / envz_get / envz_remove: the envz_add path. */
	check_ptr("envz_entry unterminated", envz_entry(v, 1, "A"), NULL);
	check_ptr("envz_get unterminated", envz_get(v, 1, "A"), NULL);
	envz_remove(&slot, &len, "A");
	check_int("envz_remove unterminated len", (long long) len, 1);

	/* envz_merge must not inspect ENVZ2 past its length. */
	{
		void *dbase = NULL;

		dst = guard_vector(1, &dbase);
		if (dst) {
			check_int("envz_merge unterminated",
				  envz_merge(&dst, &dlen, v, 1, 1), 0);
			check_int("envz_merge unterminated len",
				  (long long) dlen, 1);
			munmap(dbase, page * 2);
		}
	}

	/* envz_strip last: it zeroes the length on an unterminated entry. */
	envz_strip(&slot, &len);
	check_int("envz_strip unterminated len", (long long) len, 0);
	munmap(base, page * 2);
}

static void test_valid_vectors_at_guard(void)
{
	size_t page = (size_t) sysconf(_SC_PAGESIZE);
	void *base = NULL;
	char *v, *entry;
	size_t len;
	char *(*volatile next_fn)(const char *, size_t, const char *) =
		argz_next;

	/* Every terminator is the last byte before the guard page. */
	v = guard_vector(3, &base);
	if (!v) {
		printf("FAIL guard vector mmap\n");
		failures++;
		return;
	}
	memcpy(v, "\0a\0", 3);
	check_ptr("guard argz first", next_fn(v, 3, NULL), v);
	entry = next_fn(v, 3, v);
	check_str("guard argz after empty entry", entry, "a");
	check_ptr("guard argz last", next_fn(v, 3, entry), NULL);
	munmap(base, page * 2);

	base = NULL;
	v = guard_vector(7, &base);
	if (!v) {
		printf("FAIL guard vector mmap\n");
		failures++;
		return;
	}
	memcpy(v, "A=1\0B=\0", 7);
	check_str("guard envz_entry", envz_entry(v, 7, "A"), "A=1");
	check_str("guard envz_get", envz_get(v, 7, "B"), "");
	check_ptr("guard envz_get empty value", envz_get(v, 7, "B"), v + 6);
	len = 7;
	envz_strip(&v, &len);
	check_int("guard envz_strip len", (long long) len, 7);
	munmap(base, page * 2);
}

int main(void)
{
	test_rawmemchr();
	test_rpmatch();
	test_strerrorname_np();
	test_group_member();
	test_argz();
	test_envz();
	test_strdup_alias();
	test_strndup_alias();
	test_malformed_vectors();
	test_valid_vectors_at_guard();

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("gnu_util OK");
	return 0;
}
