/*
 * glibc-linked checks for the GNU extensions in src/lib/gnu_util.c.
 *
 * The errno expectations below use the numeric x86-64 Linux values and the
 * names a real glibc 2.41 reports, so this also checks that musl's errno
 * macros agree with the glibc ABI rather than merely comparing two tables
 * built from the same headers.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

int main(void)
{
	test_rawmemchr();
	test_rpmatch();
	test_strerrorname_np();
	test_group_member();

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("gnu_util OK");
	return 0;
}
