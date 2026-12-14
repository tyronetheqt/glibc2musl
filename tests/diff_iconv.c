/*
 * Differential iconv ABI check.
 *
 * Records iconv_open() results and, for every conversion, the return value,
 * errno, remaining input/output and a hex dump of the produced bytes.  The
 * expected transcript was recorded from glibc 2.41 on x86-64 in the C
 * locale.  Unsupported-character-set pairs are part of the transcript: the
 * shim can only offer what musl implements.
 *
 * The glibc reference must be recorded with GCONV_PATH pointing at a glibc
 * gconv tree (for the vendor sysroot:
 * GCONV_PATH=vendor/glibc-deb/root/usr/lib/x86_64-linux-gnu/gconv), otherwise
 * glibc cannot open non-builtin charsets.  musl ignores GCONV_PATH.
 *
 * Run with --record to print the transcript.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <iconv.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
	"iconv_open(UTF-8, UTF-8): ret=ok errno=0",
	"iconv_open(UTF-8, ASCII): ret=ok errno=0",
	"iconv_open(ASCII, UTF-8): ret=ok errno=0",
	"iconv_open(UTF-8, ISO-8859-1): ret=ok errno=0",
	"iconv_open(ISO-8859-1, UTF-8): ret=ok errno=0",
	"iconv_open(UTF-16LE, UTF-8): ret=ok errno=0",
	"iconv_open(UTF-8, UTF-16LE): ret=ok errno=0",
	"iconv_open(UTF-32LE, UTF-8): ret=ok errno=0",
	"iconv_open(UTF-8, UTF-32BE): ret=ok errno=0",
	"iconv_open(BOGUS, UTF-8): ret=-1 errno=22",
	"iconv_open(UTF-8, BOGUS): ret=-1 errno=22",
	"iconv_open(UTF-8//IGNORE, UTF-8): ret=ok errno=0",
	"iconv_open(UTF-8//TRANSLIT, UTF-8): ret=ok errno=0",
	"iconv_open(UTF-8//IGNORE, ASCII): ret=ok errno=0",
	"iconv_open(ISO-8859-1//TRANSLIT, UTF-8): ret=ok errno=0",
	"iconv_open(UTF-8//, UTF-8): ret=ok errno=0",
	"iconv ISO-8859-1->UTF-8 in=63 61 66 e9  cap=16: ret=0 errno=0 inleft=0 outleft=11 out=63 61 66 c3 a9 ",
	"iconv UTF-8->ISO-8859-1 in=63 61 66 c3 a9  cap=16: ret=0 errno=0 inleft=0 outleft=12 out=63 61 66 e9 ",
	"iconv UTF-8->ASCII in=61 62 63  cap=16: ret=0 errno=0 inleft=0 outleft=13 out=61 62 63 ",
	"iconv UTF-8->ASCII in=63 61 66 c3 a9  cap=16: ret=-1 errno=84 inleft=2 outleft=13 out=63 61 66 ",
	"iconv UTF-8->ASCII in=63 61 66  cap=3: ret=0 errno=0 inleft=0 outleft=0 out=63 61 66 ",
	"iconv UTF-8->ASCII in=63 61 66  cap=2: ret=-1 errno=7 inleft=1 outleft=0 out=63 61 ",
	"iconv UTF-8->ASCII in=63 61 66  cap=0: ret=-1 errno=7 inleft=3 outleft=0 out=",
	"iconv UTF-8->UTF-8 in= cap=8: ret=0 errno=0 inleft=0 outleft=8 out=",
	"iconv UTF-8->UTF-8 in=61 00 62  cap=8: ret=0 errno=0 inleft=0 outleft=5 out=61 00 62 ",
	"iconv UTF-8->UTF-8 in=ff  cap=8: ret=-1 errno=84 inleft=1 outleft=8 out=",
	"iconv UTF-8->UTF-8 in=c3 28  cap=8: ret=-1 errno=84 inleft=2 outleft=8 out=",
	"iconv UTF-8->UTF-8 in=c3  cap=8: ret=-1 errno=22 inleft=1 outleft=8 out=",
	"iconv UTF-8->UTF-8 in=c0 af  cap=8: ret=-1 errno=84 inleft=2 outleft=8 out=",
	"iconv UTF-8->UTF-8 in=f4 90 80 80  cap=8: ret=0 errno=0 inleft=0 outleft=4 out=f4 90 80 80 ",
	"iconv UTF-8->UTF-8 in=ed a0 80  cap=8: ret=-1 errno=84 inleft=3 outleft=8 out=",
	"iconv UTF-8->UTF-8 in=61 62 63 64 65 66  cap=3: ret=-1 errno=7 inleft=3 outleft=0 out=61 62 63 ",
	"iconv ASCII->UTF-8 in=61 62 63 80  cap=8: ret=-1 errno=84 inleft=1 outleft=5 out=61 62 63 ",
	"iconv UTF-8->UTF-16LE in=41 00  cap=8: ret=0 errno=0 inleft=0 outleft=4 out=41 00 00 00 ",
	"iconv UTF-8->UTF-16LE in=3d d8 00 de  cap=8: ret=-1 errno=84 inleft=3 outleft=6 out=3d 00 ",
	"iconv UTF-8->UTF-16LE in=00 d8  cap=8: ret=-1 errno=22 inleft=1 outleft=6 out=00 00 ",
	"iconv UTF-8->UTF-16LE in=41  cap=8: ret=0 errno=0 inleft=0 outleft=6 out=41 00 ",
	"iconv UTF-16LE->UTF-8 in=f0 9f 98 80  cap=8: ret=0 errno=0 inleft=0 outleft=2 out=e9 bf b0 e8 82 98 ",
	"iconv UTF-8->UTF-32LE in=41 00 00 00  cap=8: ret=-1 errno=7 inleft=2 outleft=0 out=41 00 00 00 00 00 00 00 ",
	"iconv UTF-8->UTF-32LE in=00 d8 00 00  cap=8: ret=-1 errno=84 inleft=3 outleft=4 out=00 00 00 00 ",
	"iconv UTF-32BE->UTF-8 in=41  cap=8: ret=-1 errno=22 inleft=1 outleft=8 out=",
	"iconv UTF-8->ASCII in=61 62 63 80  cap=8: ret=-1 errno=84 inleft=1 outleft=5 out=61 62 63 ",
	"iconv UTF-8->UTF-8//IGNORE in=61 ff 62  cap=8: ret=-1 errno=84 inleft=0 outleft=6 out=61 62 ",
	"iconv ASCII->UTF-8//IGNORE in=61 80 62  cap=8: ret=-1 errno=84 inleft=0 outleft=6 out=61 62 ",
	"iconv ASCII->UTF-8//TRANSLIT in=63 61 66 e9  cap=16: ret=-1 errno=84 inleft=1 outleft=13 out=63 61 66 ",
	"reset step1: ret=-1 errno=22 inleft=1 outleft=32 out=",
	"reset step2: ret=0 errno=0 outleft=32 out=",
	"reset step3: ret=-1 errno=22 inleft=1 outleft=29 out=e4 88 80 ",
/* END EXPECTED */
};

static const struct waiver g_waivers[] = {
/* BEGIN WAIVERS */
	{ "iconv_open(UTF-8//IGNORE, UTF-8): ret=ok errno=0", "iconv_open(UTF-8//IGNORE, UTF-8): ret=-1 errno=22", "iconv difference: musl implementation, no shim override" },
	{ "iconv_open(UTF-8//TRANSLIT, UTF-8): ret=ok errno=0", "iconv_open(UTF-8//TRANSLIT, UTF-8): ret=-1 errno=22", "iconv difference: musl implementation, no shim override" },
	{ "iconv_open(UTF-8//IGNORE, ASCII): ret=ok errno=0", "iconv_open(UTF-8//IGNORE, ASCII): ret=-1 errno=22", "iconv difference: musl implementation, no shim override" },
	{ "iconv_open(ISO-8859-1//TRANSLIT, UTF-8): ret=ok errno=0", "iconv_open(ISO-8859-1//TRANSLIT, UTF-8): ret=-1 errno=22", "iconv difference: musl implementation, no shim override" },
	{ "iconv_open(UTF-8//, UTF-8): ret=ok errno=0", "iconv_open(UTF-8//, UTF-8): ret=-1 errno=22", "iconv difference: musl implementation, no shim override" },
	{ "iconv UTF-8->ASCII in=63 61 66 c3 a9  cap=16: ret=-1 errno=84 inleft=2 outleft=13 out=63 61 66 ", "iconv UTF-8->ASCII in=63 61 66 c3 a9  cap=16: ret=1 errno=0 inleft=0 outleft=12 out=63 61 66 2a ", "iconv difference: musl implementation, no shim override" },
	{ "iconv UTF-8->UTF-8 in=f4 90 80 80  cap=8: ret=0 errno=0 inleft=0 outleft=4 out=f4 90 80 80 ", "iconv UTF-8->UTF-8 in=f4 90 80 80  cap=8: ret=-1 errno=84 inleft=4 outleft=8 out=", "iconv difference: musl implementation, no shim override" },
	{ "iconv UTF-8->UTF-8//IGNORE in=61 ff 62  cap=8: ret=-1 errno=84 inleft=0 outleft=6 out=61 62 ", "iconv UTF-8->UTF-8//IGNORE: open failed errno=22", "iconv difference: musl implementation, no shim override" },
	{ "iconv ASCII->UTF-8//IGNORE in=61 80 62  cap=8: ret=-1 errno=84 inleft=0 outleft=6 out=61 62 ", "iconv ASCII->UTF-8//IGNORE: open failed errno=22", "iconv difference: musl implementation, no shim override" },
	{ "iconv ASCII->UTF-8//TRANSLIT in=63 61 66 e9  cap=16: ret=-1 errno=84 inleft=1 outleft=13 out=63 61 66 ", "iconv ASCII->UTF-8//TRANSLIT: open failed errno=22", "iconv difference: musl implementation, no shim override" },
/* END WAIVERS */
};

static const char *hex(const char *p, size_t n)
{
	static char bufs[4][256];
	static unsigned k;
	char *out = bufs[k++ & 3];
	size_t i, o = 0;

	for (i = 0; i < n && o + 4 < sizeof bufs[0]; i++)
		o += (size_t)snprintf(out + o, sizeof bufs[0] - o, "%02x ",
				     (unsigned char)p[i]);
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

static void chk_open(const char *to, const char *from)
{
	iconv_t cd;
	int err;

	errno = 0;
	cd = iconv_open(to, from);
	err = errno;
	emit("iconv_open(%s, %s): ret=%s errno=%d", to, from,
	     cd == (iconv_t)-1 ? "-1" : "ok", err);
	if (cd != (iconv_t)-1)
		iconv_close(cd);
}

static void chk_conv(const char *to, const char *from, const char *in,
		     size_t inlen, size_t outcap)
{
	iconv_t cd;
	char input[64], out[64];
	char *ip = input, *op = out;
	size_t il, ol, ret;
	int err;

	if (inlen > sizeof input)
		abort();
	memcpy(input, in, inlen);
	errno = 0;
	cd = iconv_open(to, from);
	err = errno;
	if (cd == (iconv_t)-1) {
		emit("iconv %s->%s: open failed errno=%d", from, to, err);
		return;
	}
	if (outcap > sizeof out)
		outcap = sizeof out;
	memset(out, '?', sizeof out);
	il = inlen;
	ol = outcap;
	errno = 0;
	ret = iconv(cd, &ip, &il, &op, &ol);
	err = errno;
	emit("iconv %s->%s in=%s cap=%zu: ret=%zd errno=%d inleft=%zu "
	     "outleft=%zu out=%s", from, to, hex(in, inlen), outcap, ret, err,
	     il, ol, hex(out, outcap - ol));
	iconv_close(cd);
}

static void chk_reset(void)
{
	iconv_t cd;
	char in[] = { 'A', 0, 'B', 0 };
	char out[32];
	char *ip = in, *op = out;
	size_t il = 1, ol = sizeof out, ret;
	int err;

	cd = iconv_open("UTF-8", "UTF-16LE");
	errno = 0;
	ret = iconv(cd, &ip, &il, &op, &ol);
	err = errno;
	emit("reset step1: ret=%zd errno=%d inleft=%zu outleft=%zu out=%s",
	     ret, err, il, ol, hex(out, sizeof out - ol));
	ip = NULL;
	il = 0;
	errno = 0;
	ret = iconv(cd, NULL, NULL, &op, &ol);
	err = errno;
	emit("reset step2: ret=%zd errno=%d outleft=%zu out=%s", ret, err,
	     ol, hex(out, sizeof out - ol));
	ip = in + 1;
	il = 3;
	errno = 0;
	ret = iconv(cd, &ip, &il, &op, &ol);
	err = errno;
	emit("reset step3: ret=%zd errno=%d inleft=%zu outleft=%zu out=%s",
	     ret, err, il, ol, hex(out, sizeof out - ol));
	iconv_close(cd);
}


int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	g_record = argc > 1 && strcmp(argv[1], "--record") == 0;
	g_shim = dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL;

	chk_open("UTF-8", "UTF-8");
	chk_open("UTF-8", "ASCII");
	chk_open("ASCII", "UTF-8");
	chk_open("UTF-8", "ISO-8859-1");
	chk_open("ISO-8859-1", "UTF-8");
	chk_open("UTF-16LE", "UTF-8");
	chk_open("UTF-8", "UTF-16LE");
	chk_open("UTF-32LE", "UTF-8");
	chk_open("UTF-8", "UTF-32BE");
	chk_open("BOGUS", "UTF-8");
	chk_open("UTF-8", "BOGUS");
	chk_open("UTF-8//IGNORE", "UTF-8");
	chk_open("UTF-8//TRANSLIT", "UTF-8");
	chk_open("UTF-8//IGNORE", "ASCII");
	chk_open("ISO-8859-1//TRANSLIT", "UTF-8");
	chk_open("UTF-8//", "UTF-8");

	chk_conv("UTF-8", "ISO-8859-1", "caf\xe9", 4, 16);
	chk_conv("ISO-8859-1", "UTF-8", "caf\xc3\xa9", 5, 16);
	chk_conv("ASCII", "UTF-8", "abc", 3, 16);
	chk_conv("ASCII", "UTF-8", "caf\xc3\xa9", 5, 16);
	chk_conv("ASCII", "UTF-8", "caf", 3, 3);
	chk_conv("ASCII", "UTF-8", "caf", 3, 2);
	chk_conv("ASCII", "UTF-8", "caf", 3, 0);
	chk_conv("UTF-8", "UTF-8", "", 0, 8);
	chk_conv("UTF-8", "UTF-8", "a\0b", 3, 8);
	chk_conv("UTF-8", "UTF-8", "\xff", 1, 8);
	chk_conv("UTF-8", "UTF-8", "\xc3\x28", 2, 8);
	chk_conv("UTF-8", "UTF-8", "\xc3", 1, 8);
	chk_conv("UTF-8", "UTF-8", "\xc0\xaf", 2, 8);
	chk_conv("UTF-8", "UTF-8", "\xf4\x90\x80\x80", 4, 8);
	chk_conv("UTF-8", "UTF-8", "\xed\xa0\x80", 3, 8);
	chk_conv("UTF-8", "UTF-8", "abcdef", 6, 3);
	chk_conv("UTF-8", "ASCII", "abc\x80", 4, 8);
	chk_conv("UTF-16LE", "UTF-8", "A\0", 2, 8);
	chk_conv("UTF-16LE", "UTF-8", "\x3d\xd8\x00\xde", 4, 8);
	chk_conv("UTF-16LE", "UTF-8", "\x00\xd8", 2, 8);
	chk_conv("UTF-16LE", "UTF-8", "\x41", 1, 8);
	chk_conv("UTF-8", "UTF-16LE", "\xf0\x9f\x98\x80", 4, 8);
	chk_conv("UTF-32LE", "UTF-8", "A\0\0\0", 4, 8);
	chk_conv("UTF-32LE", "UTF-8", "\x00\xd8\x00\x00", 4, 8);
	chk_conv("UTF-8", "UTF-32BE", "A", 1, 8);
	chk_conv("ASCII", "UTF-8", "abc\x80", 4, 8);
	chk_conv("UTF-8//IGNORE", "UTF-8", "a\xff" "b", 3, 8);
	chk_conv("UTF-8//IGNORE", "ASCII", "a\x80" "b", 3, 8);
	chk_conv("UTF-8//TRANSLIT", "ASCII", "caf\xe9", 4, 16);

	chk_reset();

	if (g_record)
		return 0;
	if (!g_shim)
		return 0;
	printf("diff_iconv: %u cases, %u failed, %u waived\n", g_case, g_fail,
	       g_xfail);
	return g_fail ? 1 : 0;
}
