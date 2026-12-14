/* SPDX-License-Identifier: LGPL-3.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <string.h>
#include <uchar.h>
#include <unistd.h>
#include <wchar.h>

static int failures;

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
		failures++; \
	} \
} while (0)

static void test_decode(void)
{
	static const char text[] = "\xf0\x9f\x98\x80Z";
	mbstate_t state = { 0 };
	unsigned char byte = 0xff;

	/* The first chunk is incomplete; the second supplies two bytes,
	 * then output continues without consuming the trailing ASCII. */
	CHECK(mbrtoc8(&byte, text, 2, &state) == (size_t)-2);
	CHECK(byte == 0xff && !mbsinit(&state));
	CHECK(mbrtoc8(&byte, text + 2, 3, &state) == 2 && byte == 0xf0);
	CHECK(mbrtoc8(NULL, text + 4, 1, &state) == (size_t)-3);
	CHECK(mbrtoc8(&byte, text + 4, 1, &state) == (size_t)-3 && byte == 0x98);
	CHECK(mbrtoc8(&byte, text + 4, 1, &state) == (size_t)-3 && byte == 0x80);
	CHECK(mbsinit(&state));
	CHECK(mbrtoc8(&byte, text + 4, 1, &state) == 1 && byte == 'Z');

	/* The internal state is also valid, with or without output storage. */
	CHECK(mbrtoc8(NULL, "\xe2\x82\xac", 3, NULL) == 3);
	CHECK(mbrtoc8(&byte, "", 1, NULL) == (size_t)-3 && byte == 0x82);
	CHECK(mbrtoc8(&byte, "", 1, NULL) == (size_t)-3 && byte == 0xac);
	CHECK(mbrtoc8(&byte, "", 1, NULL) == 0 && byte == 0);

	errno = 0;
	CHECK(mbrtoc8(&byte, "\xff", 1, &state) == (size_t)-1 && errno == EILSEQ);

	/* A NULL input resets the state but must not write an output code
	 * unit (glibc leaves the caller's sentinel untouched). */
	{
		mbstate_t reset = { 0 };
		unsigned char sentinel = 0xff;

		CHECK(mbrtoc8(&sentinel, NULL, 0, &reset) == 0);
		CHECK(sentinel == 0xff);
		CHECK(mbsinit(&reset));
	}
}

static void test_encode(void)
{
	static const char *const text[] = { "\xe2\x82\xac", "\xf0\x9f\x98\x80" };
	mbstate_t state = { 0 };
	char out[MB_LEN_MAX];
	size_t i, j;

	CHECK(c8rtomb(out, 'X', NULL) == 1 && out[0] == 'X');
	CHECK(c8rtomb(out, 0, NULL) == 1 && out[0] == '\0');
	CHECK(c8rtomb(NULL, 0, NULL) == 1);
	/* A NULL output ignores the code unit: no sequence is queued. */
	memset(&state, 0, sizeof state);
	CHECK(c8rtomb(NULL, 0xc3, &state) == 1);
	CHECK(mbsinit(&state));
	for (i = 0; i < sizeof text / sizeof text[0]; i++) {
		size_t len = strlen(text[i]);

		memset(out, '!', sizeof out);
		for (j = 0; j + 1 < len; j++) {
			CHECK(c8rtomb(out, (unsigned char)text[i][j], &state) == 0);
			CHECK(out[0] == '!' && !mbsinit(&state));
		}
		CHECK(c8rtomb(out, (unsigned char)text[i][j], &state) == len);
		CHECK(memcmp(out, text[i], len) == 0 && out[len] == '!');
		CHECK(mbsinit(&state));
	}

	errno = 0;
	CHECK(c8rtomb(out, 0xf5, &state) == (size_t)-1 && errno == EILSEQ);
	memset(&state, 0, sizeof state);
	errno = 0;
	CHECK(c8rtomb(out, 0xc0, &state) == (size_t)-1 && errno == EILSEQ);
	memset(&state, 0, sizeof state);
	CHECK(c8rtomb(out, 0xc3, &state) == 0);
	errno = 0;
	CHECK(c8rtomb(out, 'x', &state) == (size_t)-1 && errno == EILSEQ);
	memset(&state, 0, sizeof state);
	CHECK(c8rtomb(out, 0xc3, &state) == 0);
	errno = 0;
	CHECK(c8rtomb(out, 0xe2, &state) == (size_t)-1 && errno == EILSEQ);
}

int main(void)
{
	if (setlocale(LC_CTYPE, "C.UTF-8") == NULL)
		return 77;
	alarm(4);
	test_decode();
	test_encode();
	return failures != 0;
}
