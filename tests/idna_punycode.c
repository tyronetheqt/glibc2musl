/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * IDNA (punycode) edges for src/lib/remainder_misc.c.
 *
 * Expected ACE strings are RFC 3492 vectors produced with an independent
 * punycode implementation (Python's codec), not with the shim.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

typedef int (*idna_fn)(const char *, char **);

static idna_fn to_ace, from_ace;

static void expect_ace(const char *input, const char *want)
{
	char *got = NULL;
	int r = to_ace(input, &got);

	if (r != 0 || got == NULL) {
		printf("FAIL: idna_to(%s) = %d\n", input, r);
		failures++;
	} else if (strcmp(got, want) != 0) {
		printf("FAIL: idna_to(%s) = %s, want %s\n", input, got, want);
		failures++;
	}
	free(got);
}

static void expect_utf8(const char *input, const char *want)
{
	char *got = NULL;
	int r = from_ace(input, &got);

	if (r != 0 || got == NULL) {
		printf("FAIL: idna_from(%s) = %d\n", input, r);
		failures++;
	} else if (strcmp(got, want) != 0) {
		printf("FAIL: idna_from(%s) = %s, want %s\n", input, got, want);
		failures++;
	}
	free(got);
}

static void expect_encode_error(const char *input)
{
	char *got = NULL;
	int r = to_ace(input, &got);

	if (r != EAI_IDN_ENCODE) {
		printf("FAIL: idna_to(bad utf8) = %d, want EAI_IDN_ENCODE\n", r);
		failures++;
	}
	free(got);
}

static void expect_decode_error(const char *input)
{
	char *got = NULL;
	int r = from_ace(input, &got);

	if (r != EAI_IDN_ENCODE) {
		printf("FAIL: idna_from(%s) = %d, want EAI_IDN_ENCODE\n",
		       input, r);
		failures++;
	}
	free(got);
}

int main(void)
{
	to_ace = (idna_fn)dlsym(RTLD_DEFAULT, "__idna_to_dns_encoding");
	from_ace = (idna_fn)dlsym(RTLD_DEFAULT, "__idna_from_dns_encoding");
	if (to_ace == NULL || from_ace == NULL) {
		puts("SKIP: __idna_* not exported");
		return 77;
	}

	/* Encoding: one label at a time, basic code points preserved. */
	expect_ace("b\xc3\xbc" "cher", "xn--bcher-kva");
	expect_ace("m\xc3\xbc" "nchen", "xn--mnchen-3ya");
	expect_ace("ma\xc3\xb1" "ana", "xn--maana-pta");
	expect_ace("\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e", "xn--wgv71a119e");
	expect_ace("\xe2\x98\x83", "xn--n3h");
	expect_ace("\xf0\x9f\x98\x89", "xn--n28h");
	/* Uppercase basic code points are kept verbatim. */
	expect_ace("B\xc3\xbc" "cher", "xn--Bcher-kva");
	expect_ace("\xc3\xbc", "xn--tda");
	expect_ace("a\xc3\xbc", "xn--a-eha");
	/* Multi-label names are encoded label by label. */
	expect_ace("www.b\xc3\xbc" "cher.example",
		   "www.xn--bcher-kva.example");
	expect_ace("example.com", "example.com");
	expect_ace("", "");
	expect_ace("\xc3\xbc.", "xn--tda.");
	expect_ace(".\xc3\xbc", ".xn--tda");
	/* Empty labels are preserved as empty. */
	expect_ace("\xc3\xbc..com", "xn--tda..com");

	/* Decoding is the inverse for ACE labels and passes others through. */
	expect_utf8("xn--bcher-kva", "b\xc3\xbc" "cher");
	expect_utf8("xn--tda", "\xc3\xbc");
	expect_utf8("xn--tdaa", "\xc3\xbc\xc3\xbc");
	expect_utf8("www.xn--bcher-kva.example",
		    "www.b\xc3\xbc" "cher.example");
	expect_utf8("example.com", "example.com");
	expect_utf8("", "");
	expect_utf8(".", ".");

	/* Invalid UTF-8 is never encoded. */
	expect_encode_error("\xc0\x80");         /* overlong NUL */
	expect_encode_error("\xed\xa0\x80");     /* UTF-16 surrogate */
	expect_encode_error("\xf4\x90\x80\x80"); /* above U+10FFFF */
	expect_encode_error("\xc3");            /* truncated */
	expect_encode_error("\x80");            /* lone continuation */
	expect_encode_error("\xff");

	/* Invalid punycode is rejected. */
	expect_decode_error("xn--");
	expect_decode_error("xn--!");
	expect_decode_error("xn--999999999");
	expect_decode_error("xn--a-999999999999");

	/* Decoding a well-formed punycode string that names a surrogate or
	   a code point above U+10FFFF must be an encoding error, not an
	   out-of-memory error.  These strings were produced with an
	   independent RFC 3492 encoder for U+D800 and U+110000. */
	expect_decode_error("xn--ib9b");   /* U+D800 */
	expect_decode_error("xn--en32g");  /* U+110000 */

	/* RFC 1035 sizes are enforced on the conversion path (the ASCII
	   fast path is glibc's unchecked one): a label over 63 octets... */
	{
		char ascii[65];
		char name[128];
		char want[128];

		memset(ascii, 'a', 64);
		ascii[64] = '\0';
		snprintf(name, sizeof name, "\xc3\xbc.%s", ascii);
		expect_encode_error(name);

		/* ... 63 octets is the maximum, and still accepted. */
		ascii[63] = '\0';
		snprintf(name, sizeof name, "\xc3\xbc.%s", ascii);
		snprintf(want, sizeof want, "xn--tda.%s", ascii);
		expect_ace(name, want);
	}
	/* ... and a name over 255 octets. */
	{
		char name[300];
		char *q = name;
		int i;

		for (i = 0; i < 4; i++) {
			memset(q, 'b', 63);
			q += 63;
			*q++ = '.';
		}
		strcpy(q, "\xc3\xbc");
		expect_encode_error(name);
	}

	/* NULL arguments. */
	{
		char *got = NULL;

		CHECK(to_ace(NULL, &got) == EAI_IDN_ENCODE);
		CHECK(to_ace("x", NULL) == EAI_IDN_ENCODE);
		CHECK(from_ace(NULL, &got) == EAI_IDN_ENCODE);
		CHECK(from_ace("x", NULL) == EAI_IDN_ENCODE);
	}

	if (failures) {
		printf("idna_punycode: %d failure(s)\n", failures);
		return 1;
	}
	printf("idna_punycode OK\n");
	return 0;
}
