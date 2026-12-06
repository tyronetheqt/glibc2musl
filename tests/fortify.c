#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
	char buf[16];
	char out[64];
	FILE *f;
	FILE *lf;
	char rd[8];
	char line[8];
	int line_size = (int)sizeof line + 8;

	/* These compile to __strcpy_chk/__sprintf_chk/__snprintf_chk under
	 * -D_FORTIFY_SOURCE=2 -O2. */
	strcpy(buf, "hello");
	sprintf(buf, "%s", "world");
	snprintf(out, sizeof out, "%s-%d", buf, 42);
	if (strcmp(out, "world-42") != 0) return 1;

	f = tmpfile();
	if (!f) return 2;
	fputs("abc", f);
	rewind(f);
	if (!fgets(rd, sizeof rd, f)) return 3;
	if (strcmp(rd, "abc") != 0) return 4;
	fclose(f);

	/* __fgets_chk clamps N to the object size.  A short line must still be
	 * returned normally when the caller passes a larger N.  The warning is
	 * the point of the check: N deliberately exceeds the object size. */
	lf = tmpfile();
	if (!lf) return 5;
	fputs("hi\n", lf);
	rewind(lf);
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-overflow"
#pragma GCC diagnostic ignored "-Wattribute-warning"
	if (!fgets(line, line_size, lf)) return 6;
#pragma GCC diagnostic pop
	if (strcmp(line, "hi\n") != 0) return 7;
	fclose(lf);

	puts("fortify OK");
	return 0;
}
