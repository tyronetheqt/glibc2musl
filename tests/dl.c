#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
	Dl_info info;
	void *extra = 0;
	void *h;
	struct dl_find_object r;

	if (!dladdr1((void *)main, &info, &extra, RTLD_DL_LINKMAP)) return 1;
	if (!extra) return 2;

	h = dlmopen(LM_ID_BASE, "libm.so.6", RTLD_LAZY);
	if (!h) return 3;
	dlclose(h);

	memset(&r, 0, sizeof r);
	if (_dl_find_object((void *)main, &r) != 0) return 4;
	if (!r.dlfo_map_start || !r.dlfo_map_end) return 5;
	if (r.dlfo_eh_frame) puts("dl: eh_frame found");

	puts("dl OK");
	return 0;
}
