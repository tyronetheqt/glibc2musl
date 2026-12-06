/*
 * glibc loader / dlfcn internals that cannot be expressed through musl's
 * public dl API.
 */
#include "g2m.h"

#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Mirror of glibc's public struct dl_find_object (x86-64 layout:
 * DLFO_STRUCT_HAS_EH_DBASE and DLFO_STRUCT_HAS_EH_COUNT are both 0). */
struct g2m_dl_find_object {
	unsigned long long dlfo_flags;
	void *dlfo_map_start;
	void *dlfo_map_end;
	struct link_map *dlfo_link_map;
	void *dlfo_eh_frame;
	unsigned long long reserved[7];
};

struct g2m_link_map {
	ElfW(Addr) l_addr;
	char *l_name;
};

struct g2m_find_ctx {
	uintptr_t address;
	struct g2m_dl_find_object *result;
	struct g2m_link_map *link_map;
	char *name;
	size_t name_size;
	int found;
};

static int g2m_find_object(struct dl_phdr_info *info, size_t size, void *data)
{
	struct g2m_find_ctx *ctx = data;
	uintptr_t lo = UINTPTR_MAX, hi = 0;
	void *eh_frame = NULL;
	int in_object = 0;
	(void)size;

	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		if (ph->p_type == PT_GNU_EH_FRAME)
			eh_frame = (void *)(info->dlpi_addr + ph->p_vaddr);
		if (ph->p_type != PT_LOAD) continue;
		uintptr_t start = info->dlpi_addr + ph->p_vaddr;
		uintptr_t end = start + ph->p_memsz;
		if (start < lo) lo = start;
		if (end > hi) hi = end;
		if (ctx->address >= start && ctx->address < end)
			in_object = 1;
	}
	if (!in_object) return 0;

	ctx->result->dlfo_flags = 0;
	ctx->result->dlfo_map_start = (void *)lo;
	ctx->result->dlfo_map_end = (void *)hi;
	ctx->link_map->l_addr = info->dlpi_addr;
	snprintf(ctx->name, ctx->name_size, "%s",
		 info->dlpi_name ? info->dlpi_name : "");
	ctx->link_map->l_name = ctx->name;
	ctx->result->dlfo_link_map = (struct link_map *)ctx->link_map;
	ctx->result->dlfo_eh_frame = eh_frame;
	memset(ctx->result->reserved, 0, sizeof ctx->result->reserved);
	ctx->found = 1;
	return 1;
}

G2M_EXPORT int _dl_find_object(void *address, void *result)
{
	struct g2m_dl_find_object *r = result;
	static struct g2m_link_map map;
	static char name[4096];
	struct g2m_find_ctx ctx = {
		.address = (uintptr_t)address,
		.result = r,
		.link_map = &map,
		.name = name,
		.name_size = sizeof name,
		.found = 0,
	};

	if (!address || !result) return -1;
	if (!r) return -1;
	dl_iterate_phdr(g2m_find_object, &ctx);
	return ctx.found ? 0 : -1;
}
