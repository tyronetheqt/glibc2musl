/*
 * libselinux.so.1 companion shim.
 *
 * SELinux is not enabled on the supported musl host.  Report that honestly:
 * no labels are fabricated, no set operation pretends to succeed, and every
 * query that needs a label fails with ENODATA (or ENOTSUP for operations
 * that would need a policy server).  Applications that merely probe SELinux
 * can then continue with their non-SELinux code paths.
 *
 * Copyright (c) 2026 glibc2musl contributors
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <stdlib.h>
#include <sys/types.h>

static int no_context(char **context)
{
	if (!context) {
		errno = EINVAL;
		return -1;
	}
	*context = NULL;
	errno = ENODATA;
	return -1;
}

static int unsupported(void)
{
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int is_selinux_enabled(void)
{
	return 0;
}

G2M_EXPORT int is_selinux_mls_enabled(void)
{
	return 0;
}

G2M_EXPORT int getfilecon(const char *path, char **context)
{
	(void)path;
	return no_context(context);
}

G2M_EXPORT int getfilecon_raw(const char *path, char **context)
{
	(void)path;
	return no_context(context);
}

G2M_EXPORT int lgetfilecon(const char *path, char **context)
{
	(void)path;
	return no_context(context);
}

G2M_EXPORT int lgetfilecon_raw(const char *path, char **context)
{
	(void)path;
	return no_context(context);
}

G2M_EXPORT int fgetfilecon(int fd, char **context)
{
	(void)fd;
	return no_context(context);
}

G2M_EXPORT int fgetfilecon_raw(int fd, char **context)
{
	(void)fd;
	return no_context(context);
}

G2M_EXPORT void freecon(char *con)
{
	free(con);
}

G2M_EXPORT void freeconary(char **con)
{
	char **p;

	if (!con)
		return;
	for (p = con; *p; p++)
		free(*p);
	free(con);
}

G2M_EXPORT int setfilecon(const char *path, const char *context)
{
	(void)path;
	(void)context;
	return unsupported();
}

G2M_EXPORT int lsetfilecon(const char *path, const char *context)
{
	(void)path;
	(void)context;
	return unsupported();
}

G2M_EXPORT int fsetfilecon(int fd, const char *context)
{
	(void)fd;
	(void)context;
	return unsupported();
}

G2M_EXPORT int setfscreatecon(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int getfscreatecon(char **context)
{
	return no_context(context);
}

G2M_EXPORT int setkeycreatecon(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int setexecfilecon(const char *filename, const char *fallback_type)
{
	(void)filename;
	(void)fallback_type;
	return unsupported();
}

G2M_EXPORT int matchpathcon(const char *path, mode_t mode, char **context)
{
	(void)path;
	(void)mode;
	if (context)
		*context = NULL;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int matchpathcon_init(const char *path)
{
	(void)path;
	return unsupported();
}

G2M_EXPORT void matchpathcon_fini(void)
{
}

G2M_EXPORT int selinux_check_access(const char *scon, const char *tcon,
				    const char *tclass, const char *perm,
				    void *aux)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	(void)perm;
	(void)aux;
	return unsupported();
}

G2M_EXPORT int selinux_set_mapping(void *mapping)
{
	(void)mapping;
	errno = EINVAL;
	return -1;
}

G2M_EXPORT int selinux_restorecon(const char *pathname, unsigned int flags)
{
	(void)pathname;
	(void)flags;
	return unsupported();
}
