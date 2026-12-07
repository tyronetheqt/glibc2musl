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
#include <string.h>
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

static int no_translation(char **context)
{
	if (context)
		*context = NULL;
	errno = ENOTSUP;
	return -1;
}

static const char *no_path(void)
{
	errno = ENOENT;
	return NULL;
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

G2M_EXPORT int getcon(char **context)
{
	return no_context(context);
}

G2M_EXPORT int getcon_raw(char **context)
{
	return no_context(context);
}

G2M_EXPORT int setcon(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int setcon_raw(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int getexeccon(char **context)
{
	return no_context(context);
}

G2M_EXPORT int getexeccon_raw(char **context)
{
	return no_context(context);
}

G2M_EXPORT int setexeccon(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int setexeccon_raw(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int getprevcon(char **context)
{
	return no_context(context);
}

G2M_EXPORT int getprevcon_raw(char **context)
{
	return no_context(context);
}

G2M_EXPORT int getpidcon(pid_t pid, char **context)
{
	(void)pid;
	return no_context(context);
}

G2M_EXPORT int getpidcon_raw(pid_t pid, char **context)
{
	(void)pid;
	return no_context(context);
}

G2M_EXPORT int getpeercon(int fd, char **context)
{
	(void)fd;
	return no_context(context);
}

G2M_EXPORT int getpeercon_raw(int fd, char **context)
{
	(void)fd;
	return no_context(context);
}

G2M_EXPORT int getseuserbyname(const char *name, char **seuser, char **level)
{
	(void)name;
	if (seuser)
		*seuser = NULL;
	if (level)
		*level = NULL;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int getseuser(const char *username, const char *service,
			 char **seuser, char **level)
{
	(void)username;
	(void)service;
	if (seuser)
		*seuser = NULL;
	if (level)
		*level = NULL;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int get_default_context(const char *user, const char *role,
				   char **context)
{
	(void)user;
	(void)role;
	return no_translation(context);
}

G2M_EXPORT int get_default_context_with_level(const char *user,
					      const char *level,
					      const char *role,
					      char **context)
{
	(void)user;
	(void)level;
	(void)role;
	return no_translation(context);
}

G2M_EXPORT int get_default_context_with_role(const char *user,
					     const char *role,
					     char **context)
{
	(void)user;
	(void)role;
	return no_translation(context);
}

G2M_EXPORT int get_default_context_with_rolelevel(const char *user,
						  const char *role,
						  const char *level,
						  char **context)
{
	(void)user;
	(void)role;
	(void)level;
	return no_translation(context);
}

G2M_EXPORT int get_ordered_context_list(const char *user,
				       const char *fromcon, char ***list)
{
	(void)user;
	(void)fromcon;
	if (list)
		*list = NULL;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int get_ordered_context_list_with_level(const char *user,
						   const char *level,
						   const char *fromcon,
						   char ***list)
{
	(void)user;
	(void)level;
	(void)fromcon;
	if (list)
		*list = NULL;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int get_default_type(const char *role, char **type)
{
	(void)role;
	return no_translation(type);
}

G2M_EXPORT int is_context_customizable(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT void set_matchpathcon_flags(unsigned int flags)
{
	(void)flags;
}

G2M_EXPORT int setfilecon(const char *path, const char *context)
{
	(void)path;
	(void)context;
	return unsupported();
}

G2M_EXPORT int setfilecon_raw(const char *path, const char *context)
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

G2M_EXPORT int lsetfilecon_raw(const char *path, const char *context)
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

G2M_EXPORT int fsetfilecon_raw(int fd, const char *context)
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

G2M_EXPORT int setfscreatecon_raw(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int getfscreatecon(char **context)
{
	return no_context(context);
}

G2M_EXPORT int getfscreatecon_raw(char **context)
{
	return no_context(context);
}

G2M_EXPORT int setkeycreatecon(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int setkeycreatecon_raw(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int getkeycreatecon(char **context)
{
	return no_context(context);
}

G2M_EXPORT int getkeycreatecon_raw(char **context)
{
	return no_context(context);
}

G2M_EXPORT int setsockcreatecon(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int setsockcreatecon_raw(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int getsockcreatecon(char **context)
{
	return no_context(context);
}

G2M_EXPORT int getsockcreatecon_raw(char **context)
{
	return no_context(context);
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

G2M_EXPORT int security_getenforce(void)
{
	/* SELinux is disabled, so there is nothing to enforce. */
	return 0;
}

G2M_EXPORT int security_setenforce(int value)
{
	(void)value;
	return unsupported();
}

G2M_EXPORT int security_check_context(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int security_check_context_raw(const char *context)
{
	(void)context;
	return unsupported();
}

G2M_EXPORT int security_compute_relabel(const char *scon, const char *tcon,
					unsigned int tclass, char **newcon)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	return no_translation(newcon);
}

G2M_EXPORT unsigned int string_to_security_class(const char *name)
{
	(void)name;
	errno = ENOTSUP;
	return 0;
}

G2M_EXPORT const char *security_class_to_string(unsigned int tclass)
{
	(void)tclass;
	errno = ENOTSUP;
	return NULL;
}

G2M_EXPORT int security_get_boolean_active(const char *name)
{
	(void)name;
	return unsupported();
}

G2M_EXPORT int security_get_boolean_names(char ***names, int *length)
{
	if (names)
		*names = NULL;
	if (length)
		*length = 0;
	return unsupported();
}

G2M_EXPORT int security_set_boolean_list(size_t count, void *boollist,
					 int permanent)
{
	(void)count;
	(void)boollist;
	(void)permanent;
	return unsupported();
}

G2M_EXPORT int selinux_trans_to_raw_context(const char *trans, char **raw)
{
	(void)trans;
	return no_translation(raw);
}

G2M_EXPORT int selinux_raw_to_trans_context(const char *raw, char **trans)
{
	(void)raw;
	return no_translation(trans);
}

G2M_EXPORT const char *selinux_boolean_sub(const char *boolean_name)
{
	(void)boolean_name;
	errno = ENOTSUP;
	return NULL;
}

G2M_EXPORT int selinux_file_context_cmp(const char *a, const char *b)
{
	if (a == b)
		return 0;
	if (!a)
		return -1;
	if (!b)
		return 1;
	return strcmp(a, b);
}

G2M_EXPORT int selinux_file_context_verify(const char *path, mode_t mode)
{
	(void)path;
	(void)mode;
	return unsupported();
}

G2M_EXPORT int selinux_lsetfilecon_default(const char *path)
{
	(void)path;
	return unsupported();
}

G2M_EXPORT int selinux_getenforcemode(int *enforce)
{
	if (enforce)
		*enforce = 0;
	return 0;
}

G2M_EXPORT int selinux_getpolicytype(char **policytype)
{
	if (policytype)
		*policytype = NULL;
	return unsupported();
}

G2M_EXPORT const char *selinux_path(void)
{
	return no_path();
}

G2M_EXPORT const char *selinux_policy_root(void)
{
	return no_path();
}

G2M_EXPORT int selinux_set_policy_root(const char *path)
{
	(void)path;
	return unsupported();
}

G2M_EXPORT const char *selinux_binary_policy_path(void)
{
	return no_path();
}

G2M_EXPORT const char *selinux_file_context_path(void)
{
	return no_path();
}

G2M_EXPORT const char *selinux_file_context_homedir_path(void)
{
	return no_path();
}

G2M_EXPORT const char *selinux_file_context_local_path(void)
{
	return no_path();
}

G2M_EXPORT const char *selinux_netfilter_context_path(void)
{
	return no_path();
}

G2M_EXPORT const char *selinux_usersconf_path(void)
{
	return no_path();
}
