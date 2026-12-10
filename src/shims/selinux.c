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
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

/*
 * Types from the public libselinux headers (selinux.h, context.h, label.h).
 * context_t and struct selabel_handle are opaque pointers; security_class_t
 * is unsigned int.  No libselinux headers are vendored here, so the
 * signatures were checked against the locally installed libselinux.so.1 in
 * vendor/corpus/glibc-libs.  Nothing here claims that a policy or label
 * database is available.
 */
typedef unsigned int security_class_t;

struct selabel_handle;

struct selinux_opt {
	int type;
	const char *value;
};

union selinux_callback {
	int (*func_log)(int type, const char *fmt, ...);
	int (*func_audit)(void *auditdata);
	int (*func_validate)(const char *context);
	int (*func_setenforce)(int enforcing);
	int (*func_policyload)(unsigned int seqno);
};

struct g2m_selinux_context {
	char *user;
	char *role;
	char *type;
	char *range;
	char *str;		/* rebuilt by context_str() after a set */
};

typedef struct g2m_selinux_context *context_t;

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

/*
 * context_t is a parsed user:role:type[:range] string.  This is a small
 * independent parser, not a policy lookup: it can round-trip a context and
 * edit its type field, but it never validates the context against a policy.
 */
G2M_EXPORT void context_free(context_t con);

static char *dup_field(const char *start, size_t len)
{
	char *field = malloc(len + 1);

	if (!field)
		return NULL;
	memcpy(field, start, len);
	field[len] = '\0';
	return field;
}

G2M_EXPORT context_t context_new(const char *str)
{
	struct g2m_selinux_context *con;
	const char *p, *field;
	size_t len;
	int colons = 0;
	int i;

	if (!str) {
		errno = EINVAL;
		return NULL;
	}
	/* Same shape check as libselinux: at least user:role:type and at
	 * most a four-field context whose range may itself use colons. */
	for (p = str; *p; p++) {
		if (*p == ':')
			colons++;
		else if (*p == ' ') {
			if (colons < 3) {
				errno = EINVAL;
				return NULL;
			}
		} else if ((unsigned char)*p < 0x20) {
			errno = EINVAL;
			return NULL;
		}
	}
	if (colons < 2 || colons > 5) {
		errno = EINVAL;
		return NULL;
	}

	con = calloc(1, sizeof(*con));
	if (!con) {
		errno = ENOMEM;
		return NULL;
	}
	field = str;
	for (i = 0; i < 4; i++) {
		char **slot = i == 0 ? &con->user :
			      i == 1 ? &con->role :
			      i == 2 ? &con->type : &con->range;
		const char *end = strchr(field, ':');

		if (i == 3 || (!end && i >= 2)) {
			/* The range (when present) keeps its colons. */
			*slot = dup_field(field, strlen(field));
			if (!*slot)
				goto fail;
			break;
		}
		if (!end)
			goto fail;
		len = (size_t)(end - field);
		*slot = dup_field(field, len);
		if (!*slot)
			goto fail;
		field = end + 1;
	}
	return con;

fail:
	errno = ENOMEM;
	context_free(con);
	return NULL;
}

static int context_rebuild(struct g2m_selinux_context *con)
{
	const char *fields[4];
	size_t len = 1;
	char *str, *q;
	int i, first = 1;

	fields[0] = con->user;
	fields[1] = con->role;
	fields[2] = con->type;
	fields[3] = con->range;
	for (i = 0; i < 4; i++) {
		if (!fields[i])
			continue;
		len += strlen(fields[i]) + (first ? 0 : 1);
		first = 0;
	}
	str = malloc(len);
	if (!str) {
		errno = ENOMEM;
		return -1;
	}
	q = str;
	first = 1;
	for (i = 0; i < 4; i++) {
		if (!fields[i])
			continue;
		if (!first)
			*q++ = ':';
		q = stpcpy(q, fields[i]);
		first = 0;
	}
	free(con->str);
	con->str = str;
	return 0;
}

G2M_EXPORT const char *context_str(context_t con)
{
	if (!con)
		return NULL;
	if (!con->str && context_rebuild(con) < 0)
		return NULL;
	return con->str;
}

G2M_EXPORT const char *context_type_get(context_t con)
{
	return con ? con->type : NULL;
}

G2M_EXPORT int context_type_set(context_t con, const char *type)
{
	char *copy = NULL;
	const char *p;

	if (!con) {
		errno = EINVAL;
		return -1;
	}
	if (type) {
		for (p = type; *p; p++) {
			if (*p == ':' || *p == '\t' || *p == '\n' ||
			    *p == '\r' || *p == ' ') {
				errno = EINVAL;
				return -1;
			}
		}
		copy = strdup(type);
		if (!copy) {
			errno = ENOMEM;
			return -1;
		}
	}
	free(con->type);
	con->type = copy;
	free(con->str);
	con->str = NULL;
	return 0;
}

G2M_EXPORT void context_free(context_t con)
{
	if (!con)
		return;
	free(con->user);
	free(con->role);
	free(con->type);
	free(con->range);
	free(con->str);
	free(con);
}

/*
 * The remaining field accessors are not safe to answer from an opaque
 * context_t: it may have been produced by another libselinux implementation
 * with a different layout.  Getters report that no data is available and
 * setters validate their value but never write through the handle.
 */
static int context_set_unavailable(const char *value, int is_range)
{
	const char *p;

	if (!value) {
		errno = EINVAL;
		return -1;
	}
	for (p = value; *p; p++) {
		if (*p == '\t' || *p == '\n' || *p == '\r' ||
		    (*p == ':' && !is_range) || (*p == ' ' && !is_range)) {
			errno = EINVAL;
			return -1;
		}
	}
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT const char *context_user_get(context_t con)
{
	(void)con;
	errno = ENODATA;
	return NULL;
}

G2M_EXPORT const char *context_role_get(context_t con)
{
	(void)con;
	errno = ENODATA;
	return NULL;
}

G2M_EXPORT const char *context_range_get(context_t con)
{
	(void)con;
	errno = ENODATA;
	return NULL;
}

G2M_EXPORT int context_user_set(context_t con, const char *user)
{
	(void)con;
	return context_set_unavailable(user, 0);
}

G2M_EXPORT int context_role_set(context_t con, const char *role)
{
	(void)con;
	return context_set_unavailable(role, 0);
}

G2M_EXPORT int context_range_set(context_t con, const char *range)
{
	(void)con;
	return context_set_unavailable(range, 1);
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

/*
 * Label database handles.  There is no file-context database and no policy
 * to consult, so opening a backend fails instead of returning an empty
 * handle that would later fabricate labels.
 */
G2M_EXPORT struct selabel_handle *selabel_open(unsigned int backend,
					      const struct selinux_opt *opts,
					      unsigned int nopts)
{
	(void)backend;
	(void)opts;
	(void)nopts;
	errno = ENOTSUP;
	return NULL;
}

G2M_EXPORT int selabel_lookup_raw(struct selabel_handle *hnd, char **con,
				 const char *key, int type)
{
	(void)hnd;
	(void)key;
	(void)type;
	if (con)
		*con = NULL;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT void selabel_close(struct selabel_handle *hnd)
{
	/*
	 * selabel_open() never returns a handle here, so this shim owns
	 * nothing to release.  Accept NULL and any foreign pointer without
	 * freeing memory that was not allocated here.
	 */
	(void)hnd;
}

/*
 * SELinux status page API.  There is no selinuxfs status page, so open
 * fails like it does on a system without SELinux and no status is kept.
 * getenforce still answers for the disabled state; the policy sequence
 * number and the change flag cannot be provided without a status page.
 */
G2M_EXPORT int selinux_status_open(int fallback)
{
	(void)fallback;
	errno = ENOENT;
	return -1;
}

G2M_EXPORT void selinux_status_close(void)
{
	/* Nothing was mapped or opened, so there is nothing to release. */
}

G2M_EXPORT int selinux_status_updated(void)
{
	/* No status page means no change can be observed or invented. */
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int selinux_status_getenforce(void)
{
	/* SELinux is disabled, so it is not enforcing anything. */
	return 0;
}

G2M_EXPORT int selinux_status_policyload(void)
{
	/* No policy is loaded, so there is no load sequence number. */
	errno = ENOTSUP;
	return -1;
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

/* No AVC netlink socket is started; there is no policy to consult. */
G2M_EXPORT int avc_open(struct selinux_opt *opts, unsigned int nopts)
{
	(void)opts;
	(void)nopts;
	errno = ENOTSUP;
	return -1;
}

/*
 * Callbacks are process-local function pointers, so the shim can store and
 * return exactly what the process installed without a policy.  Unset slots
 * stay NULL rather than inventing handlers.
 */
#define G2M_SELINUX_CALLBACKS 5
static union selinux_callback g2m_selinux_callbacks[G2M_SELINUX_CALLBACKS];

G2M_EXPORT void selinux_set_callback(int type, union selinux_callback callback)
{
	if (type < 0 || type >= G2M_SELINUX_CALLBACKS) {
		errno = EINVAL;
		return;
	}
	g2m_selinux_callbacks[type] = callback;
}

G2M_EXPORT union selinux_callback selinux_get_callback(int type)
{
	union selinux_callback callback = { 0 };

	if (type < 0 || type >= G2M_SELINUX_CALLBACKS) {
		errno = EINVAL;
		return callback;
	}
	return g2m_selinux_callbacks[type];
}

G2M_EXPORT int selinux_init_load_policy(int *enforce)
{
	if (enforce)
		*enforce = 0;
	errno = ENOTSUP;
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

G2M_EXPORT int security_compute_create_raw(const char *scon, const char *tcon,
					   security_class_t tclass,
					   char **newcon)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	if (newcon)
		*newcon = NULL;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int security_compute_create(const char *scon, const char *tcon,
				       security_class_t tclass, char **newcon)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	if (newcon)
		*newcon = NULL;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int security_compute_member(const char *scon, const char *tcon,
				       security_class_t tclass, char **newcon)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	if (newcon)
		*newcon = NULL;
	errno = ENOTSUP;
	return -1;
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

G2M_EXPORT security_class_t mode_to_security_class(mode_t mode)
{
	/*
	 * Classes come from the loaded policy, and no policy is available
	 * here, so there is no honest class to return for any file type.
	 */
	(void)mode;
	errno = ENOTSUP;
	return 0;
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
