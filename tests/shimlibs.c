/*
 * Test for the companion shims loaded by name:
 *   libselinux.so.1, libutempter.so.0, libsigsegv.so.2
 *
 * The libraries are loaded with dlopen() so the same test works both as a
 * glibc-linked shim test (through the loader's library path) and as a native
 * musl test (check-shimlibs, with the build directory on the library path).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

#define LOAD(handle, name, fn) do {					\
	void *sym_ = dlsym((handle), (name));				\
	if (!sym_) {							\
		printf("FAIL dlsym %s: %s\n", (name), dlerror());	\
		failures++;						\
	} else {							\
		(fn) = (__typeof__(fn))sym_;				\
	}								\
} while (0)

static void *open_library(const char *name)
{
	void *handle = dlopen(name, RTLD_NOW | RTLD_LOCAL);

	if (!handle) {
		printf("FAIL dlopen %s: %s\n", name, dlerror());
		failures++;
	}
	return handle;
}

static int (*is_selinux_enabled_fn)(void);
static int (*getfilecon_fn)(const char *, char **);
static int (*getfilecon_raw_fn)(const char *, char **);
static int (*lgetfilecon_fn)(const char *, char **);
static int (*lgetfilecon_raw_fn)(const char *, char **);
static int (*fgetfilecon_fn)(int, char **);
static int (*fgetfilecon_raw_fn)(int, char **);
static void (*freecon_fn)(char *);
static int (*setfilecon_fn)(const char *, const char *);
static int (*setfilecon_raw_fn)(const char *, const char *);
static int (*lsetfilecon_fn)(const char *, const char *);
static int (*lsetfilecon_raw_fn)(const char *, const char *);
static int (*fsetfilecon_raw_fn)(int, const char *);
static int (*setfscreatecon_fn)(const char *);
static int (*setfscreatecon_raw_fn)(const char *);
static int (*matchpathcon_fn)(const char *, mode_t, char **);
static int (*getcon_fn)(char **);
static int (*getcon_raw_fn)(char **);
static int (*setcon_fn)(const char *);
static int (*setcon_raw_fn)(const char *);
static int (*getfscreatecon_raw_fn)(char **);
static int (*getprevcon_fn)(char **);
static int (*getprevcon_raw_fn)(char **);
static int (*getpidcon_fn)(pid_t, char **);
static int (*getpidcon_raw_fn)(pid_t, char **);
static int (*getpeercon_fn)(int, char **);
static int (*getpeercon_raw_fn)(int, char **);
static int (*getseuserbyname_fn)(const char *, char **, char **);
static int (*getseuser_fn)(const char *, const char *, char **, char **);
static int (*get_default_context_fn)(const char *, const char *, char **);
static int (*get_default_context_with_level_fn)(const char *, const char *,
					       const char *, char **);
static int (*get_default_context_with_role_fn)(const char *, const char *,
					       char **);
static int (*get_default_context_with_rolelevel_fn)(const char *,
						    const char *,
						    const char *,
						    char **);
static int (*get_ordered_context_list_fn)(const char *, const char *,
					  char ***);
static int (*get_ordered_context_list_with_level_fn)(const char *,
						     const char *,
						     const char *,
						     char ***);
static int (*get_default_type_fn)(const char *, char **);
static int (*is_context_customizable_fn)(const char *);
static void (*set_matchpathcon_flags_fn)(unsigned int);
static int (*security_getenforce_fn)(void);
static int (*security_check_context_fn)(const char *);
static int (*security_compute_relabel_fn)(const char *, const char *,
					  unsigned int, char **);
static unsigned int (*string_to_security_class_fn)(const char *);
static const char *(*security_class_to_string_fn)(unsigned int);
static int (*security_get_boolean_active_fn)(const char *);
static int (*security_get_boolean_names_fn)(char ***, int *);
static int (*security_set_boolean_list_fn)(size_t, void *, int);
static int (*selinux_trans_to_raw_context_fn)(const char *, char **);
static int (*selinux_raw_to_trans_context_fn)(const char *, char **);
static const char *(*selinux_boolean_sub_fn)(const char *);
static int (*selinux_file_context_cmp_fn)(const char *, const char *);
static const char *(*selinux_path_fn)(void);
static const char *(*selinux_policy_root_fn)(void);
static int (*selinux_set_policy_root_fn)(const char *);
static const char *(*selinux_binary_policy_path_fn)(void);
static const char *(*selinux_file_context_path_fn)(void);
static const char *(*selinux_usersconf_path_fn)(void);
static const char *(*selinux_netfilter_context_path_fn)(void);
static void *(*context_new_fn)(const char *);
static const char *(*context_str_fn)(void *);
static void (*context_free_fn)(void *);
static const char *(*context_type_get_fn)(void *);
static int (*context_type_set_fn)(void *, const char *);
static unsigned int (*mode_to_security_class_fn)(mode_t);
static void *(*selabel_open_fn)(unsigned int, const void *, unsigned int);
static int (*selabel_lookup_raw_fn)(void *, char **, const char *, int);
static void (*selabel_close_fn)(void *);
static int (*selinux_status_open_fn)(int);
static void (*selinux_status_close_fn)(void);
static int (*selinux_status_updated_fn)(void);
static int (*selinux_status_getenforce_fn)(void);
static int (*selinux_status_policyload_fn)(void);
static int (*security_compute_create_raw_fn)(const char *, const char *,
					     unsigned int, char **);

union selinux_callback {
	int (*func_log)(int, const char *, ...);
	int (*func_audit)(void *);
	int (*func_validate)(const char *);
	int (*func_setenforce)(int);
	int (*func_policyload)(unsigned int);
};

static const char *(*context_user_get_fn)(void *);
static const char *(*context_role_get_fn)(void *);
static const char *(*context_range_get_fn)(void *);
static int (*context_user_set_fn)(void *, const char *);
static int (*context_role_set_fn)(void *, const char *);
static int (*context_range_set_fn)(void *, const char *);
static int (*avc_open_fn)(void *, unsigned int);
static int (*selinux_init_load_policy_fn)(int *);
static void (*selinux_set_callback_fn)(int, union selinux_callback);
static union selinux_callback (*selinux_get_callback_fn)(int);
static int (*security_compute_create_fn)(const char *, const char *,
					 unsigned int, char **);
static int (*security_compute_member_fn)(const char *, const char *,
					unsigned int, char **);

static int (*utempter_add_record_fn)(int, const char *);
static int (*utempter_remove_record_fn)(int);
static int (*utempter_remove_added_record_fn)(int);

typedef void (*sigsegv_handler_t)(void *fault_address, int serious);
typedef void (*stackoverflow_handler_t)(int emergency, void *context,
				       void *extra);
static int (*sigsegv_install_handler_fn)(sigsegv_handler_t);
static int (*sigsegv_deinstall_handler_fn)(void);
static int (*stackoverflow_install_handler_fn)(stackoverflow_handler_t,
					       void *, size_t);
static int (*stackoverflow_deinstall_handler_fn)(void);

static void test_selinux(void)
{
	char *con;
	int fd;

	if (!is_selinux_enabled_fn || !getfilecon_fn || !getfilecon_raw_fn ||
	    !lgetfilecon_fn || !lgetfilecon_raw_fn || !fgetfilecon_fn ||
	    !fgetfilecon_raw_fn || !freecon_fn || !setfilecon_fn ||
	    !lsetfilecon_fn || !setfscreatecon_fn || !matchpathcon_fn)
		return;
	CHECK(is_selinux_enabled_fn() == 0);

	con = (char *)0x1;
	errno = 0;
	CHECK(getfilecon_fn("/tmp", &con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);

	con = (char *)0x1;
	errno = 0;
	CHECK(getfilecon_raw_fn("/tmp", &con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);

	con = (char *)0x1;
	errno = 0;
	CHECK(lgetfilecon_fn("/tmp", &con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);

	con = (char *)0x1;
	errno = 0;
	CHECK(lgetfilecon_raw_fn("/tmp", &con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);

	fd = open("/tmp", O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0);
	if (fd >= 0) {
		con = (char *)0x1;
		errno = 0;
		CHECK(fgetfilecon_fn(fd, &con) == -1);
		CHECK(errno == ENODATA);
		CHECK(con == NULL);
		con = (char *)0x1;
		errno = 0;
		CHECK(fgetfilecon_raw_fn(fd, &con) == -1);
		CHECK(errno == ENODATA);
		CHECK(con == NULL);
		close(fd);
	}

	freecon_fn(NULL);

	errno = 0;
	CHECK(setfilecon_fn("/tmp", "system_u:object_r:tmp_t:s0") == -1);
	CHECK(errno == ENOTSUP);
	errno = 0;
	CHECK(lsetfilecon_fn("/tmp", "system_u:object_r:tmp_t:s0") == -1);
	CHECK(errno == ENOTSUP);
	errno = 0;
	CHECK(setfscreatecon_fn("system_u:object_r:tmp_t:s0") == -1);
	CHECK(errno == ENOTSUP);

	con = (char *)0x1;
	errno = 0;
	CHECK(matchpathcon_fn("/tmp", S_IFDIR | 0755, &con) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(con == NULL);

	errno = 0;
	CHECK(setfilecon_raw_fn && setfilecon_raw_fn("/tmp", "ctx") == -1);
	CHECK(errno == ENOTSUP);
	errno = 0;
	CHECK(lsetfilecon_raw_fn && lsetfilecon_raw_fn("/tmp", "ctx") == -1);
	CHECK(errno == ENOTSUP);
	errno = 0;
	CHECK(fsetfilecon_raw_fn && fsetfilecon_raw_fn(-1, "ctx") == -1);
	CHECK(errno == ENOTSUP);
	errno = 0;
	CHECK(setfscreatecon_raw_fn && setfscreatecon_raw_fn("ctx") == -1);
	CHECK(errno == ENOTSUP);

	con = (char *)0x1;
	errno = 0;
	CHECK(getcon_fn && getcon_fn(&con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(getcon_raw_fn && getcon_raw_fn(&con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(getfscreatecon_raw_fn && getfscreatecon_raw_fn(&con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);

	errno = 0;
	CHECK(setcon_fn && setcon_fn("ctx") == -1);
	CHECK(errno == ENOTSUP);
	errno = 0;
	CHECK(setcon_raw_fn && setcon_raw_fn("ctx") == -1);
	CHECK(errno == ENOTSUP);

	CHECK(security_getenforce_fn && security_getenforce_fn() == 0);
	errno = 0;
	CHECK(security_check_context_fn &&
	      security_check_context_fn("ctx") == -1);
	CHECK(errno == ENOTSUP);
	con = (char *)0x1;
	errno = 0;
	CHECK(security_compute_relabel_fn &&
	      security_compute_relabel_fn("scon", "tcon", 0, &con) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(con == NULL);
	errno = 0;
	CHECK(string_to_security_class_fn &&
	      string_to_security_class_fn("file") == 0);
	CHECK(errno == ENOTSUP);
	errno = 0;
	CHECK(security_class_to_string_fn &&
	      security_class_to_string_fn(0) == NULL);
	CHECK(errno == ENOTSUP);
	errno = 0;
	CHECK(security_get_boolean_active_fn &&
	      security_get_boolean_active_fn("name") == -1);
	CHECK(errno == ENOTSUP);

	{
		char **names = (char **)0x1;
		int names_len = -1;

		errno = 0;
		CHECK(security_get_boolean_names_fn &&
		      security_get_boolean_names_fn(&names, &names_len) == -1);
		CHECK(errno == ENOTSUP);
		CHECK(names == NULL);
		CHECK(names_len == 0);
	}
	errno = 0;
	CHECK(security_set_boolean_list_fn &&
	      security_set_boolean_list_fn(0, NULL, 0) == -1);
	CHECK(errno == ENOTSUP);

	con = (char *)0x1;
	errno = 0;
	CHECK(selinux_trans_to_raw_context_fn &&
	      selinux_trans_to_raw_context_fn("trans", &con) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(selinux_raw_to_trans_context_fn &&
	      selinux_raw_to_trans_context_fn("raw", &con) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(con == NULL);

	errno = 0;
	CHECK(selinux_boolean_sub_fn && selinux_boolean_sub_fn("name") == NULL);
	CHECK(errno == ENOTSUP);

	if (selinux_file_context_cmp_fn) {
		CHECK(selinux_file_context_cmp_fn(NULL, NULL) == 0);
		CHECK(selinux_file_context_cmp_fn("a", "a") == 0);
		CHECK(selinux_file_context_cmp_fn("a", "b") < 0);
		CHECK(selinux_file_context_cmp_fn("b", "a") > 0);
		CHECK(selinux_file_context_cmp_fn(NULL, "a") < 0);
		CHECK(selinux_file_context_cmp_fn("a", NULL) > 0);
	}

	CHECK(selinux_path_fn && selinux_path_fn() == NULL);
	CHECK(selinux_policy_root_fn && selinux_policy_root_fn() == NULL);
	CHECK(selinux_binary_policy_path_fn &&
	      selinux_binary_policy_path_fn() == NULL);
	CHECK(selinux_file_context_path_fn &&
	      selinux_file_context_path_fn() == NULL);
	CHECK(selinux_usersconf_path_fn && selinux_usersconf_path_fn() == NULL);
	CHECK(selinux_netfilter_context_path_fn &&
	      selinux_netfilter_context_path_fn() == NULL);
	errno = 0;
	CHECK(selinux_set_policy_root_fn &&
	      selinux_set_policy_root_fn("/tmp") == -1);
	CHECK(errno == ENOTSUP);

	con = (char *)0x1;
	errno = 0;
	CHECK(getprevcon_fn && getprevcon_fn(&con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(getprevcon_raw_fn && getprevcon_raw_fn(&con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(getpidcon_fn && getpidcon_fn(getpid(), &con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(getpidcon_raw_fn && getpidcon_raw_fn(getpid(), &con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(getpeercon_fn && getpeercon_fn(-1, &con) == -1);
	CHECK(errno == ENODATA);
	CHECK(con == NULL);

	{
		char *seuser = (char *)0x1;
		char *level = (char *)0x1;

		errno = 0;
		CHECK(getseuserbyname_fn &&
		      getseuserbyname_fn("root", &seuser, &level) == -1);
		CHECK(errno == ENOTSUP);
		CHECK(seuser == NULL);
		CHECK(level == NULL);

		seuser = (char *)0x1;
		level = (char *)0x1;
		errno = 0;
		CHECK(getseuser_fn &&
		      getseuser_fn("root", "sshd", &seuser, &level) == -1);
		CHECK(errno == ENOTSUP);
		CHECK(seuser == NULL);
		CHECK(level == NULL);
	}

	con = (char *)0x1;
	errno = 0;
	CHECK(get_default_context_fn &&
	      get_default_context_fn("root", "role", &con) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(get_default_context_with_level_fn &&
	      get_default_context_with_level_fn("root", "s0", "role", &con) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(get_default_context_with_role_fn &&
	      get_default_context_with_role_fn("root", "role", &con) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(con == NULL);
	con = (char *)0x1;
	errno = 0;
	CHECK(get_default_context_with_rolelevel_fn &&
	      get_default_context_with_rolelevel_fn("root", "role", "s0", &con) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(con == NULL);

	{
		char **list = (char **)0x1;
		errno = 0;
		CHECK(get_ordered_context_list_fn &&
		      get_ordered_context_list_fn("root", NULL, &list) == -1);
		CHECK(errno == ENOTSUP);
		CHECK(list == NULL);
		list = (char **)0x1;
		errno = 0;
		CHECK(get_ordered_context_list_with_level_fn &&
		      get_ordered_context_list_with_level_fn("root", "s0", NULL,
							     &list) == -1);
		CHECK(errno == ENOTSUP);
		CHECK(list == NULL);
	}

	con = (char *)0x1;
	errno = 0;
	CHECK(get_default_type_fn && get_default_type_fn("role", &con) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(con == NULL);

	errno = 0;
	CHECK(is_context_customizable_fn &&
	      is_context_customizable_fn("ctx") == -1);
	CHECK(errno == ENOTSUP);
	if (set_matchpathcon_flags_fn)
		set_matchpathcon_flags_fn(0);

	printf("selinux: disabled, label queries fail with ENODATA, setters ENOTSUP\n");
}

/* Guard an output pointer so a shim writing past it is visible. */
struct ptr_guard {
	unsigned char before[16];
	char *value;
	unsigned char after[16];
};

static void guard_init(struct ptr_guard *guard)
{
	memset(guard, 0xA5, sizeof(*guard));
	guard->value = (char *)0x1;
}

static int guard_intact(const struct ptr_guard *guard)
{
	size_t i;

	for (i = 0; i < sizeof(guard->before); i++)
		if (guard->before[i] != 0xA5)
			return 0;
	for (i = 0; i < sizeof(guard->after); i++)
		if (guard->after[i] != 0xA5)
			return 0;
	return 1;
}

/*
 * The context parser is real (it round-trips and edits a context string),
 * while everything that needs a policy or a label database must fail
 * honestly: no fabricated handle, label or class.
 */
static int test_callback_validate(const char *context)
{
	(void)context;
	return 0;
}

static void test_selinux_context(void)
{
	struct ptr_guard guard;
	void *ctx;
	const char *str;

	if (!context_new_fn || !context_str_fn || !context_free_fn ||
	    !context_type_get_fn || !context_type_set_fn ||
	    !mode_to_security_class_fn || !selabel_open_fn ||
	    !selabel_lookup_raw_fn || !selabel_close_fn ||
	    !selinux_status_open_fn || !selinux_status_close_fn ||
	    !selinux_status_updated_fn || !selinux_status_getenforce_fn ||
	    !selinux_status_policyload_fn || !security_compute_create_raw_fn ||
	    !context_user_get_fn || !context_role_get_fn ||
	    !context_range_get_fn || !context_user_set_fn ||
	    !context_role_set_fn || !context_range_set_fn || !avc_open_fn ||
	    !selinux_init_load_policy_fn || !selinux_set_callback_fn ||
	    !selinux_get_callback_fn || !security_compute_create_fn ||
	    !security_compute_member_fn)
		return;

	ctx = context_new_fn("system_u:object_r:tmp_t");
	CHECK(ctx != NULL);
	if (ctx) {
		str = context_str_fn(ctx);
		CHECK(str != NULL &&
		      strcmp(str, "system_u:object_r:tmp_t") == 0);
		CHECK(context_type_get_fn(ctx) != NULL &&
		      strcmp(context_type_get_fn(ctx), "tmp_t") == 0);
		CHECK(context_type_set_fn(ctx, "var_t") == 0);
		CHECK(context_type_get_fn(ctx) != NULL &&
		      strcmp(context_type_get_fn(ctx), "var_t") == 0);
		str = context_str_fn(ctx);
		CHECK(str != NULL &&
		      strcmp(str, "system_u:object_r:var_t") == 0);
		errno = 0;
		CHECK(context_type_set_fn(ctx, "bad:type") == -1);
		CHECK(errno == EINVAL);
		CHECK(context_type_get_fn(ctx) != NULL &&
		      strcmp(context_type_get_fn(ctx), "var_t") == 0);
		context_free_fn(ctx);
	}
	context_free_fn(NULL);

	/* An MLS range keeps its own colons in the last field. */
	ctx = context_new_fn("u:r:t:s0:c0.c1023");
	CHECK(ctx != NULL);
	if (ctx) {
		str = context_str_fn(ctx);
		CHECK(str != NULL && strcmp(str, "u:r:t:s0:c0.c1023") == 0);
		context_free_fn(ctx);
	}

	/* Malformed contexts are rejected, never returned half-built. */
	errno = 0;
	CHECK(context_new_fn(NULL) == NULL);
	CHECK(errno == EINVAL);
	errno = 0;
	CHECK(context_new_fn("") == NULL);
	CHECK(errno == EINVAL);
	errno = 0;
	CHECK(context_new_fn("u:r") == NULL);	/* needs two colons */
	CHECK(errno == EINVAL);
	errno = 0;
	CHECK(context_new_fn("u:r:t:a:b:c:d") == NULL);	/* six colons */
	CHECK(errno == EINVAL);

	/* No label database handle is fabricated. */
	errno = 0;
	CHECK(selabel_open_fn(0, NULL, 0) == NULL);
	CHECK(errno == ENOTSUP);

	guard_init(&guard);
	errno = 0;
	CHECK(selabel_lookup_raw_fn(NULL, &guard.value, "/tmp", 0) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(guard.value == NULL);
	CHECK(guard_intact(&guard));

	/* close accepts NULL and a foreign pointer without freeing either. */
	selabel_close_fn(NULL);
	guard_init(&guard);
	selabel_close_fn(&guard);
	CHECK(guard.value == (char *)0x1);
	CHECK(guard_intact(&guard));

	/*
	 * No status page exists: open fails honestly, getenforce still
	 * reports the disabled state, and no policy load or change is
	 * fabricated.  close is safe even though nothing was opened.
	 */
	errno = 0;
	CHECK(selinux_status_open_fn(1) == -1);
	CHECK(errno == ENOENT);
	CHECK(selinux_status_getenforce_fn() == 0);
	errno = 0;
	CHECK(selinux_status_policyload_fn() == -1);
	CHECK(errno == ENOTSUP);
	errno = 0;
	CHECK(selinux_status_updated_fn() == -1);
	CHECK(errno == ENOTSUP);
	selinux_status_close_fn();
	selinux_status_close_fn();

	/*
	 * Field accessors must not interpret an opaque context owned by
	 * someone else: getters report no data, setters validate but never
	 * write through the handle.
	 */
	guard_init(&guard);
	errno = 0;
	CHECK(context_user_get_fn(&guard) == NULL);
	CHECK(errno == ENODATA);
	CHECK(guard.value == (char *)0x1 && guard_intact(&guard));
	errno = 0;
	CHECK(context_role_get_fn(&guard) == NULL);
	CHECK(errno == ENODATA);
	CHECK(guard.value == (char *)0x1 && guard_intact(&guard));
	errno = 0;
	CHECK(context_range_get_fn(&guard) == NULL);
	CHECK(errno == ENODATA);
	CHECK(guard.value == (char *)0x1 && guard_intact(&guard));

	errno = 0;
	CHECK(context_user_set_fn(&guard, "user_u") == -1);
	CHECK(errno == ENOTSUP);
	CHECK(guard.value == (char *)0x1 && guard_intact(&guard));
	errno = 0;
	CHECK(context_role_set_fn(&guard, "role_r") == -1);
	CHECK(errno == ENOTSUP);
	CHECK(guard.value == (char *)0x1 && guard_intact(&guard));
	errno = 0;
	CHECK(context_range_set_fn(&guard, "s0:c0.c1023") == -1);
	CHECK(errno == ENOTSUP);
	CHECK(guard.value == (char *)0x1 && guard_intact(&guard));
	errno = 0;
	CHECK(context_user_set_fn(&guard, "bad:user") == -1);
	CHECK(errno == EINVAL);
	CHECK(guard_intact(&guard));

	/* No AVC netlink socket is started. */
	errno = 0;
	CHECK(avc_open_fn(NULL, 0) == -1);
	CHECK(errno == ENOTSUP);

	/*
	 * Callbacks are process-local storage: set/get round-trips, and an
	 * unset slot stays NULL instead of inventing a handler.
	 */
	{
		union selinux_callback cb;
		union selinux_callback got;

		cb.func_validate = test_callback_validate;
		errno = 0;
		selinux_set_callback_fn(0, cb);
		got = selinux_get_callback_fn(0);
		CHECK(got.func_validate == test_callback_validate);
		errno = 0;
		got = selinux_get_callback_fn(99);
		CHECK(got.func_validate == NULL);
		CHECK(errno == EINVAL);
		cb.func_validate = NULL;
		selinux_set_callback_fn(0, cb);
		CHECK(selinux_get_callback_fn(0).func_validate == NULL);
	}

	/* Policy loading fails cleanly and reports the disabled state. */
	{
		int enforce = 123;

		errno = 0;
		CHECK(selinux_init_load_policy_fn(&enforce) == -1);
		CHECK(errno == ENOTSUP);
		CHECK(enforce == 0);
		errno = 0;
		CHECK(selinux_init_load_policy_fn(NULL) == -1);
		CHECK(errno == ENOTSUP);
	}

	guard_init(&guard);
	errno = 0;
	CHECK(security_compute_create_raw_fn("scon", "tcon", 0,
					     &guard.value) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(guard.value == NULL);
	CHECK(guard_intact(&guard));

	guard_init(&guard);
	errno = 0;
	CHECK(security_compute_create_fn("scon", "tcon", 0, &guard.value) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(guard.value == NULL);
	CHECK(guard_intact(&guard));

	guard_init(&guard);
	errno = 0;
	CHECK(security_compute_member_fn("scon", "tcon", 0, &guard.value) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(guard.value == NULL);
	CHECK(guard_intact(&guard));

	/* Without a policy there is no class for any file type. */
	CHECK(mode_to_security_class_fn(S_IFREG | 0644) == 0);
	CHECK(mode_to_security_class_fn(S_IFDIR | 0755) == 0);
	CHECK(mode_to_security_class_fn(S_IFLNK | 0777) == 0);

	printf("selinux: context parser round-trips, policy/label queries fail honestly\n");
}

/* A pty gives utempter a real tty name; /dev/null is the fallback. */
static int open_test_tty(int *master)
{
	char *name;
	int fd;

	*master = posix_openpt(O_RDWR | O_NOCTTY);
	if (*master < 0)
		return open("/dev/null", O_RDWR);
	if (grantpt(*master) != 0 || unlockpt(*master) != 0 ||
	    !(name = ptsname(*master))) {
		close(*master);
		*master = -1;
		return open("/dev/null", O_RDWR);
	}
	fd = open(name, O_RDWR | O_NOCTTY);
	if (fd < 0) {
		close(*master);
		*master = -1;
	}
	return fd;
}

static void test_utempter(void)
{
	int master = -1;
	int fd;
	int r;

	if (!utempter_add_record_fn || !utempter_remove_added_record_fn)
		return;
	fd = open_test_tty(&master);
	CHECK(fd >= 0);
	if (fd < 0)
		return;

	errno = 0;
	r = utempter_add_record_fn(fd, "g2m-test");
	if (r == 0) {
		CHECK(utempter_remove_added_record_fn(fd) == 0);
		printf("utempter: add/remove_added_record succeeded\n");
	} else {
		CHECK(errno != 0);
		printf("utempter: add_record -> -1/%s (real error, not faked success)\n",
		       strerror(errno));
		/* Nothing was added for this fd, so removal is a no-op success. */
		errno = 0;
		CHECK(utempter_remove_added_record_fn(fd) == 0);
	}
	close(fd);
	if (master >= 0)
		close(master);
}

static char overflow_stack[64 * 1024] __attribute__((aligned(16)));
static volatile int recurse_stop;

static void overflow_handler(int emergency, void *context, void *extra)
{
	(void)emergency;
	(void)context;
	(void)extra;
	_exit(42);
}

static void segv_handler(void *fault_address, int serious)
{
	(void)fault_address;
	(void)serious;
	_exit(43);
}

/*
 * Deliberately fault.  The volatile pointer keeps the compiler from proving
 * the NULL dereference, which is the point of the test, so the audit
 * warnings stay quiet.
 */
__attribute__((noinline)) static void trigger_segv(void)
{
	void *volatile p = (void *)0;

	*(volatile int *)p = 1;
}

static sigjmp_buf segv_jmp;
static volatile sig_atomic_t segv_calls;
static volatile sig_atomic_t overflow_calls;

/* First fault longjmps out; a second one must reach the handler again. */
static void segv_longjmp_handler(void *fault_address, int serious)
{
	(void)fault_address;
	(void)serious;
	if (++segv_calls == 1)
		siglongjmp(segv_jmp, 1);
	_exit(44);
}

static void overflow_longjmp_handler(int emergency, void *context, void *extra)
{
	(void)emergency;
	(void)context;
	(void)extra;
	if (++overflow_calls == 1)
		siglongjmp(segv_jmp, 2);
	_exit(45);
}

/* Returns without recovering: the previous disposition must take over. */
static void segv_return_handler(void *fault_address, int serious)
{
	(void)fault_address;
	(void)serious;
}

__attribute__((noinline)) static int recurse(volatile char *prev, int depth)
{
	volatile char frame[4096];

	if (recurse_stop)
		return depth;
	frame[0] = (char)depth;
	frame[1] = prev ? *prev : 1;
	return recurse(frame, depth + 1) + frame[0];
}

static void test_sigsegv(void)
{
	pid_t pid;
	int status;

	if (!sigsegv_install_handler_fn || !sigsegv_deinstall_handler_fn ||
	    !stackoverflow_install_handler_fn ||
	    !stackoverflow_deinstall_handler_fn)
		return;
	CHECK(sigsegv_install_handler_fn(segv_handler) == 0);
	pid = fork();
	if (pid == 0) {
		trigger_segv();
		_exit(99);
	}
	CHECK(pid > 0);
	status = 0;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 43);
	CHECK(sigsegv_deinstall_handler_fn() == 0);
	printf("sigsegv: ordinary fault handler ran\n");

	CHECK(stackoverflow_install_handler_fn(overflow_handler, overflow_stack,
					       sizeof overflow_stack) == 0);
	pid = fork();
	if (pid == 0) {
		recurse(NULL, 0);
		_exit(98);
	}
	CHECK(pid > 0);
	status = 0;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42);
	CHECK(stackoverflow_deinstall_handler_fn() == 0);
	printf("sigsegv: stack overflow handler ran on the alternate stack\n");

	/*
	 * A handler that longjmps out leaves the signal handler frame
	 * behind; the next fault must still reach the handler instead of
	 * being treated as a nested fault.
	 */
	CHECK(sigsegv_install_handler_fn(segv_longjmp_handler) == 0);
	pid = fork();
	if (pid == 0) {
		segv_calls = 0;
		if (sigsetjmp(segv_jmp, 1) == 0)
			trigger_segv();
		trigger_segv();
		_exit(99);
	}
	CHECK(pid > 0);
	status = 0;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 44);
	CHECK(sigsegv_deinstall_handler_fn() == 0);
	printf("sigsegv: handler runs again after longjmp recovery\n");

	CHECK(stackoverflow_install_handler_fn(overflow_longjmp_handler,
					       overflow_stack,
					       sizeof overflow_stack) == 0);
	pid = fork();
	if (pid == 0) {
		overflow_calls = 0;
		if (sigsetjmp(segv_jmp, 1) == 0)
			recurse(NULL, 0);
		recurse(NULL, 0);
		_exit(99);
	}
	CHECK(pid > 0);
	status = 0;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 45);
	CHECK(stackoverflow_deinstall_handler_fn() == 0);
	printf("sigsegv: overflow handler runs again after longjmp recovery\n");

	/*
	 * A handler that returns without recovering must hand the fault
	 * back to the previous disposition instead of exiting 127.
	 */
	pid = fork();
	if (pid == 0) {
		signal(SIGSEGV, SIG_DFL);
		if (sigsegv_install_handler_fn(segv_return_handler) != 0)
			_exit(98);
		trigger_segv();
		_exit(99);
	}
	CHECK(pid > 0);
	status = 0;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
	printf("sigsegv: returning handler chains to the old disposition\n");
}

int main(void)
{
	void *selinux = open_library("libselinux.so.1");
	void *utempter = open_library("libutempter.so.0");
	void *sigsegv = open_library("libsigsegv.so.2");

	if (selinux) {
		LOAD(selinux, "is_selinux_enabled", is_selinux_enabled_fn);
		LOAD(selinux, "getfilecon", getfilecon_fn);
		LOAD(selinux, "getfilecon_raw", getfilecon_raw_fn);
		LOAD(selinux, "lgetfilecon", lgetfilecon_fn);
		LOAD(selinux, "lgetfilecon_raw", lgetfilecon_raw_fn);
		LOAD(selinux, "fgetfilecon", fgetfilecon_fn);
		LOAD(selinux, "fgetfilecon_raw", fgetfilecon_raw_fn);
		LOAD(selinux, "freecon", freecon_fn);
		LOAD(selinux, "setfilecon", setfilecon_fn);
		LOAD(selinux, "setfilecon_raw", setfilecon_raw_fn);
		LOAD(selinux, "lsetfilecon", lsetfilecon_fn);
		LOAD(selinux, "lsetfilecon_raw", lsetfilecon_raw_fn);
		LOAD(selinux, "fsetfilecon_raw", fsetfilecon_raw_fn);
		LOAD(selinux, "setfscreatecon", setfscreatecon_fn);
		LOAD(selinux, "setfscreatecon_raw", setfscreatecon_raw_fn);
		LOAD(selinux, "getfscreatecon_raw", getfscreatecon_raw_fn);
		LOAD(selinux, "matchpathcon", matchpathcon_fn);
		LOAD(selinux, "getcon", getcon_fn);
		LOAD(selinux, "getcon_raw", getcon_raw_fn);
		LOAD(selinux, "setcon", setcon_fn);
		LOAD(selinux, "setcon_raw", setcon_raw_fn);
		LOAD(selinux, "security_getenforce", security_getenforce_fn);
		LOAD(selinux, "security_check_context",
		     security_check_context_fn);
		LOAD(selinux, "security_compute_relabel",
		     security_compute_relabel_fn);
		LOAD(selinux, "string_to_security_class",
		     string_to_security_class_fn);
		LOAD(selinux, "security_class_to_string",
		     security_class_to_string_fn);
		LOAD(selinux, "security_get_boolean_active",
		     security_get_boolean_active_fn);
		LOAD(selinux, "security_get_boolean_names",
		     security_get_boolean_names_fn);
		LOAD(selinux, "security_set_boolean_list",
		     security_set_boolean_list_fn);
		LOAD(selinux, "selinux_trans_to_raw_context",
		     selinux_trans_to_raw_context_fn);
		LOAD(selinux, "selinux_raw_to_trans_context",
		     selinux_raw_to_trans_context_fn);
		LOAD(selinux, "selinux_boolean_sub", selinux_boolean_sub_fn);
		LOAD(selinux, "selinux_file_context_cmp",
		     selinux_file_context_cmp_fn);
		LOAD(selinux, "selinux_path", selinux_path_fn);
		LOAD(selinux, "selinux_policy_root", selinux_policy_root_fn);
		LOAD(selinux, "selinux_set_policy_root",
		     selinux_set_policy_root_fn);
		LOAD(selinux, "selinux_binary_policy_path",
		     selinux_binary_policy_path_fn);
		LOAD(selinux, "selinux_file_context_path",
		     selinux_file_context_path_fn);
		LOAD(selinux, "selinux_usersconf_path",
		     selinux_usersconf_path_fn);
		LOAD(selinux, "selinux_netfilter_context_path",
		     selinux_netfilter_context_path_fn);
		LOAD(selinux, "context_new", context_new_fn);
		LOAD(selinux, "context_str", context_str_fn);
		LOAD(selinux, "context_free", context_free_fn);
		LOAD(selinux, "context_type_get", context_type_get_fn);
		LOAD(selinux, "context_type_set", context_type_set_fn);
		LOAD(selinux, "mode_to_security_class",
		     mode_to_security_class_fn);
		LOAD(selinux, "selabel_open", selabel_open_fn);
		LOAD(selinux, "selabel_lookup_raw", selabel_lookup_raw_fn);
		LOAD(selinux, "selabel_close", selabel_close_fn);
		LOAD(selinux, "selinux_status_open", selinux_status_open_fn);
		LOAD(selinux, "selinux_status_close", selinux_status_close_fn);
		LOAD(selinux, "selinux_status_updated",
		     selinux_status_updated_fn);
		LOAD(selinux, "selinux_status_getenforce",
		     selinux_status_getenforce_fn);
		LOAD(selinux, "selinux_status_policyload",
		     selinux_status_policyload_fn);
		LOAD(selinux, "security_compute_create_raw",
		     security_compute_create_raw_fn);
		LOAD(selinux, "context_user_get", context_user_get_fn);
		LOAD(selinux, "context_role_get", context_role_get_fn);
		LOAD(selinux, "context_range_get", context_range_get_fn);
		LOAD(selinux, "context_user_set", context_user_set_fn);
		LOAD(selinux, "context_role_set", context_role_set_fn);
		LOAD(selinux, "context_range_set", context_range_set_fn);
		LOAD(selinux, "avc_open", avc_open_fn);
		LOAD(selinux, "selinux_init_load_policy",
		     selinux_init_load_policy_fn);
		LOAD(selinux, "selinux_set_callback", selinux_set_callback_fn);
		LOAD(selinux, "selinux_get_callback", selinux_get_callback_fn);
		LOAD(selinux, "security_compute_create",
		     security_compute_create_fn);
		LOAD(selinux, "security_compute_member",
		     security_compute_member_fn);
		LOAD(selinux, "getprevcon", getprevcon_fn);
		LOAD(selinux, "getprevcon_raw", getprevcon_raw_fn);
		LOAD(selinux, "getpidcon", getpidcon_fn);
		LOAD(selinux, "getpidcon_raw", getpidcon_raw_fn);
		LOAD(selinux, "getpeercon", getpeercon_fn);
		LOAD(selinux, "getpeercon_raw", getpeercon_raw_fn);
		LOAD(selinux, "getseuserbyname", getseuserbyname_fn);
		LOAD(selinux, "getseuser", getseuser_fn);
		LOAD(selinux, "get_default_context", get_default_context_fn);
		LOAD(selinux, "get_default_context_with_level",
		     get_default_context_with_level_fn);
		LOAD(selinux, "get_default_context_with_role",
		     get_default_context_with_role_fn);
		LOAD(selinux, "get_default_context_with_rolelevel",
		     get_default_context_with_rolelevel_fn);
		LOAD(selinux, "get_ordered_context_list",
		     get_ordered_context_list_fn);
		LOAD(selinux, "get_ordered_context_list_with_level",
		     get_ordered_context_list_with_level_fn);
		LOAD(selinux, "get_default_type", get_default_type_fn);
		LOAD(selinux, "is_context_customizable",
		     is_context_customizable_fn);
		LOAD(selinux, "set_matchpathcon_flags",
		     set_matchpathcon_flags_fn);
		test_selinux();
		test_selinux_context();
	}
	if (utempter) {
		LOAD(utempter, "utempter_add_record", utempter_add_record_fn);
		LOAD(utempter, "utempter_remove_record", utempter_remove_record_fn);
		LOAD(utempter, "utempter_remove_added_record",
		     utempter_remove_added_record_fn);
		test_utempter();
	}
	if (sigsegv) {
		LOAD(sigsegv, "sigsegv_install_handler",
		     sigsegv_install_handler_fn);
		LOAD(sigsegv, "sigsegv_deinstall_handler",
		     sigsegv_deinstall_handler_fn);
		LOAD(sigsegv, "stackoverflow_install_handler",
		     stackoverflow_install_handler_fn);
		LOAD(sigsegv, "stackoverflow_deinstall_handler",
		     stackoverflow_deinstall_handler_fn);
		test_sigsegv();
	}

	if (failures) {
		printf("shimlibs: %d failure(s)\n", failures);
		return 1;
	}
	puts("shimlibs OK");
	return 0;
}
