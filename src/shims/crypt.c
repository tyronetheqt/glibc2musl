/*
 * libcrypt.so.1 companion shim.
 *
 * glibc used to ship the crypt(3) family in libcrypt.so.1; modern systems
 * moved it to libxcrypt, whose shared object is libcrypt.so.2.  A
 * glibc-linked program that still needs libcrypt.so.1 can run here by
 * forwarding to whichever real implementation the host provides, without
 * linking against it.
 *
 * The real library is looked up once, at run time: libcrypt.so.2 first,
 * then libxcrypt.so.2 (the SONAME libxcrypt installs under some names).
 * Every entry point is resolved by name from that handle.  When no
 * implementation is installed the wrappers fail cleanly (NULL, or nothing
 * for the void DES functions, with errno set to ENOSYS) instead of
 * pretending that a password was hashed.  No cryptography is implemented
 * here: forwarding is the point.
 *
 * The handle and the resolved pointers are cached for the life of the
 * process; a failed lookup is remembered too, so a host without libcrypt
 * pays for one failed dlopen and then keeps getting honest failures.
 *
 * Copyright (c) 2026 glibc2musl contributors
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stddef.h>

/*
 * dlopen/dlsym are weak: musl always provides them, but a statically
 * linked program may not, and this shim must still load and fail cleanly
 * there.  The weakness is applied to the <dlfcn.h> declarations directly.
 */
#pragma weak dlopen
#pragma weak dlsym

/* Opaque: the real struct crypt_data is defined by the caller's <crypt.h>. */
struct crypt_data;

struct g2m_crypt_ops {
	void *handle;
	char *(*crypt)(const char *, const char *);
	char *(*crypt_r)(const char *, const char *, struct crypt_data *);
	char *(*crypt_rn)(const char *, const char *, void *, int);
	char *(*crypt_ra)(const char *, const char *, void **, int *);
	char *(*crypt_gensalt)(const char *, unsigned long, const char *, int);
	char *(*crypt_gensalt_rn)(const char *, unsigned long, const char *,
				 int, char *, int);
	char *(*crypt_gensalt_ra)(const char *, unsigned long, const char *,
				 int);
	int (*crypt_checksalt)(const char *);
	const char *(*crypt_preferred_method)(void);
	void (*encrypt)(char *, int);
	void (*setkey)(const char *);
	void (*des_setkey)(const char *);
	void (*des_crypt)(const char *, char *);
	char *(*fcrypt)(const char *, const char *);
};

static struct g2m_crypt_ops ops;
static pthread_once_t ops_once = PTHREAD_ONCE_INIT;

/* Defined below; needed to detect a dlsym() that resolved back to us. */
G2M_EXPORT char *crypt(const char *, const char *);
G2M_EXPORT char *crypt_r(const char *, const char *, struct crypt_data *);
G2M_EXPORT char *crypt_rn(const char *, const char *, void *, int);
G2M_EXPORT char *crypt_ra(const char *, const char *, void **, int *);
G2M_EXPORT char *crypt_gensalt(const char *, unsigned long,
			      const char *, int);
G2M_EXPORT char *crypt_gensalt_rn(const char *, unsigned long, const char *,
				 int, char *, int);
G2M_EXPORT char *crypt_gensalt_ra(const char *, unsigned long,
				 const char *, int);
G2M_EXPORT int crypt_checksalt(const char *);
G2M_EXPORT const char *crypt_preferred_method(void);
G2M_EXPORT void encrypt(char *, int);
G2M_EXPORT void setkey(const char *);
G2M_EXPORT void des_setkey(const char *);
G2M_EXPORT void des_crypt(const char *, char *);
G2M_EXPORT char *fcrypt(const char *, const char *);

/*
 * Non-interposable addresses of this DSO's own definitions.  A reference to
 * an exported name can be preempted by another library (musl's libc also
 * defines setkey and encrypt), but a hidden alias always denotes our
 * definition, so the self-check below cannot mistake a real implementation
 * for this shim.
 */
#define G2M_SELF_ALIAS(name)						\
	extern __typeof__(name) g2m_self_##name				\
		__attribute__((alias(#name), visibility("hidden")))
G2M_SELF_ALIAS(crypt);
G2M_SELF_ALIAS(crypt_r);
G2M_SELF_ALIAS(crypt_rn);
G2M_SELF_ALIAS(crypt_ra);
G2M_SELF_ALIAS(crypt_gensalt);
G2M_SELF_ALIAS(crypt_gensalt_rn);
G2M_SELF_ALIAS(crypt_gensalt_ra);
G2M_SELF_ALIAS(crypt_checksalt);
G2M_SELF_ALIAS(crypt_preferred_method);
G2M_SELF_ALIAS(encrypt);
G2M_SELF_ALIAS(setkey);
G2M_SELF_ALIAS(des_setkey);
G2M_SELF_ALIAS(des_crypt);
G2M_SELF_ALIAS(fcrypt);

/*
 * musl's dlsym() can keep looking past the handle's own dependency chain
 * into the global scope.  If that finds this very shim, forwarding would
 * recurse forever, so reject a symbol that resolves back to us.
 */
#define G2M_RESOLVE(member, name) do {					\
	ops.member = (__typeof__(ops.member))dlsym(h, name);		\
	if ((void *)ops.member == (void *)g2m_self_##member)		\
		ops.member = NULL;					\
} while (0)

static void load_ops(void)
{
	void *h;

	if (!dlopen)
		return;
	h = dlopen("libcrypt.so.2", RTLD_LAZY | RTLD_LOCAL);
	if (!h)
		h = dlopen("libxcrypt.so.2", RTLD_LAZY | RTLD_LOCAL);
	ops.handle = h;
	if (!h || !dlsym)
		return;

	G2M_RESOLVE(crypt, "crypt");
	G2M_RESOLVE(crypt_r, "crypt_r");
	G2M_RESOLVE(crypt_rn, "crypt_rn");
	G2M_RESOLVE(crypt_ra, "crypt_ra");
	G2M_RESOLVE(crypt_gensalt, "crypt_gensalt");
	G2M_RESOLVE(crypt_gensalt_rn, "crypt_gensalt_rn");
	G2M_RESOLVE(crypt_gensalt_ra, "crypt_gensalt_ra");
	G2M_RESOLVE(crypt_checksalt, "crypt_checksalt");
	G2M_RESOLVE(crypt_preferred_method, "crypt_preferred_method");
	G2M_RESOLVE(encrypt, "encrypt");
	G2M_RESOLVE(setkey, "setkey");
	G2M_RESOLVE(des_setkey, "des_setkey");
	G2M_RESOLVE(des_crypt, "des_crypt");
	G2M_RESOLVE(fcrypt, "fcrypt");
}

static const struct g2m_crypt_ops *get_ops(void)
{
	int saved = errno;

	/* The one-time dlopen/dlsym probing must not clobber the caller's
	   errno: only the forwarded function may set it. */
	pthread_once(&ops_once, load_ops);
	errno = saved;
	return &ops;
}

G2M_EXPORT char *crypt(const char *key, const char *salt)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->crypt) {
		errno = ENOSYS;
		return NULL;
	}
	return o->crypt(key, salt);
}

G2M_EXPORT char *crypt_r(const char *key, const char *salt,
			 struct crypt_data *data)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->crypt_r) {
		errno = ENOSYS;
		return NULL;
	}
	return o->crypt_r(key, salt, data);
}

G2M_EXPORT char *crypt_rn(const char *key, const char *salt, void *data,
			  int size)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->crypt_rn) {
		errno = ENOSYS;
		return NULL;
	}
	return o->crypt_rn(key, salt, data, size);
}

G2M_EXPORT char *crypt_ra(const char *key, const char *salt, void **data,
			  int *size)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->crypt_ra) {
		errno = ENOSYS;
		return NULL;
	}
	return o->crypt_ra(key, salt, data, size);
}

G2M_EXPORT char *crypt_gensalt(const char *prefix, unsigned long count,
			       const char *rbytes, int nrbytes)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->crypt_gensalt) {
		errno = ENOSYS;
		return NULL;
	}
	return o->crypt_gensalt(prefix, count, rbytes, nrbytes);
}

G2M_EXPORT char *crypt_gensalt_rn(const char *prefix, unsigned long count,
				  const char *rbytes, int nrbytes,
				  char *output, int output_size)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->crypt_gensalt_rn) {
		errno = ENOSYS;
		return NULL;
	}
	return o->crypt_gensalt_rn(prefix, count, rbytes, nrbytes, output,
				   output_size);
}

G2M_EXPORT char *crypt_gensalt_ra(const char *prefix, unsigned long count,
				 const char *rbytes, int nrbytes)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->crypt_gensalt_ra) {
		errno = ENOSYS;
		return NULL;
	}
	return o->crypt_gensalt_ra(prefix, count, rbytes, nrbytes);
}

G2M_EXPORT int crypt_checksalt(const char *setting)
{
	const struct g2m_crypt_ops *o = get_ops();

	/* CRYPT_SALT_INVALID: without an implementation nothing is valid. */
	if (!o->crypt_checksalt)
		return 1;
	return o->crypt_checksalt(setting);
}

G2M_EXPORT const char *crypt_preferred_method(void)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->crypt_preferred_method) {
		errno = ENOSYS;
		return NULL;
	}
	return o->crypt_preferred_method();
}

/*
 * The classic DES entry points are void, so "failure" means doing nothing
 * (and reporting ENOSYS) rather than returning a bogus result.
 */
G2M_EXPORT void encrypt(char *block, int edflag)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->encrypt) {
		errno = ENOSYS;
		return;
	}
	o->encrypt(block, edflag);
}

G2M_EXPORT void setkey(const char *key)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->setkey) {
		errno = ENOSYS;
		return;
	}
	o->setkey(key);
}

G2M_EXPORT void des_setkey(const char *key)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->des_setkey) {
		errno = ENOSYS;
		return;
	}
	o->des_setkey(key);
}

G2M_EXPORT void des_crypt(const char *in, char *out)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->des_crypt) {
		errno = ENOSYS;
		return;
	}
	o->des_crypt(in, out);
}

G2M_EXPORT char *fcrypt(const char *key, const char *salt)
{
	const struct g2m_crypt_ops *o = get_ops();

	if (!o->fcrypt) {
		errno = ENOSYS;
		return NULL;
	}
	return o->fcrypt(key, salt);
}
