/*
 * glibc stdio internals compatibility.
 *
 * musl's FILE is opaque and lives in libc, so these wrappers always treat
 * the FILE * as musl's object.  Programs that poke at glibc's _IO_FILE
 * fields directly cannot be supported without replacing stdio wholesale.
 *
 * The stdio_ext helpers (__fsetlocking, __freadahead, __freadptr,
 * __freadptrinc, __fseterr) are not interposed: musl implements them, and
 * shadowing them with stubs would break programs that rely on them.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

G2M_EXPORT int _IO_stdin_used = 0x20001;

/* musl's stdio_ext read-buffer introspection (stdio_ext.h is not installed
 * in the musl sysroot; the ABI is the one musl exports). */
extern const char *__freadptr(FILE *, size_t *);

/* The next character without consuming it, when the read buffer already
 * holds one; getc/ungetc only when the buffer must be filled or is EOF. */
static int g2m_peekc(FILE *fp)
{
	size_t n = 0;
	const char *p = __freadptr(fp, &n);

	if (p && n)
		return (unsigned char)*p;
	{
		int c = getc(fp);

		if (c != EOF)
			ungetc(c, fp);
		return c;
	}
}

G2M_EXPORT void _IO_flockfile(FILE *fp) { flockfile(fp); }
G2M_EXPORT void _IO_funlockfile(FILE *fp) { funlockfile(fp); }
G2M_EXPORT int _IO_ftrylockfile(FILE *fp) { return ftrylockfile(fp); }
G2M_EXPORT int _IO_puts(const char *s) { return puts(s); }
G2M_EXPORT int _IO_feof(FILE *fp) { return feof(fp); }
G2M_EXPORT int _IO_ferror(FILE *fp) { return ferror(fp); }

G2M_EXPORT int _IO_peekc_locked(FILE *fp)
{
	int c;

	flockfile(fp);
	c = g2m_peekc(fp);
	funlockfile(fp);
	return c;
}

G2M_EXPORT int __uflow(FILE *fp)
{
	return getc(fp);
}

G2M_EXPORT int __overflow(FILE *fp, int c)
{
	if (c == EOF)
		return fflush(fp);
	return putc(c, fp);
}

G2M_EXPORT int __underflow(FILE *fp)
{
	return g2m_peekc(fp);
}

#if G2M_WORDSIZE == 32
/*
 * i386 ABI bridges for fpos_t and off_t.
 *
 * glibc's i386 fpos_t is 12 bytes ({off_t 32-bit, mbstate_t}) while musl's
 * is 16 ({off_t 64-bit, mbstate_t}); glibc's fseeko/ftello use a 32-bit
 * off_t while musl's are 64-bit.  The public names are therefore
 * interposed with the glibc signatures, and the rest of the shim reaches
 * musl's real functions through the g2m_*_native helpers.
 */
/* Same classification rule as the pthread bridge: only a glibc caller
   gets the glibc ABI, the shim itself and plain DSOs get musl's. */
extern int g2m_caller_is_glibc_at(uintptr_t address)
	__attribute__((visibility("hidden")));
#define G2M_CALLER_IS_GLIBC() \
	(g2m_caller_is_glibc_at((uintptr_t)__builtin_return_address(0)) != 0)

struct g2m_caller_fpos {
	int32_t __pos;
	char __state[8];
};
_Static_assert(sizeof(struct g2m_caller_fpos) == 12,
	       "glibc i386 fpos_t is 12 bytes");

static void *g2m_real_fgetpos_ptr;
static void *g2m_real_fsetpos_ptr;
static void *g2m_real_fseeko_ptr;
static void *g2m_real_ftello_ptr;

static void *g2m_stdio_next_symbol(void **slot, const char *name)
{
	void *p = __atomic_load_n(slot, __ATOMIC_RELAXED);

	if (p == NULL) {
		p = dlsym(RTLD_NEXT, name);
		__atomic_store_n(slot, p, __ATOMIC_RELAXED);
	}
	return p;
}

__attribute__((visibility("hidden")))
int g2m_fgetpos_native(FILE *f, void *pos)
{
	int (*fn)(FILE *, fpos_t *) = (int (*)(FILE *, fpos_t *))
		g2m_stdio_next_symbol(&g2m_real_fgetpos_ptr, "fgetpos");

	if (fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return fn(f, pos);
}

__attribute__((visibility("hidden")))
int g2m_fsetpos_native(FILE *f, const void *pos)
{
	int (*fn)(FILE *, const fpos_t *) = (int (*)(FILE *, const fpos_t *))
		g2m_stdio_next_symbol(&g2m_real_fsetpos_ptr, "fsetpos");

	if (fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return fn(f, pos);
}

__attribute__((visibility("hidden")))
int g2m_fseeko64_native(FILE *f, off_t off, int whence)
{
	int (*fn)(FILE *, off_t, int) = (int (*)(FILE *, off_t, int))
		g2m_stdio_next_symbol(&g2m_real_fseeko_ptr, "fseeko");

	if (fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return fn(f, off, whence);
}

__attribute__((visibility("hidden")))
off_t g2m_ftello64_native(FILE *f)
{
	off_t (*fn)(FILE *) = (off_t (*)(FILE *))
		g2m_stdio_next_symbol(&g2m_real_ftello_ptr, "ftello");

	if (fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return fn(f);
}

/* Convert one native fpos_t to the caller's 12-byte glibc object. */
__attribute__((visibility("hidden")))
int g2m_fpos_to_caller(const void *nativep, void *callerp)
{
	const fpos_t *p = nativep;
	struct g2m_caller_fpos *out = callerp;
	int64_t off;

	memcpy(&off, p, sizeof off);
	if (off < INT32_MIN || off > INT32_MAX)
		return EOVERFLOW;
	out->__pos = (int32_t)off;
	memset(out->__state, 0, sizeof out->__state);
	return 0;
}

/* Convert the caller's 12-byte glibc fpos_t to a native one. */
__attribute__((visibility("hidden")))
void g2m_fpos_from_caller(const void *callerp, void *nativep)
{
	const struct g2m_caller_fpos *in = callerp;
	fpos_t *p = nativep;
	int64_t off = in->__pos;

	memset(p, 0, sizeof *p);
	memcpy(p, &off, sizeof off);
}

G2M_EXPORT int g2m_fgetpos(FILE *f, void *pos) __asm__("fgetpos");
G2M_EXPORT int g2m_fgetpos(FILE *f, void *pos)
{
	fpos_t p;
	int r, e;

	if (!G2M_CALLER_IS_GLIBC())
		return g2m_fgetpos_native(f, pos);
	if (pos == NULL) {
		errno = EINVAL;
		return -1;
	}
	r = g2m_fgetpos_native(f, &p);
	if (r != 0)
		return r;
	e = g2m_fpos_to_caller(&p, pos);
	if (e != 0) {
		errno = e;
		return -1;
	}
	return 0;
}

G2M_EXPORT int g2m_fsetpos(FILE *f, const void *pos) __asm__("fsetpos");
G2M_EXPORT int g2m_fsetpos(FILE *f, const void *pos)
{
	fpos_t p;

	if (!G2M_CALLER_IS_GLIBC())
		return g2m_fsetpos_native(f, pos);
	if (pos == NULL) {
		errno = EINVAL;
		return -1;
	}
	g2m_fpos_from_caller(pos, &p);
	return g2m_fsetpos_native(f, &p);
}

/*
 * fseeko/ftello are defined with musl's 64-bit signature because the shim's
 * own callers (nss_internal) use that ABI.  A glibc i386 caller instead
 * pushes a 32-bit off_t, so the callee's 64-bit argument slot contains the
 * offset in its low half and the real whence in its high half; the caller
 * classification says which reading applies.
 */
G2M_EXPORT int g2m_fseeko(FILE *f, off_t off, int whence) __asm__("fseeko");
G2M_EXPORT int g2m_fseeko(FILE *f, off_t off, int whence)
{
	if (G2M_CALLER_IS_GLIBC()) {
		int32_t off32 = (int32_t)(uint32_t)off;
		int caller_whence = (int)((uint64_t)off >> 32);

		return g2m_fseeko64_native(f, off32, caller_whence);
	}
	return g2m_fseeko64_native(f, off, whence);
}

G2M_EXPORT off_t g2m_ftello(FILE *f) __asm__("ftello");
G2M_EXPORT off_t g2m_ftello(FILE *f)
{
	off_t o = g2m_ftello64_native(f);

	if (!G2M_CALLER_IS_GLIBC())
		return o;
	if (o < 0)
		return o;
	if (o > INT32_MAX) {
		errno = EOVERFLOW;
		return -1;
	}
	return (off_t)(int32_t)o;
}
#endif /* G2M_WORDSIZE == 32 */
