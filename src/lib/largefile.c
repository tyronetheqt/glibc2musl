/*
 * Large-file (*64) ABI aliases.
 *
 * glibc binaries built with _FILE_OFFSET_BITS=64 reference open64, stat64,
 * pread64, fopen64, ... .  musl has 64-bit off_t natively but does not
 * export the *64 names, so every one of them has to exist here.
 *
 * On LP64 systems the glibc *64 types are layout-identical to musl's
 * regular types, so the aliases are direct casts.  On 32-bit systems the
 * struct layouts differ; those entry points are provided but return
 * ENOSYS until per-architecture converters exist.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <aio.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <glob.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>
#include <wchar.h>

typedef long long g2m_off64_t;

#if defined(__LP64__) || defined(_LP64)
#define G2M_LP64 1
#else
#define G2M_LP64 0
#endif

/*
 * ---- i386 caller-ABI bridge -----------------------------------------
 *
 * On i386 the glibc ABI this shim presents and the musl ABI it runs on
 * disagree about time_t and about several file-related structures.
 * glibc's historic i386 ABI has 32-bit time_t (G2M_TIME_BITS == 32)
 * while musl i386 always has 64-bit time_t, so every entry point that
 * passes one of these structures converts field by field; the caller's
 * pointer is never reinterpreted as a musl structure.
 *
 * The caller mirrors below are private copies of the glibc definitions,
 * asserted against the sizes and offsets glibc's headers produce.  The
 * conversion helpers are hidden exports so the other shim translation
 * units (stdio, stdio_io, fts, misc, utmp) share one implementation.
 */
#if G2M_WORDSIZE == 32
/*
 * Some shim-internal callers (fd_compat, nss_files, nss_internal,
 * execinfo, spawn, pthread) use the musl-shaped structures of the
 * functions interposed below.  Classify the caller exactly like the
 * pthread bridge does: only a glibc caller gets the glibc ABI, anything
 * else (the shim itself, musl, a plain DSO) gets musl's native one.
 */
extern int g2m_caller_is_glibc_at(uintptr_t address)
	__attribute__((visibility("hidden")));
#define G2M_CALLER_IS_GLIBC() \
	(g2m_caller_is_glibc_at((uintptr_t)__builtin_return_address(0)) != 0)

# if G2M_TIME_BITS == 32
typedef int32_t g2m_caller_time_t;
typedef int32_t g2m_caller_suseconds_t;
typedef uint32_t g2m_caller_rlim_t;
# else
typedef int64_t g2m_caller_time_t;
typedef int64_t g2m_caller_suseconds_t;
typedef uint64_t g2m_caller_rlim_t;
# endif

struct g2m_caller_timeval {
	g2m_caller_time_t tv_sec;
	g2m_caller_suseconds_t tv_usec;
};

struct g2m_caller_timespec {
	g2m_caller_time_t tv_sec;
	long tv_nsec;
# if G2M_TIME_BITS == 64
	int __pad;
# endif
};

/* glibc i386 struct rusage: two timevals plus fourteen longs.  Unlike
   musl's it has no trailing reserved words. */
struct g2m_caller_rusage {
	struct g2m_caller_timeval ru_utime;
	struct g2m_caller_timeval ru_stime;
	long ru_maxrss, ru_ixrss, ru_idrss, ru_isrss;
	long ru_minflt, ru_majflt, ru_nswap;
	long ru_inblock, ru_oublock;
	long ru_msgsnd, ru_msgrcv, ru_nsignals;
	long ru_nvcsw, ru_nivcsw;
};

struct g2m_caller_rlimit {
	g2m_caller_rlim_t rlim_cur;
	g2m_caller_rlim_t rlim_max;
};

struct g2m_caller_itimerval {
	struct g2m_caller_timeval it_interval;
	struct g2m_caller_timeval it_value;
};

# if G2M_TIME_BITS == 32
/*
 * glibc i386 struct stat / stat64 (time32).  The layouts come from
 * sysdeps/unix/sysv/linux/x86/bits/struct_stat.h; the plain stat is 88
 * bytes and stat64 is 96, not the 104 the generic (non-x86) definition
 * would produce.
 */
struct g2m_caller_stat {
	uint64_t st_dev;
	unsigned short __pad1;
	unsigned long st_ino;
	unsigned int st_mode;
	unsigned int st_nlink;
	unsigned int st_uid;
	unsigned int st_gid;
	uint64_t st_rdev;
	unsigned short __pad2;
	long st_size;
	long st_blksize;
	long st_blocks;
	struct g2m_caller_timespec st_atim;
	struct g2m_caller_timespec st_mtim;
	struct g2m_caller_timespec st_ctim;
	unsigned long __reserved4;
	unsigned long __reserved5;
};

struct g2m_caller_stat64 {
	uint64_t st_dev;
	unsigned int __pad1;
	unsigned long __st_ino;
	unsigned int st_mode;
	unsigned int st_nlink;
	unsigned int st_uid;
	unsigned int st_gid;
	uint64_t st_rdev;
	unsigned int __pad2;
	long long st_size;
	long st_blksize;
	long long st_blocks;
	struct g2m_caller_timespec st_atim;
	struct g2m_caller_timespec st_mtim;
	struct g2m_caller_timespec st_ctim;
	uint64_t st_ino;
};

_Static_assert(sizeof(struct g2m_caller_stat) == 88,
	       "glibc i386 struct stat is 88 bytes");_Static_assert(sizeof(struct g2m_caller_stat64) == 96,
	       "glibc i386 struct stat64 is 96 bytes");
_Static_assert(offsetof(struct g2m_caller_stat, st_mode) == 16,
	       "glibc i386 stat st_mode offset");
_Static_assert(offsetof(struct g2m_caller_stat, st_size) == 44,
	       "glibc i386 stat st_size offset");
_Static_assert(offsetof(struct g2m_caller_stat, st_atim) == 56,
	       "glibc i386 stat st_atim offset");
_Static_assert(offsetof(struct g2m_caller_stat64, st_size) == 44,
	       "glibc i386 stat64 st_size offset");
_Static_assert(offsetof(struct g2m_caller_stat64, st_blocks) == 56,
	       "glibc i386 stat64 st_blocks offset");
_Static_assert(offsetof(struct g2m_caller_stat64, st_atim) == 64,
	       "glibc i386 stat64 st_atim offset");
_Static_assert(offsetof(struct g2m_caller_stat64, st_ino) == 88,
	       "glibc i386 stat64 st_ino offset");
_Static_assert(sizeof(struct g2m_caller_timeval) == 8,
	       "glibc i386 timeval is 8 bytes");
_Static_assert(sizeof(struct g2m_caller_timespec) == 8,
	       "glibc i386 timespec is 8 bytes");
_Static_assert(sizeof(struct g2m_caller_rusage) == 72,
	       "glibc i386 rusage is 72 bytes");
_Static_assert(sizeof(struct g2m_caller_rlimit) == 8,
	       "glibc i386 rlimit is 8 bytes");
_Static_assert(sizeof(struct g2m_caller_itimerval) == 16,
	       "glibc i386 itimerval is 16 bytes");
# else
/* _TIME_BITS=64: struct stat and stat64 are both the 108-byte
   __stat64_t64 layout, and timespec/timeval/rlimit match musl's. */
struct g2m_caller_stat {
	uint64_t st_dev;
	uint64_t st_ino;
	unsigned int st_mode;
	unsigned int st_nlink;
	unsigned int st_uid;
	unsigned int st_gid;
	uint64_t st_rdev;
	long long st_size;
	long st_blksize;
	long long st_blocks;
	struct g2m_caller_timespec st_atim;
	struct g2m_caller_timespec st_mtim;
	struct g2m_caller_timespec st_ctim;
};
typedef struct g2m_caller_stat g2m_caller_stat64;

_Static_assert(sizeof(struct g2m_caller_stat) == 108,
	       "glibc i386 time64 struct stat is 108 bytes");
_Static_assert(offsetof(struct g2m_caller_stat, st_mode) == 16,
	       "glibc i386 time64 stat st_mode offset");
_Static_assert(offsetof(struct g2m_caller_stat, st_size) == 40,
	       "glibc i386 time64 stat st_size offset");
_Static_assert(offsetof(struct g2m_caller_stat, st_blksize) == 48,
	       "glibc i386 time64 stat st_blksize offset");
_Static_assert(offsetof(struct g2m_caller_stat, st_blocks) == 52,
	       "glibc i386 time64 stat st_blocks offset");
_Static_assert(offsetof(struct g2m_caller_stat, st_atim) == 60,
	       "glibc i386 time64 stat st_atim offset");
_Static_assert(sizeof(struct g2m_caller_timeval) == 16,
	       "glibc i386 time64 timeval is 16 bytes");
_Static_assert(sizeof(struct g2m_caller_timespec) == 16,
	       "glibc i386 time64 timespec is 16 bytes");
_Static_assert(sizeof(struct g2m_caller_rusage) == 88,
	       "glibc i386 time64 rusage is 88 bytes");
_Static_assert(sizeof(struct g2m_caller_rlimit) == 16,
	       "glibc i386 time64 rlimit is 16 bytes");
_Static_assert(sizeof(struct g2m_caller_itimerval) == 32,
	       "glibc i386 time64 itimerval is 32 bytes");
# endif

typedef struct g2m_caller_stat g2m_caller_stat;
# if G2M_TIME_BITS == 32
typedef struct g2m_caller_stat64 g2m_caller_stat64;
# endif

/* glibc i386 struct statfs is 64 bytes; statfs64 is 84 and matches
   musl's struct statfs exactly. */
struct g2m_caller_statfs {
	int32_t f_type;
	int32_t f_bsize;
	uint32_t f_blocks, f_bfree, f_bavail, f_files, f_ffree;
	struct { int32_t __val[2]; } f_fsid;
	int32_t f_namelen, f_frsize, f_flags, f_spare[4];
};
_Static_assert(sizeof(struct g2m_caller_statfs) == 64,
	       "glibc i386 statfs is 64 bytes");

/* glibc i386 struct statvfs is 72 bytes; statvfs64 is 96 and matches
   musl's struct statvfs exactly. */
struct g2m_caller_statvfs {
	unsigned long f_bsize, f_frsize;
	uint32_t f_blocks, f_bfree, f_bavail;
	uint32_t f_files, f_ffree, f_favail;
	unsigned long f_fsid;
	int32_t __f_unused;
	unsigned long f_flag, f_namemax;
	uint32_t f_type;
	int32_t __f_spare[5];
};
_Static_assert(sizeof(struct g2m_caller_statvfs) == 72,
	       "glibc i386 statvfs is 72 bytes");

/* glibc i386 struct dirent (not dirent64) is 268 bytes; dirent64 is 276
   and matches musl's struct dirent exactly. */
struct g2m_caller_dirent {
	uint32_t d_ino;
	int32_t d_off;
	unsigned short d_reclen;
	unsigned char d_type;
	char d_name[256];
};
_Static_assert(sizeof(struct g2m_caller_dirent) == 268,
	       "glibc i386 struct dirent is 268 bytes");

/* Narrow a 64-bit time value to the caller's time_t. */
static int g2m_time_to_caller(int64_t v, g2m_caller_time_t *out)
{
# if G2M_TIME_BITS == 32
	if (v < INT32_MIN || v > INT32_MAX)
		return EOVERFLOW;
# endif
	*out = (g2m_caller_time_t)v;
	return 0;
}

/* True when a 64-bit seconds value fits the caller's time_t. */
static int g2m_time_fits_caller(int64_t v)
{
#if G2M_TIME_BITS == 32
	return v >= INT32_MIN && v <= INT32_MAX;
#else
	(void)v;
	return 1;
#endif
}

__attribute__((visibility("hidden")))
int g2m_ts_to_caller(const struct timespec *in, void *outp)
{
	struct g2m_caller_timespec *out = outp;
	int e = g2m_time_to_caller(in->tv_sec, &out->tv_sec);

	if (e != 0)
		return e;
	out->tv_nsec = in->tv_nsec;
# if G2M_TIME_BITS == 64
	out->__pad = 0;
# endif
	return 0;
}

__attribute__((visibility("hidden")))
void g2m_ts_from_caller(const void *inp, struct timespec *out)
{
	const struct g2m_caller_timespec *in = inp;

	out->tv_sec = (time_t)in->tv_sec;
	out->tv_nsec = in->tv_nsec;
}

__attribute__((visibility("hidden")))
void g2m_ts_pair_from_caller(const void *inp, struct timespec out[2])
{
	const struct g2m_caller_timespec *in = inp;

	g2m_ts_from_caller(&in[0], &out[0]);
	g2m_ts_from_caller(&in[1], &out[1]);
}

__attribute__((visibility("hidden")))
int g2m_tv_to_caller(const struct timeval *in, void *outp)
{
	struct g2m_caller_timeval *out = outp;
	int e = g2m_time_to_caller(in->tv_sec, &out->tv_sec);

	if (e != 0)
		return e;
	out->tv_usec = (g2m_caller_suseconds_t)in->tv_usec;
	return 0;
}

__attribute__((visibility("hidden")))
void g2m_tv_from_caller(const void *inp, struct timeval *out)
{
	const struct g2m_caller_timeval *in = inp;

	out->tv_sec = (time_t)in->tv_sec;
	out->tv_usec = (suseconds_t)in->tv_usec;
}

__attribute__((visibility("hidden")))
void g2m_tv_pair_from_caller(const void *inp, struct timeval out[2])
{
	const struct g2m_caller_timeval *in = inp;

	g2m_tv_from_caller(&in[0], &out[0]);
	g2m_tv_from_caller(&in[1], &out[1]);
}

__attribute__((visibility("hidden")))
int g2m_rusage_to_caller(const struct rusage *in, void *outp)
{
	struct g2m_caller_rusage *out = outp;
	int e;

	if (!g2m_time_fits_caller(in->ru_utime.tv_sec)
	    || !g2m_time_fits_caller(in->ru_stime.tv_sec))
		return EOVERFLOW;
	memset(out, 0, sizeof *out);
	e = g2m_tv_to_caller(&in->ru_utime, &out->ru_utime);
	if (e != 0)
		return e;
	e = g2m_tv_to_caller(&in->ru_stime, &out->ru_stime);
	if (e != 0)
		return e;
	out->ru_maxrss = in->ru_maxrss;
	out->ru_ixrss = in->ru_ixrss;
	out->ru_idrss = in->ru_idrss;
	out->ru_isrss = in->ru_isrss;
	out->ru_minflt = in->ru_minflt;
	out->ru_majflt = in->ru_majflt;
	out->ru_nswap = in->ru_nswap;
	out->ru_inblock = in->ru_inblock;
	out->ru_oublock = in->ru_oublock;
	out->ru_msgsnd = in->ru_msgsnd;
	out->ru_msgrcv = in->ru_msgrcv;
	out->ru_nsignals = in->ru_nsignals;
	out->ru_nvcsw = in->ru_nvcsw;
	out->ru_nivcsw = in->ru_nivcsw;
	return 0;
}

__attribute__((visibility("hidden")))
int g2m_rlimit_to_caller(const struct rlimit *in, void *outp)
{
	struct g2m_caller_rlimit *out = outp;

# if G2M_TIME_BITS == 32
	/* RLIM_INFINITY differs: 0xffffffff in glibc's 32-bit rlimit,
	   all-ones in musl's 64-bit one.  Check both fields before
	   writing either. */
	uint32_t cur, max;

	if (in->rlim_cur == RLIM_INFINITY)
		cur = UINT32_MAX;
	else if (in->rlim_cur > UINT32_MAX - 1)
		return EOVERFLOW;
	else
		cur = (uint32_t)in->rlim_cur;
	if (in->rlim_max == RLIM_INFINITY)
		max = UINT32_MAX;
	else if (in->rlim_max > UINT32_MAX - 1)
		return EOVERFLOW;
	else
		max = (uint32_t)in->rlim_max;
	out->rlim_cur = cur;
	out->rlim_max = max;
# else
	out->rlim_cur = in->rlim_cur;
	out->rlim_max = in->rlim_max;
# endif
	return 0;
}

__attribute__((visibility("hidden")))
void g2m_rlimit_from_caller(const void *inp, struct rlimit *out)
{
	const struct g2m_caller_rlimit *in = inp;

# if G2M_TIME_BITS == 32
	out->rlim_cur = in->rlim_cur == UINT32_MAX
		? RLIM_INFINITY : (rlim_t)in->rlim_cur;
	out->rlim_max = in->rlim_max == UINT32_MAX
		? RLIM_INFINITY : (rlim_t)in->rlim_max;
# else
	out->rlim_cur = in->rlim_cur;
	out->rlim_max = in->rlim_max;
# endif
}

__attribute__((visibility("hidden")))
int g2m_itimer_to_caller(const struct itimerval *in, void *outp)
{
	struct g2m_caller_itimerval *out = outp;
	int e;

	if (!g2m_time_fits_caller(in->it_interval.tv_sec)
	    || !g2m_time_fits_caller(in->it_value.tv_sec))
		return EOVERFLOW;
	memset(out, 0, sizeof *out);
	e = g2m_tv_to_caller(&in->it_interval, &out->it_interval);
	if (e == 0)
		e = g2m_tv_to_caller(&in->it_value, &out->it_value);
	return e;
}

__attribute__((visibility("hidden")))
void g2m_itimer_from_caller(const void *inp, struct itimerval *out)
{
	const struct g2m_caller_itimerval *in = inp;

	g2m_tv_from_caller(&in->it_interval, &out->it_interval);
	g2m_tv_from_caller(&in->it_value, &out->it_value);
}

static int g2m_stat_times_fit(const struct stat *in)
{
	return g2m_time_fits_caller(in->st_atim.tv_sec)
		&& g2m_time_fits_caller(in->st_mtim.tv_sec)
		&& g2m_time_fits_caller(in->st_ctim.tv_sec);
}

/*
 * Fill the caller's struct stat.  Returns 0, or -1 with errno set and the
 * caller's buffer untouched, matching glibc's in_*_range checks in
 * sysdeps/unix/sysv/linux/fstatat.c.
 */
__attribute__((visibility("hidden")))
int g2m_stat_to_caller(const struct stat *in, void *outp)
{
	struct g2m_caller_stat *out = outp;

	if (!g2m_stat_times_fit(in))
		goto overflow;
# if G2M_TIME_BITS == 32
	if ((unsigned long)in->st_ino != in->st_ino
	    || (long)in->st_size != in->st_size
	    || (long)in->st_blocks != in->st_blocks)
		goto overflow;
# endif
	memset(out, 0, sizeof *out);
	out->st_dev = (uint64_t)in->st_dev;
# if G2M_TIME_BITS == 32
	out->st_ino = (unsigned long)in->st_ino;
	out->st_mode = in->st_mode;
	out->st_nlink = in->st_nlink;
	out->st_uid = in->st_uid;
	out->st_gid = in->st_gid;
	out->st_rdev = (uint64_t)in->st_rdev;
	out->st_size = (long)in->st_size;
	out->st_blksize = in->st_blksize;
	out->st_blocks = (long)in->st_blocks;
# else
	out->st_ino = in->st_ino;
	out->st_mode = in->st_mode;
	out->st_nlink = in->st_nlink;
	out->st_uid = in->st_uid;
	out->st_gid = in->st_gid;
	out->st_rdev = (uint64_t)in->st_rdev;
	out->st_size = in->st_size;
	out->st_blksize = in->st_blksize;
	out->st_blocks = in->st_blocks;
# endif
	(void)g2m_ts_to_caller(&in->st_atim, &out->st_atim);
	(void)g2m_ts_to_caller(&in->st_mtim, &out->st_mtim);
	(void)g2m_ts_to_caller(&in->st_ctim, &out->st_ctim);
	return 0;
overflow:
	errno = EOVERFLOW;
	return -1;
}

/*
 * Fill the caller's struct stat64.  Returns 0, or -1 with errno set and
 * the caller's buffer untouched.  Only the timestamps are narrowed:
 * stat64's inode, size and block count are 64-bit fields.
 */
__attribute__((visibility("hidden")))
int g2m_stat64_to_caller(const struct stat *in, void *outp)
{
	g2m_caller_stat64 *out = outp;

	if (!g2m_stat_times_fit(in))
		goto overflow;
	memset(out, 0, sizeof *out);
	out->st_dev = (uint64_t)in->st_dev;
# if G2M_TIME_BITS == 32
	out->__st_ino = (unsigned long)in->st_ino;
	out->st_mode = in->st_mode;
	out->st_nlink = in->st_nlink;
	out->st_uid = in->st_uid;
	out->st_gid = in->st_gid;
	out->st_rdev = (uint64_t)in->st_rdev;
	out->st_size = in->st_size;
	out->st_blksize = in->st_blksize;
	out->st_blocks = in->st_blocks;
	out->st_ino = in->st_ino;
# else
	out->st_ino = in->st_ino;
	out->st_mode = in->st_mode;
	out->st_nlink = in->st_nlink;
	out->st_uid = in->st_uid;
	out->st_gid = in->st_gid;
	out->st_rdev = (uint64_t)in->st_rdev;
	out->st_size = in->st_size;
	out->st_blksize = in->st_blksize;
	out->st_blocks = in->st_blocks;
# endif
	(void)g2m_ts_to_caller(&in->st_atim, &out->st_atim);
	(void)g2m_ts_to_caller(&in->st_mtim, &out->st_mtim);
	(void)g2m_ts_to_caller(&in->st_ctim, &out->st_ctim);
	return 0;
overflow:
	errno = EOVERFLOW;
	return -1;
}

# if G2M_TIME_BITS == 32
/*
 * The _TIME_BITS=64 caller layout of struct __stat64_t64 (108 bytes on
 * i386).  It is needed even in a time32 build because __stat64_time64
 * always takes it; this mirrors the G2M_TIME_BITS == 64 definition of
 * struct g2m_caller_stat above, including the timespec padding word.
 */
struct g2m_caller_timespec64 {
	int64_t tv_sec;
	long tv_nsec;
	int __pad;
};

struct g2m_caller_stat_time64 {
	uint64_t st_dev;
	uint64_t st_ino;
	unsigned int st_mode;
	unsigned int st_nlink;
	unsigned int st_uid;
	unsigned int st_gid;
	uint64_t st_rdev;
	long long st_size;
	long st_blksize;
	long long st_blocks;
	struct g2m_caller_timespec64 st_atim;
	struct g2m_caller_timespec64 st_mtim;
	struct g2m_caller_timespec64 st_ctim;
};

_Static_assert(sizeof(struct g2m_caller_stat_time64) == 108,
	       "glibc i386 time64 struct __stat64_t64 is 108 bytes");
_Static_assert(offsetof(struct g2m_caller_stat_time64, st_atim) == 60,
	       "glibc i386 time64 stat st_atim offset");
_Static_assert(sizeof(struct g2m_caller_timespec64) == 16,
	       "glibc i386 time64 timespec is 16 bytes");

/* Fill a _TIME_BITS=64 caller's struct __stat64_t64.  Nothing can
 * overflow: every caller field is at least as wide as musl's. */
static void g2m_stat_time64_to_caller(const struct stat *in, void *outp)
{
	struct g2m_caller_stat_time64 *out = outp;

	memset(out, 0, sizeof *out);
	out->st_dev = (uint64_t)in->st_dev;
	out->st_ino = in->st_ino;
	out->st_mode = in->st_mode;
	out->st_nlink = in->st_nlink;
	out->st_uid = in->st_uid;
	out->st_gid = in->st_gid;
	out->st_rdev = (uint64_t)in->st_rdev;
	out->st_size = in->st_size;
	out->st_blksize = in->st_blksize;
	out->st_blocks = in->st_blocks;
	out->st_atim.tv_sec = in->st_atim.tv_sec;
	out->st_atim.tv_nsec = in->st_atim.tv_nsec;
	out->st_mtim.tv_sec = in->st_mtim.tv_sec;
	out->st_mtim.tv_nsec = in->st_mtim.tv_nsec;
	out->st_ctim.tv_sec = in->st_ctim.tv_sec;
	out->st_ctim.tv_nsec = in->st_ctim.tv_nsec;
}
# endif /* G2M_TIME_BITS == 32 */

/* glibc's i386 statfs/statvfs conversion rejects values the 32-bit
   fields cannot represent; f_files/f_ffree may legitimately be -1. */
static int g2m_u32_to_caller(uint64_t v, uint32_t *out, int allow_minus1)
{
	if (v <= UINT32_MAX) {
		*out = (uint32_t)v;
		return 0;
	}
	if (allow_minus1 && v == (uint64_t)-1) {
		*out = UINT32_MAX;
		return 0;
	}
	return EOVERFLOW;
}

__attribute__((visibility("hidden")))
int g2m_statfs_to_caller(const struct statfs *in, void *outp)
{
	struct g2m_caller_statfs *out = outp;
	int e;

	memset(out, 0, sizeof *out);
	out->f_type = (int32_t)in->f_type;
	out->f_bsize = (int32_t)in->f_bsize;
	if ((e = g2m_u32_to_caller(in->f_blocks, &out->f_blocks, 0)) != 0 ||
	    (e = g2m_u32_to_caller(in->f_bfree, &out->f_bfree, 0)) != 0 ||
	    (e = g2m_u32_to_caller(in->f_bavail, &out->f_bavail, 0)) != 0 ||
	    (e = g2m_u32_to_caller(in->f_files, &out->f_files, 1)) != 0 ||
	    (e = g2m_u32_to_caller(in->f_ffree, &out->f_ffree, 1)) != 0) {
		errno = e;
		return -1;
	}
	out->f_fsid.__val[0] = in->f_fsid.__val[0];
	out->f_fsid.__val[1] = in->f_fsid.__val[1];
	out->f_namelen = (int32_t)in->f_namelen;
	out->f_frsize = (int32_t)in->f_frsize;
	out->f_flags = (int32_t)in->f_flags;
	return 0;
}

__attribute__((visibility("hidden")))
int g2m_statvfs_to_caller(const struct statvfs *in, void *outp)
{
	struct g2m_caller_statvfs *out = outp;
	int e;

	memset(out, 0, sizeof *out);
	out->f_bsize = in->f_bsize;
	out->f_frsize = in->f_frsize;
	if ((e = g2m_u32_to_caller(in->f_blocks, &out->f_blocks, 0)) != 0 ||
	    (e = g2m_u32_to_caller(in->f_bfree, &out->f_bfree, 0)) != 0 ||
	    (e = g2m_u32_to_caller(in->f_bavail, &out->f_bavail, 0)) != 0 ||
	    (e = g2m_u32_to_caller(in->f_files, &out->f_files, 0)) != 0 ||
	    (e = g2m_u32_to_caller(in->f_ffree, &out->f_ffree, 0)) != 0 ||
	    (e = g2m_u32_to_caller(in->f_favail, &out->f_favail, 0)) != 0) {
		errno = e;
		return -1;
	}
	out->f_fsid = in->f_fsid;
	out->f_flag = in->f_flag;
	out->f_namemax = in->f_namemax;
	out->f_type = in->f_type;
	return 0;
}

#endif /* G2M_WORDSIZE == 32 */

#define NEEDS_OPEN_MODE(flags) (((flags) & O_CREAT) || ((flags) & O_TMPFILE) == O_TMPFILE)

/* Defined in fortify.c; glibc's fortify wrappers call it before aborting. */
G2M_EXPORT void __fortify_fail(const char *msg);

/* ---- file descriptors ------------------------------------------------ */

G2M_EXPORT int open64(const char *path, int flags, ...)
{
	mode_t mode = 0;
	if (NEEDS_OPEN_MODE(flags)) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, mode_t);
		va_end(ap);
	}
	return open(path, flags, mode);
}

G2M_EXPORT int openat64(int dirfd, const char *path, int flags, ...)
{
	mode_t mode = 0;
	if (NEEDS_OPEN_MODE(flags)) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, mode_t);
		va_end(ap);
	}
	return openat(dirfd, path, flags, mode);
}

G2M_EXPORT int __open64(const char *path, int flags, ...)
{
	mode_t mode = 0;
	if (NEEDS_OPEN_MODE(flags)) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, mode_t);
		va_end(ap);
	}
	return open(path, flags, mode);
}

/*
 * Fortified two-argument open entry points.  The compiler redirects a
 * call with a non-constant flags word and no mode here; glibc's versions
 * abort when the flags still require a mode instead of creating the file
 * with an indeterminate one.  Keep the same messages and behaviour.
 */
G2M_EXPORT int __open_2(const char *path, int flags)
{
	if (NEEDS_OPEN_MODE(flags))
		__fortify_fail("invalid open call: O_CREAT or O_TMPFILE without mode");
	return open(path, flags, 0);
}

G2M_EXPORT int __open64_2(const char *path, int flags)
{
	if (NEEDS_OPEN_MODE(flags))
		__fortify_fail("invalid open64 call: O_CREAT or O_TMPFILE without mode");
	return open(path, flags, 0);
}

G2M_EXPORT int __openat_2(int dirfd, const char *path, int flags)
{
	if (NEEDS_OPEN_MODE(flags))
		__fortify_fail("invalid openat call: O_CREAT or O_TMPFILE without mode");
	return openat(dirfd, path, flags, 0);
}

G2M_EXPORT int __openat64_2(int dirfd, const char *path, int flags)
{
	if (NEEDS_OPEN_MODE(flags))
		__fortify_fail("invalid openat64 call: O_CREAT or O_TMPFILE without mode");
	return openat(dirfd, path, flags, 0);
}

G2M_EXPORT int creat64(const char *path, mode_t mode)
{
	return creat(path, mode);
}

/*
 * Commands whose third fcntl argument is absent.  musl's fcntl consumes one
 * variadic argument unconditionally, so forward an explicit zero for these
 * rather than calling it with only two arguments (which would leave it
 * reading an indeterminate register).
 */
static int g2m_fcntl_has_arg(int cmd)
{
	switch (cmd) {
	case F_GETFD:
	case F_GETFL:
	case F_GETOWN:
	case F_GETSIG:
	case F_GETLEASE:
	case F_GETPIPE_SZ:
	case F_GET_SEALS:
	case F_CANCELLK:
		return 0;
	default:
		return 1;
	}
}

/*
 * Forward one fcntl call.  Integer and pointer arguments share the same
 * full-width argument slot, and musl's fcntl reads that slot as unsigned
 * long, casting it to a pointer only for the pointer commands (F_GETLK,
 * F_SETLK, F_SETLKW, F_*OWN_EX, F_OFD_*, the RW-hint commands, ...).
 * Fetching the slot as unsigned long preserves both kinds: narrowing it to
 * int would truncate pointer arguments, while fetching it as a pointer
 * would misrepresent integer arguments and the encoding of negative
 * F_SETOWN process-group ids.
 */
#if G2M_WORDSIZE == 32
/* glibc i386's non-LFS struct flock is 16 bytes; musl's is 24 with 64-bit
   offsets.  The LFS commands (F_*LK64, F_OFD_*) already use the 64-bit
   shape on both sides. */
struct g2m_caller_flock {
	short l_type;
	short l_whence;
	int32_t l_start;
	int32_t l_len;
	pid_t l_pid;
};
_Static_assert(sizeof(struct g2m_caller_flock) == 16,
	       "glibc i386 struct flock is 16 bytes");

static int g2m_fcntl_flock(int fd, int cmd, void *arg)
{
	struct g2m_caller_flock c;
	struct flock fl;
	int r;

	memcpy(&c, arg, sizeof c);
	memset(&fl, 0, sizeof fl);
	fl.l_type = c.l_type;
	fl.l_whence = c.l_whence;
	fl.l_start = c.l_start;
	fl.l_len = c.l_len;
	fl.l_pid = c.l_pid;
	r = fcntl(fd, cmd, &fl);
	if (r == 0 && cmd == F_GETLK) {
		c.l_type = fl.l_type;
		c.l_whence = fl.l_whence;
		c.l_start = (int32_t)fl.l_start;
		c.l_len = (int32_t)fl.l_len;
		c.l_pid = fl.l_pid;
		memcpy(arg, &c, sizeof c);
	}
	return r;
}
#endif

static int g2m_fcntl_forward(int fd, int cmd, va_list ap)
{
	unsigned long arg = 0;

	if (g2m_fcntl_has_arg(cmd))
		arg = va_arg(ap, unsigned long);
#if G2M_WORDSIZE == 32
	if (cmd == F_GETLK || cmd == F_SETLK || cmd == F_SETLKW)
		return g2m_fcntl_flock(fd, cmd, (void *)arg);
#endif
	return fcntl(fd, cmd, arg);
}

G2M_EXPORT int fcntl64(int fd, int cmd, ...)
{
	va_list ap;
	int ret;

	va_start(ap, cmd);
	ret = g2m_fcntl_forward(fd, cmd, ap);
	va_end(ap);
	return ret;
}

G2M_EXPORT int __libc_fcntl64(int fd, int cmd, ...)
{
	va_list ap;
	int ret;

	va_start(ap, cmd);
	ret = g2m_fcntl_forward(fd, cmd, ap);
	va_end(ap);
	return ret;
}

G2M_EXPORT g2m_off64_t lseek64(int fd, g2m_off64_t offset, int whence)
{
	return lseek(fd, (off_t)offset, whence);
}

G2M_EXPORT ssize_t pread64(int fd, void *buf, size_t n, g2m_off64_t off)
{
	return pread(fd, buf, n, (off_t)off);
}

G2M_EXPORT ssize_t pwrite64(int fd, const void *buf, size_t n, g2m_off64_t off)
{
	return pwrite(fd, buf, n, (off_t)off);
}

G2M_EXPORT ssize_t __pread64(int fd, void *buf, size_t n, g2m_off64_t off)
{
	return pread(fd, buf, n, (off_t)off);
}

G2M_EXPORT ssize_t __pwrite64(int fd, const void *buf, size_t n, g2m_off64_t off)
{
	return pwrite(fd, buf, n, (off_t)off);
}

G2M_EXPORT ssize_t preadv64(int fd, const struct iovec *iov, int cnt, g2m_off64_t off)
{
	return preadv(fd, iov, cnt, (off_t)off);
}

G2M_EXPORT ssize_t pwritev64(int fd, const struct iovec *iov, int cnt, g2m_off64_t off)
{
	return pwritev(fd, iov, cnt, (off_t)off);
}

/*
 * POSIX AIO *64 aliases.  On x86-64 glibc's struct aiocb64 and musl's struct
 * aiocb are both 168 bytes, and every public member (including aio_offset,
 * which glibc only widens under _FILE_OFFSET_BITS=64) lives at the same
 * offset.  On i386 both are 144 bytes with aio_offset at 104: glibc's
 * aiocb64 is the kernel-compatible 32-bit layout and musl's aiocb is the
 * same shape.  The remaining members are implementation-private on both
 * sides, so handing the caller's control block straight to musl is
 * ABI-safe.
 */
G2M_ASSERT_ARCH(sizeof(struct aiocb) == 168,
		sizeof(struct aiocb) == 144);
G2M_ASSERT_ARCH(offsetof(struct aiocb, aio_offset) == 128,
		offsetof(struct aiocb, aio_offset) == 104);

G2M_EXPORT int aio_read64(void *cb) { return aio_read((struct aiocb *)cb); }
G2M_EXPORT int aio_write64(void *cb) { return aio_write((struct aiocb *)cb); }
G2M_EXPORT int aio_error64(const void *cb) { return aio_error((const struct aiocb *)cb); }
G2M_EXPORT ssize_t aio_return64(void *cb) { return aio_return((struct aiocb *)cb); }
G2M_EXPORT int aio_cancel64(int fd, void *cb) { return aio_cancel(fd, (struct aiocb *)cb); }
G2M_EXPORT int aio_fsync64(int op, void *cb) { return aio_fsync(op, (struct aiocb *)cb); }

#if G2M_WORDSIZE == 32
/* musl's native 64-bit-time aio_suspend; the public name is the time32
   compatibility wrapper on i386. */
extern int __aio_suspend_time64(const struct aiocb *const[], int,
				const struct timespec *);
#endif

G2M_EXPORT int aio_suspend64(const void *const list[], int nent,
			    const struct timespec *timeout)
{
#if G2M_WORDSIZE == 32
	struct timespec ts;
	const struct timespec *t = timeout;

	if (timeout) {
		g2m_ts_from_caller(timeout, &ts);
		t = &ts;
	}
	return __aio_suspend_time64((const struct aiocb *const *)list, nent, t);
#else
	return aio_suspend((const struct aiocb *const *)list, nent, timeout);
#endif
}

#if G2M_WORDSIZE == 32
G2M_EXPORT int g2m_aio_suspend(const void *const list[], int nent,
			       const void *timeout) __asm__("aio_suspend");
G2M_EXPORT int g2m_aio_suspend(const void *const list[], int nent,
			       const void *timeout)
{
	struct timespec ts;

	if (timeout)
		g2m_ts_from_caller(timeout, &ts);
	return __aio_suspend_time64((const struct aiocb *const *)list, nent,
				   timeout ? &ts : NULL);
}
#endif

G2M_EXPORT int lio_listio64(int mode, void *const list[], int nent,
			   struct sigevent *sig)
{
	return lio_listio(mode, (struct aiocb *const *)list, nent, sig);
}

G2M_EXPORT int truncate64(const char *path, g2m_off64_t len)
{
	return truncate(path, (off_t)len);
}

G2M_EXPORT int ftruncate64(int fd, g2m_off64_t len)
{
	return ftruncate(fd, (off_t)len);
}

G2M_EXPORT int lockf64(int fd, int cmd, g2m_off64_t len)
{
	return lockf(fd, cmd, (off_t)len);
}

G2M_EXPORT int posix_fallocate64(int fd, g2m_off64_t off, g2m_off64_t len)
{
	return posix_fallocate(fd, (off_t)off, (off_t)len);
}

G2M_EXPORT int posix_fadvise64(int fd, g2m_off64_t off, g2m_off64_t len, int advice)
{
	return posix_fadvise(fd, (off_t)off, (off_t)len, advice);
}

G2M_EXPORT int fallocate64(int fd, int mode, g2m_off64_t off, g2m_off64_t len)
{
	return fallocate(fd, mode, (off_t)off, (off_t)len);
}

G2M_EXPORT ssize_t sendfile64(int out, int in, g2m_off64_t *offset, size_t count)
{
	off_t o;
	ssize_t r;
	if (offset) o = (off_t)*offset;
	r = sendfile(out, in, offset ? &o : NULL, count);
	if (offset && r >= 0) *offset = o;
	return r;
}

G2M_EXPORT void *mmap64(void *addr, size_t len, int prot, int flags, int fd, g2m_off64_t off)
{
	return mmap(addr, len, prot, flags, fd, (off_t)off);
}

#if G2M_WORDSIZE == 32
/*
 * i386: glibc's mmap takes a 32-bit off_t while musl's takes 64-bit (musl
 * uses 64-bit off_t on every architecture).  A glibc caller pushes only
 * four bytes for the offset, so the callee's eight-byte argument slot has
 * the offset in its low half and the next word of the caller's stack in its
 * high half: FreeType's font mapping arrived as 0x1_00000000 for offset 0
 * and mapped the font 4 GiB past EOF (SIGBUS).  Recover the caller's
 * 32-bit offset - glibc treats it as unsigned when forming the page
 * number - and issue mmap2 directly; calling mmap() here would re-enter
 * this wrapper.
 */
#define G2M_MMAP2_UNIT 4096
#define G2M_MMAP_OFF_MASK \
	((-0x2000ULL << (8 * sizeof(unsigned long) - 1)) | (G2M_MMAP2_UNIT - 1))

static void *g2m_mmap_native(void *addr, size_t len, int prot, int flags,
			     int fd, off_t off)
{
	long ret;

	if (off & G2M_MMAP_OFF_MASK) {
		errno = EINVAL;
		return MAP_FAILED;
	}
	if (len >= (size_t)PTRDIFF_MAX) {
		errno = ENOMEM;
		return MAP_FAILED;
	}
	ret = syscall(SYS_mmap2, addr, len, prot, flags, fd,
		      (unsigned long)(off / G2M_MMAP2_UNIT));
	if (ret == -1 && errno == EPERM && !addr && (flags & MAP_ANON)
	    && !(flags & MAP_FIXED))
		errno = ENOMEM;
	return (void *)ret;
}

G2M_EXPORT void *g2m_mmap(void *addr, size_t len, int prot, int flags, int fd,
			 off_t off) __asm__("mmap");
G2M_EXPORT void *g2m_mmap(void *addr, size_t len, int prot, int flags, int fd,
			 off_t off)
{
	if (G2M_CALLER_IS_GLIBC())
		off = (off_t)(uint32_t)off;
	return g2m_mmap_native(addr, len, prot, flags, fd, off);
}
#endif /* G2M_WORDSIZE == 32 */

/* ---- stat family ---------------------------------------------------- */

/*
 * glibc's compatibility xstat entry points take a version tag describing the
 * layout of the caller's struct stat.  x86-64 only ever used the Linux
 * layout: sysdeps/unix/sysv/linux/x86/xstatver.h defines _STAT_VER_KERNEL 0,
 * _STAT_VER_LINUX 1 and _STAT_VER as _STAT_VER_LINUX.  i386 uses
 * _STAT_VER_LINUX 3 (the kernel layout tag is 1).  A caller passing
 * anything else gets EINVAL, as glibc's xstat64.c does for the versions it
 * still implements.
 */
#if G2M_WORDSIZE == 64
#define G2M_STAT_VER 1
#else
#define G2M_STAT_VER 3
#endif

static int g2m_stat_ver_ok(int ver)
{
	if (ver == G2M_STAT_VER)
		return 1;
	errno = EINVAL;
	return 0;
}

G2M_EXPORT int stat64(const char *path, void *buf)
{
#if G2M_LP64
	return stat(path, (struct stat *)buf);
#else
	struct stat st;

	if (stat(path, &st) != 0)
		return -1;
	return g2m_stat64_to_caller(&st, buf);
#endif
}

G2M_EXPORT int fstat64(int fd, void *buf)
{
#if G2M_LP64
	return fstat(fd, (struct stat *)buf);
#else
	struct stat st;

	if (fstat(fd, &st) != 0)
		return -1;
	return g2m_stat64_to_caller(&st, buf);
#endif
}

G2M_EXPORT int __fstat64(int fd, void *buf)
{
#if G2M_LP64
	return fstat(fd, (struct stat *)buf);
#else
	return fstat64(fd, buf);
#endif
}

G2M_EXPORT int lstat64(const char *path, void *buf)
{
#if G2M_LP64
	return lstat(path, (struct stat *)buf);
#else
	struct stat st;

	if (lstat(path, &st) != 0)
		return -1;
	return g2m_stat64_to_caller(&st, buf);
#endif
}

G2M_EXPORT int fstatat64(int dirfd, const char *path, void *buf, int flags)
{
#if G2M_LP64
	return fstatat(dirfd, path, (struct stat *)buf, flags);
#else
	struct stat st;

	if (fstatat(dirfd, path, &st, flags) != 0)
		return -1;
	return g2m_stat64_to_caller(&st, buf);
#endif
}

G2M_EXPORT int __xstat64(int ver, const char *path, void *buf)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
#if G2M_LP64
	return stat(path, (struct stat *)buf);
#else
	return stat64(path, buf);
#endif
}

G2M_EXPORT int __fxstat64(int ver, int fd, void *buf)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
#if G2M_LP64
	return fstat(fd, (struct stat *)buf);
#else
	return fstat64(fd, buf);
#endif
}

G2M_EXPORT int __lxstat64(int ver, const char *path, void *buf)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
#if G2M_LP64
	return lstat(path, (struct stat *)buf);
#else
	return lstat64(path, buf);
#endif
}

G2M_EXPORT int __fxstatat64(int ver, int dirfd, const char *path, void *buf, int flags)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
#if G2M_LP64
	return fstatat(dirfd, path, (struct stat *)buf, flags);
#else
	return fstatat64(dirfd, path, buf, flags);
#endif
}

/*
 * _TIME_BITS=64 stat entry points.  They always take glibc's
 * struct __stat64_t64, which on x86-64 is the native struct stat and on
 * i386 is the 108-byte time64 layout converted below.  No narrowing is
 * performed, unlike the time32 stat/stat64 functions above.
 */
G2M_EXPORT int __stat64_time64(const char *path, void *buf)
{
#if G2M_LP64
	return stat(path, (struct stat *)buf);
#else
	struct stat st;

	if (stat(path, &st) != 0)
		return -1;
# if G2M_TIME_BITS == 32
	g2m_stat_time64_to_caller(&st, buf);
	return 0;
# else
	return g2m_stat64_to_caller(&st, buf);
# endif
#endif
}

G2M_EXPORT int __fstat64_time64(int fd, void *buf)
{
#if G2M_LP64
	return fstat(fd, (struct stat *)buf);
#else
	struct stat st;

	if (fstat(fd, &st) != 0)
		return -1;
# if G2M_TIME_BITS == 32
	g2m_stat_time64_to_caller(&st, buf);
	return 0;
# else
	return g2m_stat64_to_caller(&st, buf);
# endif
#endif
}

G2M_EXPORT int __lstat64_time64(const char *path, void *buf)
{
#if G2M_LP64
	return lstat(path, (struct stat *)buf);
#else
	struct stat st;

	if (lstat(path, &st) != 0)
		return -1;
# if G2M_TIME_BITS == 32
	g2m_stat_time64_to_caller(&st, buf);
	return 0;
# else
	return g2m_stat64_to_caller(&st, buf);
# endif
#endif
}

G2M_EXPORT int __fstatat64_time64(int dirfd, const char *path, void *buf,
				  int flags)
{
#if G2M_LP64
	return fstatat(dirfd, path, (struct stat *)buf, flags);
#else
	struct stat st;

	if (fstatat(dirfd, path, &st, flags) != 0)
		return -1;
# if G2M_TIME_BITS == 32
	g2m_stat_time64_to_caller(&st, buf);
	return 0;
# else
	return g2m_stat64_to_caller(&st, buf);
# endif
#endif
}

#if G2M_WORDSIZE == 32
/*
 * On i386 the plain stat entry points are glibc's 32-bit-time,
 * 32-bit-off_t layout (struct stat is 88 bytes) while musl's are 64-bit
 * throughout.  Interpose them and translate; the *64 variants above are
 * the LFS entry points.  Calls to stat() in this file are redirected by
 * musl's headers to __stat_time64 and never re-enter these functions.
 */
G2M_EXPORT int g2m_stat(const char *path, void *buf) __asm__("stat");
G2M_EXPORT int g2m_stat(const char *path, void *buf)
{
	struct stat st;

	if (stat(path, &st) != 0)
		return -1;
	return g2m_stat_to_caller(&st, buf);
}

G2M_EXPORT int g2m_fstat(int fd, void *buf) __asm__("fstat");
G2M_EXPORT int g2m_fstat(int fd, void *buf)
{
	struct stat st;

	if (fstat(fd, &st) != 0)
		return -1;
	return g2m_stat_to_caller(&st, buf);
}

G2M_EXPORT int g2m_lstat(const char *path, void *buf) __asm__("lstat");
G2M_EXPORT int g2m_lstat(const char *path, void *buf)
{
	struct stat st;

	if (lstat(path, &st) != 0)
		return -1;
	return g2m_stat_to_caller(&st, buf);
}

G2M_EXPORT int g2m_fstatat(int dirfd, const char *path, void *buf, int flags)
	__asm__("fstatat");
G2M_EXPORT int g2m_fstatat(int dirfd, const char *path, void *buf, int flags)
{
	struct stat st;

	if (fstatat(dirfd, path, &st, flags) != 0)
		return -1;
	return g2m_stat_to_caller(&st, buf);
}

G2M_EXPORT int g2m_xstat(int ver, const char *path, void *buf)
	__asm__("__xstat");
G2M_EXPORT int g2m_xstat(int ver, const char *path, void *buf)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
	return g2m_stat(path, buf);
}

G2M_EXPORT int g2m_fxstat(int ver, int fd, void *buf) __asm__("__fxstat");
G2M_EXPORT int g2m_fxstat(int ver, int fd, void *buf)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
	return g2m_fstat(fd, buf);
}

G2M_EXPORT int g2m_lxstat(int ver, const char *path, void *buf)
	__asm__("__lxstat");
G2M_EXPORT int g2m_lxstat(int ver, const char *path, void *buf)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
	return g2m_lstat(path, buf);
}

G2M_EXPORT int g2m_fxstatat(int ver, int dirfd, const char *path, void *buf,
			   int flags) __asm__("__fxstatat");
G2M_EXPORT int g2m_fxstatat(int ver, int dirfd, const char *path, void *buf,
			   int flags)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
	return g2m_fstatat(dirfd, path, buf, flags);
}
#endif /* G2M_WORDSIZE == 32 */

/* Native statfs/statvfs, shared by the pass-through *64 entry points and
   the converting plain ones.  musl's structural definition is reproduced
   here so the shim does not call its own interposed statfs/statvfs. */
#if G2M_WORDSIZE == 32
static int g2m_statfs_native(const char *path, struct statfs *out)
{
	memset(out, 0, sizeof *out);
#ifdef SYS_statfs64
	return (int)syscall(SYS_statfs64, path, sizeof *out, out);
#else
	return (int)syscall(SYS_statfs, path, out);
#endif
}

static int g2m_fstatfs_native(int fd, struct statfs *out)
{
	memset(out, 0, sizeof *out);
#ifdef SYS_fstatfs64
	return (int)syscall(SYS_fstatfs64, fd, sizeof *out, out);
#else
	return (int)syscall(SYS_fstatfs, fd, out);
#endif
}

static void g2m_statvfs_fixup(struct statvfs *out, const struct statfs *in)
{
	memset(out, 0, sizeof *out);
	out->f_bsize = in->f_bsize;
	out->f_frsize = in->f_frsize ? in->f_frsize : in->f_bsize;
	out->f_blocks = in->f_blocks;
	out->f_bfree = in->f_bfree;
	out->f_bavail = in->f_bavail;
	out->f_files = in->f_files;
	out->f_ffree = in->f_ffree;
	out->f_favail = in->f_ffree;
	out->f_fsid = in->f_fsid.__val[0];
	out->f_flag = in->f_flags;
	out->f_namemax = in->f_namelen;
	out->f_type = in->f_type;
}

static int g2m_statvfs_native(const char *path, struct statvfs *out)
{
	struct statfs kbuf;

	if (g2m_statfs_native(path, &kbuf) < 0)
		return -1;
	g2m_statvfs_fixup(out, &kbuf);
	return 0;
}

static int g2m_fstatvfs_native(int fd, struct statvfs *out)
{
	struct statfs kbuf;

	if (g2m_fstatfs_native(fd, &kbuf) < 0)
		return -1;
	g2m_statvfs_fixup(out, &kbuf);
	return 0;
}
#endif /* G2M_WORDSIZE == 32 */

G2M_EXPORT int statfs64(const char *path, void *buf)
{
#if G2M_LP64
	return statfs(path, (struct statfs *)buf);
#else
	/* glibc's statfs64 is the same 84-byte structure as musl's. */
	struct statfs st;

	_Static_assert(sizeof(struct statfs) == 84,
		       "musl i386 statfs must match glibc statfs64");
	if (g2m_statfs_native(path, &st) != 0)
		return -1;
	memcpy(buf, &st, sizeof st);
	return 0;
#endif
}

G2M_EXPORT int fstatfs64(int fd, void *buf)
{
#if G2M_LP64
	return fstatfs(fd, (struct statfs *)buf);
#else
	struct statfs st;

	if (g2m_fstatfs_native(fd, &st) != 0)
		return -1;
	memcpy(buf, &st, sizeof st);
	return 0;
#endif
}

G2M_EXPORT int statvfs64(const char *path, void *buf)
{
#if G2M_LP64
	return statvfs(path, (struct statvfs *)buf);
#else
	/* glibc's statvfs64 is the same 96-byte structure as musl's. */
	struct statvfs st;

	_Static_assert(sizeof(struct statvfs) == 96,
		       "musl i386 statvfs must match glibc statvfs64");
	if (g2m_statvfs_native(path, &st) != 0)
		return -1;
	memcpy(buf, &st, sizeof st);
	return 0;
#endif
}

G2M_EXPORT int fstatvfs64(int fd, void *buf)
{
#if G2M_LP64
	return fstatvfs(fd, (struct statvfs *)buf);
#else
	struct statvfs st;

	if (g2m_fstatvfs_native(fd, &st) != 0)
		return -1;
	memcpy(buf, &st, sizeof st);
	return 0;
#endif
}

#if G2M_WORDSIZE == 32
G2M_EXPORT int g2m_statfs(const char *path, void *buf) __asm__("statfs");
G2M_EXPORT int g2m_statfs(const char *path, void *buf)
{
	struct statfs st;

	if (!G2M_CALLER_IS_GLIBC())
		return g2m_statfs_native(path, buf);
	if (g2m_statfs_native(path, &st) != 0)
		return -1;
	return g2m_statfs_to_caller(&st, buf);
}

G2M_EXPORT int g2m_fstatfs(int fd, void *buf) __asm__("fstatfs");
G2M_EXPORT int g2m_fstatfs(int fd, void *buf)
{
	struct statfs st;

	if (!G2M_CALLER_IS_GLIBC())
		return g2m_fstatfs_native(fd, buf);
	if (g2m_fstatfs_native(fd, &st) != 0)
		return -1;
	return g2m_statfs_to_caller(&st, buf);
}

G2M_EXPORT int g2m_statvfs(const char *path, void *buf) __asm__("statvfs");
G2M_EXPORT int g2m_statvfs(const char *path, void *buf)
{
	struct statvfs st;

	if (!G2M_CALLER_IS_GLIBC())
		return g2m_statvfs_native(path, buf);
	if (g2m_statvfs_native(path, &st) != 0)
		return -1;
	return g2m_statvfs_to_caller(&st, buf);
}

G2M_EXPORT int g2m_fstatvfs(int fd, void *buf) __asm__("fstatvfs");
G2M_EXPORT int g2m_fstatvfs(int fd, void *buf)
{
	struct statvfs st;

	if (!G2M_CALLER_IS_GLIBC())
		return g2m_fstatvfs_native(fd, buf);
	if (g2m_fstatvfs_native(fd, &st) != 0)
		return -1;
	return g2m_statvfs_to_caller(&st, buf);
}
#endif /* G2M_WORDSIZE == 32 */

#if G2M_WORDSIZE == 32
/*
 * musl's getrlimit/setrlimit/prlimit have no alternate native symbol, so
 * the real implementations are resolved with dlsym(RTLD_NEXT) once.  The
 * plain glibc entry points (in misc.c) and the *64 ones here share these.
 */
typedef int (*g2m_getrlimit_fn)(int, struct rlimit *);
typedef int (*g2m_setrlimit_fn)(int, const struct rlimit *);
typedef int (*g2m_prlimit_fn)(pid_t, int, const struct rlimit *,
			     struct rlimit *);

static void *g2m_real_getrlimit_ptr;
static void *g2m_real_setrlimit_ptr;
static void *g2m_real_prlimit_ptr;

static void *g2m_next_symbol(void **slot, const char *name)
{
	void *p = __atomic_load_n(slot, __ATOMIC_RELAXED);

	if (p == NULL) {
		p = dlsym(RTLD_NEXT, name);
		__atomic_store_n(slot, p, __ATOMIC_RELAXED);
	}
	return p;
}

__attribute__((visibility("hidden")))
int g2m_getrlimit_native(int resource, struct rlimit *lim)
{
	g2m_getrlimit_fn fn = (g2m_getrlimit_fn)
		g2m_next_symbol(&g2m_real_getrlimit_ptr, "getrlimit");

	if (fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return fn(resource, lim);
}

__attribute__((visibility("hidden")))
int g2m_setrlimit_native(int resource, const struct rlimit *lim)
{
	g2m_setrlimit_fn fn = (g2m_setrlimit_fn)
		g2m_next_symbol(&g2m_real_setrlimit_ptr, "setrlimit");

	if (fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return fn(resource, lim);
}

__attribute__((visibility("hidden")))
int g2m_prlimit_native(pid_t pid, int resource, const struct rlimit *newlim,
		       struct rlimit *oldlim)
{
	g2m_prlimit_fn fn = (g2m_prlimit_fn)
		g2m_next_symbol(&g2m_real_prlimit_ptr, "prlimit");

	if (fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return fn(pid, resource, newlim, oldlim);
}
#endif /* G2M_WORDSIZE == 32 */

G2M_EXPORT int getrlimit64(int resource, void *rlim)
{
#if G2M_LP64
	return getrlimit(resource, (struct rlimit *)rlim);
#else
	/* glibc's rlimit64 is the same 16-byte structure as musl's. */
	return g2m_getrlimit_native(resource, (struct rlimit *)rlim);
#endif
}

G2M_EXPORT int setrlimit64(int resource, const void *rlim)
{
#if G2M_LP64
	return setrlimit(resource, (const struct rlimit *)rlim);
#else
	return g2m_setrlimit_native(resource, (const struct rlimit *)rlim);
#endif
}

G2M_EXPORT int g2m_prlimit64(pid_t pid, int resource, const void *newlim, void *oldlim)
	__asm__("prlimit64");

G2M_EXPORT int g2m_prlimit64(pid_t pid, int resource, const void *newlim, void *oldlim)
{
#if G2M_LP64
	return prlimit(pid, resource, (const struct rlimit *)newlim, (struct rlimit *)oldlim);
#else
	return g2m_prlimit_native(pid, resource,
				 (const struct rlimit *)newlim,
				 (struct rlimit *)oldlim);
#endif
}

/* ---- stdio ---------------------------------------------------------- */

#if G2M_WORDSIZE == 32
/* Native fpos/seek access from stdio.c; the public names are the 32-bit
   glibc ABI on i386. */
extern int g2m_fgetpos_native(FILE *, void *)
	__attribute__((visibility("hidden")));
extern int g2m_fsetpos_native(FILE *, const void *)
	__attribute__((visibility("hidden")));
extern int g2m_fseeko64_native(FILE *, off_t, int)
	__attribute__((visibility("hidden")));
extern off_t g2m_ftello64_native(FILE *)
	__attribute__((visibility("hidden")));
#endif

G2M_EXPORT FILE *fopen64(const char *path, const char *mode) { return fopen(path, mode); }
G2M_EXPORT FILE *freopen64(const char *path, const char *mode, FILE *f) { return freopen(path, mode, f); }
G2M_EXPORT FILE *tmpfile64(void) { return tmpfile(); }

G2M_EXPORT int fseeko64(FILE *f, g2m_off64_t off, int whence)
{
#if G2M_WORDSIZE == 32
	return g2m_fseeko64_native(f, (off_t)off, whence);
#else
	return fseeko(f, (off_t)off, whence);
#endif
}

G2M_EXPORT g2m_off64_t ftello64(FILE *f)
{
#if G2M_WORDSIZE == 32
	return (g2m_off64_t)g2m_ftello64_native(f);
#else
	return (g2m_off64_t)ftello(f);
#endif
}

G2M_EXPORT int __fseeko64(FILE *f, g2m_off64_t off, int whence)
{
#if G2M_WORDSIZE == 32
	return g2m_fseeko64_native(f, (off_t)off, whence);
#else
	return fseeko(f, (off_t)off, whence);
#endif
}

G2M_EXPORT g2m_off64_t __ftello64(FILE *f)
{
#if G2M_WORDSIZE == 32
	return (g2m_off64_t)g2m_ftello64_native(f);
#else
	return (g2m_off64_t)ftello(f);
#endif
}

/*
 * glibc's fpos64_t is 16 bytes on x86-64 (off64_t plus mbstate_t).  musl's
 * fpos_t must fit in it: fgetpos64 zero-fills the remainder and fsetpos64
 * reads exactly sizeof (fpos_t) back.
 */
#define G2M_FPOS64_SIZE 16
_Static_assert(sizeof(fpos_t) <= G2M_FPOS64_SIZE,
	       "musl fpos_t does not fit glibc's fpos64_t");


G2M_EXPORT int fgetpos64(FILE *f, void *pos)
{
#if G2M_WORDSIZE == 32
	fpos_t p;
	int r = g2m_fgetpos_native(f, &p);

	if (!r && pos) {
		/* fpos64_t is the 16-byte {off64_t, mbstate_t} pair, the
		   same shape as musl's fpos_t. */
		memset(pos, 0, G2M_FPOS64_SIZE);
		memcpy(pos, &p, sizeof (off_t));
	}
	return r;
#else
	fpos_t p;
	int r = fgetpos(f, &p);
	if (!r && pos) {
		memset(pos, 0, G2M_FPOS64_SIZE);
		memcpy(pos, &p, sizeof p);
	}
	return r;
#endif
}

G2M_EXPORT int fsetpos64(FILE *f, const void *pos)
{
#if G2M_WORDSIZE == 32
	fpos_t p;

	if (!pos) { errno = EINVAL; return -1; }
	memset(&p, 0, sizeof p);
	memcpy(&p, pos, sizeof (off_t));
	return g2m_fsetpos_native(f, &p);
#else
	fpos_t p;
	if (!pos) { errno = EINVAL; return -1; }
	memcpy(&p, pos, sizeof p);
	return fsetpos(f, &p);
#endif
}

G2M_EXPORT int _IO_fgetpos64(FILE *f, void *pos) { return fgetpos64(f, pos); }
G2M_EXPORT int _IO_fsetpos64(FILE *f, const void *pos) { return fsetpos64(f, pos); }

/* ---- directory traversal -------------------------------------------- */

#if G2M_WORDSIZE == 32
/*
 * musl's readdir/readdir_r have no alternate exported name; resolve the
 * real ones once.  The shim's own translation of the plain (268-byte)
 * dirent must never be handed to code that expects musl's 276-byte one.
 */
static void *g2m_real_readdir_ptr;
static void *g2m_real_readdir_r_ptr;

__attribute__((visibility("hidden")))
struct dirent *g2m_readdir_native(DIR *d)
{
	struct dirent *(*fn)(DIR *) = (struct dirent *(*)(DIR *))
		g2m_next_symbol(&g2m_real_readdir_ptr, "readdir");

	if (fn == NULL) {
		errno = ENOSYS;
		return NULL;
	}
	return fn(d);
}

__attribute__((visibility("hidden")))
int g2m_readdir_r_native(DIR *d, struct dirent *entry,
			struct dirent **result)
{
	int (*fn)(DIR *, struct dirent *, struct dirent **) =
		(int (*)(DIR *, struct dirent *, struct dirent **))
		g2m_next_symbol(&g2m_real_readdir_r_ptr, "readdir_r");

	if (fn == NULL)
		return ENOSYS;
	return fn(d, entry, result);
}
#endif /* G2M_WORDSIZE == 32 */

G2M_EXPORT void *readdir64(DIR *d)
{
#if G2M_WORDSIZE == 32
	/* glibc's dirent64 is the same 276-byte layout as musl's dirent. */
	return (void *)g2m_readdir_native(d);
#else
	return (void *)readdir(d);
#endif
}

/*
 * glibc's struct dirent64 is the same as its struct dirent on x86-64: ino_t
 * and off_t are already 64-bit.  musl's struct dirent uses the same field
 * order and offsets (its d_name is a flexible array member), so the caller's
 * dirent64 buffer is valid for readdir_r.
 */
_Static_assert(offsetof(struct dirent, d_ino) == 0, "dirent d_ino layout");
_Static_assert(offsetof(struct dirent, d_off) == 8, "dirent d_off layout");
_Static_assert(offsetof(struct dirent, d_reclen) == 16, "dirent d_reclen layout");
_Static_assert(offsetof(struct dirent, d_type) == 18, "dirent d_type layout");
_Static_assert(offsetof(struct dirent, d_name) == 19, "dirent d_name layout");

G2M_EXPORT int readdir64_r(DIR *d, void *entry, void **result)
{
#if G2M_WORDSIZE == 32
	return g2m_readdir_r_native(d, (struct dirent *)entry,
				    (struct dirent **)result);
#else
	return readdir_r(d, (struct dirent *)entry, (struct dirent **)result);
#endif
}

#if G2M_WORDSIZE == 32
/* Translate musl's 276-byte dirent into glibc's plain i386 268-byte one.
   The caller's buffer is exactly 268 bytes, so the name is bounded. */
static int g2m_dirent_to_caller(const struct dirent *in, void *outp)
{
	struct g2m_caller_dirent *out = outp;
	size_t n = 0;

	if ((uint32_t)in->d_ino != in->d_ino || (int32_t)in->d_off != in->d_off)
		return EOVERFLOW;
	while (n < sizeof out->d_name - 1 && in->d_name[n] != '\0')
		n++;
	memset(out, 0, sizeof *out);
	out->d_ino = (uint32_t)in->d_ino;
	out->d_off = (int32_t)in->d_off;
	/* glibc's plain records use the old 4-byte-aligned layout. */
	out->d_reclen = (unsigned short)
		((offsetof(struct g2m_caller_dirent, d_name) + n + 1 + 3) & ~3u);
	out->d_type = in->d_type;
	memcpy(out->d_name, in->d_name, n);
	return 0;
}

G2M_EXPORT void *g2m_readdir(DIR *d) __asm__("readdir");
G2M_EXPORT void *g2m_readdir(DIR *d)
{
	static _Thread_local struct g2m_caller_dirent out;
	struct dirent *e = g2m_readdir_native(d);

	if (e == NULL)
		return NULL;
	if (g2m_dirent_to_caller(e, &out) != 0) {
		errno = EOVERFLOW;
		return NULL;
	}
	return &out;
}

G2M_EXPORT int g2m_readdir_r(DIR *d, void *entry, void **result)
	__asm__("readdir_r");
G2M_EXPORT int g2m_readdir_r(DIR *d, void *entry, void **result)
{
	struct dirent native;
	struct dirent *res = NULL;
	int e = g2m_readdir_r_native(d, &native, &res);

	if (e != 0)
		return e;
	*result = NULL;
	if (res == NULL)
		return 0;
	e = g2m_dirent_to_caller(res, entry);
	if (e != 0)
		return e;
	*result = entry;
	return 0;
}

G2M_EXPORT int g2m_alphasort(const void **a, const void **b)
	__asm__("alphasort");
G2M_EXPORT int g2m_alphasort(const void **a, const void **b)
{
	return strcoll(((const struct g2m_caller_dirent *)*a)->d_name,
		       ((const struct g2m_caller_dirent *)*b)->d_name);
}

G2M_EXPORT int g2m_versionsort(const void **a, const void **b)
	__asm__("versionsort");
G2M_EXPORT int g2m_versionsort(const void **a, const void **b)
{
	return strverscmp(((const struct g2m_caller_dirent *)*a)->d_name,
			  ((const struct g2m_caller_dirent *)*b)->d_name);
}
#endif /* G2M_WORDSIZE == 32 */

#if G2M_WORDSIZE == 32
#define G2M_READDIR_NATIVE(d) g2m_readdir_native(d)
#else
#define G2M_READDIR_NATIVE(d) readdir(d)
#endif

/*
 * Bytes to copy for one directory entry: the fields preceding d_name plus
 * the NUL-terminated name.  sizeof(struct dirent) must not be used here: it
 * includes tail padding after d_name, so copying it would read past a short
 * kernel record (the record length is only rounded up to its alignment).
 */
static size_t g2m_dirent_copy_bytes(const struct dirent *e)
{
	return offsetof(struct dirent, d_name) + strlen(e->d_name) + 1;
}

/*
 * Shared scandir walk.  CALLER64 selects the caller's dirent layout: on
 * i386 the plain entry points hand out glibc's 268-byte dirent while the
 * *64 ones use the 276-byte dirent64 (musl's own layout).  On x86-64 the
 * two layouts are identical and the flag is always 1.
 */
static int g2m_scandir_dir(DIR *d, void ***namelist,
			  int (*filter)(const void *),
			  int (*compar)(const void **, const void **),
			  int caller64)
{
	size_t cap = 32, n = 0;
	void **list = malloc(cap * sizeof *list);
	struct dirent *e;

	(void)caller64;
	if (!list) return -1;
	while ((e = G2M_READDIR_NATIVE(d))) {
		size_t sz;
		void *copy;
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
#if G2M_WORDSIZE == 32
		if (!caller64) {
			sz = sizeof(struct g2m_caller_dirent);
		} else
#endif
		{
			sz = g2m_dirent_copy_bytes(e);
		}
		copy = malloc(sz);
		if (!copy) goto fail;
#if G2M_WORDSIZE == 32
		if (!caller64) {
			if (g2m_dirent_to_caller(e, copy) != 0) {
				free(copy);
				errno = EOVERFLOW;
				goto fail;
			}
		} else
#endif
			memcpy(copy, e, sz);
		if (filter && !filter(copy)) { free(copy); continue; }
		if (n == cap) {
			void **nl;
			if (cap > SIZE_MAX / 2 / sizeof *list) {
				free(copy);
				goto fail;
			}
			cap *= 2;
			nl = realloc(list, cap * sizeof *list);
			if (!nl) { free(copy); goto fail; }
			list = nl;
		}
		list[n++] = copy;
	}
	if (compar)
		qsort(list, n, sizeof *list,
		      (int (*)(const void *, const void *))compar);
	*namelist = list;
	return (int)n;
fail:
	for (size_t i = 0; i < n; i++) free(list[i]);
	free(list);
	return -1;
}

G2M_EXPORT int scandir64(const char *path, void ***namelist,
			 int (*filter)(const void *),
			 int (*compar)(const void **, const void **))
{
	DIR *d;
	int r;
	if (!path) { errno = EFAULT; return -1; }
	d = opendir(path);
	if (!d) return -1;
	r = g2m_scandir_dir(d, namelist, filter, compar, 1);
	closedir(d);
	return r;
}

#if G2M_WORDSIZE == 32
G2M_EXPORT int g2m_scandir(const char *path, void ***namelist,
			   int (*filter)(const void *),
			   int (*compar)(const void **, const void **))
	__asm__("scandir");
G2M_EXPORT int g2m_scandir(const char *path, void ***namelist,
			   int (*filter)(const void *),
			   int (*compar)(const void **, const void **))
{
	DIR *d;
	int r;

	if (!path) { errno = EFAULT; return -1; }
	d = opendir(path);
	if (!d) return -1;
	r = g2m_scandir_dir(d, namelist, filter, compar, 0);
	closedir(d);
	return r;
}
#endif

G2M_EXPORT int scandirat64(int dirfd, const char *path, void ***namelist,
			   int (*filter)(const void *),
			   int (*compar)(const void **, const void **))
{
	DIR *d;
	int r;
	if (!path || path[0] == '/' || dirfd == AT_FDCWD)
		return scandir64(path, namelist, filter, compar);
	int fd = openat(dirfd, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) return -1;
	d = fdopendir(fd);
	if (!d) {
		int saved = errno;

		close(fd);
		errno = saved;
		return -1;
	}
	r = g2m_scandir_dir(d, namelist, filter, compar, 1);
	closedir(d);
	return r;
}

G2M_EXPORT int scandirat(int dirfd, const char *path, struct dirent ***namelist,
			 int (*filter)(const struct dirent *),
			 int (*compar)(const struct dirent **, const struct dirent **))
{
#if G2M_WORDSIZE == 32
	DIR *d;
	int r;

	if (!path || path[0] == '/' || dirfd == AT_FDCWD)
		return g2m_scandir(path, (void ***)namelist,
				   (int (*)(const void *))filter,
				   (int (*)(const void **, const void **))compar);
	int fd = openat(dirfd, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) return -1;
	d = fdopendir(fd);
	if (!d) {
		int saved = errno;

		close(fd);
		errno = saved;
		return -1;
	}
	r = g2m_scandir_dir(d, (void ***)namelist,
			    (int (*)(const void *))filter,
			    (int (*)(const void **, const void **))compar, 0);
	closedir(d);
	return r;
#else
	return scandirat64(dirfd, path, (void ***)namelist,
			   (int (*)(const void *))filter,
			   (int (*)(const void **, const void **))compar);
#endif
}

/*
 * Test hook (tests/largefile.c): bytes the scandir walk copies for an entry
 * named NAME.  The fake entry is allocated exactly like a kernel record, so
 * a copy size that includes the struct's tail padding is detectable.
 */
G2M_EXPORT size_t g2m_test_dirent_copy_bytes(const char *name)
{
	struct dirent *e;
	size_t cap, n;

	if (name == NULL)
		return 0;
	cap = offsetof(struct dirent, d_name) + strlen(name) + 1;
	e = calloc(1, cap);
	if (e == NULL)
		return 0;
	memcpy(e->d_name, name, strlen(name) + 1);
	n = g2m_dirent_copy_bytes(e);
	free(e);
	return n;
}

G2M_EXPORT int alphasort64(const void **a, const void **b)
{
#if G2M_WORDSIZE == 32
	/* Entries are musl's 276-byte dirent64 layout. */
	return strcoll(((const struct dirent *)*a)->d_name,
		       ((const struct dirent *)*b)->d_name);
#else
	return alphasort((const struct dirent **)a, (const struct dirent **)b);
#endif
}

G2M_EXPORT int versionsort64(const void **a, const void **b)
{
#if G2M_WORDSIZE == 32
	return strverscmp(((const struct dirent *)*a)->d_name,
			  ((const struct dirent *)*b)->d_name);
#else
	return versionsort((const struct dirent **)a, (const struct dirent **)b);
#endif
}

G2M_EXPORT int glob64(const char *pattern, int flags,
		      int (*errfunc)(const char *, int), void *pglob)
{
	return glob(pattern, flags, errfunc, (glob_t *)pglob);
}

G2M_EXPORT void globfree64(void *pglob)
{
	globfree((glob_t *)pglob);
}

/*
 * The nftw/ftw family is implemented in fts.c with glibc's FTW_*
 * numbering.  These hidden entry points avoid interposing on the shim's
 * own nftw/ftw definitions.
 */
extern int g2m_ftw_abi(const char *, int (*)(const char *, const struct stat *, int), int)
	__attribute__((visibility("hidden")));
extern int g2m_nftw_abi(const char *, int (*)(const char *, const struct stat *, int, struct FTW *), int, int)
	__attribute__((visibility("hidden")));

G2M_EXPORT int ftw64(const char *path, int (*fn)(const char *, const void *, int), int fd_limit)
{
#if G2M_LP64
	return g2m_ftw_abi(path, (int (*)(const char *, const struct stat *, int))fn, fd_limit);
#else
	(void)path; (void)fn; (void)fd_limit; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int nftw64(const char *path, int (*fn)(const char *, const void *, int, void *),
		      int fd_limit, int flags)
{
#if G2M_LP64
	return g2m_nftw_abi(path, (int (*)(const char *, const struct stat *, int, struct FTW *))fn,
			    fd_limit, flags);
#else
	(void)path; (void)fn; (void)fd_limit; (void)flags; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int getdents64(unsigned int fd, void *dirp, unsigned int count)
{
	return (int)syscall(SYS_getdents64, fd, dirp, count);
}

G2M_EXPORT ssize_t getdirentries64(int fd, char *buf, size_t nbytes, g2m_off64_t *basep)
{
	ssize_t r = (ssize_t)syscall(SYS_getdents64, fd, buf, nbytes);
	if (r >= 0 && basep)
		*basep = (g2m_off64_t)lseek(fd, 0, SEEK_CUR);
	return r;
}

/* ---- mkstemp family ------------------------------------------------- */

G2M_EXPORT int mkstemp64(char *tmpl) { return mkstemp(tmpl); }
G2M_EXPORT int mkostemp64(char *tmpl, int flags) { return mkostemp(tmpl, flags); }
G2M_EXPORT int mkstemps64(char *tmpl, int suffixlen) { return mkstemps(tmpl, suffixlen); }
G2M_EXPORT int mkostemps64(char *tmpl, int suffixlen, int flags)
{
	return mkostemps(tmpl, suffixlen, flags);
}

/* ---- _Float64 (C23) ------------------------------------------------- */

double g2m_strtof64(const char *s, char **end) __asm__("strtof64");
double g2m_strtof64(const char *s, char **end) { return strtod(s, end); }

double g2m_wcstof64(const wchar_t *s, wchar_t **end) __asm__("wcstof64");
double g2m_wcstof64(const wchar_t *s, wchar_t **end) { return wcstod(s, end); }

