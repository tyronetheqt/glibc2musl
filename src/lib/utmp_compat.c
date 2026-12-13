/*
 * glibc utmp/utmpx compatibility surface.
 *
 * musl ships a utmpx implementation whose struct utmpx is 400 bytes (it
 * carries a 64-bit struct timeval), while the glibc x86-64 ABI uses a
 * 384-byte struct utmp/utmpx with 32-bit time fields.  The two layouts are
 * not interchangeable, so this module defines the glibc layout itself and
 * implements the utmp entry points on top of it.  It does not include
 * <utmp.h>/<utmpx.h>: with musl those map struct utmp onto musl's utmpx.
 *
 * musl exports the classic utmp names as weak aliases of its utmpx
 * functions; the strong definitions here take precedence.  The utmpx names
 * themselves (getutxent, updwtmpx, ...) are left to musl.
 *
 * Test hook: G2M_WTMP_FILE overrides the wtmp path used by logwtmp,
 * login and logout.  It exists only so the glibc-linked test can run an
 * unprivileged fixture; the default is /var/log/wtmp.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/*
 * i386: the shim interposes glibc's 32-bit-off_t fseeko, so internal code
 * must use musl's 64-bit implementation explicitly (the call would
 * otherwise pass an 8-byte off_t where the interposer reads 4).
 */
#if G2M_WORDSIZE == 32
extern int g2m_fseeko64_native(FILE *, off_t, int)
	__attribute__((visibility("hidden")));
#define G2M_FSEEKO(f, o, w) g2m_fseeko64_native((f), (o), (w))
#else
#define G2M_FSEEKO(f, o, w) fseeko((f), (o), (w))
#endif

#define G2M_UT_LINESIZE 32
#define G2M_UT_NAMESIZE 32
#define G2M_UT_HOSTSIZE 256
#define G2M_UT_IDSIZE 4

/* ut_type values (same numbers in glibc and musl). */
#define G2M_EMPTY 0
#define G2M_RUN_LVL 1
#define G2M_BOOT_TIME 2
#define G2M_NEW_TIME 3
#define G2M_OLD_TIME 4
#define G2M_INIT_PROCESS 5
#define G2M_LOGIN_PROCESS 6
#define G2M_USER_PROCESS 7
#define G2M_DEAD_PROCESS 8
#define G2M_ACCOUNTING 9

#define G2M_PATH_UTMP "/var/run/utmp"
#define G2M_PATH_WTMP "/var/log/wtmp"

struct g2m_exit_status {
	short e_termination;
	short e_exit;
};

/* The glibc x86-64 ABI layout, shared by struct utmp and struct utmpx. */
struct g2m_utmp {
	short ut_type;
	pid_t ut_pid;
	char ut_line[G2M_UT_LINESIZE];
	char ut_id[G2M_UT_IDSIZE];
	char ut_user[G2M_UT_NAMESIZE];
	char ut_host[G2M_UT_HOSTSIZE];
	struct g2m_exit_status ut_exit;
	int32_t ut_session;
	struct {
		uint32_t tv_sec;
		int32_t tv_usec;
	} ut_tv;
	int32_t ut_addr_v6[4];
	char __glibc_reserved[20];
};

struct g2m_utmpx {
	short ut_type;
	pid_t ut_pid;
	char ut_line[G2M_UT_LINESIZE];
	char ut_id[G2M_UT_IDSIZE];
	char ut_user[G2M_UT_NAMESIZE];
	char ut_host[G2M_UT_HOSTSIZE];
	struct g2m_exit_status ut_exit;
	int32_t ut_session;
	struct {
		uint32_t tv_sec;
		int32_t tv_usec;
	} ut_tv;
	int32_t ut_addr_v6[4];
	char __glibc_reserved[20];
};

_Static_assert(sizeof(struct g2m_utmp) == 384, "glibc struct utmp is 384 bytes");
_Static_assert(sizeof(struct g2m_utmpx) == 384, "glibc struct utmpx is 384 bytes");
_Static_assert(offsetof(struct g2m_utmp, ut_type) == 0, "ut_type offset");
_Static_assert(offsetof(struct g2m_utmp, ut_pid) == 4, "ut_pid offset");
_Static_assert(offsetof(struct g2m_utmp, ut_line) == 8, "ut_line offset");
_Static_assert(offsetof(struct g2m_utmp, ut_id) == 40, "ut_id offset");
_Static_assert(offsetof(struct g2m_utmp, ut_user) == 44, "ut_user offset");
_Static_assert(offsetof(struct g2m_utmp, ut_host) == 76, "ut_host offset");
_Static_assert(offsetof(struct g2m_utmp, ut_exit) == 332, "ut_exit offset");
_Static_assert(offsetof(struct g2m_utmp, ut_session) == 336, "ut_session offset");
_Static_assert(offsetof(struct g2m_utmp, ut_tv) == 340, "ut_tv offset");
_Static_assert(offsetof(struct g2m_utmp, ut_addr_v6) == 348, "ut_addr_v6 offset");
_Static_assert(offsetof(struct g2m_utmp, __glibc_reserved) == 364, "reserved offset");
_Static_assert(offsetof(struct g2m_utmpx, ut_tv) == 340, "utmpx ut_tv offset");

static pthread_mutex_t g2m_utmp_lock = PTHREAD_MUTEX_INITIALIZER;
static FILE *g2m_utmp_stream;
static int g2m_utmp_writable;
static char g2m_utmp_path[PATH_MAX] = G2M_PATH_UTMP;
static struct g2m_utmp g2m_utmp_buf;

/*
 * Open the current utmp file.  When want_write is set, try "r+" first and
 * fall back to "r" so read-only databases still work for the read paths.
 * Caller must hold g2m_utmp_lock.
 */
static int g2m_utmp_open(int want_write)
{
	if (g2m_utmp_stream != NULL) {
		if (!want_write || g2m_utmp_writable)
			return 0;
		fclose(g2m_utmp_stream);
		g2m_utmp_stream = NULL;
		g2m_utmp_writable = 0;
	}

	if (want_write) {
		g2m_utmp_stream = fopen(g2m_utmp_path, "r+");
		if (g2m_utmp_stream != NULL) {
			g2m_utmp_writable = 1;
			return 0;
		}
	}

	g2m_utmp_stream = fopen(g2m_utmp_path, "r");
	return g2m_utmp_stream != NULL ? 0 : -1;
}

/* Read the next record.  Caller must hold g2m_utmp_lock. */
static struct g2m_utmp *g2m_utmp_next_locked(void)
{
	if (g2m_utmp_open(0) != 0)
		return NULL;
	if (fread(&g2m_utmp_buf, sizeof g2m_utmp_buf, 1,
		  g2m_utmp_stream) != 1) {
		if (!ferror(g2m_utmp_stream))
			errno = ENOENT;
		return NULL;
	}
	return &g2m_utmp_buf;
}

/* The getutid(3) matching rules, also used by pututline. */
static int g2m_utmp_id_match(const struct g2m_utmp *entry,
			     const struct g2m_utmp *id)
{
	switch (id->ut_type) {
	case G2M_RUN_LVL:
	case G2M_BOOT_TIME:
	case G2M_NEW_TIME:
	case G2M_OLD_TIME:
		return entry->ut_type == id->ut_type;
	case G2M_INIT_PROCESS:
	case G2M_LOGIN_PROCESS:
	case G2M_USER_PROCESS:
	case G2M_DEAD_PROCESS:
		return entry->ut_type == id->ut_type &&
		       memcmp(entry->ut_id, id->ut_id, G2M_UT_IDSIZE) == 0;
	default:
		return memcmp(entry->ut_line, id->ut_line,
			      G2M_UT_LINESIZE) == 0;
	}
}

static const char *g2m_wtmp_path(void)
{
	const char *path = getenv("G2M_WTMP_FILE");

	return (path != NULL && *path != '\0') ? path : G2M_PATH_WTMP;
}

/*
 * ut_tv is always the 32-bit-time compatibility layout (glibc defines
 * __WORDSIZE_TIME64_COMPAT32 on i386 as well as x86-64), while musl's
 * gettimeofday yields a 64-bit timeval on i386.  Store the low 32 bits,
 * exactly what glibc's own logwtmp does with its timeval.
 */
static void g2m_utmp_set_tv(struct g2m_utmp *ut)
{
	struct timeval tv;

	if (gettimeofday(&tv, NULL) == 0) {
		ut->ut_tv.tv_sec = (uint32_t)tv.tv_sec;
		ut->ut_tv.tv_usec = (int32_t)tv.tv_usec;
	}
}

static void g2m_copy_field(char *dst, const char *src, size_t size)
{
	size_t len = 0;

	if (size == 0)
		return;
	while (len < size - 1 && src[len] != '\0')
		len++;
	memcpy(dst, src, len);
	memset(dst + len, 0, size - len);
}

G2M_EXPORT void setutent(void)
{
	pthread_mutex_lock(&g2m_utmp_lock);
	if (g2m_utmp_open(1) == 0) {
		G2M_FSEEKO(g2m_utmp_stream, 0, SEEK_SET);
		clearerr(g2m_utmp_stream);
	}
	pthread_mutex_unlock(&g2m_utmp_lock);
}

G2M_EXPORT void endutent(void)
{
	pthread_mutex_lock(&g2m_utmp_lock);
	if (g2m_utmp_stream != NULL) {
		fclose(g2m_utmp_stream);
		g2m_utmp_stream = NULL;
		g2m_utmp_writable = 0;
	}
	pthread_mutex_unlock(&g2m_utmp_lock);
}

G2M_EXPORT struct g2m_utmp *getutent(void)
{
	struct g2m_utmp *ret;

	pthread_mutex_lock(&g2m_utmp_lock);
	ret = g2m_utmp_next_locked();
	pthread_mutex_unlock(&g2m_utmp_lock);
	return ret;
}

G2M_EXPORT struct g2m_utmp *getutid(const struct g2m_utmp *id)
{
	struct g2m_utmp key, *entry = NULL;

	if (id == NULL) {
		errno = EINVAL;
		return NULL;
	}
	key = *id;

	pthread_mutex_lock(&g2m_utmp_lock);
	if (g2m_utmp_open(0) == 0) {
		while ((entry = g2m_utmp_next_locked()) != NULL)
			if (g2m_utmp_id_match(entry, &key))
				break;
	}
	pthread_mutex_unlock(&g2m_utmp_lock);
	return entry;
}

G2M_EXPORT struct g2m_utmp *getutline(const struct g2m_utmp *line)
{
	struct g2m_utmp key, *entry = NULL;

	if (line == NULL) {
		errno = EINVAL;
		return NULL;
	}
	key = *line;

	pthread_mutex_lock(&g2m_utmp_lock);
	if (g2m_utmp_open(0) == 0) {
		while ((entry = g2m_utmp_next_locked()) != NULL)
			if (memcmp(entry->ut_line, key.ut_line,
				   G2M_UT_LINESIZE) == 0)
				break;
	}
	pthread_mutex_unlock(&g2m_utmp_lock);
	return entry;
}

G2M_EXPORT struct g2m_utmp *pututline(const struct g2m_utmp *utmp)
{
	struct g2m_utmp entry, key, tmp;
	struct g2m_utmp *ret = NULL;
	off_t pos = 0;
	int found = 0;

	if (utmp == NULL) {
		errno = EINVAL;
		return NULL;
	}
	entry = *utmp;
	memset(&key, 0, sizeof key);
	key.ut_type = entry.ut_type;
	switch (entry.ut_type) {
	case G2M_RUN_LVL:
	case G2M_BOOT_TIME:
	case G2M_NEW_TIME:
	case G2M_OLD_TIME:
		break;
	case G2M_INIT_PROCESS:
	case G2M_LOGIN_PROCESS:
	case G2M_USER_PROCESS:
	case G2M_DEAD_PROCESS:
		memcpy(key.ut_id, entry.ut_id, G2M_UT_IDSIZE);
		break;
	default:
		memcpy(key.ut_line, entry.ut_line, G2M_UT_LINESIZE);
		break;
	}

	pthread_mutex_lock(&g2m_utmp_lock);
	if (g2m_utmp_open(1) != 0 || !g2m_utmp_writable) {
		if (g2m_utmp_stream == NULL)
			errno = ENOENT;
		else
			errno = EACCES;
		goto out;
	}

	if (G2M_FSEEKO(g2m_utmp_stream, 0, SEEK_SET) != 0)
		goto out;
	clearerr(g2m_utmp_stream);
	while (fread(&tmp, sizeof tmp, 1, g2m_utmp_stream) == 1) {
		if (g2m_utmp_id_match(&tmp, &key)) {
			found = 1;
			break;
		}
		pos += (off_t)sizeof tmp;
	}

	if (found) {
		if (G2M_FSEEKO(g2m_utmp_stream, pos, SEEK_SET) != 0)
			goto out;
	} else {
		if (G2M_FSEEKO(g2m_utmp_stream, 0, SEEK_END) != 0)
			goto out;
	}

	if (fwrite(&entry, sizeof entry, 1, g2m_utmp_stream) == 1 &&
	    fflush(g2m_utmp_stream) == 0) {
		g2m_utmp_buf = entry;
		ret = &g2m_utmp_buf;
	}
out:
	{
		int saved = errno;

		pthread_mutex_unlock(&g2m_utmp_lock);
		errno = saved;
	}
	return ret;
}

G2M_EXPORT int utmpname(const char *file)
{
	size_t len;

	if (file == NULL) {
		errno = EINVAL;
		return -1;
	}
	len = strlen(file);
	if (len >= sizeof g2m_utmp_path) {
		errno = ENAMETOOLONG;
		return -1;
	}

	pthread_mutex_lock(&g2m_utmp_lock);
	if (strcmp(file, g2m_utmp_path) != 0) {
		memcpy(g2m_utmp_path, file, len + 1);
		if (g2m_utmp_stream != NULL) {
			fclose(g2m_utmp_stream);
			g2m_utmp_stream = NULL;
			g2m_utmp_writable = 0;
		}
	}
	pthread_mutex_unlock(&g2m_utmp_lock);
	return 0;
}

/*
 * Shared body of the _r entry points.  The search and the copy both happen
 * under the lock: the entry lives in one static buffer, so copying after
 * getutent()/getutid()/getutline() unlocked could return another thread's
 * entry.
 */
enum g2m_utmp_match { G2M_UTMP_NEXT, G2M_UTMP_ID, G2M_UTMP_LINE };

static int g2m_utmp_get_r(enum g2m_utmp_match how,
			  const struct g2m_utmp *key,
			  struct g2m_utmp *buffer,
			  struct g2m_utmp **result)
{
	struct g2m_utmp *entry = NULL;

	pthread_mutex_lock(&g2m_utmp_lock);
	if (g2m_utmp_open(0) == 0) {
		while ((entry = g2m_utmp_next_locked()) != NULL) {
			if (how == G2M_UTMP_NEXT)
				break;
			if (how == G2M_UTMP_ID &&
			    g2m_utmp_id_match(entry, key))
				break;
			if (how == G2M_UTMP_LINE &&
			    memcmp(entry->ut_line, key->ut_line,
				   G2M_UT_LINESIZE) == 0)
				break;
		}
	}
	if (entry != NULL)
		memcpy(buffer, entry, sizeof *buffer);
	*result = entry != NULL ? buffer : NULL;
	pthread_mutex_unlock(&g2m_utmp_lock);
	return entry != NULL ? 0 : -1;
}

G2M_EXPORT int getutent_r(struct g2m_utmp *buffer, struct g2m_utmp **result)
{
	if (buffer == NULL || result == NULL) {
		errno = EINVAL;
		return -1;
	}
	return g2m_utmp_get_r(G2M_UTMP_NEXT, NULL, buffer, result);
}

G2M_EXPORT int getutid_r(const struct g2m_utmp *id, struct g2m_utmp *buffer,
			 struct g2m_utmp **result)
{
	if (id == NULL || buffer == NULL || result == NULL) {
		errno = EINVAL;
		return -1;
	}
	return g2m_utmp_get_r(G2M_UTMP_ID, id, buffer, result);
}

G2M_EXPORT int getutline_r(const struct g2m_utmp *line,
			   struct g2m_utmp *buffer,
			   struct g2m_utmp **result)
{
	if (line == NULL || buffer == NULL || result == NULL) {
		errno = EINVAL;
		return -1;
	}
	return g2m_utmp_get_r(G2M_UTMP_LINE, line, buffer, result);
}

G2M_EXPORT void getutmp(const struct g2m_utmpx *utmpx, struct g2m_utmp *utmp)
{
	if (utmpx == NULL || utmp == NULL)
		return;
	memset(utmp, 0, sizeof *utmp);
	utmp->ut_type = utmpx->ut_type;
	utmp->ut_pid = utmpx->ut_pid;
	memcpy(utmp->ut_line, utmpx->ut_line, G2M_UT_LINESIZE);
	memcpy(utmp->ut_id, utmpx->ut_id, G2M_UT_IDSIZE);
	memcpy(utmp->ut_user, utmpx->ut_user, G2M_UT_NAMESIZE);
	memcpy(utmp->ut_host, utmpx->ut_host, G2M_UT_HOSTSIZE);
	utmp->ut_exit.e_termination = utmpx->ut_exit.e_termination;
	utmp->ut_exit.e_exit = utmpx->ut_exit.e_exit;
	utmp->ut_session = utmpx->ut_session;
	utmp->ut_tv.tv_sec = utmpx->ut_tv.tv_sec;
	utmp->ut_tv.tv_usec = utmpx->ut_tv.tv_usec;
	memcpy(utmp->ut_addr_v6, utmpx->ut_addr_v6, sizeof utmp->ut_addr_v6);
}

G2M_EXPORT void getutmpx(const struct g2m_utmp *utmp, struct g2m_utmpx *utmpx)
{
	if (utmp == NULL || utmpx == NULL)
		return;
	memset(utmpx, 0, sizeof *utmpx);
	utmpx->ut_type = utmp->ut_type;
	utmpx->ut_pid = utmp->ut_pid;
	memcpy(utmpx->ut_line, utmp->ut_line, G2M_UT_LINESIZE);
	memcpy(utmpx->ut_id, utmp->ut_id, G2M_UT_IDSIZE);
	memcpy(utmpx->ut_user, utmp->ut_user, G2M_UT_NAMESIZE);
	memcpy(utmpx->ut_host, utmp->ut_host, G2M_UT_HOSTSIZE);
	utmpx->ut_exit.e_termination = utmp->ut_exit.e_termination;
	utmpx->ut_exit.e_exit = utmp->ut_exit.e_exit;
	utmpx->ut_session = utmp->ut_session;
	utmpx->ut_tv.tv_sec = utmp->ut_tv.tv_sec;
	utmpx->ut_tv.tv_usec = utmp->ut_tv.tv_usec;
	memcpy(utmpx->ut_addr_v6, utmp->ut_addr_v6, sizeof utmpx->ut_addr_v6);
}

G2M_EXPORT void updwtmp(const char *file, const struct g2m_utmp *utmp)
{
	int fd;
	ssize_t done;
	const char *p = (const char *)utmp;
	size_t left = sizeof *utmp;

	if (file == NULL || utmp == NULL)
		return;
	fd = open(file, O_WRONLY | O_APPEND | O_CREAT, 0664);
	if (fd < 0)
		return;
	while (left > 0) {
		done = write(fd, p, left);
		if (done < 0 && errno == EINTR)
			continue;
		if (done <= 0)
			break;
		p += done;
		left -= (size_t)done;
	}
	close(fd);
}

G2M_EXPORT void logwtmp(const char *line, const char *name, const char *host)
{
	struct g2m_utmp ut;

	memset(&ut, 0, sizeof ut);
	ut.ut_type = (name != NULL && *name != '\0') ? G2M_USER_PROCESS
						    : G2M_DEAD_PROCESS;
	ut.ut_pid = getpid();
	if (line != NULL)
		g2m_copy_field(ut.ut_line, line, G2M_UT_LINESIZE);
	if (name != NULL)
		g2m_copy_field(ut.ut_user, name, G2M_UT_NAMESIZE);
	if (host != NULL)
		g2m_copy_field(ut.ut_host, host, G2M_UT_HOSTSIZE);
	g2m_utmp_set_tv(&ut);
	updwtmp(g2m_wtmp_path(), &ut);
}

G2M_EXPORT void login(const struct g2m_utmp *entry)
{
	if (entry == NULL)
		return;
	pututline(entry);
	updwtmp(g2m_wtmp_path(), entry);
}

G2M_EXPORT int logout(const char *line)
{
	struct g2m_utmp found, *entry;
	int ret = -1;

	if (line == NULL)
		return -1;

	setutent();
	while ((entry = getutent()) != NULL) {
		if (entry->ut_type == G2M_USER_PROCESS &&
		    memcmp(entry->ut_line, line, G2M_UT_LINESIZE) == 0) {
			found = *entry;
			ret = 0;
			break;
		}
	}
	endutent();

	if (ret == 0) {
		found.ut_type = G2M_DEAD_PROCESS;
		g2m_utmp_set_tv(&found);
		pututline(&found);
		updwtmp(g2m_wtmp_path(), &found);
	}
	return ret;
}
