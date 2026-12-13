/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

extern char *__xpg_basename(char *);
extern char *basename(const char *);
extern int __xpg_strerror_r(int, char *, size_t);

/*
 * GNU <string.h> basename: the argument is const and never written to,
 * trailing slashes are not trimmed, and "" maps to "".  POSIX basename
 * would write into "/usr/lib/", return "/" for "/", and return "." for "".
 */
static int check_gnu_basename(void)
{
	const char *lit = "/usr/lib/";
	char buf[] = "/usr/lib/";

	if (strcmp(basename(lit), "") != 0) return 9;
	if (strcmp(lit, "/usr/lib/") != 0) return 10;
	if (strcmp(basename("/"), "") != 0) return 11;
	if (strcmp(basename(""), "") != 0) return 12;
	if (strcmp(basename("usr/lib"), "lib") != 0) return 13;
	/* A mutable buffer keeps its contents too, unlike POSIX basename. */
	if (strcmp(basename(buf), "") != 0) return 14;
	if (strcmp(buf, "/usr/lib/") != 0) return 15;
	if (strcmp(basename("/usr/lib"), "lib") != 0) return 16;
	if (strcmp(basename("//"), "") != 0) return 17;
	/* Without a slash GNU returns the argument pointer itself. */
	if (basename("usr") != "usr") return 18;
	return 0;
}

/*
 * POSIX strerror_r (__xpg_strerror_r) mirrors glibc: a known errnum with
 * buflen 0 is ERANGE, while an unknown errnum is EINVAL and formats
 * "Unknown error N" when there is room.
 */
static int check_xpg_strerror_r(void)
{
	const char *msg = strerror(ENOENT);
	size_t len = strlen(msg);
	char buf[128];

	memset(buf, 'X', sizeof buf);
	if (__xpg_strerror_r(ENOENT, buf, 0) != ERANGE) return 20;
	if (buf[0] != 'X') return 21;
	if (__xpg_strerror_r(ENOENT, buf, sizeof buf) != 0) return 22;
	if (strcmp(buf, msg) != 0) return 23;
	if (__xpg_strerror_r(ENOENT, buf, 4) != ERANGE) return 24;
	if (strncmp(buf, msg, 3) != 0 || buf[3] != 0) return 25;

	if (__xpg_strerror_r(12345, buf, sizeof buf) != EINVAL) return 26;
	if (strcmp(buf, "Unknown error 12345") != 0) return 27;
	memset(buf, 'X', sizeof buf);
	if (__xpg_strerror_r(12345, buf, 0) != EINVAL) return 28;
	if (buf[0] != 'X') return 29;
	/* Truncated fallback still reports EINVAL. */
	if (__xpg_strerror_r(12345, buf, 8) != EINVAL) return 30;
	if (strcmp(buf, "Unknown") != 0) return 31;
	/* Negative codes never reach musl's table-indexing strerror. */
	if (__xpg_strerror_r(-1, buf, sizeof buf) != EINVAL) return 32;
	if (strcmp(buf, "Unknown error -1") != 0) return 33;
	return 0;
}

/*
 * __libc_enable_secure must be 0 in an ordinary process, where neither
 * AT_SECURE nor the uid/gid comparison marks the process secure.  The
 * secure case itself (AT_SECURE set while all ids agree, as with file
 * capabilities) needs privileges to create, so it is not drivable here.
 * __secure_getenv must still act as plain getenv in a normal process.
 */
static int check_enable_secure(void)
{
	int *secure;
	char *(*secure_getenv_alias)(const char *);

	if (getauxval(AT_SECURE) != 0) return 0;
	if (getuid() != geteuid() || getgid() != getegid()) return 0;
	/* glibc keeps the symbol in ld.so as GLIBC_PRIVATE and dropped
	 * __secure_getenv, so link-time references would fail; the shim
	 * provides both, so look them up at run time. */
	secure = (int *)dlsym(RTLD_DEFAULT, "__libc_enable_secure");
	if (!secure || *secure != 0) return 80;

	*(void **)(&secure_getenv_alias) =
		dlsym(RTLD_DEFAULT, "__secure_getenv");
	if (!secure_getenv_alias) return 81;
	if (setenv("G2M_TEST_SECURE_GETENV", "value", 1) != 0) return 82;
	if (!secure_getenv_alias("G2M_TEST_SECURE_GETENV") ||
	    strcmp(secure_getenv_alias("G2M_TEST_SECURE_GETENV"), "value") != 0)
		return 83;
	if (secure_getenv_alias("G2M_TEST_SECURE_GETENV_MISSING") != NULL)
		return 84;
	unsetenv("G2M_TEST_SECURE_GETENV");
	return 0;
}

/*
 * dladdr1 must agree with dladdr on the symbol it names, and the SYMENT
 * entry must belong to the object LINKMAP reports.  A symbol deep in libc's
 * dynamic table exercises the GNU-hash path; unknown flags leave EXTRA
 * untouched like glibc.
 */
struct sym_object {
	uintptr_t address;
	uintptr_t base;
};

static int sym_object_cb(struct dl_phdr_info *info, size_t size, void *data)
{
	struct sym_object *o = data;
	(void)size;

	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start;

		if (ph->p_type != PT_LOAD) continue;
		start = info->dlpi_addr + ph->p_vaddr;
		if (o->address >= start && o->address < start + ph->p_memsz) {
			o->base = info->dlpi_addr;
			return 1;
		}
	}
	return 0;
}

static int check_dladdr1(void)
{
	Dl_info info;
	struct sym_object o;
	ElfW(Sym) *sym;
	void *extra, *h, *m;

	h = dlopen("libc.so.6", RTLD_NOLOAD | RTLD_LAZY);
	if (!h) return 40;
	m = dlsym(h, "malloc");
	if (!m) return 41;

	/* Flags 0 and unknown flags leave EXTRA untouched. */
	extra = (void *)0x1234;
	if (!dladdr1(m, &info, &extra, 0)) return 42;
	if (extra != (void *)0x1234) return 43;
	if (!dladdr1(m, &info, &extra, 9999)) return 44;
	if (extra != (void *)0x1234) return 45;

	extra = NULL;
	if (!dladdr1(m, &info, &extra, RTLD_DL_SYMENT)) return 46;
	sym = extra;
	if (!sym) return 47;
	if (!info.dli_sname || strcmp(info.dli_sname, "malloc") != 0) return 48;

	/* The entry is the one dladdr named: same offset from the object base. */
	memset(&o, 0, sizeof o);
	o.address = (uintptr_t)m;
	if (!dl_iterate_phdr(sym_object_cb, &o)) return 49;
	if (sym->st_value != o.address - o.base) return 50;

	/* The LINKMAP flag describes the same object. */
	extra = NULL;
	if (!dladdr1(m, &info, &extra, RTLD_DL_LINKMAP)) return 51;
	if (!extra || ((struct link_map *)extra)->l_addr != o.base) return 52;
	dlclose(h);
	return 0;
}

/*
 * dladdr1's link-map snapshots are published with a CAS into a never-freed
 * list.  Concurrent lookups of the same object must all observe fully built
 * entries, and lookups of different objects must not disturb each other.
 */
#define MISC_THREADS 8
#define MISC_ROUNDS 300

struct misc_worker {
	int bad;
};

static void *dladdr1_worker(void *arg)
{
	struct misc_worker *w = arg;
	int i;

	for (i = 0; i < MISC_ROUNDS; i++) {
		Dl_info info;
		struct sym_object o;
		struct link_map *lm;
		ElfW(Sym) *sym;
		void *extra;

		memset(&o, 0, sizeof o);
		o.address = (uintptr_t)malloc;
		if (!dl_iterate_phdr(sym_object_cb, &o)) {
			w->bad++;
			continue;
		}
		extra = NULL;
		if (!dladdr1((void *)malloc, &info, &extra,
			     RTLD_DL_LINKMAP)) {
			w->bad++;
			continue;
		}
		lm = extra;
		if (!lm || lm->l_addr != o.base)
			w->bad++;

		extra = NULL;
		if (!dladdr1((void *)malloc, &info, &extra,
			     RTLD_DL_SYMENT)) {
			w->bad++;
			continue;
		}
		sym = extra;
		if (!sym || sym->st_value != o.address - o.base)
			w->bad++;
	}
	return NULL;
}

static int check_dladdr1_threads(void)
{
	pthread_t th[MISC_THREADS];
	struct misc_worker w[MISC_THREADS];
	int i;

	memset(w, 0, sizeof w);
	for (i = 0; i < MISC_THREADS; i++)
		if (pthread_create(&th[i], NULL, dladdr1_worker, &w[i]))
			return 60;
	for (i = 0; i < MISC_THREADS; i++) {
		if (pthread_join(th[i], NULL))
			return 61;
		if (w[i].bad)
			return 62;
	}
	return 0;
}

/*
 * __cxa_thread_atexit_impl chains destructors in a per-thread list under a
 * pthread key.  Threads registering destructors concurrently must each run
 * exactly their own at exit.
 */
typedef int (*thread_atexit_fn)(void (*)(void *), void *, void *);

static int tls_dtor_count;
static thread_atexit_fn tls_atexit;

static void tls_dtor(void *obj)
{
	(void)obj;
	__atomic_add_fetch(&tls_dtor_count, 1, __ATOMIC_RELAXED);
}

static void *tls_worker(void *arg)
{
	int i;

	(void)arg;
	for (i = 0; i < 100; i++)
		if (tls_atexit(tls_dtor, NULL, NULL) != 0)
			return (void *)1;
	return NULL;
}

static int check_thread_atexit(void)
{
	pthread_t th[MISC_THREADS];
	void *ret;
	int i;

	*(void **)(&tls_atexit) = dlsym(RTLD_DEFAULT,
				       "__cxa_thread_atexit_impl");
	if (!tls_atexit)
		return 0;
	tls_dtor_count = 0;
	for (i = 0; i < MISC_THREADS; i++)
		if (pthread_create(&th[i], NULL, tls_worker, NULL))
			return 63;
	for (i = 0; i < MISC_THREADS; i++) {
		if (pthread_join(th[i], &ret) || ret != NULL)
			return 64;
	}
	if (__atomic_load_n(&tls_dtor_count, __ATOMIC_RELAXED)
	    != MISC_THREADS * 100)
		return 65;
	return 0;
}

/*
 * dladdr() must report the object and the nearest symbol musl would pick:
 * exact entry address for a function, the same symbol for an interior
 * address inside its st_size, and NULL sname/saddr when nothing contains
 * the address.
 */
static int check_dladdr(void)
{
	Dl_info info;
	void *h, *m;

	h = dlopen("libc.so.6", RTLD_NOLOAD | RTLD_LAZY);
	if (!h) return 60;
	m = dlsym(h, "malloc");
	if (!m) return 61;

	if (dladdr(NULL, &info) != 0) return 62;

	if (!dladdr(m, &info)) return 63;
	if (!info.dli_fname || !info.dli_fbase) return 64;
	if (!info.dli_sname || strcmp(info.dli_sname, "malloc") != 0) return 65;
	if (info.dli_saddr != m) return 66;

	/* Interior address: still malloc, still its entry address. */
	info.dli_sname = NULL;
	info.dli_saddr = NULL;
	if (!dladdr((char *)m + 1, &info)) return 67;
	if (!info.dli_sname || strcmp(info.dli_sname, "malloc") != 0) return 68;
	if (info.dli_saddr != m) return 69;

	/* A static function has no dynamic symbol; the object is still
	 * reported, with no symbol information. */
	info.dli_sname = (void *)1;
	info.dli_saddr = (void *)1;
	if (!dladdr((void *)check_dladdr, &info)) return 70;
	if (!info.dli_fname || !info.dli_fbase) return 71;
	if ((info.dli_sname == NULL) != (info.dli_saddr == NULL)) return 72;

	dlclose(h);
	return 0;
}

/*
 * The _TIME_BITS=64 entry points are not exported by x86-64 glibc (there
 * time_t is already 64-bit, so its headers map the names onto the plain
 * functions), so look them up at run time; the shim always exports them.
 * The caller-side structs are musl's 64-bit-time layouts here.
 */
static int check_time64_entries(void)
{
	typedef int (*clock_getres_fn)(clockid_t, struct timespec *);
	typedef int (*gettimeofday_fn)(struct timeval *, void *);
	typedef int (*futimens_fn)(int, const struct timespec *);
	typedef int (*utimensat_fn)(int, const char *,
				   const struct timespec *, int);
	typedef int (*ioctl_fn)(int, unsigned long, ...);
	typedef int (*fcntl_fn)(int, int, ...);
	typedef int (*prctl_fn)(int, ...);
	clock_getres_fn getres64;
	gettimeofday_fn gettimeofday64;
	futimens_fn futimens64;
	utimensat_fn utimensat64;
	ioctl_fn ioctl64;
	fcntl_fn fcntl64;
	prctl_fn prctl64;
	struct timespec ts, set[2];
	struct timeval tv;
	struct stat st;
	int fd, p[2], r, avail;
	time_t now;
	char tmpl[] = "/tmp/g2m-time64-XXXXXX";

	*(void **)(&getres64) = dlsym(RTLD_DEFAULT, "__clock_getres64");
	if (!getres64) return 90;
	if (getres64(CLOCK_MONOTONIC, &ts) != 0) return 91;
	if (ts.tv_sec < 0 || ts.tv_nsec <= 0) return 92;

	*(void **)(&gettimeofday64) =
		dlsym(RTLD_DEFAULT, "__gettimeofday64");
	if (!gettimeofday64) return 93;
	if (gettimeofday64(&tv, NULL) != 0) return 94;
	now = time(NULL);
	if (tv.tv_sec < now - 5 || tv.tv_sec > now + 5) return 95;
	if (tv.tv_usec < 0 || tv.tv_usec >= 1000000) return 96;

	fd = mkstemp(tmpl);
	if (fd < 0) return 97;

	*(void **)(&futimens64) = dlsym(RTLD_DEFAULT, "__futimens64");
	if (!futimens64) { close(fd); unlink(tmpl); return 98; }
	set[0].tv_sec = 1000000; set[0].tv_nsec = 123456789;
	set[1].tv_sec = 2000000; set[1].tv_nsec = 987654321;
	if (futimens64(fd, set) != 0) { close(fd); unlink(tmpl); return 99; }
	if (fstat(fd, &st) != 0) { close(fd); unlink(tmpl); return 100; }
	if (st.st_atim.tv_sec != 1000000 || st.st_mtim.tv_sec != 2000000
	    || st.st_mtim.tv_nsec != 987654321) {
		close(fd); unlink(tmpl); return 101;
	}

	*(void **)(&utimensat64) = dlsym(RTLD_DEFAULT, "__utimensat64");
	if (!utimensat64) { close(fd); unlink(tmpl); return 102; }
	set[0].tv_sec = 3000000; set[0].tv_nsec = 1;
	set[1].tv_sec = 4000000; set[1].tv_nsec = 2;
	if (utimensat64(AT_FDCWD, tmpl, set, 0) != 0) {
		close(fd); unlink(tmpl); return 103;
	}
	if (stat(tmpl, &st) != 0) { close(fd); unlink(tmpl); return 104; }
	if (st.st_atim.tv_sec != 3000000 || st.st_mtim.tv_sec != 4000000) {
		close(fd); unlink(tmpl); return 105;
	}

	*(void **)(&ioctl64) = dlsym(RTLD_DEFAULT, "__ioctl_time64");
	if (!ioctl64 || pipe(p) != 0) { close(fd); unlink(tmpl); return 106; }
	if (write(p[1], "abc", 3) != 3) {
		close(fd); close(p[0]); close(p[1]); unlink(tmpl); return 107;
	}
	if (ioctl64(p[0], FIONREAD, &avail) != 0 || avail != 3) {
		close(fd); close(p[0]); close(p[1]); unlink(tmpl); return 108;
	}
	close(p[0]);
	close(p[1]);

	*(void **)(&fcntl64) = dlsym(RTLD_DEFAULT, "__fcntl_time64");
	if (!fcntl64) { close(fd); unlink(tmpl); return 109; }
	r = fcntl64(fd, F_GETFL);
	if (r == -1 || (r & O_ACCMODE) != O_RDWR) {
		close(fd); unlink(tmpl); return 110;
	}

	*(void **)(&prctl64) = dlsym(RTLD_DEFAULT, "__prctl_time64");
	if (!prctl64) { close(fd); unlink(tmpl); return 111; }
	if (prctl64(PR_GET_DUMPABLE) != prctl(PR_GET_DUMPABLE)) {
		close(fd); unlink(tmpl); return 112;
	}

	close(fd);
	unlink(tmpl);
	return 0;
}

/*
 * __libc_argv must expose the application's real argv, not the loader
 * invocation that /proc/self/cmdline still shows.  It is the same array
 * main() received, and __libc_stack_end is the initial stack pointer
 * (the address of argc), as in glibc.  glibc keeps all three in ld.so, so
 * the test resolves them at run time.
 */
static int check_libc_argv(int argc, char **argv)
{
	char exe[512];
	const char *base, *base_exe;
	int *libc_argc;
	char ***libc_argv;
	void **stack_end;
	ssize_t n;

	libc_argc = (int *)dlsym(RTLD_DEFAULT, "__libc_argc");
	libc_argv = (char ***)dlsym(RTLD_DEFAULT, "__libc_argv");
	if (!libc_argc || !libc_argv) return 199;
	if (*libc_argc != argc) return 200;
	if (*libc_argv != argv) return 201;
	if (argc < 1 || !argv[0]) return 202;
	if (strstr(argv[0], "ld-musl") || strstr(argv[0], "ld-linux"))
		return 203;
	if (argv[argc] != NULL) return 204;
	stack_end = (void **)dlsym(RTLD_DEFAULT, "__libc_stack_end");
	if (!stack_end || *stack_end != (void *)&argv[-1]) return 205;

	n = readlink("/proc/self/exe", exe, sizeof exe - 1);
	if (n <= 0) return 206;
	exe[n] = '\0';
	base = strrchr(argv[0], '/');
	base = base ? base + 1 : argv[0];
	base_exe = strrchr(exe, '/');
	base_exe = base_exe ? base_exe + 1 : exe;
	if (strcmp(base, base_exe) != 0) return 207;
	return 0;
}

int main(int argc, char **argv)
{
	char *c = canonicalize_file_name("/tmp/..");
	char *d;
	char p[] = "/a/b/c.txt";
	void *h, *sym, *s2;
	int rc;
	void *(*libc_dlopen_mode)(const char *, int);
	void *(*libc_dlsym)(void *, const char *);

	rc = check_libc_argv(argc, argv);
	if (rc) return rc;

	if (!c) return 1;
	if (strcmp(c, "/") != 0) return 2;
	free(c);

	d = get_current_dir_name();
	if (!d) return 3;
	free(d);

	if (strcmp(__xpg_basename(p), "c.txt") != 0) return 4;

	rc = check_gnu_basename();
	if (rc) return rc;

	rc = check_xpg_strerror_r();
	if (rc) return rc;

	rc = check_enable_secure();
	if (rc) return rc;

	rc = check_dladdr1();
	if (rc) return rc;

	rc = check_dladdr();
	if (rc) return rc;

	rc = check_dladdr1_threads();
	if (rc) return rc;

	rc = check_thread_atexit();
	if (rc) return rc;

	rc = check_time64_entries();
	if (rc) return rc;

	/* Modern glibc keeps these compatibility entry points private. */
	libc_dlopen_mode = (void *(*)(const char *, int))dlsym(RTLD_DEFAULT, "__libc_dlopen_mode");
	libc_dlsym = (void *(*)(void *, const char *))dlsym(RTLD_DEFAULT, "__libc_dlsym");
	if (!libc_dlopen_mode || !libc_dlsym) return 5;

	h = libc_dlopen_mode("libm.so.6", RTLD_LAZY);
	if (!h) return 6;
	sym = libc_dlsym(h, "cos");
	if (!sym) return 7;
	dlclose(h);

	s2 = dlvsym(RTLD_DEFAULT, "printf", "GLIBC_2.2.5");
	if (!s2) return 8;

	puts("misc OK");
	return 0;
}
