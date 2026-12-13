/*
 * Regression test for G2M_INIT_ARRAY_ARGS (src/lib/init_array.c).
 *
 * The fixture is a small DSO with a .init_array constructor that records
 * the raw rdi/rsi/rdx it is entered with.  It is built at run time with the
 * compiler available on the host (the test returns 77 when that fails) and
 * preloaded into a re-exec of this test, so it is a startup object and the
 * shim sees it through dl_iterate_phdr.
 *
 * With G2M_INIT_ARRAY_ARGS=1 the constructor must see the child's real
 * argc/argv/envp, and the exported patch counter must be non-zero.  With
 * the variable unset the counter must stay zero and the run must not crash:
 * the unset case never asserts anything about the (garbage) register
 * values, the fixture only stores them.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/*
 * The fixture source.  record() has no parameters: it reads the incoming
 * registers directly, so what it stores is exactly rdi/rsi/rdx at the
 * constructor entry.  Memory outputs keep the compiler from allocating an
 * output register that aliases one of the sources.
 */
static const char fixture_src[] =
	"#define _GNU_SOURCE\n"
	"#include <fcntl.h>\n"
	"#include <stdint.h>\n"
	"#include <stdio.h>\n"
	"#include <stdlib.h>\n"
	"#include <unistd.h>\n"
	"\n"
	"struct raw { uintptr_t rdi, rsi, rdx; };\n"
	"\n"
	"static void record(void)\n"
	"{\n"
	"    struct raw r;\n"
	"    char buf[128];\n"
	"    const char *out;\n"
	"    int fd, n;\n"
	"\n"
	"    __asm__ volatile (\"mov %%rdi, %0\\n\\t\"\n"
	"                      \"mov %%rsi, %1\\n\\t\"\n"
	"                      \"mov %%rdx, %2\"\n"
	"                      : \"=m\" (r.rdi), \"=m\" (r.rsi), \"=m\" (r.rdx));\n"
	"    out = getenv(\"G2M_INIT_ARGS_OUT\");\n"
	"    if (!out) return;\n"
	"    n = snprintf(buf, sizeof buf, \"%llu %llu %llu\\n\",\n"
	"        (unsigned long long)r.rdi, (unsigned long long)r.rsi,\n"
	"        (unsigned long long)r.rdx);\n"
	"    if (n <= 0) return;\n"
	"    fd = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0600);\n"
	"    if (fd < 0) return;\n"
	"    if (write(fd, buf, (size_t)n) < 0) {}\n"
	"    close(fd);\n"
	"}\n"
	"\n"
	"static void (*const entry)(void)\n"
	"    __attribute__((section(\".init_array\"), used)) = record;\n";

/*
 * The executable is a startup object too, so its own init array entry is
 * checked as well.  In the unset case it merely stores the garbage.
 */
static uintptr_t exe_rdi, exe_rsi, exe_rdx;

/*
 * Set when a page of this executable's PT_GNU_RELRO is writable from inside
 * an init array constructor.  The shim patches the init array (which lives
 * in RELRO) by temporarily mprotecting it and must have restored the
 * protection by the time the constructor runs.
 */
static int exe_relro_writable;
static uintptr_t exe_relro_pages;

static void record_exe(void);

static int addr_is_writable(uintptr_t addr)
{
	static char maps[1 << 18];
	int fd = open("/proc/self/maps", O_RDONLY);
	ssize_t n = -1;
	size_t done = 0;
	char *line;

	if (fd < 0)
		return 0;
	while (done < sizeof maps - 1) {
		n = read(fd, maps + done, sizeof maps - 1 - done);
		if (n <= 0)
			break;
		done += (size_t)n;
	}
	close(fd);
	if (done == 0)
		return 0;
	maps[done] = 0;
	for (line = maps; line && *line; line = strchr(line, '\n')) {
		unsigned long lo, hi;
		char perms[8];

		if (*line == '\n')
			line++;
		if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3)
			continue;
		if (addr >= (uintptr_t)lo && addr < (uintptr_t)hi)
			return perms[1] == 'w';
	}
	return 0;
}

static int relro_cb(struct dl_phdr_info *info, size_t size, void *data)
{
	uintptr_t me = (uintptr_t)(void *)record_exe;
	size_t i;
	int mine = 0;

	(void)size;
	(void)data;
	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start;

		if (ph->p_type != PT_LOAD)
			continue;
		start = info->dlpi_addr + (uintptr_t)ph->p_vaddr;
		if (me >= start && me < start + (uintptr_t)ph->p_memsz)
			mine = 1;
	}
	if (!mine)
		return 0;
	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start, end, page;

		if (ph->p_type != PT_GNU_RELRO)
			continue;
		start = info->dlpi_addr + (uintptr_t)ph->p_vaddr;
		end = start + (uintptr_t)ph->p_memsz;
		for (page = start & ~(uintptr_t)0xfff; page < end;
		     page += 0x1000) {
			exe_relro_pages++;
			if (addr_is_writable(page))
				exe_relro_writable = 1;
		}
	}
	return 1;
}

static void record_exe(void)
{
	struct {
		uintptr_t rdi, rsi, rdx;
	} r;

	__asm__ volatile ("mov %%rdi, %0\n\t"
			  "mov %%rsi, %1\n\t"
			  "mov %%rdx, %2"
			  : "=m" (r.rdi), "=m" (r.rsi), "=m" (r.rdx));
	exe_rdi = r.rdi;
	exe_rsi = r.rsi;
	exe_rdx = r.rdx;
	dl_iterate_phdr(relro_cb, NULL);
}

static void (*const exe_entry)(void)
	__attribute__((section(".init_array"), used)) = record_exe;

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAIL: %s\n", what);
		failures++;
	}
}

static int env_enabled(const char *name)
{
	const char *s = getenv(name);

	return s && *s && strcmp(s, "0") != 0;
}

static int read_record(const char *path, uintptr_t *rdi, uintptr_t *rsi,
		       uintptr_t *rdx)
{
	FILE *f = fopen(path, "r");
	unsigned long long a, b, c;
	int ok;

	if (!f)
		return -1;
	ok = fscanf(f, "%llu %llu %llu", &a, &b, &c) == 3;
	fclose(f);
	if (!ok)
		return -1;
	*rdi = (uintptr_t)a;
	*rsi = (uintptr_t)b;
	*rdx = (uintptr_t)c;
	return 0;
}

/* Runs in the re-exec'ed child (G2M_INIT_ARGS_CHILD=1). */
static int child_check(int argc, char **argv)
{
	unsigned long *count;
	uintptr_t rdi = 0, rsi = 0, rdx = 0;
	const char *out = getenv("G2M_INIT_ARGS_OUT");
	int enabled = env_enabled("G2M_INIT_ARRAY_ARGS");

	count = dlsym(RTLD_DEFAULT, "g2m_init_array_patch_count");
	check(count != NULL, "patch counter symbol is exported");
	if (!count)
		return 1;
	check(read_record(out ? out : "", &rdi, &rsi, &rdx) == 0,
	      "fixture constructor recorded the registers");
	if (failures)
		return 1;
	if (enabled) {
		check(*count > 0, "entries were patched with the option on");
		check(rdi == (uintptr_t)(unsigned)argc,
		      "fixture rdi is argc");
		check(rsi == (uintptr_t)(void *)argv,
		      "fixture rsi is argv");
		check(rdx == (uintptr_t)(void *)environ,
		      "fixture rdx is envp");
		check(exe_rdi == (uintptr_t)(unsigned)argc,
		      "executable rdi is argc");
		check(exe_rsi == (uintptr_t)(void *)argv,
		      "executable rsi is argv");
		check(exe_rdx == (uintptr_t)(void *)environ,
		      "executable rdx is envp");
		check(exe_relro_pages > 0, "executable has a RELRO segment");
		check(!exe_relro_writable,
		      "RELRO pages are read-only after patching");
	} else {
		check(*count == 0,
		      "nothing was patched with the option off");
		/* rdi/rsi/rdx are leftovers: stored, never interpreted. */
	}
	return failures ? 1 : 0;
}

static char *concat(const char *a, const char *b, const char *c)
{
	size_t la = strlen(a), lb = strlen(b), lc = strlen(c);
	char *r = malloc(la + lb + lc + 1);

	if (!r)
		return NULL;
	memcpy(r, a, la);
	memcpy(r + la, b, lb);
	memcpy(r + la + lb, c, lc + 1);
	return r;
}

static int write_file(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");
	int ok;

	if (!f)
		return -1;
	ok = fputs(text, f) >= 0;
	if (fclose(f) != 0)
		ok = 0;
	return ok ? 0 : -1;
}

/* Compile SRC into the shared object SO; 0 on success. */
static int build_fixture(const char *src, const char *so)
{
	const char *envcc = getenv("CC");
	const char *candidates[5];
	size_t n = 0, i;

	if (envcc && *envcc && !strchr(envcc, ' '))
		candidates[n++] = envcc;
	candidates[n++] = "cc";
	candidates[n++] = "gcc";
	candidates[n++] = "x86_64-pc-linux-musl-gcc";
	candidates[n] = NULL;

	for (i = 0; i < n; i++) {
		char *const args[] = {
			(char *)candidates[i], (char *)"-shared",
			(char *)"-fPIC", (char *)"-O2", (char *)"-o",
			(char *)so, (char *)src, NULL
		};
		pid_t pid = fork();
		int st = 0;

		if (pid < 0)
			continue;
		if (pid == 0) {
			execvp(args[0], args);
			_exit(127);
		}
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
		if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
			return 0;
	}
	return -1;
}

static int self_path(char *buf, size_t size)
{
	ssize_t n = readlink("/proc/self/exe", buf, size - 1);

	if (n <= 0 || (size_t)n >= size - 1)
		return -1;
	buf[n] = 0;
	return 0;
}

/*
 * Fork/exec this test with the fixture preloaded.  Returns the child's
 * exit status, or -1 when it did not exit normally.  *recorded says
 * whether the fixture constructor left its record file behind.
 */
static int run_child(const char *exe, const char *fixture, const char *out,
		     int enable, int *recorded)
{
	char **env, *preload, *outenv;
	size_t n = 0, k = 0, i;
	const char *old = NULL;
	char *argv[3];
	pid_t pid;
	int st = 0;

	for (i = 0; environ[i]; i++) {
		if (!strncmp(environ[i], "LD_PRELOAD=", 11))
			old = environ[i] + 11;
		n++;
	}
	{
		size_t lf = strlen(fixture);
		size_t lo = old && *old ? strlen(old) : 0;

		preload = malloc(11 + lf + (lo ? lo + 1 : 0) + 1);
		if (preload)
			sprintf(preload, "LD_PRELOAD=%s%s%s", fixture,
				lo ? ":" : "", lo ? old : "");
	}
	env = calloc(n + 8, sizeof *env);
	outenv = concat("G2M_INIT_ARGS_OUT=", out, "");
	if (!env || !preload || !outenv) {
		free(env);
		free(preload);
		free(outenv);
		return -1;
	}
	for (i = 0; environ[i]; i++) {
		if (!strncmp(environ[i], "LD_PRELOAD=", 11) ||
		    !strncmp(environ[i], "G2M_INIT_ARRAY_ARGS=", 20) ||
		    !strncmp(environ[i], "G2M_INIT_ARGS_OUT=", 18) ||
		    !strncmp(environ[i], "G2M_INIT_ARGS_CHILD=", 20))
			continue;
		env[k++] = environ[i];
	}
	env[k++] = preload;
	env[k++] = outenv;
	env[k++] = (char *)"G2M_INIT_ARGS_CHILD=1";
	if (enable)
		env[k++] = (char *)"G2M_INIT_ARRAY_ARGS=1";
	env[k] = NULL;

	argv[0] = (char *)exe;
	argv[1] = (char *)"child";
	argv[2] = NULL;

	fflush(NULL);
	pid = fork();
	if (pid == 0) {
		execve(exe, argv, env);
		_exit(127);
	}
	if (pid > 0) {
		while (waitpid(pid, &st, 0) < 0) {
			if (errno != EINTR) {
				pid = -1;
				break;
			}
		}
	}
	free(env);
	free(preload);
	free(outenv);
	if (pid <= 0)
		return -1;
	*recorded = access(out, R_OK) == 0;
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int main(int argc, char **argv)
{
	char dir[] = "/tmp/g2m-init-args-XXXXXX";
	char src[PATH_MAX], so[PATH_MAX], out[PATH_MAX], exe[PATH_MAX];
	int off_status, on_status, off_rec = 0, on_rec = 0;

	if (getenv("G2M_INIT_ARGS_CHILD"))
		return child_check(argc, argv);

	if (!mkdtemp(dir) || self_path(exe, sizeof exe)) {
		printf("SKIP init_args: no temporary directory or /proc\n");
		return 77;
	}
	snprintf(src, sizeof src, "%s/fixture.c", dir);
	snprintf(so, sizeof so, "%s/fixture.so", dir);
	snprintf(out, sizeof out, "%s/record", dir);
	if (write_file(src, fixture_src) || build_fixture(src, so)) {
		printf("SKIP init_args: cannot build the fixture DSO\n");
		unlink(src);
		rmdir(dir);
		return 77;
	}

	unlink(out);
	off_status = run_child(exe, so, out, 0, &off_rec);
	if (!off_rec) {
		printf("SKIP init_args: the fixture DSO did not load\n");
		unlink(src);
		unlink(so);
		rmdir(dir);
		return 77;
	}
	unlink(out);
	on_status = run_child(exe, so, out, 1, &on_rec);
	unlink(out);
	unlink(src);
	unlink(so);
	rmdir(dir);

	if (off_status != 0) {
		printf("FAIL init_args: disabled run failed (%d)\n", off_status);
		return 1;
	}
	if (!on_rec || on_status != 0) {
		printf("FAIL init_args: enabled run failed (%d)\n", on_status);
		return 1;
	}
	printf("PASS init_args\n");
	return 0;
}
