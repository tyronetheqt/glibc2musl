/*
 * loader_hostile.c -- malformed-ELF and hostile-invocation regressions for
 * the glibc2musl loader stub (src/loader/loader.c).
 *
 * The loader is the ELF interpreter entry: the kernel parses a program's
 * headers before handing control to it, and in direct mode it passes the
 * program to musl's loader.  This fixture generates a minimal hostile ELF
 * corpus in a temporary directory and forks/execs the loader stub on each
 * input, in both direct and --verify modes, asserting clean rejection: the
 * loader must never die from a signal or hang.  It also covers the edges
 * the stub itself handles: an interpreter invocation with argc == 0, an
 * inherited SIGCHLD ignored across --verify, and G2M_MUSL_LOADER naming the
 * program itself (which used to re-exec forever).
 *
 * Returns 77 when the loader stub is not built (tests/run.sh skips).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

#define TIMEOUT_MS 3000

static char tmpdir[512];
static char loadpath[1024];
static char shimdir[1024];
static char written[64][64];
static int nwritten;

/* Wait for PID with a bounded timeout.  Returns 0 when it was reaped (the
 * wait status is stored in *status), 1 when it had to be killed (hang). */
static int wait_timeout(pid_t pid, int *status)
{
	int i;

	for (i = 0; i < TIMEOUT_MS / 10; i++) {
		struct timespec ts = { 0, 10 * 1000 * 1000 };
		pid_t r = waitpid(pid, status, WNOHANG);

		if (r == pid)
			return 0;
		if (r < 0 && errno != EINTR)
			break;
		nanosleep(&ts, NULL);
	}
	kill(pid, SIGKILL);
	while (waitpid(pid, status, 0) < 0 && errno == EINTR)
		;
	return 1;
}

/* Run argv (argv[0] is the loader) and report exit status, signal and hang.
 * Returns the exit status, or -1 for a signal/timeout. */
static int run_argv(char *const argv[], int *hang, int *sig)
{
	pid_t pid;
	int status = 0;

	*hang = 0;
	*sig = 0;
	pid = fork();
	if (pid == 0) {
		int fd = open("/dev/null", O_WRONLY);
		if (fd >= 0) {
			dup2(fd, 1);
			dup2(fd, 2);
			if (fd > 2)
				close(fd);
		}
		execv(loadpath, argv);
		_exit(127);
	}
	if (pid < 0)
		return -1;
	if (wait_timeout(pid, &status)) {
		*hang = 1;
		return -1;
	}
	if (WIFSIGNALED(status)) {
		*sig = WTERMSIG(status);
		return -1;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Like run_argv, but argv may be NULL and execve is a raw syscall so the
 * shim's exec wrappers are not part of what is tested. */
static int run_raw(char *const argv[], int *hang, int *sig)
{
	pid_t pid;
	int status = 0;

	*hang = 0;
	*sig = 0;
	pid = fork();
	if (pid == 0) {
		int fd = open("/dev/null", O_WRONLY);
		if (fd >= 0) {
			dup2(fd, 1);
			dup2(fd, 2);
			if (fd > 2)
				close(fd);
		}
		syscall(SYS_execve, loadpath, argv, environ);
		_exit(127);
	}
	if (pid < 0)
		return -1;
	if (wait_timeout(pid, &status)) {
		*hang = 1;
		return -1;
	}
	if (WIFSIGNALED(status)) {
		*sig = WTERMSIG(status);
		return -1;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

enum { AUX_PATCH_NONE, AUX_PATCH_SECURE, AUX_PATCH_UID, AUX_PATCH_GID,
	AUX_PATCH_PHNUM };

static int peek_word(pid_t pid, unsigned long addr, unsigned long *out)
{
	long w;

	errno = 0;
	w = ptrace(PTRACE_PEEKDATA, pid, (void *)addr, 0);
	if (w == -1 && errno)
		return -1;
	*out = (unsigned long)w;
	return 0;
}

static int poke_word(pid_t pid, unsigned long addr, unsigned long val)
{
	return ptrace(PTRACE_POKEDATA, pid, (void *)addr, (void *)val) < 0 ? -1 : 0;
}

/* Execute PATH under ptrace and patch one auxv entry before the loader's
 * main runs.  execve() cannot forge AT_SECURE (the kernel owns the
 * auxiliary vector), but the tracee's initial stack is exactly the one the
 * kernel built, so this drives the real secure-mode decision.  PATH is an
 * ELF whose PT_INTERP is the loader stub, so the check runs in interpreter
 * mode, the setuid attack path.  LIBDIR is exported as G2M_LIBDIR so the
 * normal path (which reads it) is distinguishable from the secure path
 * (which must not).  Returns the exit status, or -1 when ptrace or the
 * auxv walk is unavailable. */
static int run_auxv_patched(int patch, const char *path, const char *libdir,
			    char *errbuf, size_t errlen)
{
	int pfd[2] = { -1, -1 };
	pid_t pid;
	int status = 0, rc = -1, patched = 0, termsig = 0;
	unsigned long sp, argc, p, type, val;
	struct user_regs_struct regs;
	int i;

	errbuf[0] = 0;
	if (pipe(pfd) != 0)
		return -1;
	pid = fork();
	if (pid == 0) {
		char *av[] = { (char *)path, NULL };

		close(pfd[0]);
		if (pfd[1] != 2) {
			dup2(pfd[1], 2);
			close(pfd[1]);
		}
		setenv("G2M_LIBDIR", libdir, 1);
		ptrace(PTRACE_TRACEME, 0, 0, 0);
		syscall(SYS_execve, path, av, environ);
		_exit(127);
	}
	close(pfd[1]);
	pfd[1] = -1;
	if (pid < 0)
		goto out;
	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status) ||
	    WSTOPSIG(status) != SIGTRAP)
		goto out;
	if (ptrace(PTRACE_GETREGS, pid, 0, &regs) != 0)
		goto out;
	sp = (unsigned long)regs.rsp;
	if (peek_word(pid, sp, &argc) || argc > 4096)
		goto out;
	/* argc, argv[argc] (including its NULL), envp[] and its NULL, auxv. */
	p = sp + sizeof(unsigned long);
	p += (argc + 1) * sizeof(unsigned long);
	for (i = 0; i < 4096; i++) {
		if (peek_word(pid, p, &val))
			goto out;
		p += sizeof(unsigned long);
		if (!val)
			break;
	}
	if (i == 4096)
		goto out;
	for (i = 0; i < 4096; i++) {
		unsigned long nv;

		if (peek_word(pid, p, &type) || peek_word(pid, p + 8, &val))
			goto out;
		if (!type)
			break;
		nv = val;
		if (type == AT_SECURE && patch == AUX_PATCH_SECURE)
			nv = 1;
		else if (type == AT_UID && patch == AUX_PATCH_UID)
			nv = val + 1;
		else if (type == AT_GID && patch == AUX_PATCH_GID)
			nv = val + 1;
		else if (type == AT_PHNUM && patch == AUX_PATCH_PHNUM)
			nv = val + 1;
		if (nv != val) {
			if (poke_word(pid, p + 8, nv))
				goto out;
			patched = 1;
		}
		p += 2 * sizeof(unsigned long);
	}
	if (i == 4096 || (patch != AUX_PATCH_NONE && !patched))
		goto out;
	if (ptrace(PTRACE_CONT, pid, 0, 0) != 0)
		goto out;
	for (;;) {
		if (waitpid(pid, &status, 0) < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (WIFEXITED(status)) {
			rc = WEXITSTATUS(status);
			break;
		}
		if (WIFSIGNALED(status)) {
			termsig = WTERMSIG(status);
			break;
		}
		if (!WIFSTOPPED(status))
			break;
		/* An exec stop (the loader re-exec'ing) is a SIGTRAP
		 * notification, not a signal to deliver. */
		{
			int sig = WSTOPSIG(status);
			if (sig == SIGTRAP)
				sig = 0;
			if (ptrace(PTRACE_CONT, pid, 0, sig) != 0)
				break;
		}
	}
out:
	if (pid > 0) {
		kill(pid, SIGKILL);
		while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
			;
	}
	if (pfd[0] >= 0) {
		ssize_t n = read(pfd[0], errbuf, errlen - 1);
		size_t off = n > 0 ? (size_t)n : 0;

		errbuf[off] = 0;
		if (termsig && off < errlen - 32)
			snprintf(errbuf + off, errlen - off, " (signal %d)",
				 termsig);
		close(pfd[0]);
	}
	return rc;
}

static size_t put_ehdr(unsigned char *buf, unsigned char class_,
		       unsigned char data, unsigned char version,
		       uint16_t type, uint16_t machine, uint64_t entry,
		       uint64_t phoff, uint16_t phentsize, uint16_t phnum)
{
	Elf64_Ehdr eh;

	memset(&eh, 0, sizeof eh);
	memcpy(eh.e_ident, ELFMAG, SELFMAG);
	eh.e_ident[EI_CLASS] = class_;
	eh.e_ident[EI_DATA] = data;
	eh.e_ident[EI_VERSION] = version;
	eh.e_ident[EI_OSABI] = ELFOSABI_SYSV;
	eh.e_type = type;
	eh.e_machine = machine;
	eh.e_version = EV_CURRENT;
	eh.e_entry = entry;
	eh.e_phoff = phoff;
	eh.e_ehsize = sizeof eh;
	eh.e_phentsize = phentsize;
	eh.e_phnum = phnum;
	memcpy(buf, &eh, sizeof eh);
	return sizeof eh;
}

static size_t put_phdr(unsigned char *buf, uint32_t type, uint32_t flags,
		       uint64_t offset, uint64_t vaddr, uint64_t filesz,
		       uint64_t memsz, uint64_t align)
{
	Elf64_Phdr ph;

	memset(&ph, 0, sizeof ph);
	ph.p_type = type;
	ph.p_flags = flags;
	ph.p_offset = offset;
	ph.p_vaddr = vaddr;
	ph.p_paddr = vaddr;
	ph.p_filesz = filesz;
	ph.p_memsz = memsz;
	ph.p_align = align;
	memcpy(buf, &ph, sizeof ph);
	return sizeof ph;
}

#define PH(n) ((uint64_t)(n) * sizeof(Elf64_Phdr))

static void write_case(const char *name, const unsigned char *data, size_t len)
{
	char path[1024];
	int fd;

	snprintf(path, sizeof path, "%s/%s", tmpdir, name);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	if (len && write(fd, data, len) != (ssize_t)len)
		CHECK(!"short write");
	close(fd);
	if (nwritten < (int)(sizeof written / sizeof written[0]))
		snprintf(written[nwritten++], sizeof written[0], "%s", name);
}

/* Run one hostile program through the loader, directly and with --verify. */
static void check_elf(const char *name)
{
	char path[1024];
	char *direct[] = { loadpath, path, NULL };
	char *verify[] = { loadpath, "--verify", path, NULL };
	int hang, sig, rc;

	snprintf(path, sizeof path, "%s/%s", tmpdir, name);

	rc = run_argv(direct, &hang, &sig);
	CHECK(!hang);
	CHECK(sig == 0);
	CHECK(rc > 0);	/* malformed input must not be accepted */

	rc = run_argv(verify, &hang, &sig);
	CHECK(!hang);
	CHECK(sig == 0);
	CHECK(rc == 0 || rc == 1);	/* --verify maps the result to 0/1 */
}

/* A kernel-accepted ET_EXEC whose PT_INTERP is the loader stub. */
static size_t build_interp_elf(unsigned char *buf, size_t cap)
{
	const char *interp = loadpath;
	size_t ilen = strlen(interp) + 1;
	size_t phoff = sizeof(Elf64_Ehdr);
	size_t ioff = phoff + PH(2);
	size_t total = ioff + ilen;

	if (total > cap)
		return 0;
	put_ehdr(buf, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		 EM_X86_64, 0x400078, phoff, sizeof(Elf64_Phdr), 2);
	put_phdr(buf + phoff, PT_LOAD, PF_R | PF_X, 0, 0x400000,
		 total, total, 0x1000);
	put_phdr(buf + phoff + PH(1), PT_INTERP, PF_R, ioff, 0,
		 ilen, ilen, 0);
	memcpy(buf + ioff, interp, ilen);
	return total;
}

/*
 * Synthetic preloader support.
 *
 * Wine's preloader is a static helper that the wine binary execs as the main
 * program.  It reserves Wine's address space, maps the wine binary and that
 * binary's PT_INTERP (the loader stub), rewrites the auxiliary vector to
 * describe both, shifts argv, and jumps to the stub.  /proc/self/exe stays
 * the preloader, so the auxv AT_PHDR no longer matches it -- the property
 * the stub uses to recognise the handoff.
 *
 * The probe below is the "wine binary" entry: it runs after the stub has
 * handed the already-mapped program to musl in place, and only checks that
 * AT_BASE now names a mapped ELF loader (musl).  It is written in assembly
 * so it can be copied verbatim into a crafted ELF without relocations; it
 * must not reference any data or libc function.
 */
#if defined(__x86_64__)
__asm__(
".text\n"
".globl g2m_preloader_probe\n"
".type g2m_preloader_probe,@function\n"
"g2m_preloader_probe:\n"
"	mov %rsp,%rsi\n"
"	mov (%rsi),%rcx\n"		/* argc */
"	lea 16(%rsi,%rcx,8),%rdx\n"	/* envp */
"1:	cmpq $0,(%rdx)\n"
"	je 2f\n"
"	add $8,%rdx\n"
"	jmp 1b\n"
"2:	add $8,%rdx\n"			/* auxv */
"3:	mov (%rdx),%rax\n"
"	test %rax,%rax\n"
"	je 9f\n"
"	cmpq $7,%rax\n"			/* AT_BASE */
"	je 4f\n"
"	add $16,%rdx\n"
"	jmp 3b\n"
"4:	mov 8(%rdx),%rax\n"
"	test %rax,%rax\n"
"	je 9f\n"
"	cmpl $0x464c457f,(%rax)\n"	/* ELF magic at AT_BASE */
"	jne 9f\n"
"	xor %edi,%edi\n"
"	jmp 5f\n"
"9:	mov $1,%edi\n"
"5:	mov $60,%eax\n"			/* exit */
"	syscall\n"
"	hlt\n"
".size g2m_preloader_probe,.-g2m_preloader_probe\n"
".globl g2m_preloader_probe_end\n"
"g2m_preloader_probe_end:\n");
extern const unsigned char g2m_preloader_probe[], g2m_preloader_probe_end[];

/* Build the synthetic preloader-like main program: ET_EXEC with one
 * fixed-address PT_LOAD at 0x400000, PT_PHDR, PT_INTERP pointing at the
 * loader stub, and a minimal PT_DYNAMIC (a one-entry hash table, a symbol
 * table and a string table, since musl's dladdr() walks the main program's
 * symbols).  The entry is the probe.  A PT_NULL entry pads the program
 * header table so an auxv AT_PHNUM one larger than the file's e_phnum is
 * still safe to parse. */
static size_t build_preloader_elf(unsigned char *buf, size_t cap)
{
	enum { NPH = 5 };
	const char *interp = loadpath;
	size_t ilen = strlen(interp) + 1;
	size_t phoff = sizeof(Elf64_Ehdr);
	size_t ioff = phoff + NPH * sizeof(Elf64_Phdr);
	size_t hoff = (ioff + ilen + 7) & ~(size_t)7;
	size_t soff = hoff + 4 * sizeof(uint32_t);
	size_t symoff = (soff + 1 + 7) & ~(size_t)7;
	size_t doff = (symoff + sizeof(Elf64_Sym) + 7) & ~(size_t)7;
	size_t dend = doff + 8 * sizeof(Elf64_Sxword);
	size_t coff = (dend + 15) & ~(size_t)15;
	size_t clen = (size_t)(g2m_preloader_probe_end - g2m_preloader_probe);
	size_t total = (coff + clen + 0xfff) & ~(size_t)0xfff;
	Elf64_Sxword *dyn;

	if (total > cap)
		return 0;
	memset(buf, 0, total);
	put_ehdr(buf, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		 EM_X86_64, 0x400000 + coff, phoff, sizeof(Elf64_Phdr), NPH);
	put_phdr(buf + phoff + PH(0), PT_LOAD, PF_R | PF_X, 0, 0x400000,
		 total, total, 0x1000);
	put_phdr(buf + phoff + PH(1), PT_PHDR, PF_R, phoff,
		 0x400000 + phoff, NPH * sizeof(Elf64_Phdr),
		 NPH * sizeof(Elf64_Phdr), 8);
	put_phdr(buf + phoff + PH(2), PT_INTERP, PF_R, ioff,
		 0x400000 + ioff, ilen, ilen, 1);
	put_phdr(buf + phoff + PH(3), PT_DYNAMIC, PF_R, doff,
		 0x400000 + doff, dend - doff, dend - doff, 8);
	put_phdr(buf + phoff + PH(4), PT_NULL, 0, 0, 0, 0, 0, 0);
	memcpy(buf + ioff, interp, ilen);
	{	/* nbucket, nchain, bucket[0], chain[0] */
		uint32_t hash[4] = { 1, 1, 0, 0 };
		memcpy(buf + hoff, hash, sizeof hash);
	}
	dyn = (Elf64_Sxword *)(buf + doff);
	*dyn++ = DT_HASH;   *dyn++ = 0x400000 + hoff;
	*dyn++ = DT_STRTAB; *dyn++ = 0x400000 + soff;
	*dyn++ = DT_SYMTAB; *dyn++ = 0x400000 + symoff;
	*dyn++ = DT_NULL;   *dyn++ = 0;
	memcpy(buf + coff, g2m_preloader_probe, clen);
	return total;
}

/* Run the synthetic preloader twice: as a plain interpreter invocation
 * (control: the stub re-execs the program as a command, AT_BASE is 0 and
 * the probe fails) and with AT_PHNUM patched under ptrace so the auxv no
 * longer matches /proc/self/exe (the preloader handoff: the stub must
 * continue into musl in place, leaving AT_BASE pointing at musl). */
static void check_preloader_handoff(void)
{
	unsigned char b[8192];
	char path[1024], err[512];
	const char *libdir = getenv("G2M_LIBDIR");
	size_t n = build_preloader_elf(b, sizeof b);
	int fd, rc, hang, sig;

	if (!libdir || !*libdir)
		libdir = shimdir;
	if (!n) {
		CHECK(!"preloader ELF does not fit");
		return;
	}
	snprintf(path, sizeof path, "%s/preloader-like", tmpdir);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	CHECK(write(fd, b, n) == (ssize_t)n);
	close(fd);
	CHECK(chmod(path, 0755) == 0);

	{
		char *av[] = { path, NULL };
		rc = run_argv(av, &hang, &sig);
		CHECK(!hang);
		CHECK(sig == 0);
		CHECK(rc == 1);
	}

	rc = run_auxv_patched(AUX_PATCH_PHNUM, path, libdir, err, sizeof err);
	CHECK(rc == 0);
	if (rc != 0)
		fprintf(stderr, "preloader handoff: rc=%d stderr=%s\n", rc, err);
	unlink(path);
}
#else
static void check_preloader_handoff(void) { }
#endif

/* A valid program reachable only through a 4095-byte path: readlink of
 * /proc/self/exe must fill PATH_MAX without being mistaken for truncation.
 * The old buffer check rejected the maximum legal path with
 * "cannot resolve /proc/self/exe". */
static void check_long_path(const unsigned char *elf, size_t len)
{
	char cwd[1024], abs[4096], comp[201], fname[256], err[512];
	int depth = 0, i, pfd[2] = { -1, -1 }, status = 0;
	pid_t pid;
	ssize_t got;
	size_t need;

	if (!getcwd(cwd, sizeof cwd) || chdir(tmpdir) != 0)
		return;
	snprintf(abs, sizeof abs, "%s", tmpdir);
	memset(comp, 'd', 200);
	comp[200] = 0;
	while (4095 - (strlen(abs) + 1) > 255) {
		if (mkdir(comp, 0755) != 0 || chdir(comp) != 0)
			break;
		strcat(abs, "/");
		strcat(abs, comp);
		depth++;
	}
	need = 4095 - strlen(abs) - 1;
	if (need < 1 || need > 255)
		goto cleanup;
	memset(fname, 'f', need);
	fname[need] = 0;
	{
		int fd = open(fname, O_WRONLY | O_CREAT | O_TRUNC, 0755);
		CHECK(fd >= 0);
		if (fd >= 0) {
			CHECK(write(fd, elf, len) == (ssize_t)len);
			close(fd);
		}
	}
	strcat(abs, "/");
	strcat(abs, fname);
	CHECK(strlen(abs) == 4095);
	if (pipe(pfd) != 0)
		goto cleanup;
	pid = fork();
	if (pid == 0) {
		char *av[] = { abs, NULL };
		close(pfd[0]);
		dup2(pfd[1], 2);
		close(pfd[1]);
		syscall(SYS_execve, abs, av, environ);
		_exit(127);
	}
	close(pfd[1]);
	pfd[1] = -1;
	if (pid > 0) {
		CHECK(!wait_timeout(pid, &status));
		CHECK(!WIFSIGNALED(status));
		got = read(pfd[0], err, sizeof err - 1);
		err[got > 0 ? got : 0] = 0;
		CHECK(strstr(err, "cannot resolve /proc/self/exe") == NULL);
	}
	unlink(fname);
cleanup:
	if (pfd[0] >= 0)
		close(pfd[0]);
	for (i = 0; i < depth; i++) {
		if (chdir("..") != 0)
			break;
		rmdir(comp);
	}
	(void)chdir(cwd);
}

/*
 * Preload policy tests.
 *
 * A synthetic program ELF carries DT_NEEDED names, a policy directory
 * stands in for G2M_LIBDIR (holding the shim and dummy vendor DSOs), and
 * G2M_MUSL_LOADER points at /bin/true so nothing is actually loaded.
 * G2M_DEBUG prints the final preload list on stderr, and that line is what
 * the assertions inspect.
 */
static int write_file(const char *path, const void *data, size_t len,
		      mode_t mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);

	if (fd < 0)
		return -1;
	if (len && write(fd, data, len) != (ssize_t)len) {
		close(fd);
		return -1;
	}
	return close(fd);
}

static void dummy_lib(const char *dir, const char *name)
{
	char path[2048];

	snprintf(path, sizeof path, "%s/%s", dir, name);
	CHECK(write_file(path, "", 0, 0644) == 0);
}

static void remove_lib(const char *dir, const char *name)
{
	char path[2048];

	snprintf(path, sizeof path, "%s/%s", dir, name);
	unlink(path);
}

/* A minimal ET_EXEC with a PT_LOAD, a PT_DYNAMIC and DT_NEEDED entries. */
static size_t build_needed_elf(unsigned char *buf, size_t cap,
			       const char *const *needed, size_t nneeded)
{
	size_t phoff = sizeof(Elf64_Ehdr);
	size_t doff = (phoff + PH(2) + 7) & ~(size_t)7;
	size_t dynsz = (nneeded + 3) * sizeof(Elf64_Dyn);
	size_t soff = (doff + dynsz + 7) & ~(size_t)7;
	size_t strsz = 1, i, off = 1;
	Elf64_Dyn *dyn;

	for (i = 0; i < nneeded; i++)
		strsz += strlen(needed[i]) + 1;
	if (soff + strsz > cap)
		return 0;
	memset(buf, 0, soff + strsz);
	put_ehdr(buf, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		 EM_X86_64, 0x400000, phoff, sizeof(Elf64_Phdr), 2);
	put_phdr(buf + phoff, PT_LOAD, PF_R, 0, 0x400000,
		 soff + strsz, soff + strsz, 0x1000);
	put_phdr(buf + phoff + PH(1), PT_DYNAMIC, PF_R, doff, 0x400000 + doff,
		 dynsz, dynsz, 8);
	dyn = (Elf64_Dyn *)(buf + doff);
	for (i = 0; i < nneeded; i++) {
		dyn->d_tag = DT_NEEDED;
		dyn->d_un.d_val = off;
		dyn++;
		memcpy(buf + soff + off, needed[i], strlen(needed[i]) + 1);
		off += strlen(needed[i]) + 1;
	}
	dyn->d_tag = DT_STRTAB;
	dyn->d_un.d_ptr = 0x400000 + soff;
	dyn++;
	dyn->d_tag = DT_STRSZ;
	dyn->d_un.d_val = strsz;
	dyn++;
	dyn->d_tag = DT_NULL;
	dyn->d_un.d_val = 0;
	return soff + strsz;
}

/* Run the loader with a controlled environment, capturing stderr. */
static int run_loader_capture(char *const argv[], const char *libdir,
			      const char *conf, const char *ld_preload,
			      char *err, size_t errlen)
{
	int pfd[2], status = 0;
	pid_t pid;
	ssize_t n;
	size_t off = 0;

	err[0] = 0;
	if (pipe(pfd) != 0)
		return -1;
	pid = fork();
	if (pid == 0) {
		close(pfd[0]);
		if (pfd[1] != 2) {
			dup2(pfd[1], 2);
			close(pfd[1]);
		}
		setenv("G2M_DEBUG", "1", 1);
		setenv("G2M_LIBDIR", libdir, 1);
		setenv("G2M_MUSL_LOADER", "/bin/true", 1);
		unsetenv("LD_LIBRARY_PATH");
		if (conf)
			setenv("G2M_PRELOAD_CONF", conf, 1);
		else
			unsetenv("G2M_PRELOAD_CONF");
		if (ld_preload)
			setenv("LD_PRELOAD", ld_preload, 1);
		else
			unsetenv("LD_PRELOAD");
		execv(loadpath, argv);
		_exit(127);
	}
	close(pfd[1]);
	if (pid < 0) {
		close(pfd[0]);
		return -1;
	}
	if (wait_timeout(pid, &status)) {
		close(pfd[0]);
		return -2;
	}
	while (off + 1 < errlen &&
	       (n = read(pfd[0], err + off, errlen - 1 - off)) > 0)
		off += (size_t)n;
	err[off] = 0;
	close(pfd[0]);
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Copy the "preload: ..." debug line out of the captured stderr. */
static int get_preload_list(const char *err, char *out, size_t outlen)
{
	const char *p = strstr(err, "preload: ");
	size_t n = 0;

	out[0] = 0;
	if (!p)
		return 0;
	p += strlen("preload: ");
	while (*p && *p != '\n' && n + 1 < outlen)
		out[n++] = *p++;
	out[n] = 0;
	return 1;
}

/* Count entries whose basename is NAME in a ':'-separated preload list. */
static int preload_count(const char *list, const char *name)
{
	size_t nl = strlen(name);
	int count = 0;

	while (list && *list) {
		const char *end = strchr(list, ':');
		size_t len = end ? (size_t)(end - list) : strlen(list);
		const char *base = list;
		size_t i;

		for (i = 0; i < len; i++)
			if (list[i] == '/')
				base = list + i + 1;
		if ((size_t)(list + len - base) == nl &&
		    !memcmp(base, name, nl))
			count++;
		list = end ? end + 1 : NULL;
	}
	return count;
}

static void check_preload_policy(void)
{
	char pdir[1024], alt[1024], spaced[1024], conf[1024], prog[1024], err[8192];
	char list[8192], conftext[2048];
	unsigned char b[4096];
	static const char *const gl_egl[] = { "libGL.so.1", "libEGL.so.1" };
	static const char *const gl_only[] = { "libGL.so.1" };
	static const char *const foo_only[] = { "libfoo.so.1" };
	char *run[5];
	size_t n, off;
	int rc;

	if (access("/bin/true", X_OK) != 0) {
		fprintf(stderr, "SKIP: /bin/true unavailable\n");
		return;
	}
	snprintf(pdir, sizeof pdir, "%s/policy", tmpdir);
	snprintf(alt, sizeof alt, "%s/alt", tmpdir);
	snprintf(spaced, sizeof spaced, "%s/with space", tmpdir);
	snprintf(conf, sizeof conf, "%s/preload.conf", tmpdir);
	snprintf(prog, sizeof prog, "%s/needed-elf", tmpdir);
	CHECK(mkdir(pdir, 0755) == 0);
	CHECK(mkdir(alt, 0755) == 0);
	{
		char shim[2048];

		snprintf(shim, sizeof shim, "%s/libglibc2musl.so.1", pdir);
		CHECK(write_file(shim, "", 0, 0644) == 0);
	}
	dummy_lib(pdir, "libGLX_mesa.so.0");
	dummy_lib(pdir, "libEGL_mesa.so.0");
	dummy_lib(pdir, "libgallium-1.0.so");
	dummy_lib(pdir, "libcustom.so.1");
	dummy_lib(alt, "libcustom.so.1");
	run[0] = loadpath;
	run[1] = prog;
	run[2] = NULL;

	/* Built-in defaults for libGL.so.1 + libEGL.so.1, no config file. */
	n = build_needed_elf(b, sizeof b, gl_egl, 2);
	CHECK(n > 0);
	CHECK(write_file(prog, b, n, 0755) == 0);
	rc = run_loader_capture(run, pdir, "/nonexistent-g2m-preload.conf",
				NULL, err, sizeof err);
	CHECK(rc == 0);
	CHECK(get_preload_list(err, list, sizeof list));
	CHECK(preload_count(list, "libglibc2musl.so.1") == 1);
	CHECK(preload_count(list, "libGLX_mesa.so.0") == 1);
	CHECK(preload_count(list, "libEGL_mesa.so.0") == 1);
	CHECK(preload_count(list, "libgallium-1.0.so") == 1);
	{
		char *s = strstr(list, "libglibc2musl.so.1");
		char *v = strstr(list, "libGLX_mesa.so.0");
		char *e = strstr(list, "libEGL_mesa.so.0");
		char *g = strstr(list, "libgallium-1.0.so");

		CHECK(s && v && e && g && s < v && v < e && e < g);
	}

	/* libGL only: no EGL vendor lib.  A matching inherited preload is
	 * not duplicated, and policy libs precede inherited LD_PRELOAD. */
	n = build_needed_elf(b, sizeof b, gl_only, 1);
	CHECK(write_file(prog, b, n, 0755) == 0);
	rc = run_loader_capture(run, pdir, conf,
				"libgallium-1.0.so:libinherited.so.1",
				err, sizeof err);
	CHECK(rc == 0);
	CHECK(get_preload_list(err, list, sizeof list));
	CHECK(preload_count(list, "libGLX_mesa.so.0") == 1);
	CHECK(preload_count(list, "libEGL_mesa.so.0") == 0);
	CHECK(preload_count(list, "libgallium-1.0.so") == 1);
	{
		char *v = strstr(list, "libGLX_mesa.so.0");
		char *i = strstr(list, "libinherited.so.1");

		CHECK(v && i && v < i);
	}

	/* An unresolvable candidate is skipped, not injected. */
	remove_lib(pdir, "libGLX_mesa.so.0");
	rc = run_loader_capture(run, pdir, conf, NULL, err, sizeof err);
	CHECK(rc == 0);
	CHECK(get_preload_list(err, list, sizeof list));
	CHECK(preload_count(list, "libGLX_mesa.so.0") == 0);
	CHECK(preload_count(list, "libgallium-1.0.so") == 1);
	dummy_lib(pdir, "libGLX_mesa.so.0");

	/* Valid config rule plus malformed/hostile lines that must not
	 * reach the preload list (bad separators, extra tokens, dot names,
	 * comments, missing files and an over-long line). */
	off = (size_t)snprintf(conftext, sizeof conftext,
		"# comment\n"
		"needed libfoo.so -> preload libcustom.so.1\n"
		"needed libfoo.so -> preload ../evil.so\n"
		"needed libfoo.so -> preload bad:name.so\n"
		"needed libfoo.so -> preload bad name.so\n"
		"needed libfoo.so -> preload .\n"
		"needed libfoo.so -> preload ..\n"
		"needed libfoo.so -> preload\n"
		"preload libwrong.so.1\n"
		"needed libfoo.so preload libwrong2.so.1\n"
		"needed libfoo.so -> preload libextra.so.1 trailing\n"
		"needed libfoo.so -> preload libmissing.so.1\n"
		"needed libfoo.so -> preload libtoolong.so.1 ");
	while (off + 1 < sizeof conftext && off < 1500)
		conftext[off++] = 'A';
	conftext[off++] = '\n';
	conftext[off] = 0;
	CHECK(write_file(conf, conftext, off, 0644) == 0);
	n = build_needed_elf(b, sizeof b, foo_only, 1);
	CHECK(write_file(prog, b, n, 0755) == 0);
	rc = run_loader_capture(run, pdir, conf, NULL, err, sizeof err);
	CHECK(rc == 0);
	CHECK(get_preload_list(err, list, sizeof list));
	CHECK(preload_count(list, "libcustom.so.1") == 1);
	CHECK(strstr(list, "evil") == NULL);
	CHECK(strstr(list, "bad") == NULL);
	CHECK(strstr(list, "libwrong") == NULL);
	CHECK(strstr(list, "libextra") == NULL);
	CHECK(strstr(list, "libmissing") == NULL);
	CHECK(strstr(list, "libtoolong") == NULL);

	/* An empty G2M_PRELOAD_CONF disables the file: defaults only. */
	rc = run_loader_capture(run, pdir, "", NULL, err, sizeof err);
	CHECK(rc == 0);
	CHECK(get_preload_list(err, list, sizeof list));
	CHECK(preload_count(list, "libcustom.so.1") == 0);

	/* Rules resolve on the library path the stub passes on, and only
	 * there: --library-path reaches the alternate directory, without
	 * it the same rule finds nothing. */
	remove_lib(pdir, "libcustom.so.1");
	run[1] = "--library-path";
	run[2] = alt;
	run[3] = prog;
	run[4] = NULL;
	rc = run_loader_capture(run, pdir, conf, NULL, err, sizeof err);
	CHECK(rc == 0);
	CHECK(get_preload_list(err, list, sizeof list));
	CHECK(preload_count(list, "libcustom.so.1") == 1);
	/* A library search directory may contain spaces, but a full path
	   from it cannot be represented as one musl preload entry. */
	if (rename(alt, spaced) == 0) {
		run[2] = spaced;
		rc = run_loader_capture(run, pdir, conf, NULL, err, sizeof err);
		CHECK(rc == 0);
		CHECK(get_preload_list(err, list, sizeof list));
		CHECK(preload_count(list, "libcustom.so.1") == 0);
		CHECK(rename(spaced, alt) == 0);
	} else {
		CHECK(0);
	}
	run[1] = prog;
	run[2] = NULL;
	rc = run_loader_capture(run, pdir, conf, NULL, err, sizeof err);
	CHECK(rc == 0);
	CHECK(get_preload_list(err, list, sizeof list));
	CHECK(preload_count(list, "libcustom.so.1") == 0);

	remove_lib(pdir, "libGLX_mesa.so.0");
	remove_lib(pdir, "libEGL_mesa.so.0");
	remove_lib(pdir, "libgallium-1.0.so");
	remove_lib(alt, "libcustom.so.1");
	{
		char shim[2048];

		snprintf(shim, sizeof shim, "%s/libglibc2musl.so.1", pdir);
		unlink(shim);
	}
	unlink(conf);
	unlink(prog);
	rmdir(pdir);
	rmdir(alt);
}

int main(void)
{
	unsigned char b[8192];
	const char *tmp = getenv("TMPDIR");
	const char *env_loader = getenv("G2M_TEST_INTERP");
	const char *build = getenv("BUILD");
	const char *libdir = getenv("G2M_LIBDIR");
	size_t n;
	int hang, sig, rc;
	char *argv0[] = { (char *)"", "--help", NULL };
	char *verify_loader[] = { loadpath, "--verify", loadpath, NULL };
	char *no_args[] = { loadpath, NULL };

	if (env_loader && *env_loader)
		snprintf(loadpath, sizeof loadpath, "%s", env_loader);
	else if (build && *build)
		snprintf(loadpath, sizeof loadpath,
			 "%s/ld-linux-x86-64.so.2", build);
	else if (libdir && *libdir) {
		snprintf(loadpath, sizeof loadpath, "%s", libdir);
		n = strlen(loadpath);
		if (n > 4 && !strcmp(loadpath + n - 4, "/lib"))
			loadpath[n - 4] = 0;
		strncat(loadpath, "/ld-linux-x86-64.so.2",
			sizeof loadpath - strlen(loadpath) - 1);
	} else
		return 77;

	if (access(loadpath, X_OK) != 0) {
		fprintf(stderr, "SKIP: loader stub not built: %s\n", loadpath);
		return 77;
	}
	if (!libdir || !*libdir) {
		snprintf(shimdir, sizeof shimdir, "%s", loadpath);
		{
			char *slash = strrchr(shimdir, '/');
			if (slash)
				*slash = 0;
		}
		strncat(shimdir, "/lib",
			sizeof shimdir - strlen(shimdir) - 1);
		setenv("G2M_LIBDIR", shimdir, 1);
	}

	snprintf(tmpdir, sizeof tmpdir, "%s/loader-hostile-XXXXXX",
		 tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(tmpdir)) {
		perror("mkdtemp");
		return 1;
	}

	/* Header damage. */
	put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		 EM_X86_64, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr), 0);
	write_case("empty", b, 0);
	write_case("truncated-header", b, 32);

	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, 0, 0x10000, sizeof(Elf64_Phdr), 1);
	n += put_phdr(b + n, PT_LOAD, PF_R | PF_X, 0, 0x400000,
		      0x100, 0x100, 0x1000);
	write_case("phoff-past-eof", b, n);

	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr),
		    0xffff);
	n += put_phdr(b + n, PT_LOAD, PF_R | PF_X, 0, 0x400000,
		      0x100, 0x100, 0x1000);
	write_case("phnum-huge", b, n);

	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, 0, sizeof(Elf64_Ehdr), 32, 1);
	n += put_phdr(b + n, PT_LOAD, PF_R | PF_X, 0, 0x400000,
		      0x100, 0x100, 0x1000);
	write_case("phentsize-small", b, n);

	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr), 1);
	n += put_phdr(b + n, PT_LOAD, PF_R | PF_X, 0, 0x400000,
		      ~(uint64_t)0, ~(uint64_t)0, 0x1000);
	write_case("load-huge", b, n);

	/* PT_INTERP damage: no terminator, then an absurd length. */
	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr), 1);
	n += put_phdr(b + n, PT_INTERP, PF_R, sizeof(Elf64_Ehdr) + PH(1),
		      0, 8, 8, 0);
	memcpy(b + n, "/lib64/l", 8);
	n += 8;
	write_case("interp-no-nul", b, n);

	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr), 1);
	n += put_phdr(b + n, PT_INTERP, PF_R, sizeof(Elf64_Ehdr) + PH(1),
		      0, 0xffffffff, 0xffffffff, 0);
	memcpy(b + n, "/lib64/ld-linux-x86-64.so.2", 27);
	n += 27;
	write_case("interp-huge-len", b, n);

	/* PT_DYNAMIC pointing at garbage. */
	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr), 1);
	n += put_phdr(b + n, PT_DYNAMIC, PF_R, sizeof(Elf64_Ehdr) + PH(1),
		      0x400000, 0x1000, 0x1000, 8);
	memset(b + n, 0xa5, 512);
	n += 512;
	write_case("dynamic-garbage", b, n);

	/* e_ident / machine mismatches. */
	n = put_ehdr(b, ELFCLASS32, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr), 0);
	write_case("class-32", b, n);
	n = put_ehdr(b, ELFCLASS64, ELFDATA2MSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr), 0);
	write_case("data-big-endian", b, n);
	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, 0, ET_EXEC,
		    EM_X86_64, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr), 0);
	write_case("ident-version-0", b, n);
	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_386, 0, sizeof(Elf64_Ehdr), sizeof(Elf64_Phdr), 0);
	write_case("machine-386", b, n);

	n = put_ehdr(b, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_EXEC,
		    EM_X86_64, ~(uint64_t)0, sizeof(Elf64_Ehdr),
		    sizeof(Elf64_Phdr), 1);
	n += put_phdr(b + n, PT_LOAD, PF_R | PF_X, 0, 0x400000,
		      0x100, 0x100, 0x1000);
	write_case("entry-huge", b, n);

	{
		static const char *const names[] = {
			"empty", "truncated-header", "phoff-past-eof",
			"phnum-huge", "phentsize-small", "load-huge",
			"interp-no-nul", "interp-huge-len", "dynamic-garbage",
			"class-32", "data-big-endian", "ident-version-0",
			"machine-386", "entry-huge"
		};
		size_t i;
		for (i = 0; i < sizeof names / sizeof names[0]; i++)
			check_elf(names[i]);
	}

	/* Interpreter entry with argc == 0 (execve with a NULL argv). */
	n = build_interp_elf(b, sizeof b);
	if (n) {
		char path[1024];
		char orig[1024];
		int fd;

		snprintf(path, sizeof path, "%s/interp-argv-null", tmpdir);
		fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
		CHECK(fd >= 0);
		if (fd >= 0) {
			CHECK(write(fd, b, n) == (ssize_t)n);
			close(fd);
		}
		CHECK(chmod(path, 0755) == 0);
		strcpy(orig, loadpath);
		strcpy(loadpath, path);
		rc = run_raw(NULL, &hang, &sig);
		strcpy(loadpath, orig);
		CHECK(!hang);
		CHECK(sig == 0);
		CHECK(rc > 0);
		unlink(path);
		check_long_path(b, n);
	}

	/* AT_SECURE cannot be forged through execve, but it is only an auxv
	 * entry on the initial stack: patch it under ptrace (and likewise
	 * AT_UID/AT_GID to drive the uid/gid-mismatch rule).  In secure mode
	 * the loader must refuse before reading G2M_LIBDIR, so a bogus
	 * G2M_LIBDIR must yield the secure error, not "cannot read".  The
	 * unpatched run is the control proving the bad dir is honoured
	 * normally. */
	{
		char path[1024], badlib[1024], err[512];
		int fd, rc_none, rc_secure, rc_uid, rc_gid;

		n = build_interp_elf(b, sizeof b);
		if (n) {
			snprintf(path, sizeof path, "%s/interp-secure", tmpdir);
			fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
			CHECK(fd >= 0);
		} else {
			fd = -1;
		}
		if (fd >= 0) {
			CHECK(write(fd, b, n) == (ssize_t)n);
			close(fd);
			CHECK(chmod(path, 0755) == 0);
			snprintf(badlib, sizeof badlib, "%s/no-such-libdir",
				 tmpdir);

			rc_none = run_auxv_patched(AUX_PATCH_NONE, path, badlib,
						   err, sizeof err);
			if (rc_none < 0) {
				fprintf(stderr, "SKIP: ptrace unavailable\n");
			} else {
				CHECK(rc_none == 127);
				CHECK(strstr(err, "cannot read") != NULL);

				rc_secure = run_auxv_patched(AUX_PATCH_SECURE,
							     path, badlib, err,
							     sizeof err);
				CHECK(rc_secure == 127);
				CHECK(strstr(err,
					     "secure execution is not supported")
				      != NULL);

				rc_uid = run_auxv_patched(AUX_PATCH_UID, path,
							  badlib, err,
							  sizeof err);
				CHECK(rc_uid == 127);
				CHECK(strstr(err,
					     "secure execution is not supported")
				      != NULL);

				rc_gid = run_auxv_patched(AUX_PATCH_GID, path,
							  badlib, err,
							  sizeof err);
				CHECK(rc_gid == 127);
				CHECK(strstr(err,
					     "secure execution is not supported")
				      != NULL);
			}
			unlink(path);
		}
	}

	check_preloader_handoff();
	check_preload_policy();

	/* argv[0] == "" with --help must not crash. */
	rc = run_argv(argv0, &hang, &sig);
	CHECK(!hang);
	CHECK(sig == 0);
	CHECK(rc == 0);

	/* No program at all: usage, not a crash. */
	rc = run_argv(no_args, &hang, &sig);
	CHECK(!hang);
	CHECK(sig == 0);
	CHECK(rc == 1);

	/* --verify must still report 0/1 when SIGCHLD is inherited as
	 * SIG_IGN: the loader has to reset it before forking. */
	{
		pid_t pid = fork();
		int status = 0;

		if (pid == 0) {
			int fd = open("/dev/null", O_WRONLY);
			if (fd >= 0) {
				dup2(fd, 1);
				dup2(fd, 2);
				if (fd > 2)
					close(fd);
			}
			signal(SIGCHLD, SIG_IGN);
			execv(loadpath, verify_loader);
			_exit(127);
		}
		CHECK(pid > 0);
		if (pid > 0) {
			CHECK(!wait_timeout(pid, &status));
			CHECK(WIFEXITED(status));
			if (WIFEXITED(status))
				CHECK(WEXITSTATUS(status) == 0 ||
				      WEXITSTATUS(status) == 1);
		}
	}

	/* G2M_MUSL_LOADER naming the interpreter program itself made the
	 * stub re-exec itself forever when entered through PT_INTERP.  It
	 * must be refused promptly instead. */
	if (n) {
		char path[1024];
		pid_t pid;
		int status = 0, fd;

		snprintf(path, sizeof path, "%s/interp-self", tmpdir);
		fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
		CHECK(fd >= 0);
		if (fd >= 0) {
			CHECK(write(fd, b, n) == (ssize_t)n);
			close(fd);
		}
		CHECK(chmod(path, 0755) == 0);
		pid = fork();
		if (pid == 0) {
			char *av[] = { path, NULL };
			fd = open("/dev/null", O_WRONLY);
			if (fd >= 0) {
				dup2(fd, 1);
				dup2(fd, 2);
				if (fd > 2)
					close(fd);
			}
			setenv("G2M_MUSL_LOADER", path, 1);
			syscall(SYS_execve, path, av, environ);
			_exit(127);
		}
		CHECK(pid > 0);
		if (pid > 0) {
			CHECK(!wait_timeout(pid, &status));
			CHECK(WIFEXITED(status));
			if (WIFEXITED(status))
				CHECK(WEXITSTATUS(status) != 0);
		}
		unlink(path);
	}

	{
		int i;
		for (i = 0; i < nwritten; i++) {
			char path[sizeof tmpdir + sizeof written[0] + 2];
			size_t l = strlen(tmpdir);
			memcpy(path, tmpdir, l);
			path[l] = '/';
			strcpy(path + l + 1, written[i]);
			unlink(path);
		}
		rmdir(tmpdir);
	}

	if (failures)
		fprintf(stderr, "loader_hostile: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
