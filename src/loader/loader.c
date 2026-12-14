/*
 * glibc2musl loader stub
 *
 * Installed as /lib64/ld-linux-x86-64.so.2 (or the architecture's glibc
 * interpreter path).  It translates glibc loader invocation into musl's
 * loader invocation and preloads the compatibility shim.
 *
 * Copyright (c) 2026 glibc2musl contributors
 * Notice added 2026-12-06.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later OR MIT
 *
 * glibc2musl is distributed under the GNU Lesser General Public License,
 * version 3 or later (LGPL-3.0-or-later).  This file is also made available
 * under the MIT License reproduced below.  Both grants apply; the MIT
 * permission is not removed or restricted.  See THIRD_PARTY_NOTICES.md in
 * the source root.
 *
 * MIT License
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * The loader is x86-64 Linux LP64 or i386 Linux ILP32: it reads the target's
 * ELF program headers through ElfW and passes the target's auxv/register
 * assumptions to musl's loader.  Keep this check self-contained (this file
 * does not include "g2m.h") and before any system header so a wrong-target
 * build fails with this message.
 */
#if !defined(__linux__)
# error "glibc2musl loader supports only Linux targets (__linux__ is not defined)"
#elif !defined(__x86_64__) && !defined(__i386__)
# error "glibc2musl loader supports only x86-64 targets and i386 (__x86_64__ and __i386__ are not defined)"
#elif defined(__x86_64__) && !defined(__LP64__)
# error "glibc2musl loader supports only the LP64 data model (__LP64__ is not defined)"
#endif

#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>

#ifndef G2M_LIBDIR
#define G2M_LIBDIR "/usr/lib/glibc2musl"
#endif
#ifndef G2M_MUSL_LOADER
#if defined(__i386__)
#define G2M_MUSL_LOADER "/lib/ld-musl-i386.so.1"
#else
#define G2M_MUSL_LOADER "/lib/ld-musl-x86_64.so.1"
#endif
#endif
#define SHIM_NAME "libglibc2musl.so.1"
#define PRELOAD_CONF "/etc/glibc2musl/preload.conf"

extern const ElfW(Ehdr) __ehdr_start;

/*
 * Set when running as another program's PT_INTERP: AT_PHDR and friends
 * then describe that program, not us, which breaks musl's static-PIE
 * TLS setup.  __wrap___libc_start_main rewrites them to describe us;
 * it needs -Wl,--wrap=__libc_start_main (see Makefile).
 */
static int run_as_interp;

/*
 * The original AT_PHDR/AT_PHENT/AT_PHNUM, saved before the rewrite below.
 * When a prelink-style preloader (Wine's) is in charge, it maps the real
 * program itself and these describe that program, not /proc/self/exe.
 */
static unsigned long interp_phdr, interp_phent, interp_phnum;

int __wrap___libc_start_main(int (*)(int, char **, char **), int, char **,
	void (*)(void), void (*)(void), void (*)(void));
int __real___libc_start_main(int (*)(int, char **, char **), int, char **,
	void (*)(void), void (*)(void), void (*)(void));

__attribute__((no_stack_protector))
int __wrap___libc_start_main(int (*main_fn)(int, char **, char **), int argc,
	char **argv, void (*init)(void), void (*fini)(void), void (*ldso)(void))
{
	char **envp = argv + argc + 1;
	size_t *auxv;

	while (*envp) envp++;
	for (auxv = (size_t *)(envp + 1); auxv[0]; auxv += 2)
		if (auxv[0] == AT_BASE && auxv[1]) run_as_interp = 1;
	if (run_as_interp)
		for (auxv = (size_t *)(envp + 1); auxv[0]; auxv += 2) {
			if (auxv[0] == AT_PHDR) {
				interp_phdr = auxv[1];
				auxv[1] = (size_t)&__ehdr_start + __ehdr_start.e_phoff;
			} else if (auxv[0] == AT_PHENT) {
				interp_phent = auxv[1];
				auxv[1] = __ehdr_start.e_phentsize;
			} else if (auxv[0] == AT_PHNUM) {
				interp_phnum = auxv[1];
				auxv[1] = __ehdr_start.e_phnum;
			}
		}
	return __real___libc_start_main(main_fn, argc, argv, init, fini, ldso);
}

static void eprint(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fputs("glibc2musl: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

/* getauxval() returning 0 cannot distinguish a zero value from a missing
 * entry, so clear errno first: musl sets ENOENT for a missing type. */
static int auxv_value(unsigned long type, unsigned long *val)
{
	errno = 0;
	*val = getauxval(type);
	return errno == 0;
}

static char *concat3(const char *a, const char *b, const char *c);

/*
 * In-place handoff for prelink-style preloaders (Wine's wine{64,}-preloader).
 *
 * Wine's preloader is exec'd as the main program even though it is a static
 * helper with no PT_INTERP of its own.  It reserves Wine's address space at
 * fixed addresses, maps the real wine binary and that binary's ELF
 * interpreter (us), then rewrites the auxiliary vector to describe the wine
 * binary (AT_PHDR/AT_ENTRY) and the interpreter (AT_BASE), shifts argv, and
 * jumps to our entry point.  It expects the interpreter to keep running in
 * that address space as if the kernel had set it up.
 *
 * Re-exec'ing /proc/self/exe (which is the preloader) would run the
 * preloader a second time with the shifted argv and discard every
 * reservation it made, so when the auxiliary vector describes a program
 * other than /proc/self/exe we instead map musl's loader into the existing
 * address space and enter it as the interpreter of that program: musl then
 * loads the wine binary's dependencies, applies its relocations, and jumps
 * to AT_ENTRY, exactly as it would for a normal interpreter invocation.
 */

/* Auxiliary vector of the initial stack: argc, argv, envp, then the pairs. */
static size_t *find_auxv(char **argv, int argc)
{
	char **envp = argv + argc + 1;

	while (*envp) envp++;
	return (size_t *)(envp + 1);
}

/*
 * Does the saved auxiliary vector describe /proc/self/exe itself?  The
 * kernel always derives AT_PHDR/AT_PHENT/AT_PHNUM from the program it
 * exec'd, so in a plain interpreter invocation they match that file's
 * header exactly.  A preloader that maps a different program and rewrites
 * the vector breaks that identity.  Unreadable or hostile input keeps the
 * old behaviour.
 */
static int auxv_describes_exe(void)
{
	int fd, match = 1;
	ElfW(Ehdr) eh;
	size_t i;

	if (!interp_phdr) return 1;
	fd = open("/proc/self/exe", O_RDONLY);
	if (fd < 0) return 1;
	if (pread(fd, &eh, sizeof eh, 0) != sizeof eh ||
	    memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh.e_phentsize != sizeof(ElfW(Phdr)) ||
	    eh.e_phnum == 0 || eh.e_phnum > 4096) {
		close(fd);
		return 1;
	}
	if (eh.e_phnum != interp_phnum || eh.e_phentsize != interp_phent) {
		match = 0;
	} else for (i = 0; i < eh.e_phnum; i++) {
		ElfW(Phdr) ph;
		off_t off = (off_t)(eh.e_phoff + i * sizeof ph);
		if (pread(fd, &ph, sizeof ph, off) != sizeof ph) {
			match = 1;	/* cannot verify: keep old path */
			break;
		}
		if (memcmp(&ph, (void *)(interp_phdr + i * sizeof ph),
			   sizeof ph)) {
			match = 0;
			break;
		}
	}
	close(fd);
	return match;
}

/*
 * Can the saved program headers be handed to musl as an already-mapped main
 * program?  musl computes the load address from PT_PHDR and reads the
 * dynamic section from PT_DYNAMIC, so both (and a PT_LOAD) must be there.
 */
static int auxv_usable(void)
{
	const ElfW(Phdr) *ph = (const ElfW(Phdr) *)interp_phdr;
	size_t i;
	int has_phdr = 0, has_dynamic = 0, has_load = 0;

	if (!interp_phdr || interp_phent != sizeof(ElfW(Phdr)) ||
	    interp_phnum == 0 || interp_phnum > 1024)
		return 0;
	for (i = 0; i < interp_phnum; i++) {
		if (ph[i].p_type == PT_PHDR) has_phdr = 1;
		else if (ph[i].p_type == PT_DYNAMIC) has_dynamic = 1;
		else if (ph[i].p_type == PT_LOAD) has_load = 1;
	}
	return has_phdr && has_dynamic && has_load;
}

/*
 * Map an ELF loader into the current address space the way the kernel maps a
 * PT_INTERP: every PT_LOAD at its p_vaddr, the tail of the last file page
 * zeroed, and the bss backed by anonymous memory.  On success returns the
 * load bias and the entry point.
 */
static int map_musl_loader(const char *path, unsigned long *base_out,
			   unsigned long *entry_out)
{
	int fd;
	int entry_ok = 0;
	struct stat st;
	ElfW(Ehdr) eh;
	ElfW(Phdr) ph[64];
	size_t page = (size_t)getpagesize();
	size_t i, align = page, min_vaddr = ~(size_t)0, max_vaddr = 0;
	size_t span, want, bias, mapped_start, mapped_end, res_end;
	unsigned char *res, *base;

	fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) return 0;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_size < (off_t)sizeof eh ||
	    pread(fd, &eh, sizeof eh, 0) != sizeof eh ||
	    memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh.e_ident[EI_CLASS] != (sizeof(void *) == 8 ? ELFCLASS64 :
				     ELFCLASS32) || eh.e_type != ET_DYN ||
	    eh.e_ident[EI_DATA] != ELFDATA2LSB ||
#if defined(__x86_64__)
	    eh.e_machine != EM_X86_64 ||
#else
	    eh.e_machine != EM_386 ||
#endif
	    eh.e_phentsize != sizeof(ElfW(Phdr)) ||
	    eh.e_phnum == 0 || eh.e_phnum > sizeof ph / sizeof ph[0] ||
	    eh.e_phoff > (uint64_t)st.st_size ||
	    eh.e_phnum * sizeof ph[0] > (uint64_t)st.st_size - eh.e_phoff ||
	    pread(fd, ph, eh.e_phnum * sizeof ph[0], (off_t)eh.e_phoff) !=
		    (ssize_t)(eh.e_phnum * sizeof ph[0])) {
		close(fd);
		return 0;
	}
	for (i = 0; i < eh.e_phnum; i++) {
		uint64_t off = ph[i].p_offset;

		if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
		if (ph[i].p_vaddr > SIZE_MAX - ph[i].p_memsz ||
		    ph[i].p_filesz > ph[i].p_memsz ||
		    off > (uint64_t)st.st_size ||
		    ph[i].p_filesz > (uint64_t)st.st_size - off ||
		    (ph[i].p_filesz && ((ph[i].p_vaddr ^ off) & (page - 1))) ||
		    (ph[i].p_align && (ph[i].p_align & (ph[i].p_align - 1)))) {
			close(fd);
			return 0;
		}
		if (eh.e_entry >= ph[i].p_vaddr &&
		    eh.e_entry - ph[i].p_vaddr < ph[i].p_memsz)
			entry_ok = (ph[i].p_flags & PF_X) &&
				eh.e_entry - ph[i].p_vaddr < ph[i].p_filesz;
		if (ph[i].p_align > align) align = ph[i].p_align;
		if (ph[i].p_vaddr < min_vaddr) min_vaddr = ph[i].p_vaddr;
		if (ph[i].p_vaddr + ph[i].p_memsz > max_vaddr)
			max_vaddr = ph[i].p_vaddr + ph[i].p_memsz;
	}
	if (!entry_ok || min_vaddr == ~(size_t)0 || max_vaddr <= min_vaddr ||
	    max_vaddr > SIZE_MAX - page || (align & (align - 1))) {
		close(fd);
		return 0;
	}
	min_vaddr &= ~(page - 1);
	max_vaddr = (max_vaddr + page - 1) & ~(page - 1);
	span = max_vaddr - min_vaddr;
	if (span > SIZE_MAX - align) {
		close(fd);
		return 0;
	}

	res = mmap(0, span + align, PROT_NONE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (res == MAP_FAILED) {
		close(fd);
		return 0;
	}
	res_end = (size_t)res + span + align;
	want = (size_t)res;
	if (want < min_vaddr) {
		munmap(res, span + align);
		close(fd);
		return 0;
	}
	bias = ((want - min_vaddr) + align - 1) & ~(align - 1);
	base = (unsigned char *)bias;
	mapped_start = bias + min_vaddr;
	mapped_end = bias + max_vaddr;
	if (mapped_start > (size_t)res)
		munmap(res, mapped_start - (size_t)res);
	if (mapped_end < res_end)
		munmap((void *)mapped_end, res_end - mapped_end);

	for (i = 0; i < eh.e_phnum; i++) {
		size_t start, file_end, alloc_end, off, fsz;
		int prot;

		if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
		fsz = ph[i].p_filesz;
		start = bias + (ph[i].p_vaddr & ~(page - 1));
		alloc_end = bias + ((ph[i].p_vaddr + ph[i].p_memsz +
				     page - 1) & ~(page - 1));
		file_end = start;
		if (fsz) {
			file_end = bias + ((ph[i].p_vaddr + fsz +
					    page - 1) & ~(page - 1));
			if (file_end > alloc_end) file_end = alloc_end;
		}
		prot = ((ph[i].p_flags & PF_R) ? PROT_READ : 0) |
		       ((ph[i].p_flags & PF_W) ? PROT_WRITE : 0) |
		       ((ph[i].p_flags & PF_X) ? PROT_EXEC : 0);
		off = ph[i].p_offset & ~(page - 1);
		if (file_end > start &&
		    mmap((void *)start, file_end - start, prot,
			 MAP_PRIVATE | MAP_FIXED, fd, (off_t)off) == MAP_FAILED)
			goto fail;
		if (fsz && ph[i].p_memsz > fsz) {
			size_t zero = bias + ph[i].p_vaddr + fsz;
			size_t zend = bias + ph[i].p_vaddr + ph[i].p_memsz;
			if (zend > file_end) zend = file_end;
			if (zend > zero) {
				size_t zpage = zero & ~(page - 1);
				if (!(prot & PROT_WRITE) &&
				    mprotect((void *)zpage, page,
					     prot | PROT_WRITE))
					goto fail;
				memset((void *)zero, 0, zend - zero);
				if (!(prot & PROT_WRITE) &&
				    mprotect((void *)zpage, page, prot))
					goto fail;
			}
		}
		if (alloc_end > file_end &&
		    mmap((void *)file_end, alloc_end - file_end, prot,
			 MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0) ==
			    MAP_FAILED)
			goto fail;
	}
	close(fd);
	*base_out = (unsigned long)base;
	*entry_out = (unsigned long)base + eh.e_entry;
	return 1;
fail:
	munmap((void *)mapped_start, span);
	close(fd);
	return 0;
}

/*
 * Address to publish as AT_PHDR.  It is normally the preloader's table, but
 * musl names itself after the main program's interpreter when PT_INTERP is
 * present, and then looks for /etc/ld-musl-<arch>.path relative to that
 * interpreter's directory instead of its own.  A private copy with
 * PT_INTERP hidden keeps ldso.name at musl's default, so the normal path
 * configuration is found, exactly as when the kernel invokes musl as the
 * interpreter.  PT_PHDR is adjusted so musl still derives the true load
 * address from the copy; on allocation failure the original table is used.
 */
static size_t handoff_phdr(void)
{
	ElfW(Phdr) *ph = (ElfW(Phdr) *)interp_phdr, *copy;
	size_t i, base = 0;
	int have_phdr = 0, have_interp = 0;

	for (i = 0; i < interp_phnum; i++) {
		if (ph[i].p_type == PT_PHDR) {
			base = interp_phdr - ph[i].p_vaddr;
			have_phdr = 1;
		} else if (ph[i].p_type == PT_INTERP) {
			have_interp = 1;
		}
	}
	if (!have_phdr || !have_interp) return interp_phdr;
	copy = malloc(interp_phnum * sizeof *copy);
	if (!copy) return interp_phdr;
	memcpy(copy, ph, interp_phnum * sizeof *copy);
	for (i = 0; i < interp_phnum; i++) {
		if (copy[i].p_type == PT_INTERP)
			copy[i].p_type = PT_NULL;
		else if (copy[i].p_type == PT_PHDR)
			copy[i].p_vaddr = (ElfW(Addr))(size_t)copy - base;
	}
	return (size_t)copy;
}

/*
 * Build the initial stack vector musl will see: argc/argv unchanged, the
 * environment with LD_PRELOAD/LD_LIBRARY_PATH set to our values (replacing
 * any inherited ones), and the auxiliary vector with AT_BASE pointing at the
 * freshly mapped musl loader and the program headers restored to the ones
 * the preloader supplied.
 *
 * The vector is written just below the current stack pointer so the program
 * stack can keep growing down into the normal stack area.  Only small leaf
 * calls may run after it is written: anything with a real stack frame would
 * overwrite it (the margin covers the red zone and those leaves).  The
 * LD_* strings are therefore left to the heap instead of being copied and
 * freed here; this process is replaced right after, so they live as long as
 * they are needed.
 */
static size_t *build_handoff_stack(int argc, char **argv,
				   unsigned long musl_base,
				   const char *preloads, const char *paths)
{
	extern char **environ;
	size_t *auxv = find_auxv(argv, argc);
	size_t i, nenv = 0, naux = 0, words, need, sp, *p, *buf;
	size_t phdr_addr = handoff_phdr();
	size_t pre_idx = SIZE_MAX, path_idx = SIZE_MAX;
	char *pre_env, *path_env;

	for (i = 0; environ[i]; i++) {
		if (pre_idx == SIZE_MAX &&
		    !strncmp(environ[i], "LD_PRELOAD=", 11))
			pre_idx = i;
		else if (path_idx == SIZE_MAX &&
			 !strncmp(environ[i], "LD_LIBRARY_PATH=", 16))
			path_idx = i;
		nenv++;
	}
	while (auxv[2 * naux]) naux++;

	pre_env = concat3("LD_PRELOAD=", preloads, NULL);
	path_env = concat3("LD_LIBRARY_PATH=", paths, NULL);
	if (!pre_env || !path_env) {
		free(pre_env);
		free(path_env);
		return 0;
	}
	words = 1 + (size_t)(argc + 1) + (nenv + 3) + (2 * naux + 2);
	need = words * sizeof(size_t);

#if defined(__x86_64__)
	__asm__ __volatile__("movq %%rsp, %0" : "=r"(sp));
#else
	__asm__ __volatile__("movl %%esp, %0" : "=r"(sp));
#endif
	buf = (size_t *)((sp - need - 512) & ~(size_t)15);

	p = buf;
	*p++ = (size_t)argc;
	for (i = 0; i < (size_t)argc; i++) *p++ = (size_t)argv[i];
	*p++ = 0;
	for (i = 0; i < nenv; i++) {
		if (i == pre_idx) {
			*p++ = (size_t)pre_env;
		} else if (i == path_idx) {
			*p++ = (size_t)path_env;
		} else if ((pre_idx != SIZE_MAX &&
			    !strncmp(environ[i], "LD_PRELOAD=", 11)) ||
			   (path_idx != SIZE_MAX &&
			    !strncmp(environ[i], "LD_LIBRARY_PATH=", 16))) {
			/* duplicate of a variable we already set */
		} else {
			*p++ = (size_t)environ[i];
		}
	}
	if (pre_idx == SIZE_MAX) *p++ = (size_t)pre_env;
	if (path_idx == SIZE_MAX) *p++ = (size_t)path_env;
	*p++ = 0;
	for (i = 0; i < naux; i++) {
		size_t type = auxv[2 * i], val = auxv[2 * i + 1];

		switch (type) {
		case AT_BASE: val = musl_base; break;
		case AT_PHDR: val = phdr_addr; break;
		case AT_PHENT: val = interp_phent; break;
		case AT_PHNUM: val = interp_phnum; break;
		}
		*p++ = type;
		*p++ = val;
	}
	*p++ = AT_NULL;
	*p++ = 0;
	return buf;
}

static void __attribute__((noreturn))
jump_to_loader(unsigned long entry, void *sp)
{
#if defined(__x86_64__)
	__asm__ __volatile__("movq %0, %%rsp\n\tjmp *%1"
			     : : "r"(sp), "r"(entry) : "memory");
#else
	__asm__ __volatile__("movl %0, %%esp\n\tjmp *%1"
			     : : "r"(sp), "r"(entry) : "memory");
#endif
	__builtin_unreachable();
}

static void __attribute__((noreturn))
handoff_to_musl(const char *musl_loader, const char *preloads, int argc,
		char **argv, const char *paths)
{
	unsigned long base, entry;
	size_t *sp;

	if (!map_musl_loader(musl_loader, &base, &entry)) {
		eprint("cannot map %s", musl_loader);
		exit(127);
	}
	if (getenv("G2M_DEBUG")) {
		eprint("preloader handoff to musl loader at %lx", base);
		eprint("library path: %s", paths);
		eprint("preload: %s", preloads);
	}
	/* Nothing with a real stack frame may run after build succeeds. */
	sp = build_handoff_stack(argc, argv, base, preloads, paths);
	if (!sp) {
		eprint("out of memory");
		exit(127);
	}
	jump_to_loader(entry, sp);
}

/*
 * Secure execution.  The kernel sets AT_SECURE for setuid/setgid and
 * file-capability execs.  A process that already held elevated credentials
 * when it exec'd a non-privileged file keeps them without AT_SECURE, so a
 * real/effective uid or gid mismatch is treated as secure too -- the same
 * rule musl uses for libc.secure (vendor/musl-1.2.6/ldso/dynlink.c).  Missing
 * identity entries are treated as secure, also matching musl.
 *
 * Refusing is deliberate.  This stub re-execs musl's loader with
 * --preload/--library-path on argv, and musl honours those options even
 * when it considers the process secure (it only gates the LD_* environment
 * variables).  Carrying on would therefore inject DSOs chosen from
 * G2M_LIBDIR/LD_PRELOAD/LD_LIBRARY_PATH into a privileged process while the
 * kernel recomputes AT_SECURE for the (non-setuid) musl loader exec.
 */
static int secure_exec(void)
{
	unsigned long uid, euid, gid, egid;

	if (getauxval(AT_SECURE)) return 1;
	if (!auxv_value(AT_UID, &uid) || !auxv_value(AT_EUID, &euid) ||
	    !auxv_value(AT_GID, &gid) || !auxv_value(AT_EGID, &egid))
		return 1;
	return uid != euid || gid != egid;
}

static int invoked_directly(void)
{
	return !run_as_interp;
}

static char *concat3(const char *a, const char *b, const char *c)
{
	size_t la = a ? strlen(a) : 0;
	size_t lb = b ? strlen(b) : 0;
	size_t lc = c ? strlen(c) : 0;
	size_t lab;
	char *r;

	/* Refuse lengths whose total (plus the terminator) would wrap. */
	if (la > SIZE_MAX - lb) {
		eprint("out of memory");
		exit(127);
	}
	lab = la + lb;
	if (lc >= SIZE_MAX - lab) {
		eprint("out of memory");
		exit(127);
	}
	r = malloc(lab + lc + 1);
	if (!r) {
		eprint("out of memory");
		exit(127);
	}
	if (a) memcpy(r, a, la);
	if (b) memcpy(r + la, b, lb);
	if (c) memcpy(r + la + lb, c, lc);
	r[la + lb + lc] = 0;
	return r;
}

static char *append_list(char *list, const char *part)
{
	if (!part || !*part) return list;
	if (!list) return concat3(part, NULL, NULL);
	char *n = concat3(list, ":", part);
	free(list);
	return n;
}

/*
 * Preload policy.
 *
 * musl has no static-TLS surplus, so a DSO that uses initial-exec TLS can
 * only be dlopen()ed if it was already present when the program started.
 * The engine below turns the program's DT_NEEDED list into extra startup
 * preloads, so one rule fixes every program instead of one application.
 *
 * Config syntax (default /etc/glibc2musl/preload.conf, overridable with
 * G2M_PRELOAD_CONF; an empty G2M_PRELOAD_CONF disables the file):
 *
 *     # comment
 *     needed <substring> -> preload <soname>
 *
 * <substring> is matched anywhere in a DT_NEEDED name.  <soname> must be a
 * plain filename (no '/', ':', backslash, whitespace or "."/".."); malformed
 * and over-long lines are ignored.  A rule only resolves in directories
 * already on the shim library path (G2M_LIBDIR plus LD_LIBRARY_PATH or
 * --library-path), never anywhere else, and duplicates are dropped.
 *
 * Built-in rules, applied before the config file:
 *     DT_NEEDED libGL.so.1  -> libGLX_mesa.so.0, then libgallium*.so
 *     DT_NEEDED libEGL.so.1 -> libEGL_mesa.so.0, then libgallium*.so
 * (both vendor entry points are placed before gallium, which they use).
 *
 * Preload order is shim, policy, --preload, inherited LD_PRELOAD.  Static
 * TLS is laid out in load order, and a library's dependencies load after it,
 * so the vendor entry point has to precede the gallium implementation it
 * pulls in; the shim stays first so it wins symbol resolution.
 */
#define POLICY_MAX_NEEDED 64
#define POLICY_MAX_PRELOADS 64
#define POLICY_MAX_RULES 64
#define POLICY_MAX_NAME 256
#define POLICY_LINE_MAX 512

struct needed_list {
	size_t count;
	char name[POLICY_MAX_NEEDED][POLICY_MAX_NAME];
};

struct preload_list {
	size_t count;
	char name[POLICY_MAX_PRELOADS][POLICY_MAX_NAME];
};

struct policy_rule {
	char needed[POLICY_MAX_NAME];
	char soname[POLICY_MAX_NAME];
};

/* A plain filename, safe to append to a library-path directory. */
static int valid_soname(const char *s)
{
	size_t i, n;

	if (!s || !*s || !strcmp(s, ".") || !strcmp(s, ".."))
		return 0;
	n = strlen(s);
	if (n >= POLICY_MAX_NAME)
		return 0;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c == '/' || c == ':' || c == '\\' || isspace(c))
			return 0;
	}
	return 1;
}

/* Read the DT_NEEDED names of the program at PATH.  Best effort: a
 * malformed, truncated, foreign or hostile ELF just yields an empty list. */
static void read_program_needed(const char *path, struct needed_list *out)
{
	int fd = -1, have_strtab = 0, saved = errno;
	struct stat st;
	ElfW(Ehdr) eh;
	ElfW(Phdr) *ph = 0;
	ElfW(Dyn) *dyn = 0;
	char *strtab = 0;
	size_t i, nph, ndyn = 0, strsz = 0, straddr = 0;
	uint64_t stroff = 0, filesz;

	out->count = 0;
	if (!path) return;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) goto done;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_size < (off_t)sizeof eh) goto done;
	filesz = (uint64_t)st.st_size;
	if (pread(fd, &eh, sizeof eh, 0) != (ssize_t)sizeof eh) goto done;
	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh.e_ident[EI_CLASS] != (sizeof(void *) == 8 ? ELFCLASS64 :
				    ELFCLASS32) ||
	    eh.e_ident[EI_DATA] != ELFDATA2LSB ||
	    (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) ||
	    eh.e_phentsize != sizeof(ElfW(Phdr)) || eh.e_phnum == 0 ||
	    eh.e_phnum > 512 ||
	    (uint64_t)eh.e_phoff > (uint64_t)st.st_size ||
	    (uint64_t)eh.e_phnum * sizeof(ElfW(Phdr)) >
		    (uint64_t)st.st_size - (uint64_t)eh.e_phoff)
		goto done;
	nph = eh.e_phnum;
	ph = malloc(nph * sizeof *ph);
	if (!ph) goto done;
	if (pread(fd, ph, nph * sizeof *ph, (off_t)eh.e_phoff) !=
	    (ssize_t)(nph * sizeof *ph)) goto done;
	for (i = 0; i < nph; i++) {
		uint64_t off, len;

		if (ph[i].p_type != PT_DYNAMIC) continue;
		off = ph[i].p_offset;
		len = ph[i].p_filesz;
		if (off > (uint64_t)st.st_size ||
		    len > (uint64_t)st.st_size - off ||
		    len < sizeof(ElfW(Dyn))) break;
		ndyn = len / sizeof(ElfW(Dyn));
		if (ndyn > 4096) ndyn = 4096;
		dyn = malloc(ndyn * sizeof *dyn);
		if (!dyn) goto done;
		if (pread(fd, dyn, ndyn * sizeof *dyn, (off_t)off) !=
		    (ssize_t)(ndyn * sizeof *dyn)) goto done;
		break;
	}
	if (!dyn) goto done;
	for (i = 0; i < ndyn && dyn[i].d_tag != DT_NULL; i++) {
		if (dyn[i].d_tag == DT_STRTAB) straddr = dyn[i].d_un.d_ptr;
		else if (dyn[i].d_tag == DT_STRSZ) strsz = dyn[i].d_un.d_val;
	}
	if (!straddr || !strsz || strsz > (1u << 20)) goto done;
	for (i = 0; i < nph; i++) {
		uint64_t off = ph[i].p_offset, len = ph[i].p_filesz, delta;

		if (ph[i].p_type != PT_LOAD) continue;
		if (straddr < ph[i].p_vaddr) continue;
		delta = straddr - ph[i].p_vaddr;
		if (delta >= len) continue;
		if (strsz > len - delta || off > filesz ||
		    delta > filesz - off || strsz > filesz - off - delta)
			goto done;
		stroff = off + delta;
		have_strtab = 1;
		break;
	}
	if (!have_strtab) goto done;
	strtab = malloc(strsz);
	if (!strtab) goto done;
	if (pread(fd, strtab, strsz, (off_t)stroff) != (ssize_t)strsz) goto done;
	for (i = 0; i < ndyn && dyn[i].d_tag != DT_NULL; i++) {
		size_t off, len, j;
		char *nul;

		if (dyn[i].d_tag != DT_NEEDED) continue;
		off = dyn[i].d_un.d_val;
		if (off >= strsz || out->count >= POLICY_MAX_NEEDED) continue;
		nul = memchr(strtab + off, 0, strsz - off);
		if (!nul) continue;
		len = (size_t)(nul - (strtab + off));
		if (len == 0 || len >= POLICY_MAX_NAME) continue;
		for (j = 0; j < out->count; j++)
			if (!strcmp(out->name[j], strtab + off)) break;
		if (j != out->count) continue;
		memcpy(out->name[out->count++], strtab + off, len + 1);
	}
done:
	free(strtab);
	free(dyn);
	free(ph);
	if (fd >= 0) close(fd);
	errno = saved;
}

/* Does LIST (':'/whitespace separated, paths allowed) contain SONAME? */
static int list_has_soname(const char *list, const char *soname)
{
	size_t sl = strlen(soname);

	while (list && *list) {
		const char *end, *base, *q;
		size_t blen;

		while (*list == ':' || isspace((unsigned char)*list)) list++;
		if (!*list) break;
		for (end = list; *end && *end != ':' &&
		     !isspace((unsigned char)*end); end++) ;
		for (base = list, q = list; q < end; q++)
			if (*q == '/') base = q + 1;
		blen = (size_t)(end - base);
		if (blen == sl && !memcmp(base, soname, sl)) return 1;
		list = end;
	}
	return 0;
}

/* First PATH directory containing SONAME, as a malloc'ed full path. */
static char *resolve_on_path(const char *paths, const char *soname)
{
	size_t sl = strlen(soname);
	const char *p = paths;

	while (p && *p) {
		const char *end = strchr(p, ':');
		size_t len = end ? (size_t)(end - p) : strlen(p);

		if (len && len <= SIZE_MAX - sl - 2) {
			char *cand = malloc(len + sl + 2);
			struct stat st;

			if (!cand) return 0;
			memcpy(cand, p, len);
			cand[len] = '/';
			memcpy(cand + len + 1, soname, sl + 1);
			/* musl cannot quote whitespace in a preload entry. */
			if (!strpbrk(cand, " \t\n\r\v\f") &&
			    stat(cand, &st) == 0 && S_ISREG(st.st_mode))
				return cand;
			free(cand);
		}
		p = end ? end + 1 : 0;
	}
	return 0;
}

static void preload_add(struct preload_list *libs, const char *soname)
{
	size_t i;

	if (!valid_soname(soname)) return;
	for (i = 0; i < libs->count; i++)
		if (!strcmp(libs->name[i], soname)) return;
	if (libs->count >= POLICY_MAX_PRELOADS) return;
	strcpy(libs->name[libs->count++], soname);
}

static int name_cmp(const void *a, const void *b)
{
	return strcmp((const char *)a, (const char *)b);
}

/* Every libgallium*.so in the library path, in a stable order. */
static void preload_add_gallium(struct preload_list *libs, const char *paths)
{
	char found[POLICY_MAX_PRELOADS][POLICY_MAX_NAME];
	size_t nfound = 0, i;
	const char *p = paths;

	while (p && *p) {
		const char *end = strchr(p, ':');
		size_t len = end ? (size_t)(end - p) : strlen(p);

		if (len) {
			char *dir = malloc(len + 1);
			DIR *d;

			if (!dir) return;
			memcpy(dir, p, len);
			dir[len] = 0;
			d = opendir(dir);
			if (d) {
				struct dirent *de;

				while ((de = readdir(d)) != 0) {
					if (strncmp(de->d_name, "libgallium", 10) ||
					    !strstr(de->d_name, ".so") ||
					    !valid_soname(de->d_name))
						continue;
					for (i = 0; i < nfound; i++)
						if (!strcmp(found[i], de->d_name))
							break;
					if (i == nfound &&
					    nfound < POLICY_MAX_PRELOADS)
						strcpy(found[nfound++],
						       de->d_name);
				}
				closedir(d);
			}
			free(dir);
		}
		p = end ? end + 1 : 0;
	}
	qsort(found, nfound, sizeof found[0], name_cmp);
	for (i = 0; i < nfound; i++)
		preload_add(libs, found[i]);
}

/* One bounded line; returns 0 at EOF.  An over-long line is discarded
 * whole but still counts as a line, so its prefix cannot become a rule. */
static int read_conf_line(FILE *f, char *buf, size_t cap)
{
	size_t n = 0;
	int c, over = 0;

	while ((c = getc(f)) != EOF && c != '\n') {
		if (n < cap - 1) buf[n++] = (char)c;
		else over = 1;
	}
	buf[n] = 0;
	if (over) buf[0] = 0;
	return c != EOF || n != 0 || over;
}

static void policy_read_config(struct policy_rule *rules, size_t *nrules)
{
	const char *path = getenv("G2M_PRELOAD_CONF");
	char line[POLICY_LINE_MAX];
	struct stat st;
	FILE *f;
	int fd;

	*nrules = 0;
	if (path && !*path) return;		/* explicitly disabled */
	if (!path) path = PRELOAD_CONF;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) return;			/* absent: defaults only */
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return; }
	f = fdopen(fd, "r");
	if (!f) { close(fd); return; }
	while (read_conf_line(f, line, sizeof line)) {
		char *tok[6], *s;
		size_t ntok = 0;

		s = line;
		while (*s && isspace((unsigned char)*s)) s++;
		if (!*s || *s == '#') continue;
		for (s = strtok(line, " \t\r\n"); s; s = strtok(0, " \t\r\n")) {
			if (ntok < 6) tok[ntok] = s;
			ntok++;
		}
		if (ntok != 5) continue;
		if (strcmp(tok[0], "needed") || strcmp(tok[2], "->") ||
		    strcmp(tok[3], "preload")) continue;
		if (strlen(tok[1]) >= POLICY_MAX_NAME ||
		    !valid_soname(tok[4]) || *nrules >= POLICY_MAX_RULES)
			continue;
		strcpy(rules[*nrules].needed, tok[1]);
		strcpy(rules[*nrules].soname, tok[4]);
		(*nrules)++;
	}
	fclose(f);
}

static void policy_apply(struct preload_list *libs,
			 const struct needed_list *needed, const char *paths)
{
	struct policy_rule rules[POLICY_MAX_RULES];
	size_t nrules, i, j;
	int want_gl = 0, want_egl = 0;

	libs->count = 0;
	for (i = 0; i < needed->count; i++) {
		if (strstr(needed->name[i], "libGL.so.1")) want_gl = 1;
		if (strstr(needed->name[i], "libEGL.so.1")) want_egl = 1;
	}
	if (want_gl) preload_add(libs, "libGLX_mesa.so.0");
	if (want_egl) preload_add(libs, "libEGL_mesa.so.0");
	if (want_gl || want_egl) preload_add_gallium(libs, paths);
	policy_read_config(rules, &nrules);
	for (i = 0; i < nrules; i++)
		for (j = 0; j < needed->count; j++)
			if (strstr(needed->name[j], rules[i].needed)) {
				preload_add(libs, rules[i].soname);
				break;
			}
}

static char *append_policy(char *preloads, const struct preload_list *libs,
			   const char *paths, const char *user,
			   const char *inherited)
{
	size_t i;

	for (i = 0; i < libs->count; i++) {
		char *full;

		if (list_has_soname(preloads, libs->name[i]) ||
		    list_has_soname(user, libs->name[i]) ||
		    list_has_soname(inherited, libs->name[i]))
			continue;
		full = resolve_on_path(paths, libs->name[i]);
		if (!full) continue;
		preloads = append_list(preloads, full);
		free(full);
	}
	return preloads;
}

static void usage(FILE *f, const char *self)
{
	fprintf(f,
		"glibc2musl loader stub\n"
		"Usage: %s [OPTION]... PROGRAM [ARGUMENT]...\n"
		"\n"
		"  --library-path PATH   use PATH for library search\n"
		"  --preload LIST        preload libraries (colon/space separated)\n"
		"  --argv0 STRING        set argv[0] of the program\n"
		"  --list                list dependencies\n"
		"  --verify              check the program with musl --list\n"
		"  --inhibit-cache       ignored (musl has no ld cache)\n"
		"  --help                this help\n"
		"  --version             version\n", self);
}

static char *read_exe_path(void)
{
	char buf[4096];
	ssize_t n = readlink("/proc/self/exe", buf, sizeof buf);
	if (n < 0) return NULL;
	/* readlink truncates at the buffer size: a full buffer means the
	 * path did not fit, while n == sizeof buf - 1 still leaves room for
	 * the terminator (PATH_MAX-1 is a valid path length). */
	if ((size_t)n >= sizeof buf) {
		errno = ENAMETOOLONG;
		return NULL;
	}
	buf[n] = 0;
	return strdup(buf);
}

int main(int argc, char **argv)
{
	const char *self = "ld.so";
	const char *libdir;
	char *musl_loader;
	const char *user_path = 0, *user_preload = 0;
	char *user_argv0 = 0;
	int list_mode = 0, verify_mode = 0;
	int i, first_arg, args_start;
	char *prog;
	int prog_owned = 0;
	char *preloads = 0, *paths = 0;
	struct needed_list needed;
	struct preload_list policy;
	char **newargv = 0;
	int n = 0;
	int handoff = 0;
	int status = 127;
	char default_loader[] = G2M_MUSL_LOADER;
	char opt_preload[] = "--preload";
	char opt_library_path[] = "--library-path";
	char opt_argv0[] = "--argv0";
	char opt_list[] = "--list";
	char opt_end[] = "--";

	if (argc > 0 && argv[0]) self = argv[0];
	if (secure_exec()) {
		eprint("secure execution is not supported");
		return 127;
	}
	libdir = getenv("G2M_LIBDIR");
	musl_loader = getenv("G2M_MUSL_LOADER");
	if (!libdir || !*libdir) libdir = G2M_LIBDIR;
	if (!musl_loader || !*musl_loader) musl_loader = default_loader;

	if (invoked_directly()) {
		for (i = 1; i < argc; i++) {
			char *a = argv[i];
			char *opt, *val, *eq;
			if (!strcmp(a, "--")) { i++; break; }
			if (strncmp(a, "--", 2)) break;
			opt = a + 2;
			val = 0;
			eq = strchr(opt, '=');
			if (eq) { *eq = 0; val = eq + 1; }
			if (!strcmp(opt, "library-path")) {
				if (!val) { if (i + 1 < argc) val = argv[++i]; else { usage(stderr, self); return 1; } }
				user_path = val;
			} else if (!strcmp(opt, "preload")) {
				if (!val) { if (i + 1 < argc) val = argv[++i]; else { usage(stderr, self); return 1; } }
				user_preload = val;
			} else if (!strcmp(opt, "argv0")) {
				if (!val) { if (i + 1 < argc) val = argv[++i]; else { usage(stderr, self); return 1; } }
				user_argv0 = val;
			} else if (!strcmp(opt, "list")) {
				list_mode = 1;
			} else if (!strcmp(opt, "verify")) {
				verify_mode = 1;
			} else if (!strcmp(opt, "inhibit-cache")) {
				/* musl has no cache */
			} else if (!strcmp(opt, "help")) {
				usage(stdout, self);
				return 0;
			} else if (!strcmp(opt, "version")) {
				puts("glibc2musl loader 0.2");
				return 0;
			} else {
				eprint("unsupported option: --%s", opt);
				return 1;
			}
		}
		first_arg = i;
		if (first_arg >= argc) { usage(stderr, self); return 1; }
		prog = argv[first_arg];
		args_start = first_arg + 1;
		/* Record the real program for the /proc/self/exe
		 * compatibility hook: after the re-exec the kernel reports
		 * musl's loader.  AT_SECURE was rejected above, so the
		 * environment is not privileged here. */
		{
			char *real = realpath(prog, NULL);
			if (real) {
				setenv("G2M_EXEC_PATH", real, 1);
				free(real);
			} else {
				setenv("G2M_EXEC_PATH", prog, 1);
			}
		}
	} else {
		/* Interpreter mode: argv[0] is the program as the kernel saw it. */
		prog = read_exe_path();
		if (!prog) {
			eprint("cannot resolve /proc/self/exe: %s", strerror(errno));
			return 127;
		}
		prog_owned = 1;
		user_argv0 = argv[0];
		first_arg = 0;
		args_start = 1;
		setenv("G2M_EXEC_PATH", prog, 1);
		/* A preloader mapped a program other than /proc/self/exe and
		 * jumped to us as its interpreter: re-exec'ing the exe would
		 * lose the address space it prepared.  Continue into musl in
		 * place instead (see handoff_to_musl). */
		if (interp_phdr && auxv_usable() && !auxv_describes_exe())
			handoff = 1;
	}

	/* An explicit G2M_MUSL_LOADER naming the program itself would make
	 * the stub re-exec itself forever (each exec starts the same loop
	 * again).  Refuse that configuration up front. */
	if (getenv("G2M_MUSL_LOADER")) {
		struct stat loader_st, prog_st;
		if (stat(musl_loader, &loader_st) == 0 &&
		    stat(prog, &prog_st) == 0 &&
		    loader_st.st_dev == prog_st.st_dev &&
		    loader_st.st_ino == prog_st.st_ino) {
			eprint("G2M_MUSL_LOADER names the program to run");
			goto out;
		}
	}

	/* The shim directory must win over everything the app brings. */
	paths = append_list(0, libdir);
	if (user_path)
		paths = append_list(paths, user_path);
	else
		paths = append_list(paths, getenv("LD_LIBRARY_PATH"));

	if (strpbrk(libdir, ": \t\n\r\v\f")) {
		eprint("G2M_LIBDIR contains a library-list separator");
		goto out;
	}
	preloads = concat3(libdir, "/", SHIM_NAME);
	if (access(preloads, R_OK) != 0) {
		eprint("cannot read %s: %s", preloads, strerror(errno));
		goto out;
	}
	/* Static-TLS libraries must be present at startup: insert the policy
	 * preloads after the shim but before the inherited ones. */
	read_program_needed(prog, &needed);
	policy_apply(&policy, &needed, paths);
	preloads = append_policy(preloads, &policy, paths, user_preload,
				 getenv("LD_PRELOAD"));
	preloads = append_list(preloads, user_preload);
	preloads = append_list(preloads, getenv("LD_PRELOAD"));

	if (handoff)
		handoff_to_musl(musl_loader, preloads, argc, argv, paths);

	newargv = calloc((size_t)(argc - first_arg) + 16, sizeof(char *));
	if (!newargv || !paths || !preloads || !prog) {
		eprint("out of memory");
		goto out;
	}
	newargv[n++] = musl_loader;
	newargv[n++] = opt_preload;
	newargv[n++] = preloads;
	newargv[n++] = opt_library_path;
	newargv[n++] = paths;
	if (user_argv0) {
		newargv[n++] = opt_argv0;
		newargv[n++] = user_argv0;
	}
	if (list_mode || verify_mode) newargv[n++] = opt_list;
	newargv[n++] = opt_end;
	newargv[n++] = prog;
	for (i = args_start; i < argc; i++) newargv[n++] = argv[i];
	newargv[n] = 0;

	if (getenv("G2M_DEBUG")) {
		eprint("musl loader: %s", musl_loader);
		eprint("library path: %s", paths);
		eprint("preload: %s", preloads);
		eprint("program: %s", prog);
	}

	if (verify_mode) {
		pid_t pid;
		int wstatus = 0;
		/* An inherited SIG_IGN for SIGCHLD would auto-reap the child,
		 * making waitpid fail with ECHILD and losing its status. */
		signal(SIGCHLD, SIG_DFL);
		pid = fork();
		if (pid == 0) {
			int fd = open("/dev/null", O_WRONLY);
			if (fd >= 0) {
				dup2(fd, 1);
				dup2(fd, 2);
				if (fd != 1 && fd != 2) close(fd);
			}
			execv(musl_loader, newargv);
			_exit(127);
		}
		if (pid < 0) { eprint("fork: %s", strerror(errno)); goto out; }
		while (waitpid(pid, &wstatus, 0) < 0)
			if (errno != EINTR) goto out;
		if (WIFEXITED(wstatus))
			status = WEXITSTATUS(wstatus) ? 1 : 0;
		else
			status = 1;
		goto out;
	}

	execv(musl_loader, newargv);
	eprint("cannot execute %s: %s", musl_loader, strerror(errno));
out:
	free(newargv);
	free(preloads);
	free(paths);
	if (prog_owned) free(prog);
	return status;
}
