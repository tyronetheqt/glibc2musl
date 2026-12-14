/*
 * /proc/self/exe compatibility for glibc callers.
 *
 * In ordinary shim mode the process is musl's loader: the loader stub
 * re-execs into /lib/ld-musl-x86_64.so.1 and maps the glibc program on top
 * of it.  The kernel therefore reports musl's loader for /proc/self/exe,
 * while Electron (and other apps) derive their resource directory from
 * that path and look for icudtl.dat in the wrong place.
 *
 * The loader records the real program path in G2M_EXEC_PATH before the
 * re-exec.  It is read with secure_getenv(), so a secure process
 * (setuid/setgid/file capabilities) ignores it.  This file interposes
 * readlink() and readlinkat() and, for the
 * exact paths /proc/self/exe and /proc/<own-pid>/exe, returns that value to
 * glibc-classified callers.  Everything else is forwarded unchanged to
 * musl, including requests from musl callers.
 *
 * This is a compatibility approximation, not kernel identity: /proc entries
 * for other processes are unchanged and /proc/<pid>/exe for any other pid is
 * never faked.
 *
 * getauxval is interposed as well.  Wine derives its bindir from the
 * AT_EXECFN auxiliary vector entry, which under this loader names the musl
 * loader rather than the glibc program.  For AT_EXECFN the interposer
 * returns G2M_EXEC_PATH when it is set; every other auxv entry is
 * forwarded to musl unchanged.
 *
 * realpath is interposed for the same Wine use: musl's realpath resolves
 * the kernel's loader target through an internal readlink call that
 * classifies as musl, so the readlink hook above never sees it.  For the
 * exact /proc exe paths realpath returns G2M_EXEC_PATH directly.  No
 * caller classification is applied: the recorded path is the true program
 * path for musl callers too, and canonicalize_file_name reaches realpath
 * from musl-classified shim code.  The buffer contract is glibc's: the
 * caller's buffer is returned when given, a malloc'd copy when NULL, and
 * ENAMETOOLONG when the recorded path does not fit in PATH_MAX bytes.
 *
 * The exec family is redirected as well.  Electron child processes re-exec
 * /proc/self/exe; without help the new program's pathname (and therefore its
 * $ORIGIN in the loader) is /proc/self, so bundled libraries next to the
 * application are not found.  For glibc callers,
 * execve/execv/execvp/execvpe/execveat are given G2M_EXEC_PATH instead when
 * the pathname is exactly one of the /proc exe paths.  If the loader
 * recorded no path (for example --native/bwrap runs, where this loader stub
 * is not in the exec chain and /proc/self/exe already names the real main
 * executable), the kernel's own /proc/self/exe target is used instead.
 * fexecve and execveat with AT_EMPTY_PATH (or a relative pathname) are
 * forwarded unchanged because there is no absolute pathname to rewrite.
 *
 * ARGV IS NEVER MODIFIED, including argv[0].  Applications inspect argv[0]
 * and may rely on it being the literal string they passed, so the redirect
 * changes only the file that is executed.  In particular, when a caller
 * passes /proc/self/exe as both pathname and argv[0], argv[0] stays literal.
 * (musl derives the main program's $ORIGIN from argv[0] when the loader is
 * invoked directly, so such a caller can still see $ORIGIN=/proc/self; this
 * is the documented cost of not rewriting application-visible arguments.)
 *
 * Caller classification follows the technique used by pthread_object.c and
 * regex_compat.c: the containing ELF object counts as glibc when its
 * DT_NEEDED lists libc.so.6.  The object is located through /proc/self/maps
 * and the mapped ELF headers rather than dl_iterate_phdr, because the
 * latter takes the loader rwlock, which musl may hold while calling
 * readlink during dlopen.  Results are cached per containing mapping.
 *
 * Known limit: a call that originates inside glibc's own libc.so.6 (rather
 * than in the program or a glibc library) is classified as musl, because
 * libc.so.6 does not list itself in DT_NEEDED.  Such internal calls use
 * hidden symbols and normally do not reach this interposer.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <unistd.h>


static void *g2m_readlink_sym;
static void *g2m_readlinkat_sym;

/*
 * RTLD_NEXT skips this shim, so these are musl's implementations.  Pointer
 * stores are idempotent and a resolved slot is never cleared, so concurrent
 * first calls are safe.
 */
static void *g2m_next_sym(void *volatile *slot, const char *name)
{
	void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);

	if (!p) {
		p = dlsym(RTLD_NEXT, name);
		if (p)
			__atomic_store_n(slot, p, __ATOMIC_RELEASE);
	}
	return p;
}


/*
 * A maps line is START-END PERMS OFFSET DEV INODE PATH.  The fixed fields
 * are well under 128 bytes; the pathname is at most PATH_MAX, so 4352
 * holds every line the kernel can print.  Anything longer is a torn or
 * malformed read and is skipped as a whole.
 */
#define G2M_MAPS_LINE 4352
#define G2M_MAPS_PATH 192
/* Keep the per-thread snapshot buffer bounded; absurd maps files stream. */
#define G2M_MAPS_SNAPSHOT_MAX (1024 * 1024)

/*
 * One caller classification probes /proc/self/maps several times (address
 * mapping, dynamic section, string table).  Reading the file costs a kernel
 * walk of the address space, so the first probe of a classification reads it
 * once into a thread-local snapshot and the remaining probes parse that.
 * The snapshot lives only while the outermost probe runs; a file that cannot
 * be read falls back to the streaming reader.  Parsing is unchanged: each
 * line is handed over NUL-terminated and truncated like before.
 */
struct g2m_maps {
	const char *data;	/* snapshot, or NULL for streaming */
	size_t len;
	size_t pos;
	int fd;
	char rbuf[4096];
	ssize_t rn;
	ssize_t ri;
	char line[G2M_MAPS_LINE];
	size_t linelen;
	size_t line_len;	/* bytes in line, without the terminator */
	int truncated;		/* line was longer than line[] */
};

static _Thread_local char *g2m_maps_buf;
static _Thread_local size_t g2m_maps_cap;
static _Thread_local size_t g2m_maps_len;
static _Thread_local int g2m_maps_state;	/* 0 idle, 1 ready, -1 failed */
static _Thread_local unsigned g2m_maps_depth;

static int g2m_maps_load(void)
{
	int fd;
	size_t len = 0;

	fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	for (;;) {
		ssize_t n;

		if (len == g2m_maps_cap) {
			size_t ncap = g2m_maps_cap ? g2m_maps_cap * 2 : 8192;
			char *nb;

			if (ncap > G2M_MAPS_SNAPSHOT_MAX) {
				close(fd);
				return 0;
			}
			nb = realloc(g2m_maps_buf, ncap);
			if (!nb) {
				close(fd);
				return 0;
			}
			g2m_maps_buf = nb;
			g2m_maps_cap = ncap;
		}
		n = read(fd, g2m_maps_buf + len, g2m_maps_cap - len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return 0;
		}
		if (n == 0)
			break;
		len += (size_t)n;
	}
	close(fd);
	g2m_maps_len = len;
	return 1;
}

static void g2m_maps_enter(void)
{
	if (g2m_maps_depth++ == 0)
		g2m_maps_state = g2m_maps_load() ? 1 : -1;
}

static void g2m_maps_leave(void)
{
	if (--g2m_maps_depth == 0)
		g2m_maps_state = 0;
}

static void g2m_maps_open(struct g2m_maps *m)
{
	m->data = NULL;
	m->len = 0;
	m->pos = 0;
	m->fd = -1;
	m->rn = 0;
	m->ri = 0;
	m->linelen = 0;
	m->line_len = 0;
	m->truncated = 0;
	if (g2m_maps_state > 0) {
		m->data = g2m_maps_buf;
		m->len = g2m_maps_len;
		return;
	}
	m->fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
}

static void g2m_maps_rewind(struct g2m_maps *m)
{
	if (m->data) {
		m->pos = 0;
		return;
	}
	if (m->fd >= 0)
		lseek(m->fd, 0, SEEK_SET);
	m->rn = m->ri = 0;
	m->linelen = 0;
	m->line_len = 0;
	m->truncated = 0;
}

static void g2m_maps_close(struct g2m_maps *m)
{
	if (m->fd >= 0)
		close(m->fd);
	m->fd = -1;
}

/*
 * Next line without its newline, NUL-terminated in m->line.  m->line_len is
 * the byte count before the terminator and m->truncated says the line did
 * not fit: a truncated line is not a mapping and callers must skip it.
 */
static int g2m_maps_next(struct g2m_maps *m, const char **line)
{
	m->truncated = 0;
	if (m->data) {
		const char *nl, *src = m->data + m->pos;
		size_t raw, n;

		if (m->pos >= m->len)
			return 0;
		nl = memchr(src, '\n', m->len - m->pos);
		raw = nl ? (size_t)(nl - src) : m->len - m->pos;
		m->truncated = raw >= sizeof m->line;
		n = m->truncated ? sizeof m->line - 1 : raw;
		memcpy(m->line, src, n);
		m->line[n] = 0;
		m->line_len = n;
		m->pos += raw + (nl != NULL);
		*line = m->line;
		return 1;
	}
	if (m->fd < 0)
		return 0;
	for (;;) {
		char c;

		if (m->ri == m->rn) {
			do {
				m->rn = read(m->fd, m->rbuf, sizeof m->rbuf);
			} while (m->rn < 0 && errno == EINTR);
			m->ri = 0;
			if (m->rn < 0) {
				m->rn = 0;
				m->linelen = 0;
				return 0;
			}
			if (m->rn == 0) {
				if (m->linelen) {
					m->line[m->linelen] = 0;
					m->line_len = m->linelen;
					m->linelen = 0;
					*line = m->line;
					return 1;
				}
				return 0;
			}
		}
		c = m->rbuf[m->ri++];
		if (c == '\n') {
			m->line[m->linelen] = 0;
			m->line_len = m->linelen;
			m->linelen = 0;
			*line = m->line;
			return 1;
		}
		if (m->linelen + 1 < sizeof m->line)
			m->line[m->linelen++] = c;
		else
			m->truncated = 1;
	}
}

/*
 * Parse a hexadecimal number at *PP, never reading past END.  At least one
 * digit is required and the value must fit in uintptr_t: a wrapped address
 * would describe a mapping that does not exist, so overflow is rejected
 * rather than truncated.  On success *PP advances and *OUT is the value;
 * on failure both are left untouched.
 */
static int g2m_parse_hex(const char **pp, const char *end, uintptr_t *out)
{
	const char *p = *pp;
	uintptr_t v = 0;
	int any = 0;

	while (p < end) {
		unsigned d;

		if (*p >= '0' && *p <= '9')
			d = (unsigned)(*p - '0');
		else if (*p >= 'a' && *p <= 'f')
			d = (unsigned)(*p - 'a' + 10);
		else if (*p >= 'A' && *p <= 'F')
			d = (unsigned)(*p - 'A' + 10);
		else
			break;
		if (v > (UINTPTR_MAX >> 4))
			return 0;
		v = (v << 4) | d;
		p++;
		any = 1;
	}
	if (!any)
		return 0;
	*pp = p;
	*out = v;
	return 1;
}

static int g2m_perm_char(char c)
{
	return c == 'r' || c == 'w' || c == 'x' || c == 'p'
	       || c == 's' || c == '-';
}

/*
 * Parse one /proc/self/maps line of LEN bytes (no newline; the buffer does
 * not need to be NUL-terminated): START-END PERMS OFFSET DEV INODE PATH.
 * Returns 0 for anything the kernel would not print: a zero-length or
 * oversized line, an embedded NUL, non-hex or overflowing numbers, a
 * missing or malformed field.  The path is optional, NUL-terminated and
 * truncated to PATHSZ; *PATH_TRUNCATED reports whether it did not fit, and
 * a truncated path must not be compared for equality with another path.
 */
static int g2m_parse_maps_line(const char *line, size_t len,
			      uintptr_t *start, uintptr_t *end,
			      uintptr_t *offset, int *readable,
			      int *path_truncated, char *path, size_t pathsz)
{
	const char *p = line, *limit = line + len;
	uintptr_t dev;
	int fields;

	if (!line || len == 0 || len >= G2M_MAPS_LINE
	    || memchr(line, 0, len))
		return 0;
	if (!g2m_parse_hex(&p, limit, start) || p >= limit || *p != '-')
		return 0;
	p++;
	if (!g2m_parse_hex(&p, limit, end) || *end <= *start)
		return 0;
	if (p >= limit || *p != ' ')
		return 0;
	p++;
	if (readable)
		*readable = p < limit && p[0] == 'r';
	for (fields = 0; fields < 4; fields++) {
		if (p >= limit || !g2m_perm_char(*p))
			return 0;
		p++;
	}
	if (p >= limit || *p != ' ')
		return 0;
	p++;
	if (!g2m_parse_hex(&p, limit, offset))
		return 0;
	if (p >= limit || *p != ' ')
		return 0;
	p++;
	/* device major:minor, then the inode, both printed by the kernel. */
	if (!g2m_parse_hex(&p, limit, &dev) || p >= limit || *p != ':')
		return 0;
	p++;
	if (!g2m_parse_hex(&p, limit, &dev))
		return 0;
	if (p >= limit || *p != ' ')
		return 0;
	p++;
	if (p >= limit || *p < '0' || *p > '9')
		return 0;
	while (p < limit && *p >= '0' && *p <= '9')
		p++;
	if (p < limit && *p != ' ')
		return 0;
	/*
	 * The kernel pads the pathname column with spaces, so skip the
	 * whole run; a pathname that itself starts with a space is
	 * indistinguishable from that padding and loses it, as before.
	 */
	while (p < limit && *p == ' ')
		p++;
	if (path && pathsz) {
		char *out = path;
		int truncated = 0;

		while (p < limit) {
			if ((size_t)(out - path) + 1 < pathsz)
				*out++ = *p;
			else
				truncated = 1;
			p++;
		}
		*out = 0;
		if (path_truncated)
			*path_truncated = truncated;
	} else if (path_truncated) {
		*path_truncated = p < limit;
	}
	return 1;
}

/*
 * Find the file mapping containing ADDR and its ELF load base by reading
 * /proc/self/maps.  On success BASE_OUT is the start of the object's first
 * mapping, END_OUT the end of the readable mapping that holds BASE_OUT,
 * and SEG_START/SEG_END the mapping that actually contains ADDR.  Returns 0
 * for anonymous mappings (stacks, JIT, vdso), non-ELF files, or when /proc
 * is unavailable; those callers count as musl.
 */
static int g2m_mapping_for(uintptr_t addr, uintptr_t *base_out,
			   uintptr_t *end_out, uintptr_t *seg_start,
			   uintptr_t *seg_end)
{
	struct g2m_maps m;
	uintptr_t hit_start = 0, hit_off = 0, hit_end = 0;
	uintptr_t fallback = 0, fallback_end = 0;
	char hit_path[G2M_MAPS_PATH] = "";
	int hit_path_truncated = 0;
	int have = 0, have_fallback = 0, pass;

	g2m_maps_open(&m);
	for (pass = 0; pass < 2; pass++) {
		const char *line;

		g2m_maps_rewind(&m);
		while (g2m_maps_next(&m, &line)) {
			uintptr_t start, end, off;
			int readable, path_truncated;
			char path[G2M_MAPS_PATH];

			if (m.truncated)
				continue;
			if (!g2m_parse_maps_line(line, m.line_len, &start,
						&end, &off, &readable,
						&path_truncated, path,
						sizeof path))
				continue;
			if (pass == 0) {
				if (addr >= start && addr < end) {
					size_t plen = strlen(path);

					hit_start = start;
					hit_end = end;
					hit_off = off;
					hit_path_truncated = path_truncated;
					if (plen >= sizeof hit_path)
						plen = sizeof hit_path - 1;
					memcpy(hit_path, path, plen);
					hit_path[plen] = 0;
					have = 1;
				}
			} else if (have && readable && off == 0
				   && !path_truncated && !hit_path_truncated
				   && strcmp(path, hit_path) == 0) {
				*base_out = start;
				*end_out = end;
				if (seg_start)
					*seg_start = hit_start;
				if (seg_end)
					*seg_end = hit_end;
				g2m_maps_close(&m);
				return 1;
			} else if (have && fallback
				   && fallback >= start
				   && fallback < end) {
				fallback_end = end;
				have_fallback = readable;
			}
		}
		if (pass == 0) {
			if (!have || hit_path[0] != '/')
				break;
			/* The header is at start - offset; refuse to
			 * compute it when the mapping offset is larger. */
			if (hit_off <= hit_start)
				fallback = hit_start - hit_off;
		}
	}
	g2m_maps_close(&m);
	if (have && fallback && have_fallback) {
		*base_out = fallback;
		*end_out = fallback_end;
		if (seg_start)
			*seg_start = hit_start;
		if (seg_end)
			*seg_end = hit_end;
		return 1;
	}
	return 0;
}

/*
 * True when [ADDR, ADDR+LEN) lies inside one readable mapping; END_OUT is
 * the end of that mapping.  Used to bound the ELF reader to memory that is
 * actually mapped.
 */
static int g2m_range_readable(uintptr_t addr, size_t len, uintptr_t *end_out)
{
	struct g2m_maps m;
	int found = 0;

	if (addr + len < addr)
		return 0;
	g2m_maps_open(&m);
	while (!found) {
		const char *line;

		if (!g2m_maps_next(&m, &line))
			break;
		{
			uintptr_t start, end, off;
			int readable, path_truncated;
			char path[G2M_MAPS_PATH];

			if (m.truncated)
				continue;
			if (!g2m_parse_maps_line(line, m.line_len, &start,
						&end, &off, &readable,
						&path_truncated, path,
						sizeof path))
				continue;
			if (!readable || addr < start || addr >= end)
				continue;
			if (addr + len > end)
				continue;
			if (end_out)
				*end_out = end;
			found = 1;
		}
	}
	g2m_maps_close(&m);
	return found;
}

#define G2M_MAX_PHDR 128
#define G2M_MAX_DYN 1024
#define G2M_MAX_NEEDED 64

/*
 * ELF class of the running ABI: a process only ever maps objects of its
 * own class, so the reader accepts Elf64 headers on x86-64 (LP64) and
 * Elf32 headers on i386 (ILP32).  ElfW() selects the matching structs.
 */
#if defined(__LP64__)
#define G2M_ELFCLASS ELFCLASS64
#else
#define G2M_ELFCLASS ELFCLASS32
#endif

/*
 * Does the NUL-terminated string at P equal "libc.so.6"?  LIMIT is the end
 * of the readable region holding P, so a malformed string cannot walk past
 * its mapping.
 */
static int g2m_name_is_libc(const char *p, uintptr_t limit)
{
	static const char want[] = "libc.so.6";
	size_t i = 0;

	while (want[i]) {
		if ((uintptr_t)(p + i) >= limit || p[i] != want[i])
			return 0;
		i++;
	}
	return (uintptr_t)(p + i) < limit && p[i] == '\0';
}

/*
 * Does the ELF object whose header is at BASE list libc.so.6 in DT_NEEDED?
 * BASE_END is the end of the readable mapping containing BASE; the header,
 * the program header table and every address derived from them are checked
 * against mapped memory before being dereferenced.
 */
static int g2m_object_needs_glibc_impl(uintptr_t base, uintptr_t base_end)
{
	const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *)base;
	const ElfW(Phdr) *ph;
	ElfW(Addr) strtab = 0;
	ElfW(Xword) strsz = 0;
	ElfW(Addr) needed[G2M_MAX_NEEDED];
	unsigned nneeded = 0;
	int needed_overflow = 0;
	uintptr_t lo = UINTPTR_MAX, hi = 0;
	uintptr_t bias;
	uintptr_t dyn_addr = 0;
	uintptr_t dyn_end;
	uintptr_t str_base;
	uintptr_t str_end;
	uintptr_t limit;
	unsigned i, n;

	if (base_end < base || base_end - base < sizeof *eh)
		return 0;
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0
	    || eh->e_ident[EI_CLASS] != G2M_ELFCLASS
	    || eh->e_ident[EI_DATA] != ELFDATA2LSB)
		return 0;
	if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN)
		return 0;
	if (eh->e_phentsize != sizeof(ElfW(Phdr))
	    || !eh->e_phnum || eh->e_phnum > G2M_MAX_PHDR)
		return 0;
	if (eh->e_phoff > base_end - base
	    || eh->e_phoff % _Alignof(ElfW(Phdr)) != 0
	    || (uintmax_t)eh->e_phnum * sizeof(ElfW(Phdr))
	       > base_end - base - eh->e_phoff)
		return 0;
	/* The header address is the load bias only for ET_DYN; ET_EXEC
	 * segments are already absolute. */
	bias = eh->e_type == ET_EXEC ? 0 : base;
	ph = (const ElfW(Phdr) *)(base + eh->e_phoff);
	for (i = 0; i < eh->e_phnum; i++) {
		ElfW(Phdr) p;

		memcpy(&p, &ph[i], sizeof p);
		if (p.p_type == PT_LOAD) {
			uintptr_t start = bias + p.p_vaddr;
			uintptr_t end = start + p.p_memsz;

			if (start < bias)
				return 0;
			if (end < start)
				end = UINTPTR_MAX;
			if (start < lo)
				lo = start;
			if (end > hi)
				hi = end;
		} else if (p.p_type == PT_DYNAMIC) {
			if (p.p_memsz < sizeof(ElfW(Dyn)))
				return 0;
			dyn_addr = bias + p.p_vaddr;
			if (dyn_addr < bias)
				return 0;
		}
	}
	if (!dyn_addr)
		return 0;
	if (!g2m_range_readable(dyn_addr, sizeof(ElfW(Dyn)), &dyn_end))
		return 0;
	for (n = 0; n < G2M_MAX_DYN; n++) {
		ElfW(Dyn) d;
		uintptr_t at = dyn_addr + (uintptr_t)n * sizeof(ElfW(Dyn));

		if (at < dyn_addr || at > dyn_end
		    || dyn_end - at < sizeof(ElfW(Dyn)))
			return 0;
		memcpy(&d, (const void *)at, sizeof d);
		if (d.d_tag == DT_NULL)
			break;
		if (d.d_tag == DT_STRTAB)
			strtab = d.d_un.d_ptr;
		else if (d.d_tag == DT_STRSZ)
			strsz = d.d_un.d_val;
		else if (d.d_tag == DT_NEEDED) {
			if (nneeded < G2M_MAX_NEEDED)
				needed[nneeded++] = d.d_un.d_val;
			else
				needed_overflow = 1;
		}
	}
	if (n == G2M_MAX_DYN)
		return 0;
	if (!nneeded && !needed_overflow)
		return 0;
	if (!strtab)
		return 0;
	/*
	 * DT_STRTAB is a link-time virtual address.  Some loaders relocate
	 * it in place and some leave it relative, so accept either form.
	 */
	str_base = (uintptr_t)strtab;
	if (!g2m_range_readable(str_base, 1, &str_end)) {
		if (!bias || str_base > UINTPTR_MAX - bias)
			return 0;
		str_base += bias;
		if (!g2m_range_readable(str_base, 1, &str_end))
			return 0;
	}
	if (str_base < lo || str_base >= hi)
		return 0;
	limit = str_end;
	if (strsz) {
		if (str_base > UINTPTR_MAX - strsz)
			return 0;
		if (str_base + strsz < limit)
			limit = str_base + strsz;
	}
	for (i = 0; i < nneeded; i++) {
		uintptr_t at;

		if (strsz && needed[i] >= strsz)
			continue;
		if (needed[i] > UINTPTR_MAX - str_base)
			continue;
		at = str_base + needed[i];
		if (at < str_base || at >= limit)
			continue;
		if (g2m_name_is_libc((const char *)at, limit))
			return 1;
	}
	return 0;
}

/* Every probe of one classification shares a single maps snapshot. */
static int g2m_object_needs_glibc(uintptr_t base, uintptr_t base_end)
{
	int r;

	g2m_maps_enter();
	r = g2m_object_needs_glibc_impl(base, base_end);
	g2m_maps_leave();
	return r;
}

static int g2m_caller_is_glibc(uintptr_t address, uintptr_t *seg_start,
			       uintptr_t *seg_end)
{
	uintptr_t base, end;
	int r;

	*seg_start = 0;
	*seg_end = 0;
	if (!address)
		return 0;
	g2m_maps_enter();
	r = g2m_mapping_for(address, &base, &end, seg_start, seg_end)
		&& g2m_object_needs_glibc(base, end);
	g2m_maps_leave();
	return r;
}

/*
 * Call sites repeat, and so do the objects behind them: every return
 * address inside one loaded segment has the same answer.  Cache by segment
 * range instead of exact address.  An exact-address table with one slot per
 * index made two call sites 2 KiB apart evict each other and pay a full
 * /proc/self/maps classification on every call; a range entry answers a
 * whole DSO segment, and the round-robin set only evicts when more than
 * G2M_CLASS_CACHE distinct segments are in active use.
 */
#define G2M_CLASS_CACHE 8

struct g2m_class_cache {
	uintptr_t start;
	uintptr_t end;
	int glibc;
	int valid;
};

static _Thread_local struct g2m_class_cache g2m_class_cache[G2M_CLASS_CACHE];
static _Thread_local unsigned g2m_class_cache_mru;
static _Thread_local unsigned g2m_class_cache_next;

static int g2m_class_cache_match(const struct g2m_class_cache *e,
				uintptr_t address)
{
	return e->valid && address - e->start < e->end - e->start;
}

static int g2m_caller_is_glibc_cached(uintptr_t address)
{
	struct g2m_class_cache *e = &g2m_class_cache[g2m_class_cache_mru];
	uintptr_t seg_start, seg_end;
	unsigned i;
	int glibc;

	if (g2m_class_cache_match(e, address))
		return e->glibc;
	for (i = 0; i < G2M_CLASS_CACHE; i++) {
		e = &g2m_class_cache[i];
		if (!g2m_class_cache_match(e, address))
			continue;
		g2m_class_cache_mru = i;
		return e->glibc;
	}
	glibc = g2m_caller_is_glibc(address, &seg_start, &seg_end);
	if (seg_end > seg_start) {
		i = g2m_class_cache_next;
		e = &g2m_class_cache[i];
		e->start = seg_start;
		e->end = seg_end;
		e->glibc = glibc;
		e->valid = 1;
		g2m_class_cache_mru = i;
		g2m_class_cache_next = (i + 1) % G2M_CLASS_CACHE;
	}
	return glibc;
}


/* True for exactly /proc/self/exe or /proc/<this pid>/exe. */
static int g2m_is_own_exe_path(const char *path)
{
	char own[48];
	char pid[16];
	unsigned long v;
	size_t n = 0, i;
	size_t plen;

	/* Every possible match starts with /proc/: skip getpid() for the
	 * common case of an ordinary path. */
	if (!path || strncmp(path, "/proc/", 6) != 0)
		return 0;
	if (strcmp(path, "/proc/self/exe") == 0)
		return 1;
	/* Only /proc/<digits>/exe can match the pid form. */
	plen = strlen(path);
	if (plen <= 6 + 4 || strcmp(path + plen - 4, "/exe") != 0)
		return 0;
	v = (unsigned long)getpid();
	do {
		pid[n++] = (char)('0' + v % 10);
		v /= 10;
	} while (v && n < sizeof pid);
	/* pid is reversed; build the expected path forward. */
	{
		static const char prefix[] = "/proc/";
		static const char suffix[] = "/exe";
		size_t k = 0;

		if (sizeof own < sizeof prefix + n + sizeof suffix)
			return 0;
		memcpy(own, prefix, sizeof prefix - 1);
		k = sizeof prefix - 1;
		for (i = n; i > 0; i--)
			own[k++] = pid[i - 1];
		memcpy(own + k, suffix, sizeof suffix);
		plen = k + sizeof suffix - 1;
	}
	return strlen(path) == plen && memcmp(path, own, plen) == 0;
}


/*
 * Return the recorded program path for a matching request from a glibc
 * caller, with readlink's semantics: at most BUFSIZ bytes, never a NUL
 * terminator, return value is the number of bytes stored.  Returns -1 when
 * the request should be forwarded to musl instead.
 */
static ssize_t g2m_exe_readlink(const char *path, char *buf, size_t bufsiz,
			       uintptr_t ra)
{
	const char *target;
	size_t len;

	/* Reject ordinary paths before secure_getenv() and the /proc checks. */
	if (!buf || bufsiz == 0 || !g2m_is_own_exe_path(path))
		return -1;
	target = secure_getenv("G2M_EXEC_PATH");
	if (!target || target[0] != '/')
		return -1;
	if (!g2m_caller_is_glibc_cached(ra))
		return -1;
	len = strlen(target);
	if (len > bufsiz)
		len = bufsiz;
	memcpy(buf, target, len);
	return (ssize_t)len;
}

G2M_EXPORT ssize_t readlink(const char *path, char *buf, size_t bufsiz)
{
	typedef ssize_t (*g2m_readlink_fn)(const char *, char *, size_t);
	ssize_t r = g2m_exe_readlink(path, buf, bufsiz,
				    (uintptr_t)__builtin_return_address(0));
	g2m_readlink_fn real;

	if (r >= 0)
		return r;
	real = (g2m_readlink_fn)g2m_next_sym(&g2m_readlink_sym, "readlink");
	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(path, buf, bufsiz);
}

G2M_EXPORT ssize_t readlinkat(int dirfd, const char *path, char *buf,
			      size_t bufsiz)
{
	typedef ssize_t (*g2m_readlinkat_fn)(int, const char *, char *, size_t);
	ssize_t r = g2m_exe_readlink(path, buf, bufsiz,
				    (uintptr_t)__builtin_return_address(0));
	g2m_readlinkat_fn real;

	if (r >= 0)
		return r;
	real = (g2m_readlinkat_fn)g2m_next_sym(&g2m_readlinkat_sym,
					      "readlinkat");
	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(dirfd, path, buf, bufsiz);
}


static void *g2m_realpath_sym;

/*
 * realpath(3) of /proc/self/exe is how Wine locates its own directory.  The
 * kernel target is the musl loader, and musl's realpath resolves it with an
 * internal readlink call that classifies as musl, so interpose realpath
 * itself.
 *
 * Classification rule: match by path alone, without a caller test.  The
 * recorded path is the true program path for every caller (a musl caller is
 * not given a different answer about the process's identity), and
 * canonicalize_file_name reaches this function from musl-classified shim
 * code.  Only the exact /proc exe paths are matched; every other path is
 * forwarded unchanged.
 *
 * G2M_EXEC_PATH is already canonical - the loader records realpath(prog) or
 * the kernel's /proc/self/exe target - so it is returned as recorded rather
 * than resolved again.  realpathat is not exported by musl or glibc, so
 * there is nothing else to interpose; __realpath_chk and
 * canonicalize_file_name both call realpath and are covered by this hook.
 */
G2M_EXPORT char *realpath(const char *path, char *resolved)
{
	typedef char *(*g2m_realpath_fn)(const char *, char *);
	const char *target;
	size_t len;
	g2m_realpath_fn real;

	if (g2m_is_own_exe_path(path)) {
		target = secure_getenv("G2M_EXEC_PATH");
		if (target && target[0] == '/') {
			len = strlen(target);
			if (len >= PATH_MAX) {
				errno = ENAMETOOLONG;
				return NULL;
			}
			if (!resolved) {
				resolved = malloc(len + 1);
				if (!resolved) {
					errno = ENOMEM;
					return NULL;
				}
			}
			memmove(resolved, target, len + 1);
			return resolved;
		}
	}
	real = (g2m_realpath_fn)g2m_next_sym(&g2m_realpath_sym, "realpath");
	if (!real) {
		errno = ENOSYS;
		return NULL;
	}
	return real(path, resolved);
}


static void *g2m_getauxval_sym;

/*
 * Wine gets its bindir from AT_EXECFN.  In shim mode the kernel recorded
 * the musl loader as the executed file, so report the real program path
 * that the loader saved.  Every other entry, and AT_EXECFN when no path
 * was recorded, is musl's own value.
 */
G2M_EXPORT unsigned long getauxval(unsigned long type)
{
	typedef unsigned long (*g2m_getauxval_fn)(unsigned long);
	const char *target;
	g2m_getauxval_fn real;

	if (type == AT_EXECFN) {
		target = secure_getenv("G2M_EXEC_PATH");
		if (target && target[0] == '/')
			return (unsigned long)(uintptr_t)target;
	}
	real = (g2m_getauxval_fn)g2m_next_sym(&g2m_getauxval_sym,
					     "getauxval");
	if (!real) {
		errno = ENOSYS;
		return 0;
	}
	return real(type);
}


static void *g2m_execve_sym;
static void *g2m_execv_sym;
static void *g2m_execvp_sym;
static void *g2m_execvpe_sym;
static void *g2m_execveat_sym;
static void *g2m_fexecve_sym;

static ssize_t g2m_next_readlink(const char *path, char *buf, size_t bufsiz)
{
	typedef ssize_t (*g2m_readlink_fn)(const char *, char *, size_t);
	g2m_readlink_fn real = (g2m_readlink_fn)g2m_next_sym(
		&g2m_readlink_sym, "readlink");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(path, buf, bufsiz);
}

/*
 * Return the pathname to execute.  For a matching /proc exe request from a
 * glibc caller this is G2M_EXEC_PATH, or - when the loader recorded none -
 * the kernel's own /proc/self/exe target.  The fallback covers --native /
 * bwrap runs, where this loader stub is not in the exec chain and
 * /proc/self/exe is already the real main executable.  BUF belongs to the
 * caller and only holds the fallback value.  ARGV is never consulted or
 * modified.
 */
static const char *g2m_redirect_path(const char *path, uintptr_t ra,
				     char *buf, size_t bufsz)
{
	const char *target;
	ssize_t n;

	if (!path || !g2m_is_own_exe_path(path))
		return path;
	target = secure_getenv("G2M_EXEC_PATH");
	if (!g2m_caller_is_glibc_cached(ra))
		return path;
	if (target && target[0] == '/')
		return target;
	n = g2m_next_readlink(path, buf, bufsz);
	if (n <= 0 || (size_t)n >= bufsz)
		return path;
	buf[n] = 0;
	return buf[0] == '/' ? buf : path;
}

G2M_EXPORT int execve(const char *path, char *const argv[],
		      char *const envp[])
{
	typedef int (*g2m_execve_fn)(const char *, char *const[],
				    char *const[]);
	char pathbuf[PATH_MAX];
	const char *newpath = g2m_redirect_path(
		path, (uintptr_t)__builtin_return_address(0),
		pathbuf, sizeof pathbuf);
	g2m_execve_fn real =
		(g2m_execve_fn)g2m_next_sym(&g2m_execve_sym, "execve");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(newpath, argv, envp);
}

G2M_EXPORT int execv(const char *path, char *const argv[])
{
	typedef int (*g2m_execv_fn)(const char *, char *const[]);
	char pathbuf[PATH_MAX];
	const char *newpath = g2m_redirect_path(
		path, (uintptr_t)__builtin_return_address(0),
		pathbuf, sizeof pathbuf);
	g2m_execv_fn real = (g2m_execv_fn)g2m_next_sym(&g2m_execv_sym, "execv");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(newpath, argv);
}

G2M_EXPORT int execvp(const char *file, char *const argv[])
{
	typedef int (*g2m_execvp_fn)(const char *, char *const[]);
	char pathbuf[PATH_MAX];
	const char *newpath = g2m_redirect_path(
		file, (uintptr_t)__builtin_return_address(0),
		pathbuf, sizeof pathbuf);
	g2m_execvp_fn real =
		(g2m_execvp_fn)g2m_next_sym(&g2m_execvp_sym, "execvp");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(newpath, argv);
}

G2M_EXPORT int execvpe(const char *file, char *const argv[],
		       char *const envp[])
{
	typedef int (*g2m_execvpe_fn)(const char *, char *const[],
				     char *const[]);
	char pathbuf[PATH_MAX];
	const char *newpath = g2m_redirect_path(
		file, (uintptr_t)__builtin_return_address(0),
		pathbuf, sizeof pathbuf);
	g2m_execvpe_fn real =
		(g2m_execvpe_fn)g2m_next_sym(&g2m_execvpe_sym, "execvpe");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(newpath, argv, envp);
}

G2M_EXPORT int execveat(int dirfd, const char *path, char *const argv[],
			char *const envp[], int flags)
{
	typedef int (*g2m_execveat_fn)(int, const char *, char *const[],
				      char *const[], int);
	char pathbuf[PATH_MAX];
	const char *newpath = path;
	g2m_execveat_fn real;

	/* Relative names depend on DIRFD and an empty pathname is an fd
	 * reference; neither can be identified as /proc/<pid>/exe. */
	if (path && path[0] == '/' && !(flags & AT_EMPTY_PATH))
		newpath = g2m_redirect_path(
			path, (uintptr_t)__builtin_return_address(0),
			pathbuf, sizeof pathbuf);
	real = (g2m_execveat_fn)g2m_next_sym(&g2m_execveat_sym,
					   "execveat");
	if (!real) {
		/* musl 1.2.6 does not export execveat; the kernel entry
		 * point is still available. */
#ifdef SYS_execveat
		return (int)syscall(SYS_execveat, dirfd, newpath, argv,
				    envp, flags);
#else
		errno = ENOSYS;
		return -1;
#endif
	}
	return real(dirfd, newpath, argv, envp, flags);
}

G2M_EXPORT int fexecve(int fd, char *const argv[], char *const envp[])
{
	typedef int (*g2m_fexecve_fn)(int, char *const[], char *const[]);
	g2m_fexecve_fn real =
		(g2m_fexecve_fn)g2m_next_sym(&g2m_fexecve_sym, "fexecve");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(fd, argv, envp);
}

/*
 * Test hook: tests/exec_path.c maps crafted ELF images and calls the
 * static reader directly, because no interposed entry point can be made
 * to classify an arbitrary object.
 */
G2M_EXPORT int g2m_test_object_needs_glibc(uintptr_t base, uintptr_t end)
{
	return g2m_object_needs_glibc(base, end);
}

/*
 * Test hooks (tests/exec_path.c).  A process cannot make the kernel print
 * a hostile /proc/self/maps line, so the parser is reached directly.  LEN
 * excludes the newline.  g2m_test_exec_path_scan_maps runs the production
 * snapshot reader over LEN bytes of DATA and returns how many lines it
 * accepted; overlong lines are skipped there, not parsed as a prefix.
 */
G2M_EXPORT int g2m_test_exec_path_parse_maps_line(
	const char *line, size_t len, uintptr_t *start, uintptr_t *end,
	uintptr_t *offset, int *readable, int *path_truncated,
	char *path, size_t pathsz)
{
	uintptr_t s, e, o;
	int r, p, t = 0;

	r = g2m_parse_maps_line(line, len, &s, &e, &o, &p, &t, path, pathsz);
	if (!r)
		return 0;
	if (start)
		*start = s;
	if (end)
		*end = e;
	if (offset)
		*offset = o;
	if (readable)
		*readable = p;
	if (path_truncated)
		*path_truncated = t;
	return 1;
}

G2M_EXPORT int g2m_test_exec_path_scan_maps(const char *data, size_t len)
{
	struct g2m_maps m;
	const char *line;
	int count = 0;

	memset(&m, 0, sizeof m);
	m.data = data;
	m.len = len;
	m.fd = -1;
	while (g2m_maps_next(&m, &line)) {
		uintptr_t start, end, off;
		int readable, path_truncated;
		char path[G2M_MAPS_PATH];

		if (m.truncated)
			continue;
		if (g2m_parse_maps_line(line, m.line_len, &start, &end, &off,
				       &readable, &path_truncated, path,
				       sizeof path))
			count++;
	}
	return count;
}
