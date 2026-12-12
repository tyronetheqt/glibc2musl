/*
 * gmon-compatible profiling for the glibc2musl shim.
 *
 * This is an independent implementation of the traditional BSD/gprof
 * gmon interface (monstartup/__monstartup, moncontrol, _mcleanup) written
 * from the documented gmon.out ABI.  The file format is the one gprof
 * reads: a 20-byte header ("gmon", version 1, three spare words), an
 * optional time histogram record (tag 0 followed by a 40-byte descriptor
 * and the unsigned-short counters), optional call-graph arc records
 * (tag 1), and optional basic-block records (tag 2, never written here).
 *
 * Sampling mechanism
 * ------------------
 * The historical profil(2) syscall is not available on x86-64 Linux:
 * syscall number 98 on this ABI is getrusage, and the kernel has no
 * profile buffer syscall for x86-64 (glibc's own x86-64 gmon therefore
 * uses the POSIX path in sysdeps/posix/profil.c).  Passing a histogram
 * buffer to syscall 98 would make the kernel interpret it as a struct
 * rusage pointer, so this file does not do that.  Instead it uses the
 * same portable mechanism glibc uses: a SIGPROF handler fed by
 * ITIMER_PROF, which fires once per CPU-time clock tick (typically
 * 100 Hz).  The handler reads the interrupted PC from the signal
 * ucontext and increments the matching unsigned-short histogram bucket.
 * The histogram is real sampled data, not synthesized counts.
 *
 * Call-graph arcs
 * ---------------
 * Call-graph arcs are NOT available.  Recording them requires an mcount
 * entry hook (assembly that preserves the caller's argument registers)
 * plus the tostruct/froms bookkeeping, and _dl_mcount/_dl_mcount_wrapper
 * for shared-object profiling.  This shim intentionally does not provide
 * mcount, _dl_mcount or _dl_mcount_wrapper: a -pg binary that needs them
 * will fail to resolve rather than silently lose its call graph, while
 * the flat PC histogram above is fully real.  _dl_mcount_wrapper_check
 * is provided elsewhere (gnu_misc2.c) and is not duplicated here.
 * Consequently gmon.out contains the histogram record only; gprof
 * prints flat-profile output and no call graph.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

/* gmon.out record layout (BSD gmon, as consumed by gprof). */
#define GMON_MAGIC		"gmon"
#define GMON_VERSION		1
#define GMON_TAG_TIME_HIST	0
#define GMON_TAG_CG_ARC		1

/* Histogram geometry, matching the traditional gmon constants. */
#define HISTCOUNTER		unsigned short
#define HISTFRACTION		2
#define SCALE_1_TO_1		0x10000U

/* Profiling states (values follow the traditional gmon headers). */
#define GMON_PROF_ON		0
#define GMON_PROF_BUSY		1
#define GMON_PROF_ERROR		2
#define GMON_PROF_OFF		3

#define ROUNDDOWN(x, y)		((x) / (y) * (y))
#define ROUNDUP(x, y)		(((x) + (y) - 1) / (y) * (y))

struct g2m_gmonparam {
	long state;
	HISTCOUNTER *kcount;
	unsigned long kcountsize;
	unsigned long lowpc;
	unsigned long highpc;
	unsigned long textsize;
};

static struct g2m_gmonparam gmonparam = { GMON_PROF_OFF, NULL, 0, 0, 0, 0 };
static unsigned int gmon_scale;

/* Saved application state, restored when profiling stops. */
static struct sigaction gmon_saved_sigaction;
static struct itimerval gmon_saved_timer;
static int gmon_saved;

static int gmon_clock_ticks(void)
{
	long hz = sysconf(_SC_CLK_TCK);

	return (hz > 0 && hz <= 1000000) ? (int)hz : 100;
}

/*
 * Interrupted PC from a signal ucontext.  x86-64 stores it in REG_RIP
 * (64-bit greg_t); i386 stores a 32-bit EIP in REG_EIP (greg_t is int).
 */
#if defined(__x86_64__)
#define G2M_UCONTEXT_PC(uc) ((unsigned long)(uc)->uc_mcontext.gregs[REG_RIP])
#elif defined(__i386__)
#define G2M_UCONTEXT_PC(uc) ((unsigned long)(uc)->uc_mcontext.gregs[REG_EIP])
#else
# error "gmon: unsupported architecture"
#endif

/*
 * SIGPROF sampler.  Only async-signal-safe operations are used: the PC
 * comes from the ucontext, and the bucket is a plain unsigned-short
 * increment (racy across threads, exactly like the historical libc
 * implementation, which is acceptable for statistical counts).
 */
static void gmon_sigprof(int sig, siginfo_t *info, void *context)
{
	ucontext_t *uc = context;
	unsigned long pc;
	unsigned long long index;

	(void)sig;
	(void)info;

	if (gmonparam.state != GMON_PROF_ON || gmonparam.kcount == NULL)
		return;

	pc = G2M_UCONTEXT_PC(uc);
	if (pc < gmonparam.lowpc || pc >= gmonparam.highpc)
		return;

	/* Index = ((PC - offset) / sizeof(HISTCOUNTER)) * scale / 65536. */
	index = (unsigned long long)((pc - gmonparam.lowpc) /
				     sizeof(HISTCOUNTER)) * gmon_scale;
	index >>= 16;
	if (index < gmonparam.kcountsize / sizeof(HISTCOUNTER))
		gmonparam.kcount[index]++;
}

static int gmon_timer_start(void)
{
	struct sigaction act;
	struct itimerval timer;
	long usec = 1000000 / gmon_clock_ticks();

	memset(&act, 0, sizeof act);
	act.sa_sigaction = gmon_sigprof;
	act.sa_flags = SA_SIGINFO | SA_RESTART;
	sigfillset(&act.sa_mask);

	if (sigaction(SIGPROF, &act, &gmon_saved_sigaction) < 0)
		return -1;

	memset(&timer, 0, sizeof timer);
	timer.it_value.tv_usec = usec > 0 ? usec : 1;
	timer.it_interval = timer.it_value;
	if (setitimer(ITIMER_PROF, &timer, &gmon_saved_timer) < 0) {
		sigaction(SIGPROF, &gmon_saved_sigaction, NULL);
		return -1;
	}
	gmon_saved = 1;
	return 0;
}

static void gmon_timer_stop(void)
{
	struct itimerval zero;

	if (!gmon_saved)
		return;

	memset(&zero, 0, sizeof zero);
	setitimer(ITIMER_PROF, &zero, NULL);
	sigaction(SIGPROF, &gmon_saved_sigaction, NULL);
	/* Put back a timer the application had armed before us. */
	setitimer(ITIMER_PROF, &gmon_saved_timer, NULL);
	gmon_saved = 0;
}

/* Start (mode != 0) or stop (mode == 0) sampling. */
G2M_EXPORT void moncontrol(int mode)
{
	if (mode) {
		if (gmonparam.state == GMON_PROF_ON ||
		    gmonparam.state == GMON_PROF_ERROR ||
		    gmonparam.kcount == NULL)
			return;
		if (gmon_timer_start() < 0) {
			gmonparam.state = GMON_PROF_ERROR;
			return;
		}
		gmonparam.state = GMON_PROF_ON;
	} else {
		gmon_timer_stop();
		if (gmonparam.state != GMON_PROF_ERROR)
			gmonparam.state = GMON_PROF_OFF;
	}
}

static void gmon_startup(unsigned long lowpc, unsigned long highpc)
{
	struct g2m_gmonparam *p = &gmonparam;
	unsigned long half;

	/*
	 * A second startup without an intervening _mcleanup is ignored,
	 * like glibc does, so the buffer is not leaked or replaced while
	 * sampling is still using it.
	 */
	if (p->kcount != NULL || p->state == GMON_PROF_ON)
		return;

	if (highpc <= lowpc) {
		p->state = GMON_PROF_ERROR;
		return;
	}

	/* Keep text addresses and histogram indices aligned.  Refuse a
	 * range whose rounded end would wrap around. */
	if (highpc > (unsigned long)-1
		     - (HISTFRACTION * sizeof(HISTCOUNTER) - 1)) {
		p->state = GMON_PROF_ERROR;
		return;
	}
	lowpc = ROUNDDOWN(lowpc, HISTFRACTION * sizeof(HISTCOUNTER));
	highpc = ROUNDUP(highpc, HISTFRACTION * sizeof(HISTCOUNTER));
	if (highpc <= lowpc) {
		p->state = GMON_PROF_ERROR;
		return;
	}
	p->lowpc = lowpc;
	p->highpc = highpc;
	p->textsize = highpc - lowpc;

	half = p->textsize / HISTFRACTION;
	if (half > (unsigned long)-1 - (sizeof(unsigned long) - 1)) {
		p->state = GMON_PROF_ERROR;
		return;
	}
	p->kcountsize = ROUNDUP(half, sizeof(unsigned long));
	if (p->kcountsize == 0)
		p->kcountsize = sizeof(unsigned long);

	if (p->kcountsize < p->textsize) {
		unsigned long long scale;

		scale = ((unsigned long long)p->kcountsize << 16) /
			p->textsize;
		if (scale == 0)
			scale = 1;
		gmon_scale = (unsigned int)scale;
	} else {
		gmon_scale = SCALE_1_TO_1;
	}

	p->kcount = calloc(1, p->kcountsize);
	if (p->kcount == NULL) {
		p->state = GMON_PROF_ERROR;
		return;
	}

	moncontrol(1);
	if (p->state != GMON_PROF_ON) {
		free(p->kcount);
		p->kcount = NULL;
		p->kcountsize = 0;
	}
}

G2M_EXPORT void monstartup(unsigned long lowpc, unsigned long highpc)
{
	gmon_startup(lowpc, highpc);
}

G2M_EXPORT void __monstartup(unsigned long lowpc, unsigned long highpc)
{
	gmon_startup(lowpc, highpc);
}


static int gmon_fd_write(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	while (len > 0) {
		ssize_t n = write(fd, p, len);

		if (n <= 0) {
			if (n < 0 && errno == EINTR)
				continue;
			if (n == 0)
				errno = EIO;	/* no progress: never spin */
			return -1;
		}
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static void gmon_put32(unsigned char *dst, uint32_t value)
{
	dst[0] = (unsigned char)value;
	dst[1] = (unsigned char)(value >> 8);
	dst[2] = (unsigned char)(value >> 16);
	dst[3] = (unsigned char)(value >> 24);
}

static void gmon_put64(unsigned char *dst, uint64_t value)
{
	gmon_put32(dst, (uint32_t)value);
	gmon_put32(dst + 4, (uint32_t)(value >> 32));
}

/*
 * gmon.out stores addresses as the writing program's native pointer
 * (glibc's gmon_hist_hdr uses char *), so gprof built for the same ABI
 * reads 8-byte values on x86-64 and 4-byte values on i386.
 */
static void gmon_put_word(unsigned char *dst, unsigned long value)
{
	if (sizeof value == sizeof(uint64_t))
		gmon_put64(dst, (uint64_t)value);
	else
		gmon_put32(dst, (uint32_t)value);
}

struct gmon_load_address {
	unsigned long address;
	unsigned long pc;
};

static int gmon_main_object(struct dl_phdr_info *info, size_t size, void *data)
{
	struct gmon_load_address *load = data;
	ElfW(Half) i;

	(void)size;
	/*
	 * Find the mapped object that contains the profiled PC and report
	 * its load bias.  This works both when the program is the kernel's
	 * main image and when musl's loader starts it as a loaded DSO
	 * (explicit loader invocation), where AT_PHDR belongs to the
	 * loader and the empty dlpi_name belongs to the vDSO.  gprof wants
	 * addresses relative to the ELF's link-time vaddrs, which is
	 * exactly dlpi_addr.
	 */
	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		unsigned long start, end;

		if (ph->p_type != PT_LOAD)
			continue;
		start = (unsigned long)info->dlpi_addr +
			(unsigned long)ph->p_vaddr;
		end = start + (unsigned long)ph->p_memsz;
		if (end < start)
			end = (unsigned long)-1;
		if (load->pc >= start && load->pc < end) {
			load->address = (unsigned long)info->dlpi_addr;
			return 1;
		}
	}
	return 0;
}

static unsigned long gmon_load_address(unsigned long pc)
{
	struct gmon_load_address load = { 0, pc };

	dl_iterate_phdr(gmon_main_object, &load);
	return load.address;
}

static int gmon_open_out(void)
{
	const char *prefix = getenv("GMON_OUT_PREFIX");

	if (prefix != NULL && prefix[0] != '\0') {
		char name[4096];
		int n = snprintf(name, sizeof name, "%s.%u", prefix,
				 (unsigned int)getpid());

		if (n > 0 && (size_t)n < sizeof name)
			return open(name, O_WRONLY | O_CREAT | O_TRUNC |
				    O_NOFOLLOW | O_CLOEXEC, 0666);
	}
	return open("gmon.out", O_WRONLY | O_CREAT | O_TRUNC |
		    O_NOFOLLOW | O_CLOEXEC, 0666);
}

static void gmon_write_out(void)
{
	struct g2m_gmonparam *p = &gmonparam;
	unsigned long load_address = gmon_load_address(p->lowpc);
	unsigned char header[20];
	/* tag, two native-word addresses, hist_size, prof_rate, dimension. */
	unsigned char hist[1 + 2 * sizeof(unsigned long) + 4 + 4 + 16];
	int fd;

	fd = gmon_open_out();
	if (fd < 0)
		return;

	memset(header, 0, sizeof header);
	memcpy(header, GMON_MAGIC, 4);
	gmon_put32(header + 4, GMON_VERSION);
	/* header[8..19] stays zero: the three spare 32-bit words. */
	if (gmon_fd_write(fd, header, sizeof header) < 0) {
		close(fd);
		return;
	}

	if (p->kcountsize > 0) {
		size_t off = 1;

		hist[0] = GMON_TAG_TIME_HIST;
		gmon_put_word(hist + off,
			      p->lowpc - load_address);
		off += sizeof(unsigned long);
		gmon_put_word(hist + off,
			      p->highpc - load_address);
		off += sizeof(unsigned long);
		gmon_put32(hist + off,
			   (uint32_t)(p->kcountsize / sizeof(HISTCOUNTER)));
		off += 4;
		gmon_put32(hist + off, (uint32_t)gmon_clock_ticks());
		off += 4;
		memset(hist + off, 0, 16);
		memcpy(hist + off, "seconds", 7);
		hist[off + 15] = 's';
		if (gmon_fd_write(fd, hist, off + 16) < 0) {
			close(fd);
			return;
		}
		if (gmon_fd_write(fd, p->kcount, p->kcountsize) < 0) {
			close(fd);
			return;
		}
	}

	close(fd);
}

G2M_EXPORT void _mcleanup(void)
{
	struct g2m_gmonparam *p = &gmonparam;

	moncontrol(0);

	if (p->state != GMON_PROF_ERROR && p->kcount != NULL)
		gmon_write_out();

	free(p->kcount);
	p->kcount = NULL;
	p->kcountsize = 0;
	p->lowpc = 0;
	p->highpc = 0;
	p->textsize = 0;
	p->state = GMON_PROF_OFF;
}
