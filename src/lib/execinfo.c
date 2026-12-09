/*
 * execinfo for musl: backtrace, backtrace_symbols, backtrace_symbols_fd.
 *
 * backtrace() uses the libgcc unwinder (_Unwind_Backtrace) when it is
 * available: linked into the process, or loaded on first use from
 * libgcc_s.  libgcc_s is an optional dependency of the shim, so the
 * reference is weak and a frame-pointer walk is used as a fallback.
 *
 * backtrace_symbols() and backtrace_symbols_fd() format addresses the
 * way glibc does, using dladdr():
 *
 *     module(symbol+0xoffset) [0xaddress]
 *
 * musl has no <execinfo.h>, so the prototypes are declared here.
 */
#include "g2m.h"

#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <unistd.h>

/*
 * The small part of <unwind.h> we need, declared by hand so that we do
 * not depend on a compiler-provided header being present.  The values
 * match libgcc's _Unwind_Reason_Code.
 */
typedef int _Unwind_Reason_Code;
struct _Unwind_Context;
typedef _Unwind_Reason_Code (*_Unwind_Trace_Fn)(struct _Unwind_Context *,
						void *);

#define _URC_NO_REASON 0
#define _URC_END_OF_STACK 5

extern _Unwind_Reason_Code _Unwind_Backtrace(_Unwind_Trace_Fn, void *)
	__attribute__((weak));
extern unsigned long _Unwind_GetIP(struct _Unwind_Context *)
	__attribute__((weak));

/*
 * dlopen/dlsym are weak as well: musl always provides them, but a
 * statically linked program may not, and the shim must still work there.
 */
extern void *dlopen(const char *, int) __attribute__((weak));
extern void *dlsym(void *, const char *) __attribute__((weak));

struct trace_arg {
	void **buffer;
	int count;
	int size;
	unsigned long (*getip)(struct _Unwind_Context *);
};

static _Unwind_Reason_Code unwind_callback(struct _Unwind_Context *ctx,
					   void *argp)
{
	struct trace_arg *arg = argp;
	unsigned long ip;

	/* The first frame is _Unwind_Backtrace's own caller: backtrace(). */
	if (arg->count < 0) {
		arg->count = 0;
		return _URC_NO_REASON;
	}

	ip = arg->getip(ctx);
	if (ip == 0)
		return _URC_END_OF_STACK;
	if (arg->count >= arg->size)
		return _URC_END_OF_STACK;
	arg->buffer[arg->count++] = (void *)ip;
	if (arg->count >= arg->size)
		return _URC_END_OF_STACK;
	return _URC_NO_REASON;
}

/*
 * The unwinder is optional.  When the process did not link libgcc_s, the
 * weak references above stay NULL even if the library is installed, so
 * resolve it lazily on first use instead of adding a hard dependency.
 * The handle is never closed and the resolved pointers are cached for the
 * life of the process.  A failure is remembered too: retrying a dlopen
 * that the loader already rejected would only add cost to every trace.
 */
static _Unwind_Reason_Code (*unwind_backtrace_fn)(_Unwind_Trace_Fn, void *);
static unsigned long (*unwind_getip_fn)(struct _Unwind_Context *);
static int unwind_load_state; /* 0 = not tried, 1 = loading, 2 = done */

static void load_unwinder(void)
{
	_Unwind_Reason_Code (*bt)(_Unwind_Trace_Fn, void *);
	unsigned long (*getip)(struct _Unwind_Context *);
	void *handle;

	if (__atomic_load_n(&unwind_load_state, __ATOMIC_ACQUIRE) != 0)
		return;
	/*
	 * A thread that loses the race does not wait: this call simply uses
	 * the fallback while the winner finishes loading.
	 */
	if (__atomic_exchange_n(&unwind_load_state, 1, __ATOMIC_ACQ_REL) != 0)
		return;

	if (dlopen != NULL && dlsym != NULL) {
		handle = dlopen("libgcc_s.so.1", RTLD_LAZY | RTLD_LOCAL);
		if (handle != NULL) {
			bt = (_Unwind_Reason_Code (*)(_Unwind_Trace_Fn, void *))
				dlsym(handle, "_Unwind_Backtrace");
			getip = (unsigned long (*)(struct _Unwind_Context *))
				dlsym(handle, "_Unwind_GetIP");
			/*
			 * Publish the IP getter first: a reader that sees
			 * the backtrace pointer (acquire) sees both.
			 */
			if (bt != NULL && getip != NULL) {
				__atomic_store_n(&unwind_getip_fn, getip,
						 __ATOMIC_RELAXED);
				__atomic_store_n(&unwind_backtrace_fn, bt,
						 __ATOMIC_RELEASE);
			}
		}
	}
	__atomic_store_n(&unwind_load_state, 2, __ATOMIC_RELEASE);
}

/*
 * A return address is only believable if the instruction before it is a
 * call.  Reading those bytes directly could fault on a bogus frame, so
 * use process_vm_readv(), which reports an error instead of raising
 * SIGSEGV.  Unknown instruction shapes are rejected: the fallback may
 * report fewer frames, never invented ones.
 */
static int looks_like_return_address(void *ret)
{
	unsigned char insn[6];
	struct iovec local = { insn, sizeof insn };
	struct iovec remote = { (char *)ret - sizeof insn, sizeof insn };

	if (process_vm_readv(getpid(), &local, 1, &remote, 1, 0)
	    != (ssize_t)sizeof insn)
		return 0;
	if (insn[1] == 0xe8)	/* call rel32 */
		return 1;
	/* call *reg / call *mem: FF /2, two to six bytes long. */
	return insn[0] == 0xff || insn[3] == 0xff || insn[4] == 0xff;
}

/*
 * Fallback for builds without an unwinder: walk the frame pointer chain.
 * Compilers may omit the frame pointer, so a link is only trusted while it
 * is an aligned, increasing address inside this thread's stack, the first
 * return address must be the one backtrace() really has, and every return
 * address must follow a call.  Junk ends the walk: returning fewer real
 * frames is better than inventing frames.
 */
__attribute__((noinline))
static int backtrace_frame_pointer(void **buffer, int size)
{
	char here;
	uintptr_t sp = (uintptr_t)&here;
	uintptr_t stack_top = UINTPTR_MAX;
	void *own_ret = __builtin_return_address(0);
	struct rlimit rl;
	void **bp = (void **)__builtin_frame_address(0);
	int n = 0;

	if (getrlimit(RLIMIT_STACK, &rl) == 0 &&
	    rl.rlim_cur != RLIM_INFINITY &&
	    (uintptr_t)rl.rlim_cur < UINTPTR_MAX - sp)
		stack_top = sp + (uintptr_t)rl.rlim_cur;

	while (bp != NULL && n < size) {
		uintptr_t bpa = (uintptr_t)bp;
		void *ret;
		void **next;

		if (bpa < sp || bpa >= stack_top ||
		    (bpa & (sizeof(void *) - 1)))
			break;
		ret = bp[1];
		next = (void **)bp[0];

		if (n == 0 && ret != own_ret)
			break;
		if ((uintptr_t)ret < 4096 ||
		    ((uintptr_t)ret >= sp && (uintptr_t)ret < stack_top))
			break;
		/* The first frame is vouched for by own_ret; later ones
		 * must look like real call returns. */
		if (n > 0 && !looks_like_return_address(ret))
			break;
		buffer[n++] = ret;
		if ((uintptr_t)next <= bpa || (uintptr_t)next >= stack_top ||
		    ((uintptr_t)next & (sizeof(void *) - 1)))
			break;
		bp = next;
	}
	return n;
}

G2M_EXPORT int backtrace(void **buffer, int size)
{
	_Unwind_Reason_Code (*bt)(_Unwind_Trace_Fn, void *);
	unsigned long (*getip)(struct _Unwind_Context *);

	if (buffer == NULL || size <= 0)
		return 0;

	bt = _Unwind_Backtrace;
	getip = _Unwind_GetIP;
	if (bt == NULL || getip == NULL) {
		load_unwinder();
		bt = __atomic_load_n(&unwind_backtrace_fn, __ATOMIC_ACQUIRE);
		getip = __atomic_load_n(&unwind_getip_fn, __ATOMIC_RELAXED);
	}
	if (bt != NULL && getip != NULL) {
		struct trace_arg arg = { buffer, -1, size, getip };

		bt(unwind_callback, &arg);
		return arg.count > 0 ? arg.count : 0;
	}
	return backtrace_frame_pointer(buffer, size);
}

G2M_EXPORT int __backtrace(void **buffer, int size)
	__attribute__((alias("backtrace")));

G2M_EXPORT char **backtrace_symbols(void *const *array, int size)
{
	size_t total = 0;
	char **result;
	char *last;
	int cnt;

	if (size < 0 || (size > 0 && array == NULL))
		return NULL;

	/* First pass: measure. */
	for (cnt = 0; cnt < size; cnt++) {
		Dl_info info;

		if (dladdr(array[cnt], &info) && info.dli_fname != NULL
		    && info.dli_fname[0] != '\0') {
			const char *sname = info.dli_sname ? info.dli_sname : "";
			void *saddr = info.dli_sname ? info.dli_saddr
						    : info.dli_fbase;

			if (info.dli_sname == NULL && saddr == NULL)
				total += snprintf(NULL, 0, "%s(%s) [%p]",
						  info.dli_fname, sname,
						  array[cnt]) + 1;
			else {
				char sign;
				ptrdiff_t offset;

				if ((uintptr_t)array[cnt] >= (uintptr_t)saddr) {
					sign = '+';
					offset = (char *)array[cnt]
						 - (char *)saddr;
				} else {
					sign = '-';
					offset = (char *)saddr
						 - (char *)array[cnt];
				}
				total += snprintf(NULL, 0, "%s(%s%c%#tx) [%p]",
						  info.dli_fname, sname, sign,
						  offset, array[cnt]) + 1;
			}
		} else
			total += snprintf(NULL, 0, "[%p]", array[cnt]) + 1;
	}

	result = malloc((size_t)size * sizeof(char *) + total);
	if (result == NULL)
		return NULL;

	/* Second pass: format into the block after the pointer array. */
	last = (char *)(result + size);
	for (cnt = 0; cnt < size; cnt++) {
		Dl_info info;

		result[cnt] = last;
		if (dladdr(array[cnt], &info) && info.dli_fname != NULL
		    && info.dli_fname[0] != '\0') {
			const char *sname = info.dli_sname ? info.dli_sname : "";
			void *saddr = info.dli_sname ? info.dli_saddr
						    : info.dli_fbase;
			int len;

			if (info.dli_sname == NULL && saddr == NULL)
				len = sprintf(last, "%s(%s) [%p]",
					      info.dli_fname, sname, array[cnt]);
			else {
				char sign;
				ptrdiff_t offset;

				if ((uintptr_t)array[cnt] >= (uintptr_t)saddr) {
					sign = '+';
					offset = (char *)array[cnt]
						 - (char *)saddr;
				} else {
					sign = '-';
					offset = (char *)saddr
						 - (char *)array[cnt];
				}
				len = sprintf(last, "%s(%s%c%#tx) [%p]",
					      info.dli_fname, sname, sign,
					      offset, array[cnt]);
			}
			last += len + 1;
		} else
			last += 1 + sprintf(last, "[%p]", array[cnt]);
	}
	return result;
}

G2M_EXPORT char **__backtrace_symbols(void *const *array, int size)
	__attribute__((alias("backtrace_symbols")));

/* Lowercase hex, no leading zeroes, written backwards from END. */
static char *hex_itoa(unsigned long value, char *end)
{
	static const char digits[] = "0123456789abcdef";
	char *p = end;

	do {
		*--p = digits[value & 0xf];
		value >>= 4;
	} while (value != 0);
	return p;
}

G2M_EXPORT void backtrace_symbols_fd(void *const *array, int size, int fd)
{
	int cnt;

	if (array == NULL)
		return;
	for (cnt = 0; cnt < size; cnt++) {
		struct iovec iov[9];
		Dl_info info;
		char buf[2 * sizeof(unsigned long)];
		char buf2[2 * sizeof(unsigned long)];
		unsigned long addr = (unsigned long)array[cnt];
		int n = 0;

		if (dladdr(array[cnt], &info)
		    && info.dli_fname != NULL && info.dli_fname[0] != '\0') {
			iov[n].iov_base = (void *)info.dli_fname;
			iov[n++].iov_len = strlen(info.dli_fname);

			if (info.dli_sname != NULL || info.dli_fbase != NULL) {
				unsigned long diff;

				iov[n].iov_base = (void *)"(";
				iov[n++].iov_len = 1;

				if (info.dli_sname != NULL) {
					iov[n].iov_base =
						(void *)info.dli_sname;
					iov[n++].iov_len =
						strlen(info.dli_sname);
				} else
					info.dli_saddr = info.dli_fbase;

				if (addr >= (unsigned long)info.dli_saddr) {
					iov[n].iov_base = (void *)"+0x";
					diff = addr
					       - (unsigned long)info.dli_saddr;
				} else {
					iov[n].iov_base = (void *)"-0x";
					diff = (unsigned long)info.dli_saddr
					       - addr;
				}
				iov[n++].iov_len = 3;

				{
					char *hex = hex_itoa(diff, &buf2[sizeof buf2]);

					iov[n].iov_base = hex;
					iov[n].iov_len = &buf2[sizeof buf2] - hex;
					n++;
				}

				iov[n].iov_base = (void *)") ";
				iov[n++].iov_len = 2;
			} else {
				iov[n].iov_base = (void *)"() ";
				iov[n++].iov_len = 3;
			}
		}

		iov[n].iov_base = (void *)"[0x";
		iov[n++].iov_len = 3;

		{
			char *hex = hex_itoa(addr, &buf[sizeof buf]);

			iov[n].iov_base = hex;
			iov[n].iov_len = &buf[sizeof buf] - hex;
			n++;
		}

		iov[n].iov_base = (void *)"]\n";
		iov[n++].iov_len = 2;

		writev(fd, iov, n);
	}
}

G2M_EXPORT void __backtrace_symbols_fd(void *const *array, int size, int fd)
	__attribute__((alias("backtrace_symbols_fd")));
