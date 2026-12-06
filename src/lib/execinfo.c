/*
 * execinfo for musl: backtrace, backtrace_symbols, backtrace_symbols_fd.
 *
 * backtrace() uses the libgcc unwinder (_Unwind_Backtrace) when it is
 * available.  libgcc_s is an optional dependency of the shim, so the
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

struct trace_arg {
	void **buffer;
	int count;
	int size;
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

	ip = _Unwind_GetIP(ctx);
	if (ip == 0)
		return _URC_END_OF_STACK;
	if (arg->count >= arg->size)
		return _URC_END_OF_STACK;
	arg->buffer[arg->count++] = (void *)ip;
	if (arg->count >= arg->size)
		return _URC_END_OF_STACK;
	return _URC_NO_REASON;
}

/* Fallback for builds without libgcc_s: walk the frame pointer chain. */
__attribute__((noinline))
static int backtrace_frame_pointer(void **buffer, int size)
{
	void **bp = (void **)__builtin_frame_address(0);
	int n = 0;

	while (bp != NULL && n < size) {
		void *ret = bp[1];
		void **next = (void **)bp[0];

		if ((uintptr_t)ret < 4096)
			break;
		buffer[n++] = ret;
		if (next <= bp || ((uintptr_t)next & (sizeof(void *) - 1)))
			break;
		bp = next;
	}
	return n;
}

G2M_EXPORT int backtrace(void **buffer, int size)
{
	if (buffer == NULL || size <= 0)
		return 0;

	if (_Unwind_Backtrace != NULL && _Unwind_GetIP != NULL) {
		struct trace_arg arg = { buffer, -1, size };

		_Unwind_Backtrace(unwind_callback, &arg);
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

	for (cnt = 0; cnt < size; cnt++) {
		struct iovec iov[9];
		Dl_info info;
		char buf[2 * sizeof(unsigned long)];
		char buf2[2 * sizeof(unsigned long)];
		unsigned long addr = (unsigned long)array[cnt];
		int n = 0;

		if (array != NULL && dladdr(array[cnt], &info)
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
