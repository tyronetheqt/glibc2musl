/*
 * Miscellaneous GNU C Library interfaces that do not belong to a more
 * specific shim module: the strto*_l integer wrappers (classic and C23),
 * <sys/sysmacros.h> device-number helpers, long-double Bessel wrappers,
 * the GNU error() family, the reentrant protocol lookup, printf format
 * introspection, the BSD random_r state API and two fortified wrappers.
 *
 * All code here is a fresh implementation written from the documented
 * public interfaces and the observable glibc ABI; no GNU C Library source
 * was copied.
 */
#include "g2m.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <netdb.h>
#include <pthread.h>
#include <pwd.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <wchar.h>

/* Defined in src/lib/fortify.c. */
extern void __chk_fail(void);

/* Defined in src/lib/isoc23.c; the C23 _l wrappers must keep 0b support. */
extern long long int __isoc23_strtoll(const char *, char **, int);
extern unsigned long long int __isoc23_strtoull(const char *, char **, int);

/* ------------------------------------------------------------------ */
/* strto*_l                                                            */
/* ------------------------------------------------------------------ */

/*
 * musl has exactly one numeric locale: digits are ASCII, and isspace is
 * the C-locale whitespace set.  glibc's integer strto*_l functions use the
 * locale only for leading whitespace (there is no grouping in strtol), so
 * ignoring LOC for bases 2..36 gives identical results for every locale
 * musl supports.  Documented here rather than silently dropping it.
 */
G2M_EXPORT long long int strtoll_l(const char *s, char **end, int base,
				  locale_t loc)
{
	(void)loc;
	return strtoll(s, end, base);
}

G2M_EXPORT unsigned long long int strtoull_l(const char *s, char **end,
					     int base, locale_t loc)
{
	(void)loc;
	return strtoull(s, end, base);
}

G2M_EXPORT long long int __isoc23_strtoll_l(const char *s, char **end, int base,
					   locale_t loc)
{
	(void)loc;
	return __isoc23_strtoll(s, end, base);
}

G2M_EXPORT unsigned long long int __isoc23_strtoull_l(const char *s, char **end,
						      int base, locale_t loc)
{
	(void)loc;
	return __isoc23_strtoull(s, end, base);
}

/* ------------------------------------------------------------------ */
/* <sys/sysmacros.h> internals                                          */
/* ------------------------------------------------------------------ */

/*
 * Linux dev_t encoding (the layout glibc documents in bits/sysmacros.h):
 * bits 0..7 and 12..31 hold the minor number, bits 8..19 and 32..63 hold
 * the major number.  The 16-bit legacy prefix is preserved.
 */
G2M_EXPORT unsigned int gnu_dev_major(unsigned long long dev)
{
	return (unsigned int)(((dev & 0x00000000000fff00ULL) >> 8)
			      | ((dev & 0xfffff00000000000ULL) >> 32));
}

G2M_EXPORT unsigned int gnu_dev_minor(unsigned long long dev)
{
	return (unsigned int)((dev & 0x00000000000000ffULL)
			      | ((dev & 0x00000ffffff00000ULL) >> 12));
}

G2M_EXPORT unsigned long long gnu_dev_makedev(unsigned int major,
					      unsigned int minor)
{
	return ((unsigned long long)(major & 0x00000fffU) << 8)
		| ((unsigned long long)(major & 0xfffff000U) << 32)
		| (unsigned long long)(minor & 0x000000ffU)
		| ((unsigned long long)(minor & 0xffffff00U) << 12);
}

/* ------------------------------------------------------------------ */
/* Bessel functions of the first and second kind, long double API      */
/* ------------------------------------------------------------------ */

/*
 * musl only provides the double-precision jn/yn.  The long double entry
 * points keep the long double calling convention and widen the result,
 * but the computation itself is double precision; callers that need more
 * than double accuracy should use a real libm.
 */
G2M_EXPORT long double jnl(int n, long double x)
{
	return (long double)jn(n, (double)x);
}

G2M_EXPORT long double ynl(int n, long double x)
{
	return (long double)yn(n, (double)x);
}

/* ------------------------------------------------------------------ */
/* Profiling hooks                                                     */
/* ------------------------------------------------------------------ */

/*
 * glibc's loader exposes _dl_mcount_wrapper_check() for profiled shared
 * objects (gconv modules among them) that call a function obtained via
 * dlsym.  When LD_PROFILE is inactive it does nothing; musl has no
 * mcount-based profiling at all, so the disabled behavior is the whole
 * truthful implementation.  glibc declares it as void (void *).
 *
 * The gmon entry points are deliberately not provided:
 *   _mcount/mcount, _dl_mcount, _dl_mcount_wrapper
 *	would have to record call arcs into a profiling buffer;
 *   __monstartup/monstartup, _mcleanup
 *	would have to initialize that buffer and write gmon.out.
 * Returning success from no-op stubs would silently discard the profile
 * the caller asked for, so profiling output is documented as unsupported
 * instead.
 */
G2M_EXPORT void _dl_mcount_wrapper_check(void *selfpc)
{
	(void)selfpc;
}

/* ------------------------------------------------------------------ */
/* Pre-C99 floating-point classifiers                                  */
/* ------------------------------------------------------------------ */

/*
 * glibc exports the pre-C99 classifier functions as real symbols even
 * though its <math.h> normally provides macros.  musl exports only
 * finite/finitef, so glibc-built objects that reference the symbols need
 * these aliases.  Return values follow the glibc ABI: isinf* return
 * +1/-1 for signed infinity and 0 otherwise, isnan* return nonzero for
 * NaN, and finitel returns nonzero for finite non-NaN values.
 */
#undef isinf

G2M_EXPORT int isnanf(float x)
{
	return __builtin_isnan(x);
}

G2M_EXPORT int isnanl(long double x)
{
	return __builtin_isnan(x);
}

G2M_EXPORT int isinf(double x)
{
	return __builtin_isinf_sign(x);
}

G2M_EXPORT int isinff(float x)
{
	return __builtin_isinf_sign(x);
}

G2M_EXPORT int isinfl(long double x)
{
	return __builtin_isinf_sign(x);
}

/* ------------------------------------------------------------------ */
/* GNU error() family                                                  */
/* ------------------------------------------------------------------ */

/*
 * glibc exports these as writable data.  They are weak here so that an
 * application (or another shim module) that defines them wins cleanly.
 */
G2M_WEAK G2M_EXPORT char *program_invocation_name;
G2M_WEAK G2M_EXPORT char *program_invocation_short_name;
G2M_WEAK G2M_EXPORT unsigned int error_message_count;
G2M_WEAK G2M_EXPORT int error_one_per_line;
G2M_WEAK G2M_EXPORT void (*error_print_progname)(void);

/*
 * glibc derives both names from argv[0] during startup.  misc.c has
 * already reconstructed argv by the time this constructor runs.
 */
static void g2m_init_program_name(void) __attribute__((constructor));

static void g2m_init_program_name(void)
{
	extern char **__libc_argv;
	char *name, *slash;

	if (program_invocation_name || !__libc_argv || !__libc_argv[0])
		return;
	name = __libc_argv[0];
	program_invocation_name = name;
	slash = strrchr(name, '/');
	program_invocation_short_name = slash ? slash + 1 : name;
}

static void g2m_error_tail(int status, int errnum, const char *message,
			   va_list ap)
{
	if (message)
		vfprintf(stderr, message, ap);
	++error_message_count;
	if (errnum)
		fprintf(stderr, ": %s", strerror(errnum));
	fputc('\n', stderr);
	fflush(stderr);
	if (status)
		exit(status);
}

G2M_EXPORT void error(int status, int errnum, const char *message, ...)
{
	va_list ap;

	fflush(stdout);
	if (error_print_progname)
		error_print_progname();
	else
		fprintf(stderr, "%s: ",
			program_invocation_name ? program_invocation_name : "");
	va_start(ap, message);
	g2m_error_tail(status, errnum, message, ap);
	va_end(ap);
}

/*
 * error_at_line is where error_one_per_line has an effect (glibc's plain
 * error() ignores it).  Kept weak because it is an extra interface next
 * to the error() symbol that was requested.
 */
G2M_WEAK G2M_EXPORT void error_at_line(int status, int errnum,
				      const char *file_name,
				      unsigned int line_number,
				      const char *message, ...)
{
	static const char *old_file_name;
	static unsigned int old_line_number;
	va_list ap;

	if (error_one_per_line) {
		if (old_line_number == line_number
		    && (file_name == old_file_name
			|| (old_file_name != NULL && file_name != NULL
			    && strcmp(old_file_name, file_name) == 0)))
			return;
		old_file_name = file_name;
		old_line_number = line_number;
	}

	fflush(stdout);
	if (error_print_progname)
		error_print_progname();
	else
		fprintf(stderr, "%s:",
			program_invocation_name ? program_invocation_name : "");
	if (file_name)
		fprintf(stderr, "%s:%u: ", file_name, line_number);
	else
		fputc(' ', stderr);
	va_start(ap, message);
	g2m_error_tail(status, errnum, message, ap);
	va_end(ap);
}

/* ------------------------------------------------------------------ */
/* getprotobyname_r                                                    */
/* ------------------------------------------------------------------ */

/*
 * /etc/protocols parser.  Returns 1 when the entry matched, 0 when the
 * line does not match and -1 on a malformed line.  NAME/NUMBER/ALIASES
 * point into LINE and are only valid while LINE lives.
 */
static int g2m_parse_protocol_line(char *line, char **name, int *number,
				  char **aliases, size_t max_aliases)
{
	char *p = line, *end;
	long value;
	size_t naliases = 0;

	while (isspace((unsigned char)*p))
		p++;
	if (!*p || *p == '#')
		return 0;
	*name = p;
	while (*p && !isspace((unsigned char)*p))
		p++;
	if (!*p)
		return -1;
	*p++ = 0;
	while (isspace((unsigned char)*p))
		p++;
	if (!isdigit((unsigned char)*p))
		return -1;
	errno = 0;
	value = strtol(p, &end, 10);
	if (end == p || value < 0 || value > 255)
		return -1;
	*number = (int)value;
	p = end;
	while (isspace((unsigned char)*p))
		p++;
	if (naliases < max_aliases - 1)
		aliases[naliases++] = p;
	while (*p && *p != '#') {
		if (isspace((unsigned char)*p)) {
			*p++ = 0;
			while (isspace((unsigned char)*p))
				p++;
			if (*p && *p != '#' && naliases < max_aliases - 1)
				aliases[naliases++] = p;
		} else {
			p++;
		}
	}
	if (*p == '#')
		*p = 0;
	/* Drop a trailing empty alias produced by the comment cut. */
	while (naliases > 0 && aliases[naliases - 1][0] == 0)
		--naliases;
	aliases[naliases] = NULL;
	return 1;
}

/*
 * Copy a protoent into the caller's buffer.  Returns 0 or ERANGE.  The
 * strings and the alias vector all live inside BUF, so concurrent callers
 * never share state.
 */
static int g2m_copy_protoent(const char *name, int number,
			    char *const *aliases, struct protoent *result_buf,
			    char *buf, size_t buflen, struct protoent **result)
{
	size_t strings = strlen(name) + 1;
	size_t naliases = 0, i;
	size_t align = sizeof(char *);
	size_t vec_off, need;
	char *p;
	char **alias_vec;

	while (aliases && aliases[naliases]) {
		strings += strlen(aliases[naliases]) + 1;
		naliases++;
	}
	/* Strings first, then the aligned alias vector and its NULL. */
	vec_off = (strings + align - 1) & ~(align - 1);
	need = vec_off + (naliases + 1) * sizeof(char *);
	if (need > buflen) {
		*result = NULL;
		errno = ERANGE;
		return ERANGE;
	}

	p = buf;
	memcpy(p, name, strlen(name) + 1);
	p += strlen(name) + 1;
	for (i = 0; i < naliases; i++) {
		size_t len = strlen(aliases[i]) + 1;
		memcpy(p, aliases[i], len);
		p += len;
	}
	alias_vec = (char **)(buf + vec_off);
	/* Fill the vector with pointers to the strings just copied. */
	p = buf + strlen(name) + 1;
	for (i = 0; i < naliases; i++) {
		alias_vec[i] = p;
		p += strlen(p) + 1;
	}
	alias_vec[naliases] = NULL;
	result_buf->p_proto = number;
	result_buf->p_name = buf;
	result_buf->p_aliases = alias_vec;
	*result = result_buf;
	return 0;
}

/*
 * Shared protocol-database lookup.  BY_NUMBER selects NUMBER, otherwise
 * NAME is matched against the canonical name or an alias.  Everything
 * returned points into the caller's buffer, so concurrent lookups are
 * independent.  A missing entry is not an error: 0 is returned with
 * *RESULT set to NULL, as glibc's NSS path does.
 */
static int g2m_lookup_protocol(const char *name, int number, int by_number,
			       struct protoent *result_buf, char *buf,
			       size_t buflen, struct protoent **result)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	FILE *fp;
	char *line = NULL;
	size_t cap = 0;
	ssize_t len;
	int rc = 0;

	*result = NULL;

	fp = fopen("/etc/protocols", "r");
	if (!fp) {
		/* No database: fall back to musl's built-in table under a
		 * lock so the static buffer is never observed half-updated. */
		struct protoent *pe;
		char *no_aliases[1] = { NULL };

		pthread_mutex_lock(&lock);
		pe = by_number ? getprotobynumber(number)
			       : getprotobyname(name);
		if (pe)
			rc = g2m_copy_protoent(pe->p_name, pe->p_proto,
					       pe->p_aliases ? pe->p_aliases
							     : no_aliases,
					       result_buf, buf, buflen, result);
		pthread_mutex_unlock(&lock);
		return rc;
	}

	while ((len = getline(&line, &cap, fp)) >= 0) {
		char *entry_name, *entry_aliases[64];
		int entry_number, i, matched;

		(void)len;
		if (g2m_parse_protocol_line(line, &entry_name, &entry_number,
					   entry_aliases, 64) != 1)
			continue;
		if (by_number) {
			matched = entry_number == number;
		} else {
			matched = !strcmp(name, entry_name);
			for (i = 0; !matched && entry_aliases[i]; i++)
				matched = !strcmp(name, entry_aliases[i]);
		}
		if (matched) {
			rc = g2m_copy_protoent(entry_name, entry_number,
					       entry_aliases, result_buf, buf,
					       buflen, result);
			break;
		}
	}
	free(line);
	fclose(fp);
	return rc;
}

G2M_EXPORT int getprotobyname_r(const char *name,
				struct protoent *result_buf, char *buf,
				size_t buflen, struct protoent **result)
{
	if (!name || !result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	return g2m_lookup_protocol(name, 0, 0, result_buf, buf, buflen,
				  result);
}

G2M_EXPORT int getprotobynumber_r(int proto, struct protoent *result_buf,
				  char *buf, size_t buflen,
				  struct protoent **result)
{
	if (!result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	return g2m_lookup_protocol(NULL, proto, 1, result_buf, buf, buflen,
				  result);
}

/*
 * Enumeration counterpart.  musl's getprotoent() owns the iteration
 * position (and setprotoent()/endprotoent() reset it), so this wrapper
 * serializes access and copies the entry into the caller's buffer.
 * Returns ENOENT at the end of the list, as glibc does.
 */
G2M_EXPORT int getprotoent_r(struct protoent *result_buf, char *buf,
			     size_t buflen, struct protoent **result)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	struct protoent *pe;
	char *no_aliases[1] = { NULL };
	int rc;

	if (!result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	*result = NULL;
	pthread_mutex_lock(&lock);
	pe = getprotoent();
	if (!pe) {
		pthread_mutex_unlock(&lock);
		return ENOENT;
	}
	rc = g2m_copy_protoent(pe->p_name, pe->p_proto,
			       pe->p_aliases ? pe->p_aliases : no_aliases,
			       result_buf, buf, buflen, result);
	pthread_mutex_unlock(&lock);
	return rc;
}

/* ------------------------------------------------------------------ */
/* parse_printf_format                                                */
/* ------------------------------------------------------------------ */

/* Values from the glibc <printf.h> ABI. */
enum {
	G2M_PA_INT,
	G2M_PA_CHAR,
	G2M_PA_WCHAR,
	G2M_PA_STRING,
	G2M_PA_WSTRING,
	G2M_PA_POINTER,
	G2M_PA_FLOAT,
	G2M_PA_DOUBLE,
	G2M_PA_LAST
};

#define G2M_PA_FLAG_LONG_LONG	(1 << 8)
#define G2M_PA_FLAG_LONG_DOUBLE	G2M_PA_FLAG_LONG_LONG
#define G2M_PA_FLAG_LONG	(1 << 9)
#define G2M_PA_FLAG_SHORT	(1 << 10)
#define G2M_PA_FLAG_PTR		(1 << 11)

/* Read a decimal number, returning -1 on overflow like glibc. */
static long g2m_read_int(const char **pp)
{
	const char *p = *pp;
	unsigned long v = 0;
	int overflow = 0;

	while (isdigit((unsigned char)*p)) {
		unsigned d = (unsigned)(*p - '0');

		if (v > (unsigned long)LONG_MAX / 10
		    || (v == (unsigned long)LONG_MAX / 10
			&& d > (unsigned long)LONG_MAX % 10))
			overflow = 1;
		else
			v = v * 10 + d;
		p++;
	}
	*pp = p;
	return overflow ? -1 : (long)v;
}

/*
 * Fill ARGTYPES[0..N) with the argument types FMT consumes and return the
 * number of arguments, including the highest positional reference.  This
 * mirrors the glibc contract: positional specifications leave the slots
 * they skip untouched, '*' width/precision are PA_INT, and unknown
 * conversions consume nothing.
 */
G2M_EXPORT size_t parse_printf_format(const char *fmt, size_t n,
				      int *argtypes)
{
	size_t nargs = 0;	/* sequentially consumed arguments */
	size_t max_ref = 0;	/* highest 1-based positional reference */
	const char *f = fmt;

	while (*f) {
		size_t posn;
		long width_arg = -1, prec_arg = -1, data_arg = -1;
		int is_long = 0, is_short = 0, is_char = 0;
		int is_long_double = 0;
		char conv;
		int ndata = 0, data_type = 0;

		if (*f++ != '%')
			continue;
		if (*f == '%') {
			f++;
			continue;
		}
		posn = nargs;

		/* Positional data argument: %N$... */
		if (isdigit((unsigned char)*f)) {
			const char *begin = f;
			long v = g2m_read_int(&f);

			if (v != 0 && *f == '$') {
				f++;
				if (v != -1) {
					data_arg = v - 1;
					if ((size_t)v > max_ref)
						max_ref = (size_t)v;
				}
			} else {
				f = begin;
			}
		}

		/* Flags. */
		while (*f) {
			if (*f == ' ' || *f == '+' || *f == '-' || *f == '#'
			    || *f == '0' || *f == '\'' || *f == 'I')
				f++;
			else
				break;
		}

		/* Field width. */
		if (*f == '*') {
			const char *begin = ++f;

			if (isdigit((unsigned char)*f)) {
				long v = g2m_read_int(&f);
				if (v != 0 && *f == '$') {
					f++;
					if (v != -1) {
						width_arg = v - 1;
						if ((size_t)v > max_ref)
							max_ref = (size_t)v;
					}
				}
			}
			if (width_arg < 0) {
				width_arg = (long)posn++;
				nargs++;
				f = begin;
			}
		} else if (isdigit((unsigned char)*f)) {
			(void)g2m_read_int(&f);
		}

		/* Precision. */
		if (*f == '.') {
			f++;
			if (*f == '*') {
				const char *begin = ++f;

				if (isdigit((unsigned char)*f)) {
					long v = g2m_read_int(&f);
					if (v != 0 && *f == '$') {
						f++;
						if (v != -1) {
							prec_arg = v - 1;
							if ((size_t)v > max_ref)
								max_ref = (size_t)v;
						}
					}
				}
				if (prec_arg < 0) {
					prec_arg = (long)posn++;
					nargs++;
					f = begin;
				}
			} else if (isdigit((unsigned char)*f)) {
				(void)g2m_read_int(&f);
			}
		}

		/* Length modifiers. */
		switch (*f) {
		case 'h':
			f++;
			if (*f == 'h') {
				f++;
				is_char = 1;
			} else {
				is_short = 1;
			}
			break;
		case 'l':
			f++;
			is_long = 1;
			if (*f == 'l') {
				f++;
				is_long_double = 1;
			}
			break;
		case 'L':
		case 'q':
			f++;
			is_long_double = 1;
			break;
		case 'z':
		case 'Z':
			f++;
			is_long = sizeof(size_t) > sizeof(unsigned int);
#if LONG_MAX != LLONG_MAX
			is_long_double = sizeof(size_t) > sizeof(unsigned long);
#endif
			break;
		case 't':
			f++;
			is_long = sizeof(ptrdiff_t) > sizeof(int);
#if LONG_MAX != LLONG_MAX
			is_long_double =
				sizeof(ptrdiff_t) > sizeof(long);
#endif
			break;
		case 'j':
			f++;
			is_long = sizeof(uintmax_t) > sizeof(unsigned int);
#if LONG_MAX != LLONG_MAX
			is_long_double =
				sizeof(uintmax_t) > sizeof(unsigned long);
#endif
			break;
		case 'w': {
			/* C23 bit-precise integer modifier: wN or wfN. */
			int fast = 0, bits = 0;

			f++;
			if (*f == 'f') {
				f++;
				fast = 1;
			}
			if (isdigit((unsigned char)*f))
				bits = (int)g2m_read_int(&f);
			if (fast) {
				/*
				 * x86-64 glibc defines int_fast16_t and
				 * int_fast32_t as 64-bit, unlike musl, so
				 * use the glibc ABI widths rather than
				 * sizeof() of musl's typedefs.
				 */
				switch (bits) {
				case 8:
					bits = 8;
					break;
				case 16:
				case 32:
				case 64:
					bits = 64;
					break;
				}
			}
			switch (bits) {
			case 8: is_char = 1; break;
			case 16: is_short = 1; break;
			case 64:
				is_long_double = 1;
				is_long = 1;
				break;
			default:
				break;
			}
			break;
		}
		default:
			break;
		}

		conv = *f ? *f++ : '\0';

		switch (conv) {
		case 'd': case 'i': case 'u': case 'o':
		case 'x': case 'X': case 'b': case 'B':
#if LONG_MAX != LLONG_MAX
			if (is_long_double)
				data_type = G2M_PA_INT
					| G2M_PA_FLAG_LONG_LONG;
			else
#endif
			if (is_long)
				data_type = G2M_PA_INT | G2M_PA_FLAG_LONG;
			else if (is_short)
				data_type = G2M_PA_INT | G2M_PA_FLAG_SHORT;
			else if (is_char)
				data_type = G2M_PA_CHAR;
			else
				data_type = G2M_PA_INT;
			ndata = 1;
			break;
		case 'e': case 'E': case 'f': case 'F':
		case 'g': case 'G': case 'a': case 'A':
			data_type = G2M_PA_DOUBLE;
			if (is_long_double)
				data_type |= G2M_PA_FLAG_LONG_DOUBLE;
			ndata = 1;
			break;
		case 'c':
			data_type = G2M_PA_CHAR;
			ndata = 1;
			break;
		case 'C':
			data_type = G2M_PA_WCHAR;
			ndata = 1;
			break;
		case 's':
			data_type = G2M_PA_STRING;
			ndata = 1;
			break;
		case 'S':
			data_type = G2M_PA_WSTRING;
			ndata = 1;
			break;
		case 'p':
			data_type = G2M_PA_POINTER;
			ndata = 1;
			break;
		case 'n':
			data_type = G2M_PA_INT | G2M_PA_FLAG_PTR;
			ndata = 1;
			break;
		case 'm':
		default:
			ndata = 0;
			break;
		}

		if (data_arg == -1 && ndata > 0) {
			data_arg = (long)posn;
			nargs += (size_t)ndata;
		}
		if (width_arg >= 0 && (size_t)width_arg < n)
			argtypes[width_arg] = G2M_PA_INT;
		if (prec_arg >= 0 && (size_t)prec_arg < n)
			argtypes[prec_arg] = G2M_PA_INT;
		if (ndata > 0 && data_arg >= 0 && (size_t)data_arg < n)
			argtypes[data_arg] = data_type;
	}

	return nargs > max_ref ? nargs : max_ref;
}

/* ------------------------------------------------------------------ */
/* random_r family                                                     */
/* ------------------------------------------------------------------ */

/*
 * Caller-provided state for the BSD additive-feedback generator.  This is
 * the glibc <stdlib.h> layout; it must match exactly because a glibc-built
 * caller allocates it.
 */
struct random_data {
	int32_t *fptr;
	int32_t *rptr;
	int32_t *state;
	int rand_type;
	int rand_deg;
	int rand_sep;
	int32_t *end_ptr;
};

#define G2M_RAND_TYPES 5
static const int g2m_rand_degrees[G2M_RAND_TYPES] = { 0, 7, 15, 31, 63 };
static const int g2m_rand_seps[G2M_RAND_TYPES] = { 0, 3, 1, 3, 1 };

/* Store the current type and rear offset in state[-1] so setstate_r can
 * restore the stream position later.  This is the documented opaque-state
 * multiplexing of the BSD interface. */
static void g2m_rand_save_header(struct random_data *buf)
{
	if (!buf || !buf->state)
		return;
	if (buf->rand_type == 0)
		buf->state[-1] = 0;
	else
		buf->state[-1] = G2M_RAND_TYPES * (int32_t)(buf->rptr - buf->state)
			+ buf->rand_type;
}

G2M_EXPORT int random_r(struct random_data *buf, int32_t *result)
{
	int32_t *state;

	if (!buf || !result) {
		errno = EINVAL;
		return -1;
	}
	state = buf->state;
	if (buf->rand_type == 0) {
		int32_t val = (int32_t)((state[0] * 1103515245U + 12345U)
					& 0x7fffffffU);
		state[0] = val;
		*result = val;
	} else {
		int32_t *fptr = buf->fptr;
		int32_t *rptr = buf->rptr;
		int32_t *end_ptr = buf->end_ptr;
		uint32_t val;

		val = (uint32_t)fptr[0] + (uint32_t)rptr[0];
		fptr[0] = (int32_t)val;
		/* The lowest bit of a trinomial generator is the least
		 * random one; the BSD interface drops it. */
		*result = (int32_t)(val >> 1);
		if (++fptr >= end_ptr) {
			fptr = state;
			++rptr;
		} else if (++rptr >= end_ptr) {
			rptr = state;
		}
		buf->fptr = fptr;
		buf->rptr = rptr;
	}
	return 0;
}

G2M_EXPORT int srandom_r(unsigned int seed, struct random_data *buf)
{
	int32_t *state;
	long i;
	int32_t word;
	int degree;

	if (!buf)
		return -1;
	if ((unsigned)buf->rand_type >= G2M_RAND_TYPES)
		return -1;
	state = buf->state;
	if (!state)
		return -1;
	if (seed == 0)
		seed = 1;
	state[0] = (int32_t)seed;
	if (buf->rand_type == 0)
		return 0;

	word = (int32_t)seed;
	degree = buf->rand_deg;
	for (i = 1; i < degree; i++) {
		/* 16807 * word mod 2^31-1 without overflowing 31 bits. */
		long hi = word / 127773;
		long lo = word % 127773;
		word = (int32_t)(16807 * lo - 2836 * hi);
		if (word < 0)
			word += 2147483647;
		state[i] = word;
	}

	buf->fptr = &state[buf->rand_sep];
	buf->rptr = &state[0];
	/* Warm up: the BSD generator discards degree*10 values so the
	 * initial linear-congruential dependencies disappear. */
	for (i = degree * 10; i > 0; i--) {
		int32_t discard;
		(void)random_r(buf, &discard);
	}
	return 0;
}

G2M_EXPORT int initstate_r(unsigned int seed, char *arg_state, size_t n,
			   struct random_data *buf)
{
	int type, degree, separation;
	int32_t *state;

	if (!buf || !arg_state) {
		errno = EINVAL;
		return -1;
	}
	g2m_rand_save_header(buf);

	if (n >= 128)
		type = n < 256 ? 3 : 4;
	else if (n < 32)
		type = n < 8 ? -1 : 0;
	else
		type = n < 64 ? 1 : 2;
	if (type < 0) {
		errno = EINVAL;
		return -1;
	}

	degree = g2m_rand_degrees[type];
	separation = g2m_rand_seps[type];
	buf->rand_type = type;
	buf->rand_deg = degree;
	buf->rand_sep = separation;
	state = ((int32_t *)arg_state) + 1;
	buf->end_ptr = &state[degree];
	buf->state = state;

	if (srandom_r(seed, buf) != 0) {
		errno = EINVAL;
		return -1;
	}
	g2m_rand_save_header(buf);
	return 0;
}

G2M_EXPORT int setstate_r(char *arg_state, struct random_data *buf)
{
	int32_t *new_state;
	int type, degree, separation;

	if (!arg_state || !buf) {
		errno = EINVAL;
		return -1;
	}
	g2m_rand_save_header(buf);

	new_state = ((int32_t *)arg_state) + 1;
	type = new_state[-1] % G2M_RAND_TYPES;
	if (type < 0 || type >= G2M_RAND_TYPES) {
		errno = EINVAL;
		return -1;
	}
	degree = g2m_rand_degrees[type];
	separation = g2m_rand_seps[type];
	buf->rand_type = type;
	buf->rand_deg = degree;
	buf->rand_sep = separation;
	if (type != 0) {
		int rear = new_state[-1] / G2M_RAND_TYPES;
		buf->rptr = &new_state[rear];
		buf->fptr = &new_state[(rear + separation) % degree];
	}
	buf->state = new_state;
	buf->end_ptr = &new_state[degree];
	return 0;
}

/* ------------------------------------------------------------------ */
/* Fortified wrappers                                                  */
/* ------------------------------------------------------------------ */

G2M_EXPORT size_t __strlcpy_chk(char *dst, const char *src, size_t n,
				size_t dstlen)
{
	if (dstlen < n)
		__chk_fail();
	return strlcpy(dst, src, n);
}

G2M_EXPORT size_t __wcstombs_chk(char *dst, const wchar_t *src, size_t len,
				 size_t dstlen)
{
	mbstate_t state;

	if (dstlen < len)
		__chk_fail();
	memset(&state, 0, sizeof state);
	return wcsrtombs(dst, &src, len, &state);
}

/* ------------------------------------------------------------------ */
/* Reentrant database enumeration                                      */
/* ------------------------------------------------------------------ */

/*
 * The _r variants return 0 and fill *RESULT on success, ENOENT with
 * *RESULT == NULL at the end of the database, and ERANGE when the caller's
 * buffer cannot hold the entry.  Lookup functions return 0 with
 * *RESULT == NULL when nothing matches.  These conventions were checked
 * against glibc 2.41.
 *
 * musl only exports the non-reentrant enumerators for passwd/group; the
 * hosts/networks/services ones are stubs.  passwd/group are wrapped under a
 * lock so they serialize with musl's set*ent()/end*ent() stream state.
 * The others keep a private stream because musl has no state to share;
 * musl's set*ent()/end*ent() are no-ops, so re-enumeration after EOF is not
 * possible (documented limitation, matching glibc's EOF behavior).
 */

/* A small bump allocator over the caller's buffer. */
struct g2m_pool {
	char *p;
	size_t left;
};

static char *g2m_pool_put(struct g2m_pool *pool, const char *s)
{
	size_t l = strlen(s) + 1;
	char *r;

	if (l > pool->left)
		return NULL;
	r = pool->p;
	memcpy(r, s, l);
	pool->p += l;
	pool->left -= l;
	return r;
}

static void *g2m_pool_take(struct g2m_pool *pool, size_t n, size_t align)
{
	uintptr_t a = (uintptr_t)pool->p;
	size_t pad = (align - a % align) % align;
	void *r;

	if (pad > pool->left || n > pool->left - pad)
		return NULL;
	r = pool->p + pad;
	pool->p += pad + n;
	pool->left -= pad + n;
	return r;
}

/*
 * Copy NAME (when non-NULL) and the NULL-terminated LIST into POOL, and
 * build a NULL-terminated pointer vector for LIST.  Either output may be
 * NULL when the caller does not need it.
 */
static int g2m_pack_strlist(struct g2m_pool *pool, const char *name,
			    char *const *list, char **name_out,
			    char ***vec_out)
{
	size_t n = 0, i;
	char **vec;

	if (name_out) {
		*name_out = g2m_pool_put(pool, name ? name : "");
		if (!*name_out)
			return ERANGE;
	}
	if (!vec_out)
		return 0;
	while (list && list[n])
		n++;
	vec = g2m_pool_take(pool, (n + 1) * sizeof(char *), sizeof(char *));
	if (!vec)
		return ERANGE;
	for (i = 0; i < n; i++) {
		vec[i] = g2m_pool_put(pool, list[i]);
		if (!vec[i])
			return ERANGE;
	}
	vec[n] = NULL;
	*vec_out = vec;
	return 0;
}

G2M_EXPORT int getpwent_r(struct passwd *result_buf, char *buf,
			  size_t buflen, struct passwd **result)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	struct passwd *pw;
	struct g2m_pool pool;
	char *name, *passwd, *gecos, *dir, *shell;
	int rc = 0;

	if (!result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	*result = NULL;
	pthread_mutex_lock(&lock);
	pw = getpwent();
	if (!pw) {
		pthread_mutex_unlock(&lock);
		return ENOENT;
	}
	pool.p = buf;
	pool.left = buflen;
	name = g2m_pool_put(&pool, pw->pw_name ? pw->pw_name : "");
	passwd = g2m_pool_put(&pool, pw->pw_passwd ? pw->pw_passwd : "");
	gecos = g2m_pool_put(&pool, pw->pw_gecos ? pw->pw_gecos : "");
	dir = g2m_pool_put(&pool, pw->pw_dir ? pw->pw_dir : "");
	shell = g2m_pool_put(&pool, pw->pw_shell ? pw->pw_shell : "");
	if (!name || !passwd || !gecos || !dir || !shell) {
		rc = ERANGE;
	} else {
		result_buf->pw_name = name;
		result_buf->pw_passwd = passwd;
		result_buf->pw_uid = pw->pw_uid;
		result_buf->pw_gid = pw->pw_gid;
		result_buf->pw_gecos = gecos;
		result_buf->pw_dir = dir;
		result_buf->pw_shell = shell;
		*result = result_buf;
	}
	pthread_mutex_unlock(&lock);
	if (rc)
		errno = rc;
	return rc;
}

G2M_EXPORT int getgrent_r(struct group *result_buf, char *buf,
			  size_t buflen, struct group **result)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	struct group *gr;
	struct g2m_pool pool;
	char *name, *passwd, **members;
	size_t nmem = 0, i;
	int rc = 0;

	if (!result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	*result = NULL;
	pthread_mutex_lock(&lock);
	gr = getgrent();
	if (!gr) {
		pthread_mutex_unlock(&lock);
		return ENOENT;
	}
	while (gr->gr_mem && gr->gr_mem[nmem])
		nmem++;
	pool.p = buf;
	pool.left = buflen;
	name = g2m_pool_put(&pool, gr->gr_name ? gr->gr_name : "");
	passwd = g2m_pool_put(&pool, gr->gr_passwd ? gr->gr_passwd : "");
	members = g2m_pool_take(&pool, (nmem + 1) * sizeof(char *),
			       sizeof(char *));
	if (!name || !passwd || !members) {
		rc = ERANGE;
	} else {
		for (i = 0; i < nmem; i++) {
			members[i] = g2m_pool_put(&pool, gr->gr_mem[i]);
			if (!members[i]) {
				rc = ERANGE;
				break;
			}
		}
		if (!rc) {
			members[nmem] = NULL;
			result_buf->gr_name = name;
			result_buf->gr_passwd = passwd;
			result_buf->gr_gid = gr->gr_gid;
			result_buf->gr_mem = members;
			*result = result_buf;
		}
	}
	pthread_mutex_unlock(&lock);
	if (rc)
		errno = rc;
	return rc;
}

/* Split LINE on whitespace, dropping a trailing # comment.  Returns the
 * number of fields stored (at most MAX). */
static size_t g2m_split_fields(char *line, char **fields, size_t max)
{
	char *p = line;
	size_t n = 0;

	if (max == 0)
		return 0;
	/* Keep one slot for the terminator: callers may pass &fields[k] to
	 * helpers that expect a NULL-terminated list. */
	while (*p && n + 1 < max) {
		while (isspace((unsigned char)*p))
			p++;
		if (!*p || *p == '#')
			break;
		fields[n++] = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if (*p)
			*p++ = 0;
	}
	fields[n] = NULL;
	return n;
}

/* Read one logical line (joining trailing-backslash continuations) into
 * *BUF.  Returns the length, 0 at EOF, or -1 on allocation failure. */
static ssize_t g2m_read_logical_line(FILE *fp, char **buf, size_t *cap)
{
	size_t used = 0;
	char *line = NULL;
	size_t linecap = 0;
	ssize_t n;

	while ((n = getline(&line, &linecap, fp)) > 0) {
		size_t l = (size_t)n;

		if (used + l + 1 > *cap) {
			size_t ncap = used + l + 1024;
			char *p = realloc(*buf, ncap);

			if (!p) {
				free(line);
				return -1;
			}
			*buf = p;
			*cap = ncap;
		}
		if (l >= 2 && line[l - 1] == '\n' && line[l - 2] == '\\') {
			memcpy(*buf + used, line, l - 2);
			used += l - 2;
			(*buf)[used++] = ' ';
			continue;
		}
		memcpy(*buf + used, line, l);
		used += l;
		break;
	}
	free(line);
	if (used == 0)
		return 0;
	(*buf)[used] = 0;
	return (ssize_t)used;
}

/* ---- services -------------------------------------------------------- */

static FILE *g2m_serv_fp;
static pthread_mutex_t g2m_serv_lock = PTHREAD_MUTEX_INITIALIZER;

static int g2m_parse_service_line(char *line, char **name, int *port,
				  char **proto, char **aliases,
				  size_t max_aliases)
{
	char *p = line, *end;
	size_t n = 0;
	long value;

	while (isspace((unsigned char)*p))
		p++;
	if (!*p || *p == '#')
		return 0;
	*name = p;
	while (*p && !isspace((unsigned char)*p))
		p++;
	if (!*p)
		return -1;
	*p++ = 0;
	while (isspace((unsigned char)*p))
		p++;
	if (!isdigit((unsigned char)*p))
		return -1;
	errno = 0;
	value = strtol(p, &end, 10);
	if (end == p || value < 0 || value > 65535 || *end != '/')
		return -1;
	*port = (int)value;
	p = end + 1;
	if (!*p || isspace((unsigned char)*p))
		return -1;
	*proto = p;
	while (*p && !isspace((unsigned char)*p))
		p++;
	if (*p)
		*p++ = 0;
	while (*p && n < max_aliases - 1) {
		while (isspace((unsigned char)*p))
			p++;
		if (!*p || *p == '#')
			break;
		aliases[n++] = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if (*p)
			*p++ = 0;
	}
	aliases[n] = NULL;
	return 1;
}

G2M_EXPORT int getservent_r(struct servent *result_buf, char *buf,
			    size_t buflen, struct servent **result)
{
	char *line = NULL, *name, *proto, *aliases[64];
	size_t cap = 0;
	int port, rc = ENOENT;
	struct g2m_pool pool;

	if (!result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	*result = NULL;
	pthread_mutex_lock(&g2m_serv_lock);
	if (!g2m_serv_fp)
		g2m_serv_fp = fopen("/etc/services", "r");
	if (!g2m_serv_fp)
		goto out;
	while (getline(&line, &cap, g2m_serv_fp) >= 0) {
		if (g2m_parse_service_line(line, &name, &port, &proto, aliases,
					   64) != 1)
			continue;
		pool.p = buf;
		pool.left = buflen;
		if (g2m_pack_strlist(&pool, name, aliases,
				     &result_buf->s_name,
				     &result_buf->s_aliases) != 0
		    || !(result_buf->s_proto =
			 g2m_pool_put(&pool, proto))) {
			rc = ERANGE;
		} else {
			result_buf->s_port = htons((unsigned short)port);
			*result = result_buf;
			rc = 0;
		}
		break;
	}
out:
	free(line);
	pthread_mutex_unlock(&g2m_serv_lock);
	if (rc)
		errno = rc;
	return rc;
}

/* ---- networks -------------------------------------------------------- */

/* Convert a /etc/networks address to the host-order n_net value.  Short
 * forms are padded to four components, like glibc's files parser. */
static uint32_t g2m_network_number(const char *addr)
{
	char padded[64];
	size_t l = strlen(addr);
	int dots = 0;
	const char *p;

	for (p = addr; *p; p++)
		if (*p == '.')
			dots++;
	if (l + (size_t)(3 - dots) * 2 + 1 > sizeof padded)
		return (uint32_t)-1;
	memcpy(padded, addr, l);
	padded[l] = 0;
	while (dots++ < 3)
		strcat(padded, ".0");
	return (uint32_t)inet_network(padded);
}

static int g2m_parse_network_line(char *line, char **name, uint32_t *net,
				 char **aliases, size_t max_aliases)
{
	char *fields[64];
	size_t n = g2m_split_fields(line, fields, 64), i;
	size_t naliases = 0;

	if (n == 0)
		return 0;
	if (n < 2)
		return -1;
	*name = fields[0];
	*net = g2m_network_number(fields[1]);
	for (i = 2; i < n && naliases < max_aliases - 1; i++)
		aliases[naliases++] = fields[i];
	aliases[naliases] = NULL;
	return 1;
}

static FILE *g2m_net_fp;
static pthread_mutex_t g2m_net_lock = PTHREAD_MUTEX_INITIALIZER;

G2M_EXPORT int getnetent_r(struct netent *result_buf, char *buf,
			   size_t buflen, struct netent **result,
			   int *h_errnop)
{
	char *line = NULL, *name, *aliases[64];
	size_t cap = 0;
	uint32_t net;
	int rc = ENOENT;
	struct g2m_pool pool;
	(void)h_errnop;

	if (!result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	*result = NULL;
	pthread_mutex_lock(&g2m_net_lock);
	if (!g2m_net_fp)
		g2m_net_fp = fopen("/etc/networks", "r");
	if (!g2m_net_fp)
		goto out;
	while (getline(&line, &cap, g2m_net_fp) >= 0) {
		if (g2m_parse_network_line(line, &name, &net, aliases, 64) != 1)
			continue;
		pool.p = buf;
		pool.left = buflen;
		if (g2m_pack_strlist(&pool, name, aliases,
				     &result_buf->n_name,
				     &result_buf->n_aliases) != 0) {
			rc = ERANGE;
		} else {
			result_buf->n_net = net;
			result_buf->n_addrtype = AF_INET;
			*result = result_buf;
			rc = 0;
		}
		break;
	}
out:
	free(line);
	pthread_mutex_unlock(&g2m_net_lock);
	if (rc)
		errno = rc;
	return rc;
}

/* Shared by getnetbyname_r and getnetbyaddr_r: scan /etc/networks for the
 * first entry satisfying BY_NUMBER (n_net == NET) or matching NAME. */
static int g2m_lookup_network(const char *name, uint32_t net, int by_number,
			     int type, struct netent *result_buf, char *buf,
			     size_t buflen, struct netent **result,
			     int *h_errnop)
{
	FILE *fp;
	char *line = NULL;
	size_t cap = 0;
	int rc = 0;

	*result = NULL;
	fp = fopen("/etc/networks", "r");
	if (!fp) {
		if (h_errnop)
			*h_errnop = HOST_NOT_FOUND;
		return 0;
	}
	while (getline(&line, &cap, fp) >= 0) {
		char *entry_name, *aliases[64];
		uint32_t entry_net;
		struct g2m_pool pool;
		int i, matched;

		if (g2m_parse_network_line(line, &entry_name, &entry_net,
					   aliases, 64) != 1)
			continue;
		if (by_number) {
			matched = (type == AF_UNSPEC || type == AF_INET)
				&& entry_net == net;
		} else {
			matched = !strcmp(name, entry_name);
			for (i = 0; !matched && aliases[i]; i++)
				matched = !strcmp(name, aliases[i]);
		}
		if (!matched)
			continue;
		pool.p = buf;
		pool.left = buflen;
		if (g2m_pack_strlist(&pool, entry_name, aliases,
				     &result_buf->n_name,
				     &result_buf->n_aliases) != 0) {
			rc = ERANGE;
		} else {
			result_buf->n_net = entry_net;
			result_buf->n_addrtype = AF_INET;
			*result = result_buf;
		}
		break;
	}
	free(line);
	fclose(fp);
	if (rc)
		errno = rc;
	else if (!*result && h_errnop)
		*h_errnop = HOST_NOT_FOUND;
	return rc;
}

G2M_EXPORT int getnetbyname_r(const char *name, struct netent *result_buf,
			      char *buf, size_t buflen,
			      struct netent **result, int *h_errnop)
{
	if (!name || !result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	return g2m_lookup_network(name, 0, 0, AF_INET, result_buf, buf,
				 buflen, result, h_errnop);
}

G2M_EXPORT int getnetbyaddr_r(uint32_t net, int type,
			      struct netent *result_buf, char *buf,
			      size_t buflen, struct netent **result,
			      int *h_errnop)
{
	if (!result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	return g2m_lookup_network(NULL, net, 1, type, result_buf, buf,
				 buflen, result, h_errnop);
}

/* ---- hosts ----------------------------------------------------------- */

static FILE *g2m_host_fp;
static pthread_mutex_t g2m_host_lock = PTHREAD_MUTEX_INITIALIZER;

G2M_EXPORT int gethostent_r(struct hostent *result_buf, char *buf,
			    size_t buflen, struct hostent **result,
			    int *h_errnop)
{
	char *line = NULL, *fields[64];
	size_t cap = 0;
	int rc = ENOENT;
	struct g2m_pool pool;
	(void)h_errnop;

	if (!result_buf || !buf || !result) {
		errno = EINVAL;
		return EINVAL;
	}
	*result = NULL;
	pthread_mutex_lock(&g2m_host_lock);
	if (!g2m_host_fp)
		g2m_host_fp = fopen("/etc/hosts", "r");
	if (!g2m_host_fp)
		goto out;
	while (getline(&line, &cap, g2m_host_fp) >= 0) {
		size_t n = g2m_split_fields(line, fields, 64);
		unsigned char addr[16];
		int af, alen;
		char *name, **aliases, *addrp, **addrvec;

		if (n < 2)
			continue;
		if (inet_pton(AF_INET, fields[0], addr) == 1) {
			af = AF_INET;
			alen = 4;
		} else if (inet_pton(AF_INET6, fields[0], addr) == 1) {
			af = AF_INET6;
			alen = 16;
		} else {
			continue;
		}
		pool.p = buf;
		pool.left = buflen;
		if (g2m_pack_strlist(&pool, fields[1], &fields[2], &name,
				     &aliases) != 0) {
			rc = ERANGE;
			break;
		}
		addrp = g2m_pool_take(&pool, (size_t)alen, 4);
		addrvec = g2m_pool_take(&pool, 2 * sizeof(char *),
				       sizeof(char *));
		if (!addrp || !addrvec) {
			rc = ERANGE;
			break;
		}
		memcpy(addrp, addr, (size_t)alen);
		addrvec[0] = addrp;
		addrvec[1] = NULL;
		result_buf->h_name = name;
		result_buf->h_aliases = aliases;
		result_buf->h_addrtype = af;
		result_buf->h_length = alen;
		result_buf->h_addr_list = addrvec;
		*result = result_buf;
		rc = 0;
		break;
	}
out:
	free(line);
	pthread_mutex_unlock(&g2m_host_lock);
	if (rc)
		errno = rc;
	return rc;
}

/* ------------------------------------------------------------------ */
/* innetgr                                                             */
/* ------------------------------------------------------------------ */

static int g2m_ng_match_field(const char *pattern, const char *value,
			      int fold_case)
{
	if (!pattern || !value)
		return 1;	/* empty field or NULL argument: wildcard */
	if (fold_case)
		return strcasecmp(pattern, value) == 0;
	return strcmp(pattern, value) == 0;
}

struct g2m_ng_ctx {
	const char *path;
	const char *host, *user, *domain;
	char *seen[32];
	int nseen;
};

static char *g2m_ng_trim(char *s)
{
	char *end;

	while (isspace((unsigned char)*s))
		s++;
	if (!*s)
		return NULL;
	end = s + strlen(s) - 1;
	while (end > s && isspace((unsigned char)*end))
		*end-- = 0;
	return s;
}

/* Test the members of one netgroup line. */
static int g2m_ng_line(struct g2m_ng_ctx *ctx, char *p);

static int g2m_ng_group(struct g2m_ng_ctx *ctx, const char *group)
{
	FILE *fp;
	char *logical = NULL;
	size_t cap = 0;
	ssize_t n;
	int i, found = 0;

	if (!group || !*group || ctx->nseen >= 32)
		return 0;
	for (i = 0; i < ctx->nseen; i++)
		if (!strcmp(ctx->seen[i], group))
			return 0;
	ctx->seen[ctx->nseen] = strdup(group);
	if (!ctx->seen[ctx->nseen])
		return 0;
	ctx->nseen++;

	fp = fopen(ctx->path, "r");
	if (!fp)
		goto out;
	while (!found
	       && (n = g2m_read_logical_line(fp, &logical, &cap)) > 0) {
		char *p = logical, *name;

		(void)n;
		if (!*p || *p == '#')
			continue;
		name = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if (!*p)
			continue;
		*p++ = 0;
		if (!strcmp(name, group))
			found = g2m_ng_line(ctx, p);
	}
	fclose(fp);
out:
	free(logical);
	ctx->nseen--;
	free(ctx->seen[ctx->nseen]);
	return found;
}

/* Parse "(host,user,domain)" at P; returns the position after ')' or NULL. */
static char *g2m_ng_triple(struct g2m_ng_ctx *ctx, char *p, int *matched)
{
	char *field[3];
	int i;

	if (*p == '(')
		p++;
	for (i = 0; i < 3; i++) {
		field[i] = p;
		while (*p && *p != ',' && *p != ')')
			p++;
		if (!*p)
			return NULL;
		*p++ = 0;
		field[i] = g2m_ng_trim(field[i]);
	}
	*matched = g2m_ng_match_field(field[0], ctx->host, 1)
		&& g2m_ng_match_field(field[1], ctx->user, 0)
		&& g2m_ng_match_field(field[2], ctx->domain, 1);
	return p;
}

static int g2m_ng_line(struct g2m_ng_ctx *ctx, char *p)
{
	while (*p) {
		int matched = 0;

		while (isspace((unsigned char)*p))
			p++;
		if (!*p || *p == '#')
			break;
		if (*p == '(') {
			p = g2m_ng_triple(ctx, p, &matched);
			if (!p)
				return 0;
			if (matched)
				return 1;
		} else {
			char *name = p;

			while (*p && !isspace((unsigned char)*p))
				p++;
			if (*p)
				*p++ = 0;
			if (g2m_ng_group(ctx, name))
				return 1;
		}
	}
	return 0;
}

/*
 * Internal seam so the test suite can exercise matching without writing
 * /etc/netgroup.  innetgr() uses the real database path.
 */
int g2m_innetgr_file(const char *path, const char *netgroup, const char *host,
		     const char *user, const char *domain)
{
	struct g2m_ng_ctx ctx = { path, host, user, domain, { 0 }, 0 };
	int r;

	if (!path || !netgroup || !*netgroup)
		return 0;
	r = g2m_ng_group(&ctx, netgroup);
	return r;
}

G2M_EXPORT int innetgr(const char *netgroup, const char *host,
		       const char *user, const char *domain)
{
	return g2m_innetgr_file("/etc/netgroup", netgroup, host, user,
				domain);
}

/* ------------------------------------------------------------------ */
/* Base64                                                              */
/* ------------------------------------------------------------------ */

static const char g2m_b64_alphabet[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

G2M_EXPORT int __b64_ntop(const unsigned char *src, size_t srclen,
			  char *target, size_t targsize)
{
	size_t i = 0, out = 0;

	while (srclen >= 3) {
		if (out + 4 >= targsize)
			return -1;
		target[out++] = g2m_b64_alphabet[src[i] >> 2];
		target[out++] = g2m_b64_alphabet[((src[i] & 0x03) << 4)
					       | (src[i + 1] >> 4)];
		target[out++] = g2m_b64_alphabet[((src[i + 1] & 0x0f) << 2)
					       | (src[i + 2] >> 6)];
		target[out++] = g2m_b64_alphabet[src[i + 2] & 0x3f];
		i += 3;
		srclen -= 3;
	}
	if (srclen) {
		if (out + 4 >= targsize)
			return -1;
		target[out++] = g2m_b64_alphabet[src[i] >> 2];
		target[out++] = g2m_b64_alphabet[((src[i] & 0x03) << 4)
					       | (srclen > 1
						  ? src[i + 1] >> 4 : 0)];
		target[out++] = srclen > 1
			? g2m_b64_alphabet[(src[i + 1] & 0x0f) << 2] : '=';
		target[out++] = '=';
	}
	if (out >= targsize)
		return -1;
	target[out] = 0;
	return (int)out;
}

static int g2m_b64_value(int ch)
{
	if (ch >= 'A' && ch <= 'Z')
		return ch - 'A';
	if (ch >= 'a' && ch <= 'z')
		return ch - 'a' + 26;
	if (ch >= '0' && ch <= '9')
		return ch - '0' + 52;
	if (ch == '+')
		return 62;
	if (ch == '/')
		return 63;
	return -1;
}

G2M_EXPORT int __b64_pton(const char *src, unsigned char *target,
			  size_t targsize)
{
	size_t out = 0;
	int state = 0, ch, v, padded = 0;

	while ((ch = (unsigned char)*src++) != 0) {
		if (isspace(ch))
			continue;
		if (ch == '=') {
			padded = 1;
			break;
		}
		v = g2m_b64_value(ch);
		if (v < 0)
			return -1;
		switch (state) {
		case 0:
			if (target) {
				if (out >= targsize)
					return -1;
				target[out] = (unsigned char)(v << 2);
			}
			state = 1;
			break;
		case 1:
			if (target) {
				if (out + 1 >= targsize)
					return -1;
				target[out] |= (unsigned char)(v >> 4);
				target[out + 1] = (unsigned char)((v & 0x0f) << 4);
			}
			out++;
			state = 2;
			break;
		case 2:
			if (target) {
				if (out + 1 >= targsize)
					return -1;
				target[out] |= (unsigned char)(v >> 2);
				target[out + 1] = (unsigned char)((v & 0x03) << 6);
			}
			out++;
			state = 3;
			break;
		default:
			if (target) {
				if (out >= targsize)
					return -1;
				target[out] |= (unsigned char)v;
			}
			out++;
			state = 0;
			break;
		}
	}

	if (padded) {
		ch = (unsigned char)*src++;
		switch (state) {
		case 0:
		case 1:
			return -1;
		case 2:
			while (ch && isspace(ch))
				ch = (unsigned char)*src++;
			if (ch != '=')
				return -1;
			ch = (unsigned char)*src++;
			/* fall through */
		default:
			while (ch) {
				if (!isspace(ch))
					return -1;
				ch = (unsigned char)*src++;
			}
			if (target && target[out] != 0)
				return -1;
			break;
		}
	} else if (state != 0) {
		return -1;
	}
	return (int)out;
}

/* ------------------------------------------------------------------ */
/* Message catalog counter                                             */
/* ------------------------------------------------------------------ */

/*
 * glibc's gettext implementation watches this counter to notice that a
 * catalog was rebound.  musl has no message catalogs, and the shim
 * implements none of the functions that would bump it (bindtextdomain,
 * textdomain, or setlocale's catalog side effects), so it stays zero.
 * Programs that need catalog reloads use their own libintl, which keeps
 * its own counter; there is nothing truthful to bump here.
 */
G2M_EXPORT int _nl_msg_cat_cntr;
