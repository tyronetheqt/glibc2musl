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

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <netdb.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
