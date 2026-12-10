/*
 * Netgroup iteration and Secure RPC netname conversions.
 *
 * Netgroup database:
 *   /etc/netgroup (or $G2M_NETGROUP_FILE, used by the test suite) holds
 *   lines of the form
 *
 *       groupname member...
 *
 *   where a member is either another group name or a triple
 *   "(host,user,domain)".  A trailing backslash continues a line.  A field
 *   that is empty is reported as NULL; a field of "-" is reported as "-"
 *   (this mirrors the glibc nss_files parser).  Nested groups are expanded
 *   recursively with a depth limit and cycle detection.
 *
 * Netnames:
 *   glibc's SUN RPC netname format is "unix.<host>@<domain>" for hosts and
 *   "unix.<uid>@<domain>" for users.
 *
 * ruserok/iruserok:
 *   Conservative subset of glibc's rcmd authentication.  Only /etc/hosts.equiv
 *   (for non-superuser callers) and ~/.rhosts are consulted, and only plain
 *   "host", "host user" entries can grant access.  Netgroup ("+@group"),
 *   wildcard ("+"), negation ("-host") and NIS entries never grant access.
 *   Host matching is by the name supplied by the caller (ruserok) or by the
 *   numeric address plus its reverse name (iruserok).  There is no DNS
 *   canonicalisation beyond getnameinfo.  $HOME is honoured before the
 *   passwd entry so the behaviour is testable; a real rcmd daemon would use
 *   the passwd home directory only.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "g2m.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef MAXNETNAMELEN
#define MAXNETNAMELEN 255
#endif

/* ------------------------------------------------------------------ */
/* Netgroup database                                                   */
/* ------------------------------------------------------------------ */

#define G2M_NG_MAX_DEPTH 32

struct g2m_ng_triple {
	char *host;
	char *user;
	char *domain;
};

struct __netgrent {
	struct g2m_ng_triple *items;
	size_t count;
	size_t cap;
	size_t pos;
	int found;
	int depth_error;
};

struct g2m_ng_ctx {
	const char *path;
	const char *path_stack[G2M_NG_MAX_DEPTH];
	int depth;
	struct __netgrent *out;
};

static const char *g2m_ng_path(void)
{
	const char *p = getenv("G2M_NETGROUP_FILE");

	return (p && *p) ? p : "/etc/netgroup";
}

/*
 * Read one logical line, joining backslash continuations.  Returns a
 * malloc'd string (without the trailing newline) or NULL at EOF.
 */
static char *g2m_ng_line(FILE *fp)
{
	char *phys = NULL;
	size_t phys_cap = 0;
	char *out = NULL;
	size_t out_len = 0, out_cap = 0;

	for (;;) {
		ssize_t n = getline(&phys, &phys_cap, fp);
		int cont = 0;

		if (n <= 0)
			break;
		while (n > 0 && (phys[n - 1] == '\n' || phys[n - 1] == '\r'))
			phys[--n] = '\0';
		if (n > 0 && phys[n - 1] == '\\') {
			phys[--n] = '\0';
			cont = 1;
		}
		if ((size_t)n > SIZE_MAX - out_len - 2) {
			free(out);
			out = NULL;
			out_len = 0;
			break;
		}
		if (out_len + (size_t)n + 2 > out_cap) {
			size_t want = out_len + (size_t)n + 2;
			size_t ncap = out_cap ? out_cap : 128;
			char *tmp;

			while (ncap < want) {
				if (ncap > SIZE_MAX / 2) {
					ncap = want;
					break;
				}
				ncap *= 2;
			}
			tmp = realloc(out, ncap);
			if (!tmp) {
				free(out);
				out = NULL;
				out_len = 0;
				break;
			}
			out = tmp;
			out_cap = ncap;
		}
		memcpy(out + out_len, phys, (size_t)n);
		out_len += (size_t)n;
		out[out_len++] = ' ';
		out[out_len] = '\0';
		if (!cont)
			break;
	}
	free(phys);
	if (out_len == 0) {
		free(out);
		return NULL;
	}
	return out;
}

static char *g2m_ng_skip(char *p)
{
	while (*p && isspace((unsigned char)*p))
		p++;
	return p;
}

static char *g2m_ng_trim(char *s, char *end)
{
	char *e;

	while (s < end && isspace((unsigned char)*s))
		s++;
	e = end;
	while (e > s && isspace((unsigned char)e[-1]))
		e--;
	*e = '\0';
	return s;
}

/*
 * Parse "(host,user,domain)" at P.  On success *endp points just past ')'.
 * Returns 0 for a malformed triple.
 */
static int g2m_ng_triple(char *p, char **field, char **endp)
{
	char *buf = strdup(p);
	char *q, *start;
	int i = 0, j;

	if (!buf)
		return 0;
	q = buf;
	if (*q != '(')
		goto fail;
	q++;
	for (i = 0; i < 3; i++) {
		char *e;

		start = q;
		while (*q && *q != ',' && *q != ')')
			q++;
		if (!*q)
			goto fail;
		e = q;
		if (i < 2) {
			if (*q != ',')
				goto fail;
		} else if (*q != ')') {
			goto fail;
		}
		*q++ = '\0';
		field[i] = strdup(g2m_ng_trim(start, e));
		if (!field[i])
			goto fail;
	}
	*endp = p + (q - buf);
	free(buf);
	return 1;
fail:
	for (j = 0; j < i; j++) {
		free(field[j]);
		field[j] = NULL;
	}
	free(buf);
	return 0;
}

static int g2m_ng_add(struct __netgrent *out, char *const field[3])
{
	struct g2m_ng_triple *t;

	if (out->count == out->cap) {
		size_t ncap = out->cap ? out->cap * 2 : 16;
		struct g2m_ng_triple *tmp;

		if (ncap < out->cap || ncap > SIZE_MAX / sizeof(*tmp))
			return 0;
		tmp = realloc(out->items, ncap * sizeof(*tmp));
		if (!tmp)
			return 0;
		out->items = tmp;
		out->cap = ncap;
	}
	t = &out->items[out->count];
	t->host = field[0][0] ? strdup(field[0]) : NULL;
	t->user = field[1][0] ? strdup(field[1]) : NULL;
	t->domain = field[2][0] ? strdup(field[2]) : NULL;
	if ((field[0][0] && !t->host) || (field[1][0] && !t->user)
	    || (field[2][0] && !t->domain)) {
		free(t->host);
		t->host = NULL;
		free(t->user);
		t->user = NULL;
		free(t->domain);
		t->domain = NULL;
		return 0;
	}
	out->count++;
	return 1;
}

static int g2m_ng_expand(struct g2m_ng_ctx *ctx, const char *group);

/* Parse the member list of one netgroup line. */
static void g2m_ng_members(struct g2m_ng_ctx *ctx, char *p)
{
	while (*(p = g2m_ng_skip(p))) {
		if (*p == '#')
			return;
		if (*p == '(') {
			char *field[3] = { NULL, NULL, NULL };
			char *end;

			if (!g2m_ng_triple(p, field, &end)) {
				/* Skip the malformed triple's text. */
				while (*p && *p != ')')
					p++;
				if (*p)
					p++;
				continue;
			}
			if (!g2m_ng_add(ctx->out, field)) {
				free(field[0]);
				free(field[1]);
				free(field[2]);
				return;
			}
			free(field[0]);
			free(field[1]);
			free(field[2]);
			p = end;
		} else {
			char *name = p;

			while (*p && !isspace((unsigned char)*p))
				p++;
			if (*p)
				*p++ = '\0';
			g2m_ng_expand(ctx, name);
		}
	}
}

static int g2m_ng_expand(struct g2m_ng_ctx *ctx, const char *group)
{
	FILE *fp;
	char *line;
	int found = 0, i;

	if (!group || !*group)
		return 0;
	if (ctx->depth >= G2M_NG_MAX_DEPTH) {
		ctx->out->depth_error = 1;
		errno = ELOOP;
		return 0;
	}
	for (i = 0; i < ctx->depth; i++)
		if (!strcmp(ctx->path_stack[i], group))
			return 0;	/* cycle */

	ctx->path_stack[ctx->depth++] = group;
	fp = fopen(ctx->path, "r");
	if (!fp)
		goto out;
	while ((line = g2m_ng_line(fp)) != NULL) {
		char *p = g2m_ng_skip(line);
		char *name;

		if (!*p || *p == '#') {
			free(line);
			continue;
		}
		name = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if (!*p) {
			free(line);
			continue;
		}
		*p++ = '\0';
		if (!strcmp(name, group)) {
			/* nss_files uses only the first matching line. */
			found = 1;
			g2m_ng_members(ctx, p);
			free(line);
			break;
		}
		free(line);
	}
	fclose(fp);
out:
	ctx->depth--;
	return found;
}

static void g2m_ng_free(struct __netgrent *data)
{
	size_t i;

	for (i = 0; i < data->count; i++) {
		free(data->items[i].host);
		free(data->items[i].user);
		free(data->items[i].domain);
	}
	free(data->items);
	memset(data, 0, sizeof(*data));
}

G2M_EXPORT int __internal_setnetgrent(const char *group,
				      struct __netgrent *datap)
{
	struct g2m_ng_ctx ctx;

	if (!datap)
		return 0;
	g2m_ng_free(datap);
	memset(&ctx, 0, sizeof(ctx));
	ctx.path = g2m_ng_path();
	ctx.out = datap;
	datap->found = g2m_ng_expand(&ctx, group);
	return datap->found;
}

G2M_EXPORT int __internal_getnetgrent_r(char **hostp, char **userp,
					char **domainp,
					struct __netgrent *datap,
					char *buffer, size_t buflen,
					int *errnop)
{
	struct g2m_ng_triple *t;
	size_t need = 0;
	char *p = buffer;

	if (!datap || datap->pos >= datap->count)
		return 0;
	t = &datap->items[datap->pos];
	if (t->host)
		need += strlen(t->host) + 1;
	if (t->user)
		need += strlen(t->user) + 1;
	if (t->domain)
		need += strlen(t->domain) + 1;
	if (need > buflen) {
		if (errnop)
			*errnop = ERANGE;
		/* Do not advance: a larger buffer can retry this entry. */
		return 0;
	}
	if (hostp) {
		if (t->host) {
			size_t l = strlen(t->host) + 1;

			memcpy(p, t->host, l);
			*hostp = p;
			p += l;
		} else {
			*hostp = NULL;
		}
	}
	if (userp) {
		if (t->user) {
			size_t l = strlen(t->user) + 1;

			memcpy(p, t->user, l);
			*userp = p;
			p += l;
		} else {
			*userp = NULL;
		}
	}
	if (domainp) {
		if (t->domain) {
			size_t l = strlen(t->domain) + 1;

			memcpy(p, t->domain, l);
			*domainp = p;
		} else {
			*domainp = NULL;
		}
	}
	datap->pos++;
	return 1;
}

G2M_EXPORT void __internal_endnetgrent(struct __netgrent *datap)
{
	if (datap)
		g2m_ng_free(datap);
}

static pthread_mutex_t g2m_ng_lock = PTHREAD_MUTEX_INITIALIZER;
static struct __netgrent g2m_ng_dataset;

G2M_EXPORT int setnetgrent(const char *group)
{
	int r;

	pthread_mutex_lock(&g2m_ng_lock);
	r = __internal_setnetgrent(group, &g2m_ng_dataset);
	pthread_mutex_unlock(&g2m_ng_lock);
	return r;
}

G2M_EXPORT int getnetgrent_r(char **hostp, char **userp, char **domainp,
			     char *buffer, size_t buflen)
{
	int r;

	pthread_mutex_lock(&g2m_ng_lock);
	r = __internal_getnetgrent_r(hostp, userp, domainp,
				     &g2m_ng_dataset, buffer, buflen,
				     &errno);
	pthread_mutex_unlock(&g2m_ng_lock);
	return r;
}

G2M_EXPORT int getnetgrent(char **hostp, char **userp, char **domainp)
{
	static char buffer[1024];

	return getnetgrent_r(hostp, userp, domainp, buffer, sizeof(buffer));
}

G2M_EXPORT void endnetgrent(void)
{
	pthread_mutex_lock(&g2m_ng_lock);
	__internal_endnetgrent(&g2m_ng_dataset);
	pthread_mutex_unlock(&g2m_ng_lock);
}

/* ------------------------------------------------------------------ */
/* Secure RPC netnames                                                 */
/* ------------------------------------------------------------------ */

#define G2M_OPSYS "unix"

G2M_EXPORT int host2netname(char netname[MAXNETNAMELEN + 1],
			    const char *host, const char *domain)
{
	char hostname[MAXNETNAMELEN + 1];
	char domainname[MAXNETNAMELEN + 1];
	char *dot_in_host, *q;
	size_t i, hl, dl;

	netname[0] = '\0';
	if (host == NULL) {
		if (gethostname(hostname, sizeof(hostname) - 1) != 0)
			return 0;
		hostname[sizeof(hostname) - 1] = '\0';
	} else {
		strncpy(hostname, host, sizeof(hostname) - 1);
		hostname[sizeof(hostname) - 1] = '\0';
	}

	dot_in_host = strchr(hostname, '.');
	if (domain == NULL) {
		if (dot_in_host) {
			strncpy(domainname, dot_in_host + 1,
				sizeof(domainname) - 1);
			domainname[sizeof(domainname) - 1] = '\0';
		} else {
			domainname[0] = '\0';
			if (getdomainname(domainname,
					  sizeof(domainname)) != 0)
				return 0;
		}
	} else {
		strncpy(domainname, domain, sizeof(domainname) - 1);
		domainname[sizeof(domainname) - 1] = '\0';
	}

	i = strlen(domainname);
	if (i == 0)
		return 0;
	if (domainname[i - 1] == '.')
		domainname[i - 1] = '\0';
	if (dot_in_host)
		*dot_in_host = '\0';
	hl = strlen(hostname);
	dl = strlen(domainname);
	if (hl + dl + sizeof(G2M_OPSYS) + 2 > MAXNETNAMELEN)
		return 0;
	q = netname;
	memcpy(q, G2M_OPSYS, sizeof(G2M_OPSYS) - 1);
	q += sizeof(G2M_OPSYS) - 1;
	*q++ = '.';
	memcpy(q, hostname, hl);
	q += hl;
	*q++ = '@';
	memcpy(q, domainname, dl);
	q += dl;
	*q = '\0';
	return 1;
}

G2M_EXPORT int user2netname(char netname[MAXNETNAMELEN + 1],
			    const uid_t uid, const char *domain)
{
	char dfltdom[MAXNETNAMELEN + 1];
	size_t i;

	if (domain == NULL) {
		if (getdomainname(dfltdom, sizeof(dfltdom)) != 0)
			return 0;
	} else {
		strncpy(dfltdom, domain, MAXNETNAMELEN);
		dfltdom[MAXNETNAMELEN] = '\0';
	}
	if (strlen(dfltdom) + sizeof(G2M_OPSYS) + 3 + 11 >
	    MAXNETNAMELEN)
		return 0;
	{
		char uidbuf[12];
		int ulen = snprintf(uidbuf, sizeof uidbuf, "%d", (int)uid);
		size_t opsys_len = sizeof(G2M_OPSYS) - 1;
		size_t dom_len = strlen(dfltdom);
		char *q = netname;

		if (ulen < 0 || (size_t)ulen >= sizeof uidbuf)
			return 0;
		memcpy(q, G2M_OPSYS, opsys_len);
		q += opsys_len;
		*q++ = '.';
		memcpy(q, uidbuf, (size_t)ulen);
		q += ulen;
		*q++ = '@';
		memcpy(q, dfltdom, dom_len);
		q += dom_len;
		*q = '\0';
	}
	i = strlen(netname);
	if (i > 0 && netname[i - 1] == '.')
		netname[i - 1] = '\0';
	return 1;
}

G2M_EXPORT int getnetname(char name[MAXNETNAMELEN + 1])
{
	uid_t uid = geteuid();

	if (uid == 0)
		return host2netname(name, NULL, NULL);
	return user2netname(name, uid, NULL);
}

G2M_EXPORT int netname2host(const char *netname, char *hostname,
			    const int hostlen)
{
	const char *p1, *p2;
	size_t n;

	if (!netname || !hostname || hostlen < 0)
		return 0;
	p1 = strchr(netname, '.');
	if (p1 == NULL)
		return 0;
	p1++;
	p2 = strchr(p1, '@');
	if (p2 == NULL)
		return 0;
	if (hostlen > MAXNETNAMELEN)
		return 0;
	n = (size_t)(p2 - p1);
	if (n > (size_t)hostlen)
		n = (size_t)hostlen;
	memcpy(hostname, p1, n);
	memset(hostname + n, 0, (size_t)hostlen - n + 1);
	return 1;
}

/*
 * Subset of glibc's netname2user: only the local "unix.<uid>@domain" form is
 * understood (the publickey/NIS lookup is not available here).
 */
G2M_EXPORT int netname2user(const char *netname, uid_t *uidp, gid_t *gidp,
			    int *gidlenp, gid_t *gidlist)
{
	struct passwd pwbuf, *pw = NULL;
	char buf[1024];
	const char *p;
	unsigned long uid;
	char *end;

	if (!netname || strncmp(netname, G2M_OPSYS ".", sizeof(G2M_OPSYS)) != 0)
		return 0;
	p = netname + sizeof(G2M_OPSYS);
	if (!isdigit((unsigned char)*p))
		return 0;
	errno = 0;
	uid = strtoul(p, &end, 10);
	if (errno || end == p || *end != '@')
		return 0;
	if (getpwuid_r((uid_t)uid, &pwbuf, buf, sizeof(buf), &pw) != 0
	    || pw == NULL)
		return 0;
	if (uidp)
		*uidp = pw->pw_uid;
	if (gidp)
		*gidp = pw->pw_gid;
	if (gidlenp)
		*gidlenp = gidlist ? 1 : 0;
	if (gidlist)
		gidlist[0] = pw->pw_gid;
	return 1;
}

/* ------------------------------------------------------------------ */
/* rcmd authentication (conservative subset)                           */
/* ------------------------------------------------------------------ */

static int g2m_host_match(const char *pattern, const char *host,
			  const char *numeric)
{
	if (host && strcasecmp(pattern, host) == 0)
		return 1;
	if (numeric && strcmp(pattern, numeric) == 0)
		return 1;
	return 0;
}

/*
 * Scan one hosts.equiv or .rhosts stream.  Returns 0 on an accepted entry,
 * -1 otherwise.  Only plain host / host-user entries are accepted.
 */
static int g2m_check_stream(FILE *fp, const char *host, const char *numeric,
			    const char *ruser, const char *luser, int equiv)
{
	char *line = NULL;
	size_t cap = 0;
	int ret = -1;

	while (getline(&line, &cap, fp) > 0) {
		char *tok[3] = { NULL, NULL, NULL };
		char *p = line, *hash;
		int nt = 0;

		hash = strchr(p, '#');
		if (hash)
			*hash = '\0';
		while (nt < 3) {
			while (*p && isspace((unsigned char)*p))
				p++;
			if (!*p)
				break;
			tok[nt++] = p;
			while (*p && !isspace((unsigned char)*p))
				p++;
			if (*p)
				*p++ = '\0';
		}
		if (nt == 0)
			continue;
		if (!g2m_host_match(tok[0], host, numeric))
			continue;
		if (nt >= 2) {
			if (strcmp(tok[1], ruser) == 0) {
				ret = 0;
				break;
			}
			continue;
		}
		/* Bare host: hosts.equiv trusts the host, .rhosts only
		 * when the remote and local user names agree. */
		if (equiv || strcmp(ruser, luser) == 0) {
			ret = 0;
			break;
		}
	}
	free(line);
	return ret;
}

static int g2m_check_file(const char *path, const char *host,
			  const char *numeric, const char *ruser,
			  const char *luser, int equiv)
{
	FILE *fp = fopen(path, "r");
	int r;

	if (!fp)
		return -1;
	r = g2m_check_stream(fp, host, numeric, ruser, luser, equiv);
	fclose(fp);
	return r;
}

static int g2m_rhosts_check(const char *host, const char *numeric,
			    int superuser, const char *ruser,
			    const char *luser)
{
	char rhosts[4096];
	const char *home;
	struct passwd pwbuf, *pw = NULL;
	char buf[1024];

	if (!superuser && g2m_check_file("/etc/hosts.equiv", host, numeric,
					 ruser, luser, 1) == 0)
		return 0;

	home = getenv("HOME");
	if (!home || !*home) {
		if (getpwuid_r(getuid(), &pwbuf, buf, sizeof(buf), &pw) != 0
		    || pw == NULL)
			return -1;
		home = pw->pw_dir;
	}
	if (snprintf(rhosts, sizeof(rhosts), "%s/.rhosts", home) >=
	    (int)sizeof(rhosts))
		return -1;
	return g2m_check_file(rhosts, host, numeric, ruser, luser, 0);
}

G2M_EXPORT int ruserok_af(const char *rhost, int superuser,
			  const char *ruser, const char *luser,
			  sa_family_t af)
{
	if (!rhost || !ruser || !luser)
		return -1;
	if (af != AF_INET && af != AF_INET6 && af != AF_UNSPEC)
		return -1;
	return g2m_rhosts_check(rhost, NULL, superuser, ruser, luser);
}

G2M_EXPORT int ruserok(const char *rhost, int superuser, const char *ruser,
		       const char *luser)
{
	return ruserok_af(rhost, superuser, ruser, luser, AF_INET);
}

G2M_EXPORT int iruserok_af(const void *raddr, int superuser,
			   const char *ruser, const char *luser,
			   sa_family_t af)
{
	struct sockaddr_storage ss;
	socklen_t len;
	char numeric[INET6_ADDRSTRLEN];
	char name[NI_MAXHOST];
	const char *host;

	if (!raddr || !ruser || !luser)
		return -1;
	memset(&ss, 0, sizeof(ss));
	if (af == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)&ss;

		if (!inet_ntop(AF_INET, raddr, numeric, sizeof(numeric)))
			return -1;
		sin->sin_family = AF_INET;
		memcpy(&sin->sin_addr, raddr, sizeof(sin->sin_addr));
		len = sizeof(*sin);
	} else if (af == AF_INET6) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;

		if (!inet_ntop(AF_INET6, raddr, numeric, sizeof(numeric)))
			return -1;
		sin6->sin6_family = AF_INET6;
		memcpy(&sin6->sin6_addr, raddr, sizeof(sin6->sin6_addr));
		len = sizeof(*sin6);
	} else {
		return -1;
	}
	name[0] = '\0';
	if (getnameinfo((struct sockaddr *)&ss, len, name, sizeof(name),
			NULL, 0, NI_NAMEREQD) != 0)
		name[0] = '\0';
	host = name[0] ? name : numeric;
	return g2m_rhosts_check(host, numeric, superuser, ruser, luser);
}

G2M_EXPORT int iruserok(uint32_t raddr, int superuser, const char *ruser,
			const char *luser)
{
	return iruserok_af(&raddr, superuser, ruser, luser, AF_INET);
}
