/*
 * BSD remote-command compatibility: rcmd/rcmd_af, rexec/rexec_af,
 * rexecoptions, ruserpass and rtime.
 *
 * The protocol implementations are ports of glibc 2.41's
 * inet/rcmd.c, inet/rexec.c, inet/ruserpass.c and sunrpc/rtime.c,
 * adjusted to run on musl:
 *
 *   rcmd   Connects to the remote shell service (port 514 unless the
 *          caller gives a port), optionally sets up the stderr channel
 *          on a reserved port, sends the NUL-separated
 *          local-user/remote-user/command tuple and waits for the
 *          status byte.  A host name beginning with '!' is a local
 *          command: the remainder of the name is run with /bin/sh
 *          (as the local user when that is possible).
 *   rexec  Connects to the exec service (port 512 by default), reads
 *          the initial NUL-terminated port number, sends
 *          user/password/command and returns the data descriptor
 *          plus the stderr descriptor.
 *   rtime  RFC 868 time service.  A non-NULL timeout selects UDP,
 *          NULL selects TCP; the 32-bit seconds-since-1900 value is
 *          converted to Unix time.
 *
 * musl has none of these symbols.  ruserok/iruserok live in
 * netgroup.c and __rcmd_errstr in misc_internal2.c; the reserved-port
 * helper (glibc's rresvport) is private to this file because rcmd and
 * rexec are its only users here.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef IPPORT_RESERVED
#define IPPORT_RESERVED 1024
#endif

#define G2M_IPPORT_SHELL 514
#define G2M_IPPORT_EXEC 512
#define G2M_IPPORT_TIME 37

/* Seconds from 1900-01-01 to 1970-01-01 (RFC 868 epoch to Unix epoch). */
#define G2M_TIME_OFFSET 2208988800UL

/* glibc's default; applications may change it before calling rexec. */
G2M_EXPORT int rexecoptions;

static char *g2m_rcmd_ahostbuf;
static char *g2m_rexec_ahostbuf;

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static ssize_t g2m_write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;
	size_t done = 0;

	while (done < len) {
		ssize_t n = write(fd, p + done, len - done);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0) {
			errno = EIO;
			return -1;
		}
		done += (size_t)n;
	}
	return (ssize_t)done;
}

/*
 * glibc's rresvport_af: bind a socket to a port in the reserved range
 * [IPPORT_RESERVED/2, IPPORT_RESERVED).  rcmd needs this because rshd
 * only trusts connections (and stderr channels) from reserved ports.
 */
static int g2m_rresvport(int *alport, sa_family_t family)
{
	union {
		struct sockaddr sa;
		struct sockaddr_in in;
		struct sockaddr_in6 in6;
	} ss;
	socklen_t len;
	uint16_t *sport;
	int s, start;

	switch (family) {
	case AF_INET:
		len = sizeof(struct sockaddr_in);
		sport = &ss.in.sin_port;
		break;
	case AF_INET6:
		len = sizeof(struct sockaddr_in6);
		sport = &ss.in6.sin6_port;
		break;
	default:
		errno = EAFNOSUPPORT;
		return -1;
	}

	s = socket(family, SOCK_STREAM, 0);
	if (s < 0)
		return -1;

	memset(&ss, '\0', sizeof(ss));
	ss.sa.sa_family = family;

	if (*alport < IPPORT_RESERVED / 2)
		*alport = IPPORT_RESERVED / 2;
	else if (*alport >= IPPORT_RESERVED)
		*alport = IPPORT_RESERVED - 1;

	start = *alport;
	do {
		*sport = htons((uint16_t)*alport);
		if (bind(s, &ss.sa, len) >= 0)
			return s;
		if (errno != EADDRINUSE) {
			int saved = errno;

			close(s);
			errno = saved;
			return -1;
		}
		if ((*alport)-- == IPPORT_RESERVED / 2)
			*alport = IPPORT_RESERVED - 1;
	} while (*alport != start);

	close(s);
	errno = EAGAIN;
	return -1;
}

/* Remember the canonical host name, like glibc's static ahostbuf. */
static int g2m_set_canon(char **ahost, const char *canon, char **buf)
{
	char *copy;

	if (canon == NULL) {
		*ahost = NULL;
		return 0;
	}
	copy = strdup(canon);
	if (copy == NULL)
		return -1;
	free(*buf);
	*buf = copy;
	*ahost = copy;
	return 0;
}

/* ------------------------------------------------------------------ */
/* rcmd                                                                */
/* ------------------------------------------------------------------ */

/*
 * A host name starting with '!' means "run the rest locally".  The
 * command is executed by /bin/sh; when the caller is root and named a
 * local user, the child switches to that account first.  The returned
 * descriptor is the read side of a socketpair carrying the command's
 * stdout/stderr.  There is no separate stderr channel, so *fd2p is -1.
 */
static int g2m_rcmd_local(char **ahost, const char *locuser,
			 const char *cmd, int *fd2p)
{
	char *rest = *ahost + 1;
	const char *shcmd = *rest ? rest : (cmd ? cmd : "");
	int sv[2];
	pid_t pid;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
		return -1;

	pid = fork();
	if (pid < 0) {
		int saved = errno;

		close(sv[0]);
		close(sv[1]);
		errno = saved;
		return -1;
	}
	if (pid == 0) {
		close(sv[0]);
		if (dup2(sv[1], STDOUT_FILENO) < 0 ||
		    dup2(sv[1], STDERR_FILENO) < 0)
			_exit(127);
		if (sv[1] != STDOUT_FILENO && sv[1] != STDERR_FILENO)
			close(sv[1]);
		if (locuser != NULL && *locuser != '\0' && getuid() == 0) {
			struct passwd *pw = getpwnam(locuser);

			if (pw != NULL) {
				(void)initgroups(pw->pw_name, pw->pw_gid);
				(void)setgid(pw->pw_gid);
				(void)setuid(pw->pw_uid);
			}
		}
		execl("/bin/sh", "sh", "-c", shcmd, (char *)NULL);
		_exit(127);
	}

	close(sv[1]);
	if (fd2p != NULL)
		*fd2p = -1;
	*ahost = (char *)rest;
	return sv[0];
}

G2M_EXPORT int rcmd_af(char **ahost, unsigned short inport,
		       const char *luser, const char *ruser,
		       const char *cmd, int *fd2p, sa_family_t af)
{
	struct addrinfo hints, *res, *ai;
	union {
		struct sockaddr sa;
		struct sockaddr_storage ss;
		struct sockaddr_in sin;
		struct sockaddr_in6 sin6;
	} from;
	struct pollfd pfd[2];
	unsigned short port;
	unsigned short peerport;
	char num[8];
	char c;
	int s, error, lport, have_fd2p = 0;
	ssize_t n;

	if (af != AF_INET && af != AF_INET6 && af != AF_UNSPEC) {
		errno = EAFNOSUPPORT;
		return -1;
	}
	if (ahost == NULL || *ahost == NULL) {
		errno = EINVAL;
		return -1;
	}
	if ((*ahost)[0] == '!')
		return g2m_rcmd_local(ahost, luser, cmd, fd2p);

	port = inport ? inport : htons(G2M_IPPORT_SHELL);
	memset(&hints, '\0', sizeof(hints));
	hints.ai_flags = AI_CANONNAME;
	hints.ai_family = af;
	hints.ai_socktype = SOCK_STREAM;
	(void)snprintf(num, sizeof(num), "%d", ntohs(port));
	error = getaddrinfo(*ahost, num, &hints, &res);
	if (error != 0) {
		if (error == EAI_NONAME)
			errno = EINVAL;
		else
			errno = EHOSTUNREACH;
		return -1;
	}
	if (g2m_set_canon(ahost, res->ai_canonname,
			  &g2m_rcmd_ahostbuf) < 0) {
		freeaddrinfo(res);
		errno = ENOMEM;
		return -1;
	}

	ai = res;
	lport = IPPORT_RESERVED - 1;
	for (;;) {
		int saved;

		s = g2m_rresvport(&lport, ai->ai_family);
		if (s < 0) {
			freeaddrinfo(res);
			return -1;
		}
		if (connect(s, ai->ai_addr, ai->ai_addrlen) >= 0)
			break;
		saved = errno;
		close(s);
		if (saved == EADDRINUSE) {
			lport--;
			continue;
		}
		if (ai->ai_next != NULL) {
			ai = ai->ai_next;
			continue;
		}
		freeaddrinfo(res);
		errno = saved;
		return -1;
	}
	lport--;

	if (fd2p == NULL) {
		if (g2m_write_all(s, "", 1) != 1)
			goto bad;
		lport = 0;
	} else {
		char pnum[8];
		int s2, s3;
		socklen_t len;
		int pr;

		s2 = g2m_rresvport(&lport, ai->ai_family);
		if (s2 < 0)
			goto bad;
		if (listen(s2, 1) < 0) {
			int saved = errno;

			close(s2);
			errno = saved;
			goto bad;
		}
		(void)snprintf(pnum, sizeof(pnum), "%d", lport);
		if (g2m_write_all(s, pnum, strlen(pnum) + 1) !=
		    (ssize_t)(strlen(pnum) + 1)) {
			close(s2);
			goto bad;
		}
		pfd[0].fd = s;
		pfd[0].events = POLLIN;
		pfd[0].revents = 0;
		pfd[1].fd = s2;
		pfd[1].events = POLLIN;
		pfd[1].revents = 0;
		do {
			pr = poll(pfd, 2, -1);
		} while (pr < 0 && errno == EINTR);
		if (pr < 1 || (pfd[1].revents & POLLIN) == 0) {
			close(s2);
			goto bad;
		}
		len = sizeof(from);
		do {
			s3 = accept(s2, &from.sa, &len);
		} while (s3 < 0 && errno == EINTR);
		close(s2);
		if (s3 < 0) {
			lport = 0;
			goto bad;
		}
		switch (from.sa.sa_family) {
		case AF_INET:
			peerport = ntohs(from.sin.sin_port);
			break;
		case AF_INET6:
			peerport = ntohs(from.sin6.sin6_port);
			break;
		default:
			peerport = 0;
			break;
		}
		*fd2p = s3;
		have_fd2p = 1;
		if (peerport >= IPPORT_RESERVED ||
		    peerport < IPPORT_RESERVED / 2)
			goto bad2;
	}

	{
		const char *l = luser ? luser : "";
		const char *r = ruser ? ruser : "";
		const char *m = cmd ? cmd : "";

		if (g2m_write_all(s, l, strlen(l) + 1) < 0 ||
		    g2m_write_all(s, r, strlen(r) + 1) < 0 ||
		    g2m_write_all(s, m, strlen(m) + 1) < 0)
			goto bad2;
	}

	do {
		n = read(s, &c, 1);
	} while (n < 0 && errno == EINTR);
	if (n != 1)
		goto bad2;
	if (c != 0) {
		while (read(s, &c, 1) == 1) {
			(void)write(STDERR_FILENO, &c, 1);
			if (c == '\n')
				break;
		}
		goto bad2;
	}

	freeaddrinfo(res);
	return s;

bad2:
	if (have_fd2p)
		(void)close(*fd2p);
bad:
	{
		int saved = errno;

		(void)close(s);
		freeaddrinfo(res);
		errno = saved;
	}
	return -1;
}

G2M_EXPORT int rcmd(char **ahost, unsigned short inport, const char *luser,
		    const char *ruser, const char *cmd, int *fd2p)
{
	return rcmd_af(ahost, inport, luser, ruser, cmd, fd2p, AF_INET);
}

/* ------------------------------------------------------------------ */
/* ruserpass                                                           */
/* ------------------------------------------------------------------ */

/*
 * Token values.  G2M_NETRC_EOF is the only value that means "no more
 * input"; every keyword, including "default", must be distinct from it.
 * glibc numbers its tokens the same way (0 is EOF, "default" is 1), which
 * is why a "default" entry is not mistaken for end of file there.
 */
enum {
	G2M_NETRC_EOF = 0,
	G2M_NETRC_DEFAULT,
	G2M_NETRC_LOGIN,
	G2M_NETRC_PASSWD,
	G2M_NETRC_ACCOUNT,
	G2M_NETRC_MACDEF,
	G2M_NETRC_ID,
	G2M_NETRC_MACHINE
};

static const struct {
	const char *word;
	int token;
} g2m_netrc_words[] = {
	{ "default", G2M_NETRC_DEFAULT },
	{ "login", G2M_NETRC_LOGIN },
	{ "password", G2M_NETRC_PASSWD },
	{ "passwd", G2M_NETRC_PASSWD },
	{ "account", G2M_NETRC_ACCOUNT },
	{ "machine", G2M_NETRC_MACHINE },
	{ "macdef", G2M_NETRC_MACDEF },
};

static FILE *g2m_netrc_file;
static char g2m_netrc_token[100];

static int g2m_netrc_next(void)
{
	char *cp;
	size_t left;
	int c, i;

	if (feof(g2m_netrc_file) || ferror(g2m_netrc_file))
		return G2M_NETRC_EOF;
	while ((c = getc(g2m_netrc_file)) != EOF &&
	       (c == '\n' || c == '\t' || c == ' ' || c == ','))
		continue;
	if (c == EOF)
		return G2M_NETRC_EOF;
	cp = g2m_netrc_token;
	/* glibc has the same fixed 100-byte buffer but no bound; a longer
	 * token must not overflow it.  Consume the whole token and keep its
	 * first bytes, so the stream position stays unchanged. */
	left = sizeof g2m_netrc_token - 1;
	if (c == '"') {
		while ((c = getc(g2m_netrc_file)) != EOF && c != '"') {
			if (c == '\\')
				c = getc(g2m_netrc_file);
			if (c == EOF)
				break;
			if (left > 0) {
				*cp++ = (char)c;
				left--;
			}
		}
	} else {
		if (left > 0) {
			*cp++ = (char)c;
			left--;
		}
		while ((c = getc(g2m_netrc_file)) != EOF &&
		       c != '\n' && c != '\t' && c != ' ' && c != ',') {
			if (c == '\\')
				c = getc(g2m_netrc_file);
			if (c == EOF)
				break;
			if (left > 0) {
				*cp++ = (char)c;
				left--;
			}
		}
	}
	*cp = '\0';
	if (g2m_netrc_token[0] == '\0')
		return G2M_NETRC_EOF;
	for (i = 0; i < (int)(sizeof(g2m_netrc_words) /
			     sizeof(g2m_netrc_words[0])); i++)
		if (strcmp(g2m_netrc_words[i].word, g2m_netrc_token) == 0)
			return g2m_netrc_words[i].token;
	return G2M_NETRC_ID;
}

static char *g2m_netrc_dup(const char *s)
{
	char *p = strdup(s);

	if (p == NULL)
		fprintf(stderr, "ruserpass: out of memory\n");
	return p;
}

G2M_EXPORT int ruserpass(const char *host, char **anon, char **apass)
{
	char myname[1024];
	const char *hdir, *mydomain, *tmp;
	char *path;
	int t, usedefault = 0, ret = 0;
	struct stat stb;

	hdir = getenv("HOME");
	if (hdir == NULL)
		return -1;

	path = malloc(strlen(hdir) + sizeof("/.netrc"));
	if (path == NULL)
		return -1;
	strcpy(path, hdir);
	strcat(path, "/.netrc");
	g2m_netrc_file = fopen(path, "r");
	if (g2m_netrc_file == NULL) {
		int saved = errno;

		free(path);
		if (saved != ENOENT)
			fprintf(stderr, "ruserpass: %s: %s\n",
				hdir, strerror(saved));
		return 0;
	}
	free(path);

	if (gethostname(myname, sizeof(myname)) < 0)
		myname[0] = '\0';
	mydomain = strchr(myname, '.');
	if (mydomain == NULL)
		mydomain = myname + strlen(myname);

next:
	while ((t = g2m_netrc_next()) != G2M_NETRC_EOF) {
		switch (t) {
		case G2M_NETRC_DEFAULT:
			usedefault = 1;
			__attribute__((fallthrough));
		case G2M_NETRC_MACHINE:
			if (!usedefault) {
				if (g2m_netrc_next() != G2M_NETRC_ID)
					continue;
				if (strcasecmp(host, g2m_netrc_token) == 0)
					goto match;
				tmp = strchr(host, '.');
				if (tmp != NULL &&
				    strcasecmp(tmp, mydomain) == 0 &&
				    strncasecmp(host, g2m_netrc_token,
						tmp - host) == 0 &&
				    g2m_netrc_token[tmp - host] == '\0')
					goto match;
				continue;
			}
match:
			while ((t = g2m_netrc_next()) != G2M_NETRC_EOF &&
			       t != G2M_NETRC_MACHINE &&
			       t != G2M_NETRC_DEFAULT) {
				switch (t) {
				case G2M_NETRC_LOGIN:
					if (g2m_netrc_next() == G2M_NETRC_EOF)
						break;
					if (*anon == NULL) {
						char *p = g2m_netrc_dup(
							g2m_netrc_token);

						if (p == NULL)
							goto bad;
						*anon = p;
					} else if (strcmp(*anon,
							  g2m_netrc_token)) {
						goto next;
					}
					break;
				case G2M_NETRC_PASSWD:
					if ((*anon == NULL ||
					     strcmp(*anon, "anonymous")) &&
					    fstat(fileno(g2m_netrc_file),
						  &stb) >= 0 &&
					    (stb.st_mode & 077) != 0) {
						fprintf(stderr,
							"ruserpass: Error: .netrc file is readable by others.\n");
						fprintf(stderr,
							"ruserpass: Remove 'password' line or make file unreadable by others.\n");
						goto bad;
					}
					if (g2m_netrc_next() == G2M_NETRC_EOF)
						break;
					if (*apass == NULL) {
						char *p = g2m_netrc_dup(
							g2m_netrc_token);

						if (p == NULL)
							goto bad;
						*apass = p;
					}
					break;
				case G2M_NETRC_ACCOUNT:
				case G2M_NETRC_MACDEF:
					break;
				default:
					fprintf(stderr,
						"ruserpass: Unknown .netrc keyword %s\n",
						g2m_netrc_token);
					break;
				}
			}
			goto done;
		default:
			break;
		}
	}
done:
	(void)fclose(g2m_netrc_file);
	g2m_netrc_file = NULL;
	return ret;
bad:
	(void)fclose(g2m_netrc_file);
	g2m_netrc_file = NULL;
	return -1;
}

/* ------------------------------------------------------------------ */
/* rexec                                                               */
/* ------------------------------------------------------------------ */

G2M_EXPORT int rexec_af(char **ahost, int rport, const char *name,
			const char *pass, const char *cmd, int *fd2p,
			sa_family_t af)
{
	struct sockaddr_storage from;
	struct addrinfo hints, *res0, *ai;
	const char *orig_name = name;
	const char *orig_pass = pass;
	char *nm = (char *)(uintptr_t)name;
	char *pw = (char *)(uintptr_t)pass;
	char servbuff[NI_MAXSERV];
	char num[32];
	char c;
	int s, s2, s3, gai, have_fd2p = 0;
	unsigned short port = 0;
	socklen_t fromlen;

	(void)snprintf(servbuff, sizeof(servbuff), "%d",
		       ntohs((unsigned short)(rport ? rport
						     : (int)htons(G2M_IPPORT_EXEC))));
	servbuff[sizeof(servbuff) - 1] = '\0';

	memset(&hints, '\0', sizeof(hints));
	hints.ai_family = af;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_CANONNAME;
	gai = getaddrinfo(*ahost, servbuff, &hints, &res0);
	if (gai != 0) {
		if (gai == EAI_NONAME)
			errno = EINVAL;
		else
			errno = EHOSTUNREACH;
		return -1;
	}

	if (g2m_set_canon(ahost, res0->ai_canonname,
			  &g2m_rexec_ahostbuf) < 0) {
		freeaddrinfo(res0);
		errno = ENOMEM;
		return -1;
	}
	if (*ahost == NULL) {
		freeaddrinfo(res0);
		errno = ENOENT;
		return -1;
	}

	/* Fill missing credentials from ~/.netrc, as glibc does. */
	(void)ruserpass(res0->ai_canonname, &nm, &pw);

	ai = res0;
	for (;;) {
		s = socket(ai->ai_family, ai->ai_socktype, 0);
		if (s < 0)
			goto bad;
		if (connect(s, ai->ai_addr, ai->ai_addrlen) >= 0)
			break;
		if (ai->ai_next != NULL) {
			int saved = errno;

			close(s);
			ai = ai->ai_next;
			errno = saved;
			continue;
		}
		{
			int saved = errno;

			close(s);
			freeaddrinfo(res0);
			if (nm != orig_name)
				free(nm);
			if (pw != orig_pass)
				free(pw);
			errno = saved;
			return -1;
		}
	}

	if (fd2p == NULL) {
		(void)g2m_write_all(s, "", 1);
	} else {
		socklen_t len;
		int lport = IPPORT_RESERVED - 1;

		s2 = g2m_rresvport(&lport, ai->ai_family);
		if (s2 < 0)
			goto bad;
		if (listen(s2, 1) < 0) {
			int saved = errno;

			close(s2);
			errno = saved;
			goto bad;
		}
		len = sizeof(from);
		if (getsockname(s2, (struct sockaddr *)&from, &len) < 0) {
			close(s2);
			goto bad;
		}
		port = 0;
		{
			char sb[NI_MAXSERV];

			if (getnameinfo((struct sockaddr *)&from, len,
					NULL, 0, sb, sizeof(sb),
					NI_NUMERICSERV) == 0)
				port = (unsigned short)strtoul(sb, NULL, 10);
		}
		(void)snprintf(num, sizeof(num), "%u", port);
		(void)g2m_write_all(s, num, strlen(num) + 1);
		fromlen = sizeof(from);
		do {
			s3 = accept(s2, (struct sockaddr *)&from, &fromlen);
		} while (s3 < 0 && errno == EINTR);
		close(s2);
		if (s3 < 0)
			goto bad;
		*fd2p = s3;
		have_fd2p = 1;
	}

	{
		const char *n = nm ? nm : "";
		const char *p = pw ? pw : "";
		const char *m = cmd ? cmd : "";

		if (g2m_write_all(s, n, strlen(n) + 1) < 0 ||
		    g2m_write_all(s, p, strlen(p) + 1) < 0 ||
		    g2m_write_all(s, m, strlen(m) + 1) < 0)
			goto bad;
	}

	if (nm != orig_name)
		free(nm);
	if (pw != orig_pass)
		free(pw);
	nm = NULL;
	pw = NULL;

	if (read(s, &c, 1) != 1)
		goto bad;
	if (c != 0) {
		while (read(s, &c, 1) == 1) {
			(void)write(STDERR_FILENO, &c, 1);
			if (c == '\n')
				break;
		}
		goto bad;
	}

	freeaddrinfo(res0);
	return s;

bad:
	if (have_fd2p)
		(void)close(*fd2p);
	{
		int saved = errno;

		(void)close(s);
		freeaddrinfo(res0);
		if (nm != NULL && nm != orig_name)
			free(nm);
		if (pw != NULL && pw != orig_pass)
			free(pw);
		errno = saved;
	}
	return -1;
}

G2M_EXPORT int rexec(char **ahost, int rport, const char *name,
		     const char *pass, const char *cmd, int *fd2p)
{
	return rexec_af(ahost, rport, name, pass, cmd, fd2p, AF_INET);
}

/* ------------------------------------------------------------------ */
/* rtime                                                               */
/* ------------------------------------------------------------------ */

/*
 * Query the RFC 868 time service.  As in glibc, a non-NULL timeout
 * selects UDP and NULL selects TCP, and addrp->sin_port is replaced by
 * the time service port.  The reply is 32-bit seconds since 1900.
 */
G2M_EXPORT int rtime(struct sockaddr_in *addrp, struct timeval *timep,
		     struct timeval *timeout)
{
	struct sockaddr_in from;
	socklen_t fromlen;
	struct pollfd pfd;
	uint32_t thetime = 0;
	int s, res, type, milliseconds;

	if (addrp == NULL || timep == NULL) {
		errno = EINVAL;
		return -1;
	}

	type = timeout == NULL ? SOCK_STREAM : SOCK_DGRAM;
	s = socket(AF_INET, type, 0);
	if (s < 0)
		return -1;

	addrp->sin_family = AF_INET;
	addrp->sin_port = htons(G2M_IPPORT_TIME);

	if (type == SOCK_DGRAM) {
		res = sendto(s, &thetime, sizeof(thetime), 0,
			     (struct sockaddr *)addrp, sizeof(*addrp));
		if (res < 0) {
			int saved = errno;

			close(s);
			errno = saved;
			return -1;
		}
		milliseconds = (int)(timeout->tv_sec * 1000 +
				     timeout->tv_usec / 1000);
		if (milliseconds < 0)
			milliseconds = 0;
		pfd.fd = s;
		pfd.events = POLLIN;
		pfd.revents = 0;
		do {
			res = poll(&pfd, 1, milliseconds);
		} while (res < 0 && errno == EINTR);
		if (res <= 0) {
			int saved = errno;

			if (res == 0)
				saved = ETIMEDOUT;
			close(s);
			errno = saved;
			return -1;
		}
		fromlen = sizeof(from);
		res = recvfrom(s, &thetime, sizeof(thetime), 0,
			       (struct sockaddr *)&from, &fromlen);
		{
			int saved = errno;

			close(s);
			errno = saved;
		}
		if (res < 0)
			return -1;
	} else {
		if (connect(s, (struct sockaddr *)addrp, sizeof(*addrp)) < 0) {
			int saved = errno;

			close(s);
			errno = saved;
			return -1;
		}
		do {
			res = read(s, &thetime, sizeof(thetime));
		} while (res < 0 && errno == EINTR);
		{
			int saved = errno;

			close(s);
			errno = saved;
		}
		if (res < 0)
			return -1;
	}

	if (res != (int)sizeof(thetime)) {
		errno = EIO;
		return -1;
	}
	thetime = ntohl(thetime);
	timep->tv_sec = (time_t)((unsigned long)thetime - G2M_TIME_OFFSET);
	timep->tv_usec = 0;
	return 0;
}
