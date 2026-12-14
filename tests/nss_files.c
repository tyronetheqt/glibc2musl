/*
 * glibc-linked checks for src/lib/nss_files.c.
 *
 * Expected values follow glibc 2.41 (vendored under vendor/glibc-src), so
 * this test also passes when run against the real glibc fixture without the
 * shim.  That keeps the shim compared with glibc behaviour, not itself.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <aliases.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fstab.h>
#include <gshadow.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/ether.h>
#include <net/ethernet.h>
#include <pwd.h>
#include <rpc/netdb.h>
#include <shadow.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <ttyent.h>
#include <unistd.h>

/* Internal nss_files entry points (GLIBC_PRIVATE in libc).  */
extern int _nss_files_parse_pwent(char *, struct passwd *, char *, size_t,
				 int *);
extern int _nss_files_parse_grent(char *, struct group *, char *, size_t,
				 int *);
extern int _nss_files_parse_spent(char *, struct spwd *, char *, size_t,
				 int *);
extern int _nss_files_parse_servent(char *, struct servent *, char *, size_t,
				   int *);
extern int _nss_files_parse_protoent(char *, struct protoent *, char *,
				    size_t, int *);
extern int _nss_files_parse_netent(char *, struct netent *, char *, size_t,
				  int *);
extern int _nss_files_parse_rpcent(char *, struct rpcent *, char *, size_t,
				  int *);
extern int _nss_files_parse_sgent(char *, struct sgrp *, char *, size_t,
				 int *);

/* nss_files ethers entry; not exposed by a public glibc header. */
struct etherent {
	const char *e_name;
	struct ether_addr e_addr;
};
extern int _nss_files_parse_etherent(char *, struct etherent *, char *,
				    size_t, int *);

static int failures;

static void
check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void
check_ulong(const char *what, unsigned long long got,
	    unsigned long long want)
{
	if (got != want) {
		printf("FAIL %s: got %llu, want %llu\n", what, got, want);
		failures++;
	}
}

static void
check_str(const char *what, const char *got, const char *want)
{
	if ((got == NULL) != (want == NULL)
	    || (got != NULL && strcmp(got, want) != 0)) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

static void
check_null(const char *what, const void *got)
{
	if (got != NULL) {
		printf("FAIL %s: expected NULL\n", what);
		failures++;
	}
}

static void
check_nonnull(const char *what, const void *got)
{
	if (got == NULL) {
		printf("FAIL %s: unexpected NULL\n", what);
		failures++;
	}
}


static void
test_pwent(void)
{
	char buf[1024];
	struct passwd pw;
	int err = 0, ret;
	char line[] = "root:x:0:1:Root User:/root:/bin/sh\n";
	char special[] = "+\n";
	char bad[] = "root:x";

	memset(&pw, 0, sizeof pw);
	ret = _nss_files_parse_pwent(line, &pw, buf, sizeof buf, &err);
	check_int("pwent status", ret, 1);
	check_str("pwent name", pw.pw_name, "root");
	check_str("pwent passwd", pw.pw_passwd, "x");
	check_int("pwent uid", pw.pw_uid, 0);
	check_int("pwent gid", pw.pw_gid, 1);
	check_str("pwent gecos", pw.pw_gecos, "Root User");
	check_str("pwent dir", pw.pw_dir, "/root");
	check_str("pwent shell", pw.pw_shell, "/bin/sh");

	memset(&pw, 0, sizeof pw);
	ret = _nss_files_parse_pwent(special, &pw, buf, sizeof buf, &err);
	check_int("pwent special status", ret, 1);
	check_str("pwent special name", pw.pw_name, "+");
	check_null("pwent special passwd", pw.pw_passwd);
	check_int("pwent special uid", pw.pw_uid, 0);
	check_null("pwent special shell", pw.pw_shell);

	memset(&pw, 0, sizeof pw);
	ret = _nss_files_parse_pwent(bad, &pw, buf, sizeof buf, &err);
	check_int("pwent malformed status", ret, 0);
}

static void
test_grent(void)
{
	char buf[1024];
	struct group gr;
	int err = 0, ret;
	char line[] = "wheel:x:10:root,alice\n";
	char special[] = "+\n";
	char bad[] = "wheel";
	char *line2;
	size_t small = 8;

	memset(&gr, 0, sizeof gr);
	ret = _nss_files_parse_grent(line, &gr, buf, sizeof buf, &err);
	check_int("grent status", ret, 1);
	check_str("grent name", gr.gr_name, "wheel");
	check_str("grent passwd", gr.gr_passwd, "x");
	check_int("grent gid", gr.gr_gid, 10);
	check_str("grent member 0", gr.gr_mem[0], "root");
	check_str("grent member 1", gr.gr_mem[1], "alice");
	check_null("grent member end", gr.gr_mem[2]);

	memset(&gr, 0, sizeof gr);
	ret = _nss_files_parse_grent(special, &gr, buf, sizeof buf, &err);
	check_int("grent special status", ret, 1);
	check_str("grent special name", gr.gr_name, "+");
	check_null("grent special passwd", gr.gr_passwd);
	check_int("grent special gid", gr.gr_gid, 0);
	check_null("grent special member end", gr.gr_mem[0]);

	memset(&gr, 0, sizeof gr);
	ret = _nss_files_parse_grent(bad, &gr, buf, sizeof buf, &err);
	check_int("grent malformed status", ret, 0);

	line2 = strdup("wheel:x:10:root,alice\n");
	check_nonnull("grent strdup", line2);
	memset(&gr, 0, sizeof gr);
	errno = 0;
	ret = _nss_files_parse_grent(line2, &gr, buf, small, &err);
	check_int("grent ERANGE status", ret, -1);
	check_int("grent ERANGE errno", err, ERANGE);
	free(line2);
}

static void
test_spent(void)
{
	char buf[1024];
	struct spwd sp;
	int err = 0, ret;
	char line[] = "user:$6$hash:19000:0:99999:7:14:20000:0\n";
	char old[] = "user:pass:19000:0:99999\n";
	char special[] = "+\n";
	char bad[] = "user";
	char flags[] = "u:p:1:2:3:4:5:6:7\n";

	memset(&sp, 0, sizeof sp);
	ret = _nss_files_parse_spent(line, &sp, buf, sizeof buf, &err);
	check_int("spent status", ret, 1);
	check_str("spent name", sp.sp_namp, "user");
	check_str("spent passwd", sp.sp_pwdp, "$6$hash");
	check_int("spent lstchg", sp.sp_lstchg, 19000);
	check_int("spent min", sp.sp_min, 0);
	check_int("spent max", sp.sp_max, 99999);
	check_int("spent warn", sp.sp_warn, 7);
	check_int("spent inact", sp.sp_inact, 14);
	check_int("spent expire", sp.sp_expire, 20000);
	check_ulong("spent flag", sp.sp_flag, 0);

	memset(&sp, 0, sizeof sp);
	ret = _nss_files_parse_spent(old, &sp, buf, sizeof buf, &err);
	check_int("spent old status", ret, 1);
	check_int("spent old warn", sp.sp_warn, -1);
	check_int("spent old inact", sp.sp_inact, -1);
	check_int("spent old expire", sp.sp_expire, -1);
	check_ulong("spent old flag", sp.sp_flag, ~0UL);

	memset(&sp, 0, sizeof sp);
	ret = _nss_files_parse_spent(special, &sp, buf, sizeof buf, &err);
	check_int("spent special status", ret, 1);
	check_str("spent special name", sp.sp_namp, "+");
	check_null("spent special passwd", sp.sp_pwdp);
	check_int("spent special lstchg", sp.sp_lstchg, 0);
	check_int("spent special warn", sp.sp_warn, -1);
	check_ulong("spent special flag", sp.sp_flag, ~0UL);

	memset(&sp, 0, sizeof sp);
	ret = _nss_files_parse_spent(bad, &sp, buf, sizeof buf, &err);
	check_int("spent malformed status", ret, 0);

	memset(&sp, 0, sizeof sp);
	ret = _nss_files_parse_spent(flags, &sp, buf, sizeof buf, &err);
	check_int("spent flags status", ret, 1);
	check_ulong("spent flags flag", sp.sp_flag, 7);
}

static void
test_servent(void)
{
	char buf[1024];
	struct servent se;
	int err = 0, ret;
	char line[] = "http\t80/tcp\twww www-http\n";
	char bad[] = "http abc/tcp";
	char *line2;
	size_t small = 8;

	memset(&se, 0, sizeof se);
	ret = _nss_files_parse_servent(line, &se, buf, sizeof buf, &err);
	check_int("servent status", ret, 1);
	check_str("servent name", se.s_name, "http");
	check_int("servent port", se.s_port, htons(80));
	check_str("servent proto", se.s_proto, "tcp");
	check_str("servent alias 0", se.s_aliases[0], "www");
	check_str("servent alias 1", se.s_aliases[1], "www-http");
	check_null("servent alias end", se.s_aliases[2]);

	memset(&se, 0, sizeof se);
	ret = _nss_files_parse_servent(bad, &se, buf, sizeof buf, &err);
	check_int("servent malformed status", ret, 0);

	line2 = strdup("http\t80/tcp\twww www-http\n");
	check_nonnull("servent strdup", line2);
	memset(&se, 0, sizeof se);
	ret = _nss_files_parse_servent(line2, &se, buf, small, &err);
	check_int("servent ERANGE status", ret, -1);
	check_int("servent ERANGE errno", err, ERANGE);
	free(line2);
}

static void
test_protoent(void)
{
	char buf[1024];
	struct protoent pe;
	int err = 0, ret;
	char line[] = "ip\t0\tIP\n";
	char bad[] = "tcp x";
	char *line2;
	size_t small = 8;

	memset(&pe, 0, sizeof pe);
	ret = _nss_files_parse_protoent(line, &pe, buf, sizeof buf, &err);
	check_int("protoent status", ret, 1);
	check_str("protoent name", pe.p_name, "ip");
	check_int("protoent proto", pe.p_proto, 0);
	check_str("protoent alias 0", pe.p_aliases[0], "IP");
	check_null("protoent alias end", pe.p_aliases[1]);

	memset(&pe, 0, sizeof pe);
	ret = _nss_files_parse_protoent(bad, &pe, buf, sizeof buf, &err);
	check_int("protoent malformed status", ret, 0);

	line2 = strdup("ip\t0\tIP\n");
	check_nonnull("protoent strdup", line2);
	memset(&pe, 0, sizeof pe);
	ret = _nss_files_parse_protoent(line2, &pe, buf, small, &err);
	check_int("protoent ERANGE status", ret, -1);
	check_int("protoent ERANGE errno", err, ERANGE);
	free(line2);
}

static void
test_netent(void)
{
	char buf[1024];
	struct netent ne;
	int err = 0, ret;
	char line[] = "loopback 127\n";
	char line2[] = "localnet 127.0.0.1 localhost\n";
	char *dup;
	size_t small = 8;

	memset(&ne, 0, sizeof ne);
	ret = _nss_files_parse_netent(line, &ne, buf, sizeof buf, &err);
	check_int("netent status", ret, 1);
	check_str("netent name", ne.n_name, "loopback");
	check_ulong("netent net", ne.n_net, inet_network("127.0.0.0"));
	check_int("netent addrtype", ne.n_addrtype, AF_INET);
	check_null("netent alias end", ne.n_aliases[0]);

	memset(&ne, 0, sizeof ne);
	ret = _nss_files_parse_netent(line2, &ne, buf, sizeof buf, &err);
	check_int("netent full status", ret, 1);
	check_ulong("netent full net", ne.n_net, inet_network("127.0.0.1"));
	check_str("netent full alias", ne.n_aliases[0], "localhost");

	{
		char padded[1024];

		snprintf(padded, sizeof padded, "loopback %0800d177 local\n", 0);
		ret = _nss_files_parse_netent(padded, &ne, buf, sizeof buf, &err);
		check_int("netent long octal status", ret, 1);
		check_ulong("netent long octal net", ne.n_net, 127UL << 24);
		check_str("netent long octal alias", ne.n_aliases[0], "local");
	}

	dup = strdup("loopback 127\n");
	check_nonnull("netent strdup", dup);
	memset(&ne, 0, sizeof ne);
	ret = _nss_files_parse_netent(dup, &ne, buf, small, &err);
	check_int("netent ERANGE status", ret, -1);
	check_int("netent ERANGE errno", err, ERANGE);
	free(dup);
}

static void
test_rpcent(void)
{
	char buf[1024];
	struct rpcent rp;
	int err = 0, ret;
	char line[] = "portmap 100000 portmapper\n";
	char bad[] = "portmap abc";
	char *line2;
	size_t small = 8;

	memset(&rp, 0, sizeof rp);
	ret = _nss_files_parse_rpcent(line, &rp, buf, sizeof buf, &err);
	check_int("rpcent status", ret, 1);
	check_str("rpcent name", rp.r_name, "portmap");
	check_int("rpcent number", rp.r_number, 100000);
	check_str("rpcent alias", rp.r_aliases[0], "portmapper");
	check_null("rpcent alias end", rp.r_aliases[1]);

	memset(&rp, 0, sizeof rp);
	ret = _nss_files_parse_rpcent(bad, &rp, buf, sizeof buf, &err);
	check_int("rpcent malformed status", ret, 0);

	line2 = strdup("portmap 100000 portmapper\n");
	check_nonnull("rpcent strdup", line2);
	memset(&rp, 0, sizeof rp);
	ret = _nss_files_parse_rpcent(line2, &rp, buf, small, &err);
	check_int("rpcent ERANGE status", ret, -1);
	check_int("rpcent ERANGE errno", err, ERANGE);
	free(line2);
}

static void
test_sgent(void)
{
	char buf[1024];
	struct sgrp sg;
	int err = 0, ret;
	char line[] = "grp:x:admin1,admin2:mem1,mem2\n";
	char special[] = "+\n";
	char *line2;
	size_t small = 16;

	memset(&sg, 0, sizeof sg);
	ret = _nss_files_parse_sgent(line, &sg, buf, sizeof buf, &err);
	check_int("sgent status", ret, 1);
	check_str("sgent name", sg.sg_namp, "grp");
	check_str("sgent passwd", sg.sg_passwd, "x");
	check_str("sgent admin 0", sg.sg_adm[0], "admin1");
	check_str("sgent admin 1", sg.sg_adm[1], "admin2");
	check_null("sgent admin end", sg.sg_adm[2]);
	check_str("sgent member 0", sg.sg_mem[0], "mem1");
	check_str("sgent member 1", sg.sg_mem[1], "mem2");
	check_null("sgent member end", sg.sg_mem[2]);

	memset(&sg, 0, sizeof sg);
	ret = _nss_files_parse_sgent(special, &sg, buf, sizeof buf, &err);
	check_int("sgent special status", ret, 1);
	check_str("sgent special name", sg.sg_namp, "+");
	check_null("sgent special passwd", sg.sg_passwd);
	check_null("sgent special admin", sg.sg_adm);
	check_null("sgent special member end", sg.sg_mem[0]);

	line2 = strdup("grp:x:admin1,admin2:mem1,mem2\n");
	check_nonnull("sgent strdup", line2);
	memset(&sg, 0, sizeof sg);
	ret = _nss_files_parse_sgent(line2, &sg, buf, small, &err);
	check_int("sgent ERANGE status", ret, -1);
	check_int("sgent ERANGE errno", err, ERANGE);
	free(line2);
}

static void
test_etherent(void)
{
	char buf[1024];
	struct etherent et;
	int err = 0, ret;
	char line[] = "0:1:2:3:4:5\teth0\n";
	char line2[] = "00:11:22:33:44:55 host\n";
	char bad[] = "100:1:2:3:4:5 x\n";

	memset(&et, 0, sizeof et);
	ret = _nss_files_parse_etherent(line, &et, buf, sizeof buf, &err);
	check_int("etherent status", ret, 1);
	check_int("etherent octet 0", et.e_addr.ether_addr_octet[0], 0);
	check_int("etherent octet 5", et.e_addr.ether_addr_octet[5], 5);
	check_str("etherent name", et.e_name, "eth0");

	memset(&et, 0, sizeof et);
	ret = _nss_files_parse_etherent(line2, &et, buf, sizeof buf, &err);
	check_int("etherent hex status", ret, 1);
	check_int("etherent hex octet 0", et.e_addr.ether_addr_octet[0], 0x00);
	check_int("etherent hex octet 1", et.e_addr.ether_addr_octet[1], 0x11);
	check_int("etherent hex octet 5", et.e_addr.ether_addr_octet[5], 0x55);
	check_str("etherent hex name", et.e_name, "host");

	memset(&et, 0, sizeof et);
	ret = _nss_files_parse_etherent(bad, &et, buf, sizeof buf, &err);
	check_int("etherent overflow status", ret, 0);
}


static FILE *
make_tmpfile(const char *contents)
{
	FILE *fp = tmpfile();

	if (fp == NULL) {
		printf("FAIL tmpfile: %s\n", strerror(errno));
		failures++;
		return NULL;
	}
	fputs(contents, fp);
	rewind(fp);
	return fp;
}

static void
test_fgetspent_r(void)
{
	const char *data =
		"# comment\n\n"
		"u1:pw1:100:1:2:3:4:5:6\n"
		"u2:pw2:200:0:99999:7:::\n";
	FILE *fp = make_tmpfile(data);
	char buf[1024];
	struct spwd sp;
	struct spwd *res = NULL;
	int ret;

	if (fp == NULL)
		return;

	ret = fgetspent_r(fp, &sp, buf, sizeof buf, &res);
	check_int("fgetspent_r 1 status", ret, 0);
	check_nonnull("fgetspent_r 1 result", res);
	if (res != NULL) {
		check_str("fgetspent_r 1 name", res->sp_namp, "u1");
		check_str("fgetspent_r 1 passwd", res->sp_pwdp, "pw1");
		check_int("fgetspent_r 1 lstchg", res->sp_lstchg, 100);
		check_ulong("fgetspent_r 1 flag", res->sp_flag, 6);
	}
	ret = fgetspent_r(fp, &sp, buf, sizeof buf, &res);
	check_int("fgetspent_r 2 status", ret, 0);
	check_str("fgetspent_r 2 name", sp.sp_namp, "u2");
	check_int("fgetspent_r 2 warn", sp.sp_warn, 7);
	check_int("fgetspent_r 2 inact", sp.sp_inact, -1);
	ret = fgetspent_r(fp, &sp, buf, sizeof buf, &res);
	check_int("fgetspent_r EOF status", ret, ENOENT);
	check_null("fgetspent_r EOF result", res);

	/* A short buffer must return ERANGE, then a retry with a larger
	 * buffer must re-read the same line.  */
	rewind(fp);
	res = (struct spwd *)1;
	errno = 0;
	ret = fgetspent_r(fp, &sp, buf, 8, &res);
	check_int("fgetspent_r ERANGE status", ret, ERANGE);
	check_null("fgetspent_r ERANGE result", res);
	ret = fgetspent_r(fp, &sp, buf, sizeof buf, &res);
	check_int("fgetspent_r retry status", ret, 0);
	check_str("fgetspent_r retry name", sp.sp_namp, "u1");

	fclose(fp);
}

static void
test_fgetsgent_r(void)
{
	const char *data =
		"# comment\n"
		"wheel:x:root,admin:alice,bob\n"
		"nogroup:!::\n";
	FILE *fp = make_tmpfile(data);
	char buf[1024];
	struct sgrp sg;
	struct sgrp *res = NULL;
	int ret;

	if (fp == NULL)
		return;

	ret = fgetsgent_r(fp, &sg, buf, sizeof buf, &res);
	check_int("fgetsgent_r 1 status", ret, 0);
	check_nonnull("fgetsgent_r 1 result", res);
	if (res != NULL) {
		check_str("fgetsgent_r 1 name", res->sg_namp, "wheel");
		check_str("fgetsgent_r 1 passwd", res->sg_passwd, "x");
		check_str("fgetsgent_r 1 admin 0", res->sg_adm[0], "root");
		check_str("fgetsgent_r 1 admin 1", res->sg_adm[1], "admin");
		check_str("fgetsgent_r 1 member 0", res->sg_mem[0], "alice");
		check_str("fgetsgent_r 1 member 1", res->sg_mem[1], "bob");
	}
	ret = fgetsgent_r(fp, &sg, buf, sizeof buf, &res);
	check_int("fgetsgent_r 2 status", ret, 0);
	check_str("fgetsgent_r 2 name", sg.sg_namp, "nogroup");
	check_null("fgetsgent_r 2 admin end", sg.sg_adm[0]);
	check_null("fgetsgent_r 2 member end", sg.sg_mem[0]);
	ret = fgetsgent_r(fp, &sg, buf, sizeof buf, &res);
	check_int("fgetsgent_r EOF status", ret, ENOENT);
	check_null("fgetsgent_r EOF result", res);

	rewind(fp);
	ret = fgetsgent_r(fp, &sg, buf, 8, &res);
	check_int("fgetsgent_r ERANGE status", ret, ERANGE);
	ret = fgetsgent_r(fp, &sg, buf, sizeof buf, &res);
	check_int("fgetsgent_r retry status", ret, 0);
	check_str("fgetsgent_r retry name", sg.sg_namp, "wheel");
	fclose(fp);
}

static void
test_sgetspent(void)
{
	char buf[256];
	struct spwd sp;
	struct spwd *res = NULL;
	int ret;
	const char *line = "u:p:1:2:3:4:5:6:7";
	const char *overflow = "u:p:999999999999999999999";
	struct spwd *e;
	pid_t pid;
	int status;

	ret = sgetspent_r(line, &sp, buf, sizeof buf, &res);
	check_int("sgetspent_r status", ret, 0);
	check_nonnull("sgetspent_r result", res);
	check_str("sgetspent_r name", sp.sp_namp, "u");
	check_ulong("sgetspent_r flag", sp.sp_flag, 7);

	res = NULL;
	ret = sgetspent_r(line, &sp, buf, 4, &res);
	check_int("sgetspent_r ERANGE status", ret, ERANGE);
	check_null("sgetspent_r ERANGE result", res);

	/* A numeric field that overflows strtoul is malformed input, not
	 * a short buffer: it must report EINVAL instead of the ERANGE that
	 * makes sgetspent() grow its buffer forever.  */
	res = (struct spwd *)1;
	errno = 0;
	ret = sgetspent_r(overflow, &sp, buf, sizeof buf, &res);
	check_int("sgetspent_r overflow status", ret, EINVAL);
	check_null("sgetspent_r overflow result", res);
	check_int("sgetspent_r overflow errno", errno, EINVAL);

	/* The same line through the retrying API; the child bounds a
	 * regression with alarm() so the test can never hang.  */
	pid = fork();
	if (pid == 0) {
		alarm(5);
		errno = 0;
		e = sgetspent(overflow);
		_exit(e == NULL && errno == EINVAL ? 0 : 1);
	}
	check_int("sgetspent overflow fork", pid >= 0, 1);
	if (pid > 0) {
		while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
			;
		check_int("sgetspent overflow terminated",
			  WIFEXITED(status) ? WEXITSTATUS(status) : -1, 0);
	}

	/* A valid line still parses exactly as before.  */
	res = NULL;
	ret = sgetspent_r(line, &sp, buf, sizeof buf, &res);
	check_int("sgetspent_r valid status", ret, 0);
	check_nonnull("sgetspent_r valid result", res);
	check_int("sgetspent_r valid lstchg", sp.sp_lstchg, 1);

	e = sgetspent(line);
	check_nonnull("sgetspent result", e);
	if (e != NULL) {
		check_str("sgetspent name", e->sp_namp, "u");
		check_int("sgetspent expire", e->sp_expire, 6);
	}
}

static void
test_putsgent(void)
{
	FILE *fp = tmpfile();
	char adm0[] = "root", adm1[] = "admin";
	char mem0[] = "alice", mem1[] = "bob";
	char *adm[] = { adm0, adm1, NULL };
	char *mem[] = { mem0, mem1, NULL };
	struct sgrp in = { "wheel", "x", adm, mem };
	struct sgrp out;
	char buf[1024];
	struct sgrp *res = NULL;
	int ret;

	if (fp == NULL) {
		printf("FAIL putsgent tmpfile: %s\n", strerror(errno));
		failures++;
		return;
	}
	ret = putsgent(&in, fp);
	check_int("putsgent status", ret, 0);
	rewind(fp);
	ret = fgetsgent_r(fp, &out, buf, sizeof buf, &res);
	check_int("putsgent read status", ret, 0);
	check_nonnull("putsgent read result", res);
	if (res != NULL) {
		check_str("putsgent read name", res->sg_namp, "wheel");
		check_str("putsgent read passwd", res->sg_passwd, "x");
		check_str("putsgent read admin 0", res->sg_adm[0], "root");
		check_str("putsgent read admin 1", res->sg_adm[1], "admin");
		check_str("putsgent read member 0", res->sg_mem[0], "alice");
		check_str("putsgent read member 1", res->sg_mem[1], "bob");
	}
	fclose(fp);
}


static int
readable(const char *path)
{
	FILE *fp = fopen(path, "r");

	if (fp == NULL)
		return 0;
	fclose(fp);
	return 1;
}

static void
first_field(const char *path, char *out, size_t outlen)
{
	FILE *fp = fopen(path, "r");
	char *line = NULL;
	size_t cap = 0;

	out[0] = '\0';
	if (fp == NULL)
		return;
	while (getline(&line, &cap, fp) >= 0) {
		char *c = strchr(line, ':');

		if (line[0] == '#' || line[0] == '\n' || c == NULL)
			continue;
		*c = '\0';
		snprintf(out, outlen, "%s", line);
		break;
	}
	free(line);
	fclose(fp);
}

static void
test_real_shadow(void)
{
	char name[256];
	char buf[1024];
	struct spwd sp;
	struct spwd *res = NULL;
	int ret;

	if (!readable("/etc/shadow")) {
		printf("SKIP /etc/shadow not readable\n");
		return;
	}
	first_field("/etc/shadow", name, sizeof name);
	if (name[0] != '\0') {
		ret = getspnam_r(name, &sp, buf, sizeof buf, &res);
		check_int("getspnam_r real status", ret, 0);
		check_nonnull("getspnam_r real result", res);
		if (res != NULL)
			check_str("getspnam_r real name", res->sp_namp, name);
	}
	ret = getspnam_r("g2m-no-such-user-xyz", &sp, buf, sizeof buf, &res);
	check_int("getspnam_r missing status", ret, 0);
	check_null("getspnam_r missing result", res);
}

static void
test_real_gshadow(void)
{
	char name[256];
	char buf[1024];
	struct sgrp sg;
	struct sgrp *res = NULL;
	int ret;

	if (!readable("/etc/gshadow")) {
		printf("SKIP /etc/gshadow not readable\n");
		return;
	}
	first_field("/etc/gshadow", name, sizeof name);
	if (name[0] != '\0') {
		ret = getsgnam_r(name, &sg, buf, sizeof buf, &res);
		check_int("getsgnam_r real status", ret, 0);
		check_nonnull("getsgnam_r real result", res);
		if (res != NULL)
			check_str("getsgnam_r real name", res->sg_namp, name);
	}
	ret = getsgnam_r("g2m-no-such-group-xyz", &sg, buf, sizeof buf, &res);
	check_int("getsgnam_r missing status", ret, 0);
	check_null("getsgnam_r missing result", res);
}

static void
test_aliases(void)
{
	setaliasent();
	if (readable("/etc/aliases")) {
		struct aliasent *a = getaliasent();

		if (a != NULL) {
			check_nonnull("getaliasent name", a->alias_name);
			if (a->alias_members_len > 0)
				check_nonnull("getaliasent member",
					      a->alias_members[0]);
		}
	}
	endaliasent();
	/* NULL name is rejected without touching the database. */
	{
		struct aliasent ae;
		struct aliasent *res = (struct aliasent *)1;
		char buf[256];
		int ret = getaliasbyname_r(NULL, &ae, buf, sizeof buf, &res);

		check_int("getaliasbyname_r NULL status", ret, EINVAL);
		check_null("getaliasbyname_r NULL result", res);
	}
}

static void
test_rpc(void)
{
	setrpcent(0);
	{
		struct rpcent *r = getrpcent();

		if (r != NULL) {
			check_nonnull("getrpcent name", r->r_name);
			check_nonnull("getrpcent aliases", r->r_aliases);
		}
	}
	endrpcent();
	{
		struct rpcent rp;
		struct rpcent *res = (struct rpcent *)1;
		char buf[256];
		int ret = getrpcbyname_r("g2m-no-such-rpc-xyz", &rp, buf,
					sizeof buf, &res);

		if (readable("/etc/rpc")) {
			check_int("getrpcbyname_r missing status", ret, 0);
			check_null("getrpcbyname_r missing result", res);
		} else {
			check_int("getrpcbyname_r no-db status", ret, ENOENT);
			check_null("getrpcbyname_r no-db result", res);
		}
	}
}

static void
test_fstab(void)
{
	if (setfsent()) {
		struct fstab *f;
		int n = 0;

		while (n++ < 5 && (f = getfsent()) != NULL) {
			check_nonnull("getfsent spec", f->fs_spec);
			check_nonnull("getfsent file", f->fs_file);
			check_nonnull("getfsent type", f->fs_type);
		}
		endfsent();
		check_null("getfsfile missing", getfsfile("g2m-no-such-mount"));
		check_null("getfsspec missing", getfsspec("g2m-no-such-device"));
	} else {
		printf("SKIP /etc/fstab unavailable\n");
	}
}

static void
test_ttys(void)
{
	if (setttyent()) {
		struct ttyent *t;
		int n = 0;

		while (n++ < 5 && (t = getttyent()) != NULL)
			check_nonnull("getttyent name", t->ty_name);
		endttyent();
		check_null("getttynam NULL", getttynam(NULL));
	} else {
		printf("SKIP /etc/ttys unavailable\n");
	}
}

/*
 * /etc/ttys cannot be redirected, so the field splitter is reached through
 * its test hook.  A field made only of quote characters leaves the write
 * cursor at the start of the token; the terminator must stay inside the
 * caller's buffer.
 */
static void
test_tty_skip_edge(void)
{
	char *(*skip)(char *) = (char *(*)(char *))
		dlsym(RTLD_DEFAULT, "g2m_test_tty_skip");
	struct {
		char canary[8];
		char line[64];
	} s;
	char *rest;
	int i, bad = 0;

	if (skip == NULL) {
		printf("SKIP g2m_test_tty_skip (not exported)\n");
		return;
	}
	memset(&s, 0x5a, sizeof s);
	strcpy(s.line, "\"\"");
	rest = skip(s.line);
	(void)rest;
	for (i = 0; i < (int)sizeof s.canary; i++)
		if (s.canary[i] != 0x5a)
			bad = 1;
	check_int("tty_skip quote-only canary", bad, 0);
	check_int("tty_skip quote-only token", s.line[0], 0);

	memset(&s, 0x5a, sizeof s);
	strcpy(s.line, "tty1 rest");
	rest = skip(s.line);
	check_str("tty_skip token", s.line, "tty1");
	check_str("tty_skip rest", rest, "rest");
}

int
main(void)
{
	test_pwent();
	test_grent();
	test_spent();
	test_servent();
	test_protoent();
	test_netent();
	test_rpcent();
	test_sgent();
	test_etherent();
	test_fgetspent_r();
	test_fgetsgent_r();
	test_sgetspent();
	test_putsgent();
	test_real_shadow();
	test_real_gshadow();
	test_aliases();
	test_rpc();
	test_fstab();
	test_ttys();
	test_tty_skip_edge();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("nss_files: all checks passed\n");
	return 0;
}
