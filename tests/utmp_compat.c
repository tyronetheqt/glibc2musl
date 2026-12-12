/*
 * glibc-linked checks for src/lib/utmp_compat.c.
 *
 * The records live in temporary files so the test needs no write access to
 * /var/run/utmp or /var/log/wtmp.  logwtmp is pointed at a temporary wtmp
 * file through the module's G2M_WTMP_FILE test hook.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utmp.h>
#include <utmpx.h>

#ifdef __i386__
/* __WORDSIZE_TIME64_COMPAT32 keeps utmp at the 32-bit-time layout. */
_Static_assert(sizeof(struct utmp) == 384, "glibc i386 struct utmp");
_Static_assert(sizeof(struct utmpx) == 384, "glibc i386 struct utmpx");
#endif

static int failures;

static void check(int cond, const char *what)
{
	if (!cond) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

static void check_str(const char *what, const char *got, const char *want)
{
	if (strncmp(got, want, strlen(want)) != 0 || got[strlen(want)] != '\0') {
		printf("FAIL %s: got \"%.32s\", want \"%s\"\n", what, got, want);
		failures++;
	}
}

static int write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;
	ssize_t n;

	while (len > 0) {
		n = write(fd, p, len);
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int read_records(const char *path, struct utmp *out, int max)
{
	int fd, count = 0;
	ssize_t n;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	while (count < max) {
		n = read(fd, &out[count], sizeof out[count]);
		if (n == 0)
			break;
		if (n != (ssize_t)sizeof out[count]) {
			close(fd);
			return -1;
		}
		count++;
	}
	close(fd);
	return count;
}

static void fill_record(struct utmp *u, short type, int pid, const char *line,
			const char *id, const char *user, const char *host)
{
	memset(u, 0, sizeof *u);
	u->ut_type = type;
	u->ut_pid = pid;
	strncpy(u->ut_line, line, sizeof u->ut_line - 1);
	strncpy(u->ut_id, id, sizeof u->ut_id);
	strncpy(u->ut_user, user, sizeof u->ut_user - 1);
	strncpy(u->ut_host, host, sizeof u->ut_host - 1);
	u->ut_tv.tv_sec = 1000 + (unsigned)pid;
	u->ut_tv.tv_usec = 500;
}

int main(void)
{
	char utmp_path[] = "/tmp/utmp_compat_utmp_XXXXXX";
	char wtmp_path[] = "/tmp/utmp_compat_wtmp_XXXXXX";
	char log_path[] = "/tmp/utmp_compat_log_XXXXXX";
	struct utmp rec[3], got[4], mod, *u, rb;
	struct utmp id, line, *res;
	struct utmpx x, x2;
	int fd, n, i;

	fd = mkstemp(utmp_path);
	check(fd >= 0, "mkstemp utmp");
	if (fd < 0)
		return 1;
	fill_record(&rec[0], USER_PROCESS, 100, "tty1", "a1", "alice", "host1");
	fill_record(&rec[1], USER_PROCESS, 200, "tty2", "b2", "bob", "host2");
	fill_record(&rec[2], DEAD_PROCESS, 300, "tty3", "c3", "", "");
	check(write_all(fd, rec, sizeof rec) == 0, "write utmp records");
	close(fd);

	fd = mkstemp(wtmp_path);
	check(fd >= 0, "mkstemp wtmp");
	if (fd >= 0)
		close(fd);
	fd = mkstemp(log_path);
	check(fd >= 0, "mkstemp log");
	if (fd >= 0)
		close(fd);

	/* utmpname switches the file our functions use. */
	check(utmpname(utmp_path) == 0, "utmpname temp file");

	setutent();
	for (i = 0; i < 3; i++) {
		u = getutent();
		check(u != NULL, "getutent record");
		if (u != NULL) {
			check(u->ut_type == rec[i].ut_type, "getutent type");
			check(u->ut_pid == rec[i].ut_pid, "getutent pid");
			check_str("getutent line", u->ut_line, rec[i].ut_line);
			check_str("getutent user", u->ut_user, rec[i].ut_user);
		}
	}
	check(getutent() == NULL, "getutent EOF");

	setutent();
	memset(&id, 0, sizeof id);
	id.ut_type = USER_PROCESS;
	memcpy(id.ut_id, "b2", 2);
	u = getutid(&id);
	check(u != NULL, "getutid found");
	if (u != NULL) {
		check_str("getutid line", u->ut_line, "tty2");
		check(u->ut_pid == 200, "getutid pid");
	}
	setutent();
	id.ut_type = BOOT_TIME;
	check(getutid(&id) == NULL, "getutid absent type");

	setutent();
	memset(&line, 0, sizeof line);
	strcpy(line.ut_line, "tty1");
	u = getutline(&line);
	check(u != NULL, "getutline found");
	if (u != NULL) {
		check(u->ut_pid == 100, "getutline pid");
		check_str("getutline user", u->ut_user, "alice");
	}

	/* pututline rewrites the matching record in place. */
	mod = rec[0];
	mod.ut_pid = 111;
	strcpy(mod.ut_user, "alice2");
	u = pututline(&mod);
	check(u != NULL, "pututline returns record");
	n = read_records(utmp_path, got, 4);
	check(n == 3, "pututline kept record count");
	if (n == 3) {
		check(got[0].ut_pid == 111, "pututline updated pid");
		check_str("pututline updated user", got[0].ut_user, "alice2");
		check(got[1].ut_pid == 200, "pututline left next record");
		check(got[2].ut_pid == 300, "pututline left last record");
	}
	endutent();

	/* A non-seekable database must fail cleanly instead of writing at
	 * offset zero.  The alarmed child keeps a regression from wedging
	 * the suite. */
	{
		char fifo_path[] = "/tmp/utmp_compat_fifo_XXXXXX";
		int ffd = mkstemp(fifo_path);

		check(ffd >= 0, "mkstemp fifo name");
		if (ffd >= 0) {
			pid_t pid;
			int status = 0;

			close(ffd);
			unlink(fifo_path);
			check(mkfifo(fifo_path, 0600) == 0, "mkfifo");
			pid = fork();
			check(pid >= 0, "fork fifo child");
			if (pid == 0) {
				struct utmp m = mod, *r;
				int rc = 1;

				alarm(2);
				if (utmpname(fifo_path) == 0) {
					errno = 0;
					r = pututline(&m);
					if (r == NULL && errno == ESPIPE)
						rc = 0;
				}
				_exit(rc);
			}
			if (pid > 0) {
				check(waitpid(pid, &status, 0) == pid,
				      "wait fifo child");
				check(WIFEXITED(status) &&
				      WEXITSTATUS(status) == 0,
				      "pututline seek failure NULL/ESPIPE");
			}
			unlink(fifo_path);
		}
	}

	memset(&x, 0, sizeof x);
	x.ut_type = USER_PROCESS;
	x.ut_pid = 777;
	strcpy(x.ut_line, "xline");
	memcpy(x.ut_id, "xid", 3);
	strcpy(x.ut_user, "xuser");
	strcpy(x.ut_host, "xhost");
	x.ut_exit.e_termination = 1;
	x.ut_exit.e_exit = 2;
	x.ut_session = 42;
	x.ut_tv.tv_sec = 1234;
	x.ut_tv.tv_usec = 5678;
	x.ut_addr_v6[0] = 0x01020304;

	memset(&rb, 0, sizeof rb);
	getutmp(&x, &rb);
	check(rb.ut_type == x.ut_type, "getutmp type");
	check(rb.ut_pid == x.ut_pid, "getutmp pid");
	check_str("getutmp line", rb.ut_line, x.ut_line);
	check(memcmp(rb.ut_id, x.ut_id, sizeof x.ut_id) == 0, "getutmp id");
	check_str("getutmp user", rb.ut_user, x.ut_user);
	check_str("getutmp host", rb.ut_host, x.ut_host);
	check(rb.ut_exit.e_termination == 1 && rb.ut_exit.e_exit == 2,
	      "getutmp exit status");
	check(rb.ut_session == x.ut_session, "getutmp session");
	check(rb.ut_tv.tv_sec == x.ut_tv.tv_sec &&
	      rb.ut_tv.tv_usec == x.ut_tv.tv_usec, "getutmp time");
	check(rb.ut_addr_v6[0] == x.ut_addr_v6[0], "getutmp addr");

	memset(&x2, 0, sizeof x2);
	getutmpx(&rb, &x2);
	check(x2.ut_type == x.ut_type && x2.ut_pid == x.ut_pid,
	      "getutmpx type/pid");
	check_str("getutmpx line", x2.ut_line, x.ut_line);
	check_str("getutmpx user", x2.ut_user, x.ut_user);
	check(x2.ut_tv.tv_sec == x.ut_tv.tv_sec &&
	      x2.ut_tv.tv_usec == x.ut_tv.tv_usec, "getutmpx time");

	/* updwtmp appends to the file it is given. */
	memset(&mod, 0, sizeof mod);
	fill_record(&mod, USER_PROCESS, 400, "tty4", "d4", "dave", "host4");
	updwtmp(wtmp_path, &mod);
	n = read_records(wtmp_path, got, 4);
	check(n == 1, "updwtmp appended one record");
	if (n >= 1) {
		check(memcmp(&got[0], &mod, sizeof mod) == 0,
		      "updwtmp record matches");
	}

	/* logwtmp writes USER_PROCESS then DEAD_PROCESS records. */
	check(setenv("G2M_WTMP_FILE", log_path, 1) == 0, "setenv wtmp hook");
	logwtmp("tty9", "carol", "remote");
	logwtmp("tty9", "", "");
	unsetenv("G2M_WTMP_FILE");
	n = read_records(log_path, got, 4);
	check(n == 2, "logwtmp wrote two records");
	if (n == 2) {
		check(got[0].ut_type == USER_PROCESS, "logwtmp user type");
		check_str("logwtmp line", got[0].ut_line, "tty9");
		check_str("logwtmp user", got[0].ut_user, "carol");
		check_str("logwtmp host", got[0].ut_host, "remote");
		check(got[0].ut_pid == getpid(), "logwtmp pid");
		check(got[1].ut_type == DEAD_PROCESS, "logwtmp dead type");
	}

	setutent();
	memset(&rb, 0, sizeof rb);
	res = NULL;
	check(getutent_r(&rb, &res) == 0, "getutent_r success");
	check(res == &rb, "getutent_r result points at buffer");
	check_str("getutent_r user", rb.ut_user, "alice2");
	check(getutent_r(&rb, &res) == 0, "getutent_r second");
	check(getutent_r(&rb, &res) == 0, "getutent_r third");
	errno = 0;
	check(getutent_r(&rb, &res) == -1, "getutent_r EOF returns -1");
	check(res == NULL, "getutent_r EOF result NULL");
	check(errno == ENOENT, "getutent_r EOF errno ENOENT");

	setutent();
	memset(&id, 0, sizeof id);
	id.ut_type = USER_PROCESS;
	memcpy(id.ut_id, "b2", 2);
	res = NULL;
	check(getutid_r(&id, &rb, &res) == 0, "getutid_r success");
	check(res == &rb && rb.ut_pid == 200, "getutid_r record");
	setutent();
	memset(&line, 0, sizeof line);
	strcpy(line.ut_line, "tty3");
	res = NULL;
	check(getutline_r(&line, &rb, &res) == 0, "getutline_r success");
	check(res == &rb && rb.ut_pid == 300, "getutline_r record");
	endutent();

	/* Restore the default database name. */
	check(utmpname("/var/run/utmp") == 0, "restore utmpname");

	unlink(utmp_path);
	unlink(wtmp_path);
	unlink(log_path);

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("utmp_compat OK\n");
	return 0;
}
