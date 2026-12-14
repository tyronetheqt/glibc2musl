/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Force the old-kernel fallback with enough sparse fds to grow its snapshot. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

static int mask_close_range(void)
{
	struct sock_filter insns[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_close_range, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog program = {
		.len = sizeof insns / sizeof insns[0],
		.filter = insns,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0)
		return -1;
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

int main(void)
{
	enum { LOW = 64, COUNT = 40, STRIDE = 3 };
	struct rlimit limit;
	int fds[COUNT];
	int base, i, failed = 0;

	alarm(4);
	if (access("/proc/self/fd", R_OK) != 0 ||
	    getrlimit(RLIMIT_NOFILE, &limit) != 0 ||
	    limit.rlim_cur <= LOW + STRIDE * COUNT ||
	    mask_close_range() != 0)
		return 77;

	base = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (base < 0 || base >= LOW) {
		fprintf(stderr, "cannot obtain a descriptor below %d\n", LOW);
		return 1;
	}
	for (i = 0; i < COUNT; i++) {
		fds[i] = fcntl(base, F_DUPFD_CLOEXEC, LOW + STRIDE * i);
		if (fds[i] < 0) {
			perror("F_DUPFD_CLOEXEC");
			return 1;
		}
	}
	closefrom(LOW);
	for (i = 0; i < COUNT; i++) {
		errno = 0;
		if (fcntl(fds[i], F_GETFD) != -1 || errno != EBADF) {
			fprintf(stderr, "descriptor %d survived closefrom\n", fds[i]);
			failed = 1;
		}
	}
	if (fcntl(base, F_GETFD) != FD_CLOEXEC) {
		fprintf(stderr, "closefrom changed descriptor %d below %d\n",
			base, LOW);
		failed = 1;
	}
	close(base);
	return failed;
}
