#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <dirent.h>
#include <fcntl.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int check_largefile(const char *path)
{
	const char *name = strrchr(path, '/') + 1;
	char buf[8];
	struct stat64 st;
	int fd;
	FILE *f;
	DIR *d;
	struct dirent64 *e;
	glob64_t g;
	int found = 0;

	fd = open64(path, O_TRUNC | O_RDWR);
	if (fd < 0) return 1;
	if (write(fd, "abcdef", 6) != 6) return 2;
	if (pread64(fd, buf, 3, 2) != 3 || memcmp(buf, "cde", 3)) return 3;
	if (pwrite64(fd, "XY", 2, 0) != 2) return 4;
	if (stat64(path, &st) != 0 || st.st_size != 6) return 5;
	if (fstat64(fd, &st) != 0) return 6;
	if (lseek64(fd, 0, SEEK_END) != 6) return 7;
	close(fd);

	f = fopen64(path, "r");
	if (!f) return 8;
	if (fseeko64(f, 1, SEEK_SET) != 0) return 9;
	if (fgetc(f) != 'Y') return 10;
	fclose(f);

	d = opendir("/tmp");
	if (!d) return 11;
	while ((e = readdir64(d))) {
		if (!strcmp(e->d_name, name)) found = 1;
	}
	closedir(d);
	if (!found) return 12;

	if (glob64(path, 0, NULL, &g) != 0) return 13;
	if (g.gl_pathc != 1) return 14;
	globfree64(&g);

	return 0;
}

int main(void)
{
	char path[] = "/tmp/g2m-largefile.XXXXXX";
	int fd = mkstemp(path);
	int status;

	if (fd < 0) return 1;
	close(fd);
	status = check_largefile(path);
	unlink(path);
	if (status == 0)
		puts("largefile OK");
	return status;
}
