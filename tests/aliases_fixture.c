/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Exercise file-backed aliases without depending on the host's /etc/aliases. */
#define _GNU_SOURCE
#include <aliases.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static char aliases[] =
	"# local fixture\n"
	"  # indented comment\n"
	"\n"
	"\tignored orphan continuation\n"
	"ignored line without colon\n"
	"staff: a00,a01,a02,a03,a04,a05,a06,a07,a08,a09,\n"
	" a10,a11,a12,a13,a14,a15,\n"
	"\ta16,a17,a18,a19, # comment\n"
	"empty:\n"
	"backup:\tstaff, oncall";

static int opens;
static int failures;

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
		failures++; \
	} \
} while (0)

/* glibc itself opens NSS files through internal calls; this fixture
 * substitutes only the shim's file, leaving other streams alone. */
FILE *fopen(const char *path, const char *mode)
{
	FILE *(*next_fopen)(const char *, const char *);

	if (strcmp(path, "/etc/aliases") == 0) {
		opens++;
		return fmemopen(aliases, sizeof aliases - 1, "r");
	}
	next_fopen = dlsym(RTLD_NEXT, "fopen");
	if (next_fopen == NULL) {
		errno = ENOSYS;
		return NULL;
	}
	return next_fopen(path, mode);
}

static void check_staff(const struct aliasent *entry)
{
	size_t i;

	CHECK(entry != NULL);
	if (entry == NULL)
		return;
	CHECK(strcmp(entry->alias_name, "staff") == 0);
	CHECK(entry->alias_local == 1);
	CHECK(entry->alias_members_len == 20);
	if (entry->alias_members_len != 20)
		return;
	for (i = 0; i < entry->alias_members_len; i++) {
		char expected[8];

		snprintf(expected, sizeof expected, "a%02u", (unsigned int)i);
		CHECK(strcmp(entry->alias_members[i], expected) == 0);
	}
	CHECK(entry->alias_members[20] == NULL);
}

static void check_backup(const struct aliasent *entry)
{
	CHECK(entry != NULL);
	if (entry == NULL)
		return;
	CHECK(strcmp(entry->alias_name, "backup") == 0);
	CHECK(entry->alias_members_len == 2);
	if (entry->alias_members_len != 2)
		return;
	CHECK(strcmp(entry->alias_members[0], "staff") == 0);
	CHECK(strcmp(entry->alias_members[1], "oncall") == 0);
	CHECK(entry->alias_members[2] == NULL);
}

int main(void)
{
	_Alignas(char *) char buffer[512];
	struct aliasent entry;
	struct aliasent *result;
	static const size_t short_sizes[] = { 2, 12, 100 };
	size_t i;

	if (dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") == NULL)
		return 77;
	alarm(4);
	setaliasent();
	CHECK(opens == 1);
	check_staff(getaliasent());
	check_backup(getaliasent());
	CHECK(getaliasent() == NULL);
	setaliasent();
	CHECK(opens == 1);
	check_staff(getaliasent());
	endaliasent();
	endaliasent();

	/* ERANGE must not consume the entry: retrying with a larger buffer
	 * returns the same alias, not the next one. */
	setaliasent();
	result = NULL;
	errno = 0;
	CHECK(getaliasent_r(&entry, buffer, 12, &result) == ERANGE);
	CHECK(result == NULL && errno == ERANGE);
	result = NULL;
	CHECK(getaliasent_r(&entry, buffer, sizeof buffer, &result) == 0);
	CHECK(result == &entry);
	check_staff(result);
	endaliasent();

	check_backup(getaliasbyname("BACKUP"));
	CHECK(getaliasbyname("missing") == NULL);
	for (i = 0; i < sizeof short_sizes / sizeof short_sizes[0]; i++) {
		/* Fail while storing the name, member strings, or pointers. */
		memset(buffer, '!', sizeof buffer);
		result = &entry;
		errno = 0;
		CHECK(getaliasbyname_r("staff", &entry, buffer, short_sizes[i],
				       &result) == ERANGE);
		CHECK(result == NULL && errno == ERANGE);
		CHECK(buffer[short_sizes[i]] == '!');
	}
	result = NULL;
	/* 86 bytes for the name and strings, then align the 21 pointers. */
	{
		const size_t align = _Alignof(char *);
		const size_t exact = (86 + align - 1) / align * align +
				     21 * sizeof(char *);

		memset(buffer, '!', sizeof buffer);
		CHECK(getaliasbyname_r("STAFF", &entry, buffer, exact,
				       &result) == 0);
		CHECK(buffer[exact] == '!');
	}
	CHECK(result == &entry);
	check_staff(result);
	return failures != 0;
}
