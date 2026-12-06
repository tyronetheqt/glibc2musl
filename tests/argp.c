#define _GNU_SOURCE
#include <argp.h>
#include <stdio.h>
#include <string.h>

static int verbose;
static char *output;

static struct argp_option options[] = {
	{ "verbose", 'v', 0, 0, "Verbose output", 0 },
	{ "output", 'o', "FILE", 0, "Output file", 0 },
	{ 0 }
};

static error_t parse_opt(int key, char *arg, struct argp_state *state)
{
	(void)state;
	switch (key) {
	case 'v':
		verbose++;
		break;
	case 'o':
		output = arg;
		break;
	case ARGP_KEY_ARG:
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static struct argp argp = { options, parse_opt, "[FILE...]", "Test argp parser." };

int main(void)
{
	char *fake[] = { "prog", "-v", "--verbose", "-o", "out.txt", "file1", NULL };
	char *none[] = { "prog", NULL };
	struct argp empty = { 0 };
	int fakec = 6;
	int parsed_verbose;
	char *parsed_output;

	if (argp_parse(&argp, fakec, fake, 0, 0, 0) != 0) return 1;
	if (verbose != 2) return 2;
	if (!output || strcmp(output, "out.txt") != 0) return 3;
	parsed_verbose = verbose;
	parsed_output = output;

	/* A parser with no options or callback accepts an empty argument list. */
	if (argp_parse(&empty, 1, none, 0, 0, 0) != 0) return 4;

	/* The same holds for the existing parser when no arguments are given. */
	verbose = 0;
	output = NULL;
	if (argp_parse(&argp, 1, none, 0, 0, 0) != 0) return 5;
	if (verbose != 0 || output != NULL) return 6;

	printf("argp OK verbose=%d output=%s\n", parsed_verbose, parsed_output);
	return 0;
}
