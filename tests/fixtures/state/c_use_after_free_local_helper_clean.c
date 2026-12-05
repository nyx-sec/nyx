#include <stdio.h>
#include <stdlib.h>

/* A function this file defines that never evaluates a parameter, or only
   tests it, reads no memory through the freed pointer it is handed. */

static int verbose;

static void sink(char *data)
{
	if (verbose) {
		;
	} else {
		;
	}
}

static void unused(char *data)
{
	(void)data;
}

static void note(const char *s, int n)
{
	if (s == NULL)
		return;
	printf("%d\n", n);
}

static void width(const char *s)
{
	printf("%zu\n", sizeof(*s));
}

void hand_freed_to_helpers(void)
{
	char *data = malloc(100);
	if (data == NULL)
		exit(-1);
	free(data);
	sink(data);
	unused(data);
	note(data, 1);
	width(data);
}
