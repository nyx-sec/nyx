#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* `&p` lets the callee store a new value into `p`, and `sizeof` reads
   nothing through its operand. */

void rebuild_message(const char *a)
{
	char *msg = malloc(8);
	int r;
	if (!msg)
		return;
	free(msg);
	r = asprintf(&msg, "%s", a);
	if (r < 0)
		return;
	puts(msg);
	free(msg);
}

struct pair {
	int a;
	int b;
};

void clear_after_free(struct pair *dst)
{
	struct pair *p = malloc(sizeof(*p));
	if (!p)
		return;
	free(p);
	memset(dst, 0, sizeof(*p));
	memset(&p, 0, sizeof(p));
}
