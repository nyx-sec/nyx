#include <stdlib.h>
#include <string.h>

struct pair {
	int a;
	int b;
};

void copy_from_freed(struct pair *dst)
{
	struct pair *p = malloc(sizeof(*p));
	if (!p)
		return;
	free(p);
	memcpy(dst, p, sizeof(*p));
}
