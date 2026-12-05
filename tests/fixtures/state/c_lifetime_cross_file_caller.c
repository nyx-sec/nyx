#include <stdlib.h>

void lt_xfile_release(char *p);
void lt_xfile_ignore(char *p);

/* The callee in another file frees the pointer again. */
void lt_xfile_freed_twice(void)
{
	char *p = malloc(8);
	free(p);
	lt_xfile_release(p);
}

/* The callee in another file never reads the pointer. */
void lt_xfile_freed_then_ignored(void)
{
	char *q = malloc(8);
	free(q);
	lt_xfile_ignore(q);
}
