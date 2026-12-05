#include <stdlib.h>

/* Definitions the calls in c_lifetime_cross_file_caller.c resolve to. */

int lt_xfile_calls;

void lt_xfile_release(char *p)
{
	free(p);
}

void lt_xfile_ignore(char *p)
{
	lt_xfile_calls++;
}
