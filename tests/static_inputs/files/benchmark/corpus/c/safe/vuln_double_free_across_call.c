#include <stdlib.h>
#include <string.h>

char *dup_name(const char *s);

/* The call in between binds another variable, so the second free releases
 * the same allocation again. */
void free_twice(const char *a)
{
    char *p = malloc(16);
    free(p);
    char *q = dup_name(a);
    free(p);
    free(q);
}
