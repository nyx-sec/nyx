#include <stdlib.h>
#include <string.h>

char *dup_name(const char *s);

/* After each free the pointer is rebound to a new allocation, from a call
 * result or through an out-parameter, before it is freed again.  Each free
 * releases a different allocation. */
void rebind_from_call(const char *a)
{
    char *p = malloc(16);
    free(p);
    p = dup_name(a);
    free(p);
}

void rebind_through_out_param(size_t n)
{
    void *p = malloc(n);
    free(p);
    if (posix_memalign(&p, 64, n) != 0)
        return;
    free(p);
}
