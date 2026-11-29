#include <stdlib.h>
#include <string.h>

/* The realloc succeeded (`nb` is not null), so it already released `buf`:
 * the later free of `buf` is a second release of the same block. */
int grow_then_free_old(const char *seed, size_t n)
{
    char *buf = malloc(16);
    char *nb;
    if (!buf)
        return -1;
    memcpy(buf, seed, 16);
    nb = realloc(buf, n);
    if (nb == NULL) {
        free(buf);
        return -1;
    }
    memset(nb, 0, n);
    free(buf);
    free(nb);
    return 0;
}
