#include <stdlib.h>
#include <string.h>
#define unlikely(x) __builtin_expect(!!(x), 0)

/* The failure test of the realloc goes through a branch-hint macro: on that
 * path the old block is still live and freeing it is its one release. */
int grow_hinted(const char *seed, size_t n)
{
    char *buf = malloc(16);
    char *nb;
    if (!buf)
        return -1;
    memcpy(buf, seed, 16);
    nb = realloc(buf, n);
    if (unlikely(nb == NULL)) {
        free(buf);
        return -1;
    }
    buf = nb;
    free(buf);
    return 0;
}

/* The failure test goes through a flag. */
int grow_flagged(const char *seed, size_t n)
{
    char *buf = malloc(16);
    char *nb;
    int ok;
    if (!buf)
        return -1;
    memcpy(buf, seed, 16);
    nb = realloc(buf, n);
    ok = nb != NULL;
    if (!ok) {
        free(buf);
        return -1;
    }
    free(nb);
    return 0;
}
