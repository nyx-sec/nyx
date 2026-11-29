#include <stdlib.h>
#include <string.h>

void *xrealloc(void *p, size_t n);

/* A project wrapper may return a fresh minimal block for size 0. */
int shrink(size_t n) {
    char *p = malloc(n);
    if (!p)
        return -1;
    memset(p, 0, n);
    p = xrealloc(p, 0);
    return 0;
}
