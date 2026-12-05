#include <stdlib.h>
#include <string.h>

/* `realloc(p, 0)` frees `p`, but under jemalloc's default, macOS and the
   BSDs it returns a fresh minimum-size block.  Dropping that result leaks
   it. */
int scratch(size_t n) {
    char *p = malloc(n);
    if (!p)
        return -1;
    memset(p, 0, n);
    realloc(p, 0);
    return 0;
}

/* The result is kept but never released. */
int shrink(char **out, size_t n) {
    char *buf = malloc(n);
    if (!buf)
        return -1;
    char *r = realloc(buf, 0);
    *out = NULL;
    return r ? 1 : 0;
}

/* Rebinding the same name and never freeing it leaks the new block. */
void shrink_in_place(size_t n) {
    char *ptr = malloc(n);
    if (!ptr)
        return;
    ptr[0] = 0;
    ptr = realloc(ptr, 0);
}
