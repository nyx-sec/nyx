#include <stdlib.h>
#include <string.h>

/* The freed name takes a value made from something else, then is freed. */
void refresh(const char *src, size_t n) {
    char *name = malloc(n + 1);
    if (!name)
        return;
    memcpy(name, src, n);
    name[n] = 0;
    free(name);
    name = strdup(src);
    if (name)
        free(name);
}

/* `realloc(p, 0)` frees the block; what it returns is NULL or a minimal
   block that `free` finishes. */
void shrink_then_free(size_t n) {
    char *p = malloc(n);
    if (!p)
        return;
    p[0] = 0;
    p = realloc(p, 0);
    free(p);
}
