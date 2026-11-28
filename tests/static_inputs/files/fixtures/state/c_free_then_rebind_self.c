#include <stdlib.h>
#include <string.h>

char *normalize(char *s);

/* The freed pointer is passed to the call whose result rebinds it. */
void reuse(size_t n) {
    char *p = malloc(n);
    if (!p)
        return;
    memset(p, 'a', n);
    free(p);
    p = normalize(p);
    free(p);
}

/* `name` is freed and then duplicated from itself. */
void rename_local(const char *src, size_t n) {
    char *name = malloc(n + 1);
    if (!name)
        return;
    memcpy(name, src, n);
    name[n] = 0;
    free(name);
    name = strdup(name);
    if (name)
        free(name);
}
