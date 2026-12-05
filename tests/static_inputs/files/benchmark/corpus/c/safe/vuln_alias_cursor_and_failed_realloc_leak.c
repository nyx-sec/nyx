#include <stdlib.h>

/* A cursor walks the buffer but nobody frees it. */
int checksum(size_t n) {
    char *buf = malloc(n);
    char *pos;
    int sum = 0;
    if (!buf)
        return -1;
    pos = buf;
    while (n--)
        sum += *pos++;
    return sum;
}

/* A failed realloc leaves the old block with `p`, and this path drops it. */
int resize(size_t n) {
    char *p = malloc(8);
    char *q;
    if (!p)
        return -1;
    q = realloc(p, n);
    if (!q)
        return -1;
    q[0] = 1;
    free(q);
    return 0;
}
