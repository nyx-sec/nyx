#include <stdlib.h>
#include <string.h>

void sdallocx(void *ptr, size_t size, int flags);

/* A cursor walks the buffer and the original name frees it. */
char *copy_upper(const char *src, size_t n) {
    char *out = malloc(n + 1);
    char *pos;
    if (!out)
        return NULL;
    pos = out;
    while (n--) {
        *pos = *src++;
        pos++;
    }
    *pos = '\0';
    return out;
}

/* Iterator alias over an allocated table; the table is freed by name. */
int count_names(const char **names, size_t n) {
    const char **table = malloc((n + 1) * sizeof(*table));
    const char **it;
    int count = 0;
    if (!table)
        return -1;
    memcpy(table, names, n * sizeof(*table));
    table[n] = NULL;
    for (it = table; *it; ++it)
        count++;
    free(table);
    return count;
}

/* The old block is kept in a second name across a realloc: the realloc
 * takes it on success, and the failure branch frees it. */
char *grow(size_t n) {
    char *buf = malloc(16);
    if (!buf)
        return NULL;
    while (n > 16) {
        char *old = buf;
        buf = realloc(buf, n);
        if (!buf) {
            free(old);
            return NULL;
        }
        n /= 2;
    }
    return buf;
}

/* jemalloc's sized deallocation releases the block. */
void sized_release(void) {
    char *p = malloc(128);
    if (!p)
        return;
    p[0] = 1;
    sdallocx(p, 128, 0);
}

/* realloc to size zero frees the block; what it returns (NULL or a fresh
 * minimum-size block) is finished by free. */
void shrink_away(void) {
    char *p = malloc(32);
    char *q;
    if (!p)
        return;
    q = malloc(32);
    if (!q) {
        free(p);
        return;
    }
    p[0] = q[0] = 1;
    p = realloc(p, 0);
    free(p);
    q = realloc(q, 0);
    free(q);
}

/* The walker takes the buffer and the cleanup frees it through the first
 * name behind a null test. */
int read_packets(const unsigned char *src, int n) {
    unsigned char *buffer = NULL;
    unsigned char *cur;
    if (n <= 0)
        goto end;
    buffer = malloc(64);
    if (!buffer)
        goto end;
    cur = buffer;
    while (n-- > 0 && cur < buffer + 64)
        *cur++ = *src++;
end:
    if (buffer)
        free(buffer);
    return 0;
}

/* An offset alias advanced in place still points into the block. */
void pack(const char *name, size_t len) {
    char *data = malloc(len + 8);
    char *variant;
    if (!data)
        return;
    variant = data + 8;
    if (len > 4) {
        memcpy(variant, name, 4);
        variant += 4;
    }
    memcpy(variant, name, len);
    free(data);
}
