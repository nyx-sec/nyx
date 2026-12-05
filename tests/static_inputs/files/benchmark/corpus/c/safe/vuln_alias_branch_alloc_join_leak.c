#include <stdlib.h>
#include <string.h>

int write_all(int fd, const char *p, size_t n);
void transform(const char *in, char *out, size_t n);
void emit(const char *s);

/* `data` starts as the raw buffer and is replaced by a lower-cased copy
 * when asked.  Only `raw` is freed, so the copy leaks. */
int store_lower(int fd, const char *src, size_t n, int lower)
{
    char *raw = malloc(n);
    char *data;
    size_t i;
    int ret;
    if (!raw)
        return -1;
    memcpy(raw, src, n);
    data = raw;
    if (lower) {
        data = malloc(n);
        if (!data) {
            free(raw);
            return -1;
        }
        for (i = 0; i < n; i++)
            data[i] = (char)(raw[i] | 0x20);
    }
    ret = write_all(fd, data, n);
    free(raw);
    return ret;
}

/* Works in place when asked, otherwise into a fresh buffer that is never
 * freed. */
void normalize(const char *src, int inplace)
{
    size_t n = strlen(src) + 1;
    char *buf = malloc(n);
    char *out;
    if (!buf)
        return;
    memcpy(buf, src, n);
    if (inplace)
        out = buf;
    else
        out = malloc(n);
    if (!out) {
        free(buf);
        return;
    }
    transform(buf, out, n);
    emit(out);
    free(buf);
}
