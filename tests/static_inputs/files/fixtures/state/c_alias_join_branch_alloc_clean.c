#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int write_all(int fd, const char *p, size_t n);
int process(FILE *in);
void transform(const char *in, char *out, size_t n);
void emit(const char *s);

/* `data` starts as the raw buffer and is replaced by a lower-cased copy
 * when asked.  The copy is freed when it is not the raw buffer. */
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
    if (data != raw)
        free(data);
    free(raw);
    return ret;
}

/* The converted copy and the read buffer are both freed. */
int store_converted(int fd, const char *src, size_t n, int need_conv)
{
    char *raw = malloc(n);
    char *data;
    int ret;
    if (!raw)
        return -1;
    memcpy(raw, src, n);
    if (need_conv) {
        data = malloc(n * 4);
        if (!data) {
            free(raw);
            return -1;
        }
        memcpy(data, raw, n);
    } else {
        data = raw;
    }
    ret = write_all(fd, data, n);
    if (data != raw)
        free(data);
    free(raw);
    return ret;
}

/* Works in place when asked, otherwise into a fresh buffer freed at the
 * end. */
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
    if (out != buf)
        free(out);
    free(buf);
}

/* The override stream is closed when it is not the default one. */
int run_config(const char *override)
{
    FILE *def = fopen("/etc/default.conf", "r");
    FILE *in;
    int rc;
    if (!def)
        return -1;
    if (override)
        in = fopen(override, "r");
    else
        in = def;
    if (!in) {
        fclose(def);
        return -1;
    }
    rc = process(in);
    if (in != def)
        fclose(in);
    fclose(def);
    return rc;
}
