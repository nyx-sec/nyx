#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct point {
    int x;
    int y;
};

struct message {
    size_t len;
    char body[1];
};

void copy_header(const char *packet)
{
    char header[16];
    memcpy(header, packet, sizeof(header));
    puts(header);
}

void copy_name(const char *name)
{
    char *dst = (char *)malloc(64);
    if (dst == NULL) {
        return;
    }
    strncpy(dst, name, 64);
    puts(dst);
    free(dst);
}

void format_id(int id, int wide)
{
    char small[64];
    char large[64];
    char *out;
    if (wide) {
        out = large;
    } else {
        out = small;
    }
    snprintf(out, sizeof(small), "%d", id);
    puts(out);
}

void fill_counters(void)
{
    int64_t *counters = (int64_t *)malloc(20 * sizeof(int64_t));
    size_t i;
    if (counters == NULL) {
        return;
    }
    for (i = 0; i < 20; i++) {
        counters[i] = 0;
    }
    free(counters);
}

void fill_ints(void)
{
    int *values = (int *)malloc(10 * sizeof(int));
    size_t i;
    if (values == NULL) {
        return;
    }
    for (i = 0; i < 10; i++) {
        values[i] = 1;
    }
    free(values);
}

void copy_points(const struct point *src)
{
    struct point pts[8];
    memcpy(pts, src, 8 * sizeof(struct point));
    printf("%d\n", pts[0].x);
}

/* The size is only known at run time. */
void copy_runtime(const char *packet, size_t n)
{
    char *dst = (char *)malloc(n);
    if (dst == NULL) {
        return;
    }
    memcpy(dst, packet, 64);
    free(dst);
}

/* The destination comes from the caller. */
void copy_into(char *dst, const char *src)
{
    memcpy(dst, src, 64);
}

/* Struct hack: the trailing array is allocated past its declared size. */
struct message *make_message(const char *text)
{
    struct message *m = (struct message *)malloc(sizeof(struct message) + 64);
    if (m == NULL) {
        return NULL;
    }
    memcpy(m->body, text, 64);
    m->len = 64;
    return m;
}

void replace_buffer(char **slot);

/* Another function may point the buffer elsewhere through its address. */
void copy_after_replace(const char *src)
{
    char small[8];
    char *buf = small;
    replace_buffer(&buf);
    memcpy(buf, src, 64);
}

/* The loop may stop before the end of the buffer. */
void fill_until_zero(const int *src)
{
    int dst[10];
    size_t i;
    for (i = 0; i < 20; i++) {
        if (src[i] == 0) {
            break;
        }
        dst[i] = src[i];
    }
    printf("%d\n", dst[0]);
}

/* A wide int is at least two bytes, so 40 bytes may hold only 10 of them. */
void fill_bytes_as_ints(void)
{
    int *values = (int *)malloc(40);
    size_t i;
    if (values == NULL) {
        return;
    }
    for (i = 0; i < 10; i++) {
        values[i] = 1;
    }
    free(values);
}
