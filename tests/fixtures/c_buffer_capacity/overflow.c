#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct point {
    int x;
    int y;
};

void copy_header(const char *packet)
{
    char header[16];
    memcpy(header, packet, 32); /* VULN */
    puts(header);
}

void copy_name(const char *name)
{
    char *dst = (char *)malloc(16);
    if (dst == NULL) {
        return;
    }
    strncpy(dst, name, 64); /* VULN */
    puts(dst);
    free(dst);
}

void format_id(int id, int wide)
{
    char small[8];
    char large[64];
    char *out;
    if (wide) {
        out = large;
    } else {
        out = small;
    }
    snprintf(out, 64, "%d", id); /* VULN */
    puts(out);
}

void fill_counters(void)
{
    int64_t *counters = (int64_t *)malloc(10 * sizeof(int64_t));
    size_t i;
    if (counters == NULL) {
        return;
    }
    for (i = 0; i < 20; i++) {
        counters[i] = 0; /* VULN */
    }
    free(counters);
}

void fill_ints(void)
{
    int *values = (int *)malloc(10);
    size_t i;
    if (values == NULL) {
        return;
    }
    for (i = 0; i < 10; i++) {
        values[i] = 1; /* VULN */
    }
    free(values);
}

void copy_points(const struct point *src)
{
    struct point pts[4];
    memcpy(pts, src, 8 * sizeof(struct point)); /* VULN */
    printf("%d\n", pts[0].x);
}
