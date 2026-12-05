#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int parse(FILE *in);

/* Both streams are closed: the first through the name that opened it. */
int load_config(const char *path, const char *override) {
    FILE *fp = fopen(path, "r");
    FILE *in;
    if (!fp)
        return -1;
    in = fp;
    if (parse(in) < 0) {
        fclose(fp);
        return -1;
    }
    in = fopen(override, "r");
    if (!in) {
        fclose(fp);
        return -1;
    }
    parse(in);
    fclose(in);
    fclose(fp);
    return 0;
}

/* The cursor is reused for a second buffer and both are freed. */
size_t count_and_copy(const char *src, size_t n, char **res) {
    char *line = malloc(n + 1);
    char *cur;
    size_t count = 0;
    if (!line)
        return 0;
    memcpy(line, src, n);
    line[n] = 0;
    cur = line;
    while (*cur) {
        if (*cur == ',')
            count++;
        cur++;
    }
    cur = malloc(n + 1);
    if (!cur) {
        free(line);
        return 0;
    }
    memcpy(cur, src, n);
    *res = cur;
    free(line);
    return count;
}

/* The cursor is cleared and the block is freed through the original name. */
int scan_once(size_t n) {
    char *buf = malloc(n);
    char *pos;
    int sum = 0;
    if (!buf)
        return -1;
    pos = buf;
    while (n--)
        sum += *pos++;
    pos = NULL;
    free(buf);
    return sum;
}
