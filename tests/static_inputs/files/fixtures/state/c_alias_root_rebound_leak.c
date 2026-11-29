#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int parse(FILE *in);

/* `in` reads the main file, then is reused for the override file, which is
   never closed. */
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
    fclose(fp);
    return 0;
}

/* `w` writes into `out`, then is reused for a scratch buffer nobody frees. */
size_t encode(const unsigned char *src, size_t n, char **res) {
    char *out = malloc(2 * n + 1);
    char *w;
    size_t i;
    if (!out)
        return 0;
    w = out;
    for (i = 0; i < n; i++) {
        *w++ = "0123456789abcdef"[src[i] >> 4];
        *w++ = "0123456789abcdef"[src[i] & 15];
    }
    *w = 0;
    w = malloc(n + 1);
    if (!w) {
        free(out);
        return 0;
    }
    memcpy(w, src, n);
    *res = strdup(out);
    free(out);
    return n;
}

/* `cur` walks `line`, then the same variable holds a fresh copy that leaks. */
size_t count_and_copy(const char *src, size_t n) {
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
    free(line);
    return count;
}

/* `cur` copies `fd`, then is reused for a second open that is never closed. */
int copy_two(const char *a, const char *b) {
    int fd = open(a, O_RDONLY);
    int cur;
    char c;
    if (fd < 0)
        return -1;
    cur = fd;
    read(cur, &c, 1);
    cur = open(b, O_RDONLY);
    if (cur < 0) {
        close(fd);
        return -1;
    }
    read(cur, &c, 1);
    close(fd);
    return 0;
}

/* `tmp = buf`, then `tmp` takes a new block; `free(buf)` frees the first. */
int rebuild(const char *src, size_t n) {
    char *buf = malloc(n);
    char *tmp;
    if (!buf)
        return -1;
    tmp = buf;
    memcpy(tmp, src, n);
    tmp = malloc(2 * n);
    if (!tmp)
        return -1;
    memcpy(tmp, buf, n);
    free(buf);
    return 0;
}
