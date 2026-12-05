#include <stdlib.h>
#include <string.h>

/* `cur` walks `line`, then holds a fresh copy; both blocks are freed. */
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
    free(cur);
    free(line);
    return count;
}
