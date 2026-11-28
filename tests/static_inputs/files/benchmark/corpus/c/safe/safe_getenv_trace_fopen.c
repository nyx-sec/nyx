#include <stdio.h>
#include <stdlib.h>

/* The trace file is named by an environment variable set by whoever runs
 * the program, so opening it is not a traversal. */
int main(void) {
    const char *path = getenv("APP_TRACE_FILE");
    if (!path)
        return 0;
    FILE *fp = fopen(path, "a");
    if (!fp)
        return 1;
    fputs("start\n", fp);
    fclose(fp);
    return 0;
}
