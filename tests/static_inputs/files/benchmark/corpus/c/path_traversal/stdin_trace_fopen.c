#include <stdio.h>

/* Twin of safe/safe_getenv_trace_fopen.c with the file name read from
 * standard input. */
int main(void) {
    char path[256];
    if (!fgets(path, sizeof(path), stdin))
        return 0;
    FILE *fp = fopen(path, "a");
    if (!fp)
        return 1;
    fputs("start\n", fp);
    fclose(fp);
    return 0;
}
