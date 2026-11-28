#include <stdio.h>
#include <stdlib.h>

/* The log file is named by an environment variable whoever runs the
 * program sets, read inline in the fopen call. */
int main(void) {
    FILE *fp = fopen(getenv("APP_LOG_FILE"), "a");
    if (fp == NULL)
        return 1;
    fputs("start\n", fp);
    fclose(fp);
    return 0;
}
