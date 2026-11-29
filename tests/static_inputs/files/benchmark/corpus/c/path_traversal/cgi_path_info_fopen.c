#include <stdio.h>
#include <stdlib.h>

int main(void) {
    char path[512];
    char line[1024];
    const char *name = getenv("PATH_INFO");
    FILE *fp;
    if (!name) return 1;
    snprintf(path, sizeof(path), "/www/files%s", name);
    fp = fopen(path, "r");
    if (!fp) return 1;
    while (fgets(line, sizeof(line), fp)) fputs(line, stdout);
    fclose(fp);
    return 0;
}
