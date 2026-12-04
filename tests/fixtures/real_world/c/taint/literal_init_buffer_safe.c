#include <stdio.h>
#include <string.h>

void open_literal_buffer(void) {
    char path[64] = "/etc/app.conf";
    FILE *f = fopen(path, "r");
    if (f)
        fclose(f);
}

void open_buffer_extended_with_literal(void) {
    char line[128];
    char path[256] = "";
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    strcat(path, "/tmp/out.txt");
    FILE *f = fopen(path, "w");
    if (f)
        fclose(f);
}
