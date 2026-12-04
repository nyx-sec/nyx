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

void reuse_buffer_after_strcpy(void) {
    char buf[256] = "";
    if (fgets(buf, sizeof(buf), stdin) == NULL)
        return;
    strcpy(buf, "/tmp/out.txt");
    FILE *f = fopen(buf, "w");
    if (f)
        fclose(f);
}

void reuse_buffer_after_snprintf(void) {
    char buf[256] = "";
    if (fgets(buf, sizeof(buf), stdin) == NULL)
        return;
    snprintf(buf, sizeof(buf), "/tmp/%d.log", 42);
    FILE *f = fopen(buf, "w");
    if (f)
        fclose(f);
}
