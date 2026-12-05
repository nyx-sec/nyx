#include <cstdio>
#include <cstring>

void reuse_buffer_after_strcpy() {
    char buf[256] = "";
    if (fgets(buf, sizeof(buf), stdin) == nullptr)
        return;
    strcpy(buf, "/tmp/out.txt");
    FILE *f = fopen(buf, "w");
    if (f)
        fclose(f);
}

void reuse_buffer_after_snprintf() {
    char buf[256] = "";
    if (fgets(buf, sizeof(buf), stdin) == nullptr)
        return;
    snprintf(buf, sizeof(buf), "/tmp/%d.log", 42);
    FILE *f = fopen(buf, "w");
    if (f)
        fclose(f);
}
