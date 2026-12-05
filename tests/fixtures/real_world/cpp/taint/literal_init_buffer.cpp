#include <cstdio>

void open_line_from_stdin() {
    char path[256] = "";
    if (fgets(path, sizeof(path), stdin) == nullptr)
        return;
    FILE *f = fopen(path, "r");
    if (f)
        fclose(f);
}
