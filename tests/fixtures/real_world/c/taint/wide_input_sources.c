#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void run_wide_line(void) {
    wchar_t line[256];
    char cmd[512];
    if (fgetws(line, 256, stdin) == NULL)
        return;
    wcstombs(cmd, line, sizeof(cmd));
    system(cmd);
}

void open_wide_scanned_name(FILE *in) {
    wchar_t name[128];
    wchar_t path[256] = L"/srv/data/";
    char narrow[512];
    if (fwscanf(in, L"%127ls", name) != 1)
        return;
    wcsncat(path, name, 255 - wcslen(path));
    wcstombs(narrow, path, sizeof(narrow));
    FILE *f = fopen(narrow, "r");
    if (f)
        fclose(f);
}

void run_bounded_copy(void) {
    char line[128];
    char cmd[256];
    if (gets_s(line, sizeof(line)) == NULL)
        return;
    strcpy_s(cmd, sizeof(cmd), line);
    system(cmd);
}
