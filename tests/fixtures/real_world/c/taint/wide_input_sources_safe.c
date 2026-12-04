#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void run_wide_literal(void) {
    wchar_t wcmd[64] = L"ls ";
    char cmd[128];
    wcscat(wcmd, L"-l");
    wcstombs(cmd, wcmd, sizeof(cmd));
    system(cmd);
}

void run_after_wide_overwrite(void) {
    wchar_t wcmd[256];
    char cmd[512];
    if (fgetws(wcmd, 256, stdin) == NULL)
        return;
    wcscpy(wcmd, L"ls -l");
    wcstombs(cmd, wcmd, sizeof(cmd));
    system(cmd);
}

void parse_count_from_fixed_spec(void) {
    const wchar_t *spec = L"uptime";
    char cmd[64];
    int count = 0;
    swscanf(spec, L"%d", &count);
    wcstombs(cmd, spec, sizeof(cmd));
    system(cmd);
}

void read_into_other_buffer(FILE *in) {
    wchar_t name[128];
    char cmd[64] = "date";
    if (fgetws(name, 128, in) == NULL)
        return;
    system(cmd);
}
