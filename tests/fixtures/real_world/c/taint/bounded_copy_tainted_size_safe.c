#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void run_with_requested_width(void) {
    char cmd[64];
    int width = 0;
    if (scanf("%d", &width) != 1)
        return;
    strcpy_s(cmd, width, "ls -l");
    system(cmd);
}

void run_with_requested_count(void) {
    char cmd[64];
    int count = 0;
    if (scanf("%d", &count) != 1)
        return;
    _snprintf_s(cmd, sizeof(cmd), count, "%s", "ls -l");
    system(cmd);
}
