#include <stdio.h>
#include <stdlib.h>

void report_size_limit(void) {
    char word[32];
    char cmd[64];
    unsigned cap = 32;
    if (scanf_s("%31s", word, cap) != 1)
        return;
    snprintf(cmd, sizeof(cmd), "logger limit %u", cap);
    system(cmd);
}
