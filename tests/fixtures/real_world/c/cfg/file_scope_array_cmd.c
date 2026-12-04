#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char g_cmd[256] = "ls ";

void add_arg(const char *a) {
    strcat(g_cmd, a);
}

int main(void) {
    char line[128];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return 1;
    add_arg(line);
    return system(g_cmd);
}
