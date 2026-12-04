#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void run_after_bounded_overwrite(void) {
    char cmd[128];
    if (fgets(cmd, sizeof(cmd), stdin) == NULL)
        return;
    strcpy_s(cmd, sizeof(cmd), "ls -l");
    system(cmd);
}
