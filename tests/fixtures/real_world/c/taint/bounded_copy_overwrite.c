#include <stdio.h>
#include <stdlib.h>

void run_with_flag_appended(void) {
    char cmd[128];
    if (fgets(cmd, sizeof(cmd), stdin) == NULL)
        return;
    sprintf_s(cmd, sizeof(cmd), "%s -l", cmd);
    system(cmd);
}
