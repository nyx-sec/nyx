#include <stdlib.h>

static char g_cmd[] = "ls -l /var/log";

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    return system(g_cmd);
}
