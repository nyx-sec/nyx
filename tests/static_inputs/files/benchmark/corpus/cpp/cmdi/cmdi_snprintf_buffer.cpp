#include <cstdio>
#include <cstdlib>

void ping_target() {
    char cmd[256];
    char host_line[256]; const char *host = fgets(host_line, sizeof host_line, stdin);
    std::snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
    std::system(cmd);
}
