#include <cstdio>
#include <cstdlib>

void ping_count() {
    char cmd[256];
    int count = std::atoi(std::getenv("PING_COUNT"));
    std::snprintf(cmd, sizeof(cmd), "ping -c %d localhost", count);
    std::system(cmd);
}
