#include <cstdio>
#include <cstdlib>

void run_sleep(FILE *in, bool enabled) {
    char line[64];
    if (fgets(line, sizeof line, in) != NULL && enabled) {
        int seconds = std::atoi(line);
        char cmd[64];
        std::snprintf(cmd, sizeof cmd, "sleep %d", seconds);
        std::system(cmd);
    }
}
