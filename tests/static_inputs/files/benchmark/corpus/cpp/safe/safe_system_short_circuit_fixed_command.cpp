#include <cstdio>
#include <cstdlib>
#include <cstring>

int run(FILE *in, bool ok) {
    char cmd[256];
    if (fgets(cmd, sizeof cmd, in) == NULL) {
        return 1;
    }
    if (ok && std::strcmp(cmd, "status\n") == 0 && std::system("uptime")) {
        return 2;
    }
    return 0;
}
