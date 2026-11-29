#include <cstdio>
#include <cstdlib>

void run_hook(FILE *in, bool hooks_enabled) {
    char cmd[512];
    if (fgets(cmd, sizeof cmd, in) != NULL && hooks_enabled) {
        std::system(cmd);
    }
}
