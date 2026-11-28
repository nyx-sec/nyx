#include <cstdio>
#include <cstdlib>

int run(FILE *in, bool ok) {
    char cmd[256];
    if (fgets(cmd, sizeof cmd, in) == NULL) {
        return 1;
    }
    if (ok && std::system(cmd)) {
        return 2;
    }
    return 0;
}
