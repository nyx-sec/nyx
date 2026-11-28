#include <stdio.h>
#include <stdlib.h>
#define unlikely(x) __builtin_expect(!!(x), 0)

int load_config(const char *path);

/* The branch-prediction hint wraps the error test; the branch returns. */
int run_hook(int argc, char **argv)
{
    int err = load_config(argv[1]);
    if (unlikely(err < 0)) {
        fprintf(stderr, "failed to load %s\n", argv[1]);
        return 1;
    }
    return system(argv[2]);
}
