#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>

/* Project-local error printer that returns (not the BSD err(3)). */
static void err(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
}

int load_hook(const char *path);

int run_hook(int argc, char **argv)
{
    int error = load_hook(argv[1]);
    if (error) {
        err("could not load hook %s", argv[1]);
    }
    return system(argv[1]);
}
