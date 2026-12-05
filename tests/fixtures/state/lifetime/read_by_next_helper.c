#include <stdlib.h>

static void relinquish(char *p) { free(p); }
static int observe(char *p) { return *p; }

int released_use(void) {
    char *entry = malloc(4);
    relinquish(entry);
    return observe(entry);
}
