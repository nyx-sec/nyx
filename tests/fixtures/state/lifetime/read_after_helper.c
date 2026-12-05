#include <stdlib.h>

static void relinquish(char *p) { free(p); }

int released_read(void) {
    char *entry = malloc(4);
    relinquish(entry);
    return *entry;
}
