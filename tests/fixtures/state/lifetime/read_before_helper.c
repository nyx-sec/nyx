#include <stdlib.h>

static void relinquish(char *p) { free(p); }

int preserved_read(void) {
    char *entry = calloc(4, 1);
    int result = *entry;
    relinquish(entry);
    return result;
}
