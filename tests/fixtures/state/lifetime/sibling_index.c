#include <stdlib.h>

static void drop_at(char **entries) {
    char *value = entries[1];
    free(value);
}

void another_index(void) {
    char *values[3] = {0};
    char *stale = malloc(1);
    free(stale);
    values[0] = stale;
    drop_at(values);
}
