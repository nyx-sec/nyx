#include <stdlib.h>

struct basket { char *a; char *b; };
static void drop_left(struct basket t) { char *owned = t.a; free(owned); }

void sibling_control(void) {
    struct basket t = {0};
    char *p = malloc(1);
    free(p);
    t.b = p;
    drop_left(t);
}
