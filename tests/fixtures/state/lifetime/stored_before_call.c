#include <stdlib.h>

struct tray { char *item; };
static void drop_item(struct tray t) { char *owned = t.item; free(owned); }

void order_warning(void) {
    struct tray t = {0};
    char *stale = malloc(1);
    free(stale);
    t.item = stale;
    drop_item(t);
}
