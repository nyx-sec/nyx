#include <stdlib.h>

struct tray { char *item; };
static void drop_item(struct tray t) { char *owned = t.item; free(owned); }

void overwrite_control(void)
{
    struct tray t = {0};
    char *stale = malloc(2);
    free(stale);
    t.item = stale;
    t.item = NULL;
    drop_item(t);
}
