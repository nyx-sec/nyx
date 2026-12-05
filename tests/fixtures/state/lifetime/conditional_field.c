#include <stdlib.h>

struct tray { char *item; };
static void drop_item(struct tray t) { char *owned = t.item; free(owned); }

void branch_store_control(int flag)
{
    struct tray t = {0};
    char *stale = malloc(2);
    free(stale);
    if (flag) t.item = stale;
    if (!flag) drop_item(t);
}
