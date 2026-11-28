#include <stdlib.h>
#include <string.h>

struct cmd {
    char *text;
    int tag;
};

/* The struct is freed first, so freeing its member reads through the
 * freed pointer. */
void drop_cmd(const char *s)
{
    struct cmd *c = malloc(sizeof(*c));
    if (!c)
        return;
    c->text = strdup(s);
    free(c);
    free(c->text);
}
