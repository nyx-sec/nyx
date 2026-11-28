#include <stdlib.h>
#include <string.h>

struct cmd {
    char *text;
    int tag;
};

/* The member buffer is freed, then the struct that held it: two
 * allocations, each released once. */
struct cmd *make_cmd(const char *s, int fail)
{
    struct cmd *c = malloc(sizeof(*c));
    if (!c)
        return NULL;
    c->text = strdup(s);
    if (fail) {
        free(c->text);
        free(c);
        return NULL;
    }
    return c;
}
