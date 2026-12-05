#include <stdlib.h>
#include <string.h>

struct msg {
    char *body;
    char *title;
};

/* The member buffer is freed twice through the same live struct. */
void msg_drop(const char *s, int retry)
{
    struct msg *m = malloc(sizeof(*m));
    if (!m)
        return;
    m->body = strdup(s);
    free(m->body);
    if (retry) {
        free(m->body);
    }
    free(m);
}
