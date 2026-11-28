#include <stdlib.h>
#include <string.h>

struct msg {
    char *body;
    char *title;
};

/* Two members are freed once each, then the struct, and a member freed
 * earlier is replaced before it is freed again. */
void msg_drop(const char *s, int retry)
{
    struct msg *m = malloc(sizeof(*m));
    if (!m)
        return;
    m->body = strdup(s);
    m->title = strdup(s);
    free(m->body);
    free(m->title);
    if (retry) {
        m->body = strdup(s);
        free(m->body);
    }
    free(m);
}
