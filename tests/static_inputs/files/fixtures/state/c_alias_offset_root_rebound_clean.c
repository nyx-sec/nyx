#include <stdlib.h>
#include <string.h>

struct node { char *name; size_t len; };

struct node *find_node(struct node *key);
void add_node(struct node *n);

/* Walks up the parents of a path: each step allocates a node and either
   keeps it in the table or frees it and moves on to the stored one. */
void add_parents(const char *path) {
    struct node *n = malloc(sizeof(*n));
    if (!n)
        return;
    n->name = strdup(path);
    n->len = strlen(path);
    add_node(n);
    while (n->len) {
        char *slash = strrchr(n->name, '/');
        char *old = n->name;
        size_t len;
        struct node *found;
        if (!slash || slash == n->name)
            break;
        len = slash - n->name;
        n = malloc(sizeof(*n));
        if (!n)
            return;
        n->len = len;
        n->name = strndup(old, len);
        found = find_node(n);
        if (!found) {
            add_node(n);
        } else {
            free(n->name);
            free(n);
            n = found;
        }
    }
}
