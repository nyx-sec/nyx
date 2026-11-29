#include <stdlib.h>

struct node { struct node *next; int v; };

void link_nodes(struct node *head, size_t n);

/* The walker moves to other nodes; the array is freed through its first
 * name. */
int sum_nodes(size_t n)
{
    struct node *head = calloc(n, sizeof(*head));
    struct node *cur;
    int total = 0;
    if (!head)
        return -1;
    link_nodes(head, n);
    cur = head;
    while (cur) {
        total += cur->v;
        cur = cur->next;
    }
    free(head);
    return total;
}
