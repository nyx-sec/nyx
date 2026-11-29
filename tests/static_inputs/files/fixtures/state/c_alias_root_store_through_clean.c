#include <stdlib.h>
#include <string.h>

char *dup_token(const char *s, size_t n);

/* After `items = grown` the array is filled through `items[count] = ..`:
   a store into the block, not a new value for `items`. */
char **split_words(const char *s, size_t len, size_t *out) {
    size_t slots = 4, count = 0, i, start = 0;
    char **items = malloc(sizeof(char *) * slots);
    if (items == NULL)
        return NULL;
    for (i = 0; i <= len; i++) {
        if (i < len && s[i] != ' ')
            continue;
        if (count + 1 > slots) {
            char **grown;
            slots *= 2;
            grown = realloc(items, sizeof(char *) * slots);
            if (grown == NULL)
                goto fail;
            items = grown;
        }
        items[count] = dup_token(s + start, i - start);
        if (items[count] == NULL)
            goto fail;
        count++;
        start = i + 1;
    }
    *out = count;
    return items;

fail:
    while (count > 0)
        free(items[--count]);
    free(items);
    *out = 0;
    return NULL;
}
