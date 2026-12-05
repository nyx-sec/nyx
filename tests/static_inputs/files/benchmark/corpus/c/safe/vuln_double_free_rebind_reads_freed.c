#include <stdlib.h>
#include <string.h>

char *trim(char *s);

/* The rebinding call reads the freed pointer and may hand it back, so the
 * second free can release the same allocation again. */
void trim_twice(void)
{
    char *p = malloc(16);
    free(p);
    p = trim(p);
    free(p);
}
