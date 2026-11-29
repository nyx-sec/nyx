#include <stdio.h>
#include <stdlib.h>

/* The command runs in a block placed after `return 0` and reached only
 * through `goto run`, so the line read from stdin reaches system(). */
int main(void) {
    char buf[256];
    if (fgets(buf, sizeof(buf), stdin) == NULL)
        return 1;
    if (buf[0] == '!')
        goto run;
    return 0;
run:
    system(buf);
    return 0;
}
