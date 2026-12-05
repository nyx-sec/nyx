#include <stdio.h>
#include <stdlib.h>

/* The blocks after `return 0` are reached through `goto run` and
 * `goto fail`; neither passes the input line to a sink. */
int main(void) {
    char buf[256];
    if (fgets(buf, sizeof(buf), stdin) == NULL)
        goto fail;
    if (buf[0] == '!')
        goto run;
    return 0;
run:
    system("uptime");
    return 0;
fail:
    fputs("no input\n", stderr);
    return 1;
}
