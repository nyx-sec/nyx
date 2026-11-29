#include <stdio.h>
#include <stdlib.h>

/* A backward goto skips leading blanks before the command runs.  The flow
 * crosses the label's join, and the reported source stays the fgets read. */
int main(void) {
    char line[256];
    char *cur;
    if (fgets(line, sizeof(line), stdin) == NULL)
        return 1;
    cur = line;
skip:
    if (*cur == ' ') {
        cur++;
        goto skip;
    }
    if (*cur == '#')
        goto done;
    system(cur);
done:
    return 0;
}
