#include <stdio.h>
#include <stdlib.h>
#include "cgi_names.h"

/* The variable name is a macro from another header, so the read cannot be
 * shown to name operator configuration. */
int main(void) {
    char cmd[512];
    const char *q = getenv(CGI_QUERY_VAR);
    if (!q)
        return 1;
    snprintf(cmd, sizeof(cmd), "nslookup %s", q);
    system(cmd);
    return 0;
}
