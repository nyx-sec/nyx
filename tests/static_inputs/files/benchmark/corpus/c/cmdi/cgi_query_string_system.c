#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char cmd[256];
    char *qs = getenv("QUERY_STRING");
    char *host;
    if (qs == NULL) return 1;
    host = strstr(qs, "host=");
    if (host == NULL) return 1;
    host += 5;
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
    system(cmd);
    return 0;
}
