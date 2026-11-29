#include <stdio.h>
#include <stdlib.h>

/* A CGI helper that takes the variable name as a parameter: the name is
 * chosen at each call site, so the read inside cannot be judged alone. */
static const char *cgi_var(const char *name) {
    const char *v = getenv(name);
    return v ? v : "";
}

int main(void) {
    char path[512];
    FILE *fp;
    const char *page = cgi_var("PATH_INFO");
    snprintf(path, sizeof(path), "/var/www/docs%s", page);
    fp = fopen(path, "r");
    if (!fp)
        return 1;
    fclose(fp);
    return 0;
}
