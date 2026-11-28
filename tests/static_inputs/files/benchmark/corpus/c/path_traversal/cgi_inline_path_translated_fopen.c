#include <stdio.h>
#include <stdlib.h>

/* CGI program: the web server copies the request's extra path into
 * PATH_TRANSLATED, and the read sits inline in the fopen call. */
int main(void) {
    int c;
    FILE *fp = fopen(getenv("PATH_TRANSLATED"), "r");
    printf("Content-Type: text/plain\r\n\r\n");
    if (fp == NULL)
        return 0;
    while ((c = fgetc(fp)) != EOF)
        putchar(c);
    fclose(fp);
    return 0;
}
