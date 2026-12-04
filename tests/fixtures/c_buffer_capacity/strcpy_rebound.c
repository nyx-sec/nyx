#include <stdio.h>
#include <string.h>

/* The destination may be the small buffer: it is replaced inside the
   condition. */
void copy_label(const char *input, int short_form)
{
    char large[64];
    char small[8];
    char label[32];
    char *dst = large;
    strncpy(label, input, sizeof(label) - 1);
    label[sizeof(label) - 1] = '\0';
    if (short_form && (dst = small) != NULL) {
        puts("short");
    }
    strcpy(dst, label);
    puts(dst);
}

/* A static pointer keeps the small buffer a previous call left in it. */
void copy_saved(const char *input, int last)
{
    static char large[64];
    static char small[8];
    static char *dst = large;
    char label[32];
    strncpy(label, input, sizeof(label) - 1);
    label[sizeof(label) - 1] = '\0';
    strcpy(dst, label);
    if (last) {
        dst = small;
    }
}
