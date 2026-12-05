#include <stdio.h>
#include <string.h>

void copy_fill(void)
{
    char src[100];
    char dst[50];
    memset(src, 'x', 49);
    src[49] = '\0';
    strcpy(dst, src);
    puts(dst);
}

void append_fill(void)
{
    char src[100];
    char dst[50] = "";
    memset(src, 'x', 30);
    src[30] = '\0';
    strcat(dst, "prefix: ");
    strcat(dst, src);
    puts(dst);
}

void copy_bounded_input(const char *input)
{
    char label[32];
    char copy[32];
    snprintf(label, sizeof(label), "%s", input);
    strcpy(copy, label);
    puts(copy);
}

void safe_source_in_bounds(void) {
    char word[5];
    if (!fgets(word, sizeof word, stdin)) return;
    char out[7];
    strcpy(out, word);
    puts(out);
}

void safe_source_only_read(void) {
    char word[5];
    memcpy(word, "abc", 4);
    char out[7];
    strcpy(out, word);
    puts(out);
}
