#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define GREETING "hello, world"
#define CUT_TAG() (tag[2] = '\0')

void fill_name(char *buf, size_t len);

void copy_greeting(void)
{
    char msg[] = GREETING;
    char out[16];
    memcpy(out, msg, strlen(msg) + 1);
    puts(out);
}

void copy_rule(void)
{
    char rule[64];
    char *p = rule;
    char line[16];
    memset(p, '-', 10);
    p[10] = '\0';
    strncpy(line, rule, strlen(p));
    line[15] = '\0';
    puts(line);
}

void copy_wide_label(void)
{
    wchar_t label[32] = L"short";
    wchar_t copy[10];
    wcsncpy(copy, label, wcslen(label) + 1);
}

void copy_by_hand(void)
{
    char src[] = "0123456789";
    char dst[10];
    size_t i, n;
    n = strlen(src);
    for (i = 0; i < n; i++) {
        dst[i] = src[i];
    }
    puts(dst);
}

/* A NUL stored before the end shortens the string. */
void copy_cut(void)
{
    char word[32] = "a string of twenty";
    char out[8];
    word[4] = '\0';
    memcpy(out, word, strlen(word) + 1);
    puts(out);
}

void copy_embedded_nul(void)
{
    char text[] = "abc\0 and a tail the length stops before";
    char out[8];
    memcpy(out, text, strlen(text) + 1);
    puts(out);
}

/* The callee may write a shorter string. */
void copy_refilled(void)
{
    char name[64] = "a default name longer than eight";
    char out[8];
    fill_name(name, sizeof(name));
    memcpy(out, name, strlen(name) + 1);
    puts(out);
}

/* The inner block declares another buffer of the same name. */
void outer_after_block(void)
{
    char text[4] = "ab";
    char out[8];
    {
        char text[64] = "much longer than eight bytes";
        puts(text);
    }
    memcpy(out, text, strlen(text) + 1);
    puts(out);
}

void cleared_in_loop(void)
{
    char line[64] = "a line much longer than eight";
    char out[8];
    size_t i;
    for (i = 0; i < sizeof(line); i++) {
        line[i] = '\0';
    }
    memcpy(out, line, strlen(line) + 1);
    puts(out);
}

void shortened_through_alias(void)
{
    char text[64] = "much longer than eight bytes";
    char *tail = text + 2;
    char out[8];
    tail[0] = '\0';
    memcpy(out, text, strlen(text) + 1);
    puts(out);
}

void cut_by_macro(void)
{
    char tag[32] = "a tag longer than eight";
    char out[8];
    CUT_TAG();
    memcpy(out, tag, strlen(tag) + 1);
    puts(out);
}

void rebound_through_address(void)
{
    char longer[64] = "much longer than eight bytes";
    char shorter[4] = "ab";
    char *p = longer;
    char **pp = &p;
    char out[8];
    *pp = shorter;
    memcpy(out, p, strlen(p) + 1);
    puts(out);
}

void append_known(void)
{
    char path[64];
    char out[4];
    memset(path, 0, sizeof(path));
    strcat(path, "abc");
    memcpy(out, path, strlen(path) + 1);
    puts(out);
}

void fill_zero(void) {
    char word[20];
    memset(word, 256, 12);
    word[12] = 0;
    char dest[6];
    memcpy(dest, word, strlen(word) + 1);
    puts(dest);
}

void store_zero(void) {
    char word[20] = "abcdefghijkl";
    word[0] = (unsigned char)256;
    char dest[6];
    memcpy(dest, word, strlen(word) + 1);
    puts(dest);
}

void literal_short_plus(void) {
    char word[32];
    snprintf(word, sizeof word, "\045.0sdata", "none");
    char out[6];
    memcpy(out, word, strlen(word)+1);
    puts(out);
}

static const char EXTERNAL_LABEL[] = "a";

void conditional_global(void) {
#if 0
#define EXTERNAL_LABEL "abcdefghijkl"
#endif
    char word[20];
    strcpy(word, EXTERNAL_LABEL);
    char out[6];
    memcpy(out, word, strlen(word)+1);
    puts(out);
}
