#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define GREETING "hello, world"

void copy_greeting(void)
{
    char msg[] = GREETING;
    char out[8];
    memcpy(out, msg, strlen(msg) + 1); /* VULN */
    puts(out);
}

void copy_rule(void)
{
    char rule[64];
    char *p = rule;
    char line[16];
    memset(p, '-', 40);
    p[40] = '\0';
    strncpy(line, rule, strlen(p)); /* VULN */
    line[15] = '\0';
    puts(line);
}

void copy_wide_label(void)
{
    wchar_t label[32] = L"a wide label text";
    wchar_t *copy = (wchar_t *)malloc(10 * sizeof(wchar_t));
    if (copy == NULL) {
        return;
    }
    wcsncpy(copy, label, wcslen(label) + 1); /* VULN */
    free(copy);
}

void copy_by_hand(void)
{
    char src[] = "0123456789";
    char dst[10];
    size_t i, n;
    n = strlen(src);
    for (i = 0; i <= n; i++) {
        dst[i] = src[i]; /* VULN */
    }
    puts(dst);
}

void format_copy(void)
{
    char text[128];
    char out[32];
    strcpy(text, "a string longer than thirty-two characters");
    snprintf(out, strlen(text), "%s", text); /* VULN */
    puts(out);
}

void mark_middle(void)
{
    char word[32] = "a string of twenty";
    char out[8];
    word[4] = 'x';
    memcpy(out, word, strlen(word)); /* VULN */
    puts(out);
}

void outer_after_block(void)
{
    char text[64] = "much longer than eight bytes";
    char out[8];
    {
        char text[4] = "ab";
        puts(text);
    }
    memcpy(out, text, strlen(text)); /* VULN */
    puts(out);
}

void append_known(void)
{
    char path[64];
    char out[3];
    memset(path, 0, sizeof(path));
    strcat(path, "abc");
    memcpy(out, path, strlen(path) + 1); /* VULN */
    puts(out);
}

void heap_copy(void)
{
    char *buf = (char *)malloc(100);
    char out[20];
    if (buf == NULL) {
        return;
    }
    memset(buf, 'z', 50);
    buf[50] = '\0';
    memcpy(out, buf, strlen(buf)); /* VULN */
    puts(out);
    free(buf);
}

void copy_when_set(int set)
{
    char name[64];
    char out[8];
    if (set) {
        strcpy(name, "a name longer than eight bytes");
    }
    memcpy(out, name, strlen(name) + 1); /* VULN */
    puts(out);
}

void fill_nonzero(void) {
    char word[20];
    memset(word, 'A', 12);
    word[12] = 0;
    char dest[6];
    memcpy(dest, word, strlen(word) + 1); /* VULN */
    puts(dest);
}

void store_nonzero(void) {
    char word[20] = "abcdefghijkl";
    word[0] = (unsigned char)65;
    char dest[6];
    memcpy(dest, word, strlen(word) + 1); /* VULN */
    puts(dest);
}

void zero_fill(void) {
    char word[20] = "abcdefghijkl";
    memset(word, 0, 0);
    char dest[6];
    memcpy(dest, word, strlen(word) + 1); /* VULN */
    puts(dest);
}

void zero_copy(void) {
    char word[20] = "abcdefghijkl";
    strncpy(word, "x", 0);
    char dest[6];
    memcpy(dest, word, strlen(word) + 1); /* VULN */
    puts(dest);
}

void zero_print(void) {
    char word[20] = "abcdefghijkl";
    snprintf(word, 0, "");
    char dest[6];
    memcpy(dest, word, strlen(word) + 1); /* VULN */
    puts(dest);
}
