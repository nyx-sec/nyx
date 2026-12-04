#include <stdio.h>
#include <string.h>

void copy_fill(void)
{
    char src[100];
    char dst[50];
    memset(src, 'x', 50);
    src[50] = '\0';
    strcpy(dst, src); /* KEEP */
    puts(dst);
}

void append_fill(void)
{
    char src[100];
    char dst[50] = "";
    memset(src, 'x', 30);
    src[30] = '\0';
    strcat(dst, "a prefix of twenty: ");
    strcat(dst, src); /* KEEP */
    puts(dst);
}

/* No terminator: the copy reads past the source. */
void copy_unterminated(void)
{
    char src[32];
    char dst[32];
    memset(src, 'x', sizeof(src));
    strcpy(dst, src); /* KEEP */
    puts(dst);
}

/* The source is never written on one path. */
void copy_maybe_unset(int set)
{
    char src[16];
    char dst[16];
    if (set) {
        strcpy(src, "abc");
    }
    strcpy(dst, src); /* KEEP */
    puts(dst);
}

/* The NUL is stored only when `cut` holds. */
void copy_after_conditional_cut(int cut)
{
    char src[64] = "a source string longer than eight";
    char dst[8];
    cut ? (src[3] = '\0') : 0;
    strcpy(dst, src); /* KEEP */
    puts(dst);
}

void literal_format_long(void) {
    char word[24];
    snprintf(word, sizeof word, "\045s", "abcdefghijkl");
    char dest[6];
    strcpy(dest, word); /* KEEP */
    puts(dest);
}

void format_read_plain(void) {
    char word[32];
    snprintf(word, sizeof word, "%s", "abcdefghijkl");
    char out[6];
    strcpy(out, word); /* KEEP */
    puts(out);
}

void unchecked_line_read(void) {
    char text[20] = "a long message";
    char out[5];
    (void)fgets(text, 2, stdin);
    strcpy(out, text); /* KEEP */
    puts(out);
}

void checked_line_read_too_large(void) {
    char text[20];
    char out[5];
    if (fgets(text, sizeof text, stdin) == NULL) return;
    strcpy(out, text); /* KEEP */
    puts(out);
}

void literal_copy_without_terminator(void) {
    char text[20] = "a long message";
    char out[5];
    memcpy(text, "abc", 3);
    strcpy(out, text); /* KEEP */
    puts(out);
}
