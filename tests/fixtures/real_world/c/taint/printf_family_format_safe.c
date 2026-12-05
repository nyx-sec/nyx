#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <libintl.h>

#define LINE_FORMAT "%s\n"

static const char quoted_format[] = "'%s'\n";

void echo_line(void) {
    char line[256];
    char out[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    snprintf(out, sizeof(out), "%s", line);
    puts(out);
}

void echo_wide_line(void) {
    wchar_t line[256];
    if (fgetws(line, 256, stdin) == NULL)
        return;
    wprintf(L"%ls\n", line);
}

void log_wide_line(FILE *log) {
    wchar_t line[256];
    if (fgetws(line, 256, stdin) == NULL)
        return;
    fwprintf(log, L"%ls\n", line);
}

void macro_format(FILE *log) {
    char line[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    fprintf(log, LINE_FORMAT, line);
}

void constant_array_format(void) {
    char line[256];
    char out[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    snprintf(out, sizeof(out), quoted_format, line);
    puts(out);
}

void translated_format(void) {
    char line[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    fprintf(stderr, gettext("read: %s\n"), line);
}

void format_built_from_literals(FILE *log) {
    char line[256];
    char format[16];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    strcpy(format, "<%s>");
    strcat(format, "\n");
    fprintf(log, format, line);
}

void line_overwritten_with_literal(void) {
    char line[256];
    char out[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    strcpy(line, "fixed text");
    snprintf(out, sizeof(out), line);
    puts(out);
}

void bounded_literal_formats(void) {
    char line[256];
    char out[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    sprintf_s(out, sizeof(out), "%s", line);
    _snprintf_s(out, sizeof(out), sizeof(out) - 1, "%s", line);
    puts(out);
}
