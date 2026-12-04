#include <stdio.h>
#include <wchar.h>

void echo_line(void) {
    char line[256];
    char out[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    snprintf(out, sizeof(out), line);
    puts(out);
}

void echo_wide_line(void) {
    wchar_t line[256];
    if (fgetws(line, 256, stdin) == NULL)
        return;
    wprintf(line);
}

void log_wide_line(FILE *log) {
    wchar_t line[256];
    if (fgetws(line, 256, stdin) == NULL)
        return;
    fwprintf(log, line);
}

void format_wide_line(void) {
    wchar_t line[256];
    wchar_t out[256];
    if (fgetws(line, 256, stdin) == NULL)
        return;
    swprintf(out, 256, line);
    fputws(out, stdout);
}

void send_line(int fd) {
    char line[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    dprintf(fd, line);
}

void format_bounded_line(void) {
    char line[256];
    char out[256];
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    _snprintf_s(out, sizeof(out), sizeof(out) - 1, line);
    puts(out);
}
