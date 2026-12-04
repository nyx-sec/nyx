#include <cstdio>
#include <cwchar>

struct Report {
    static int asprintf(const char *format, const char *value);
};

void echo_line() {
    char line[256];
    char out[256];
    if (std::fgets(line, sizeof(line), stdin) == nullptr)
        return;
    std::snprintf(out, sizeof(out), "%s", line);
    std::puts(out);
}

void format_into_array() {
    char line[256];
    char out[256];
    if (std::fgets(line, sizeof(line), stdin) == nullptr)
        return;
    sprintf_s(out, "%s", line);
    _snprintf_s(out, sizeof(out) - 1, "%s", line);
    std::puts(out);
}

void legacy_wide_layout() {
    wchar_t line[256];
    wchar_t out[256];
    if (std::fgetws(line, 256, stdin) == nullptr)
        return;
    swprintf(out, L"%ls", line);
    std::fputws(out, stdout);
}

void member_with_library_name() {
    char line[256];
    if (std::fgets(line, sizeof(line), stdin) == nullptr)
        return;
    Report::asprintf("%s", line);
}
