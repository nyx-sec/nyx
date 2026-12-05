#include <cstdio>
#include <cwchar>

void echo_line() {
    char line[256];
    char out[256];
    if (std::fgets(line, sizeof(line), stdin) == nullptr)
        return;
    std::snprintf(out, sizeof(out), line);
    std::puts(out);
}

void echo_wide_line() {
    wchar_t line[256];
    if (std::fgetws(line, 256, stdin) == nullptr)
        return;
    std::wprintf(line);
}

void format_into_array() {
    char line[256];
    char out[256];
    if (std::fgets(line, sizeof(line), stdin) == nullptr)
        return;
    sprintf_s(out, line);
    std::puts(out);
}

void format_into_array_with_count() {
    char line[256];
    char out[256];
    if (std::fgets(line, sizeof(line), stdin) == nullptr)
        return;
    _snprintf_s(out, sizeof(out) - 1, line);
    std::puts(out);
}

#include <cstring>

void numeric_call() {
    char input[40];
    char out[80];
    if (std::fgets(input, sizeof(input), stdin) == nullptr)
        return;
    sprintf_s(out, strlen("catalog"), input);
}

void later_shadow() {
    char input[40];
    char out[80];
    if (std::fgets(input, sizeof(input), stdin) == nullptr)
        return;
    const char *routes[] = {"%s", input};
    {
        fprintf(stdout, routes[input[0] != 0], input);
        const char *const routes[] = {"%s", "<%s>"};
    }
}

void array_overload() {
    char input[40];
    char out[80];
    if (std::fgets(input, sizeof(input), stdin) == nullptr)
        return;
    sprintf_s(out, input, 3);
}
