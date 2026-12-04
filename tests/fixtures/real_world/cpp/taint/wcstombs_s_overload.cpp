#include <cstdio>
#include <cstdlib>
#include <cwchar>

void run_narrowed_line() {
    wchar_t line[128];
    char cmd[256];
    std::size_t converted = 0;
    if (std::fgetws(line, 128, stdin) == nullptr)
        return;
    wcstombs_s(&converted, cmd, line, _TRUNCATE);
    std::system(cmd);
}
