#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>

void run_formatted_literal() {
    char cmd[64];
    std::snprintf(cmd, sizeof(cmd), "logger -p %s", "user.info");
    std::system(cmd);
}

void open_literal_suffix(std::FILE *in) {
    char name[128];
    char path[256] = "/srv/data/";
    if (std::fscanf(in, "%127s", name) != 1)
        return;
    std::strncat(path, "index.txt", sizeof(path) - std::strlen(path) - 1);
    std::FILE *f = std::fopen(path, "r");
    if (f)
        std::fclose(f);
}

void read_wide_from_stream(std::FILE *in) {
    wchar_t line[128];
    char cmd[64] = "date";
    if (std::fgetws(line, 128, in) == nullptr)
        return;
    std::system(cmd);
}

void parse_count_from_fixed_spec() {
    const char *spec = "uptime";
    int count = 0;
    std::sscanf(spec, "%d", &count);
    std::system(spec);
}
