#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <sys/socket.h>

void run_wide_line() {
    wchar_t line[256];
    char cmd[512];
    if (std::fgetws(line, 256, stdin) == nullptr)
        return;
    std::wcstombs(cmd, line, sizeof(cmd));
    std::system(cmd);
}

void open_appended_name(std::FILE *in) {
    char name[128];
    char path[256] = "/srv/data/";
    if (std::fscanf(in, "%127s", name) != 1)
        return;
    std::strncat(path, name, sizeof(path) - std::strlen(path) - 1);
    std::FILE *f = std::fopen(path, "r");
    if (f)
        std::fclose(f);
}

void run_formatted(int sock) {
    char arg[128];
    char cmd[256];
    ssize_t n = recv(sock, arg, sizeof(arg) - 1, 0);
    if (n <= 0)
        return;
    arg[n] = '\0';
    std::snprintf(cmd, sizeof(cmd), "grep %s /var/log/app.log", arg);
    std::system(cmd);
}
