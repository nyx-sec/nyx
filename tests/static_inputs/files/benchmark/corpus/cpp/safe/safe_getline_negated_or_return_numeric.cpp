#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>

int main() {
    std::string line;
    if (!std::getline(std::cin, line) || line.empty()) {
        return 1;
    }
    int count = std::atoi(line.c_str());
    char cmd[64];
    std::snprintf(cmd, sizeof cmd, "ping -c %d localhost", count);
    return std::system(cmd);
}
