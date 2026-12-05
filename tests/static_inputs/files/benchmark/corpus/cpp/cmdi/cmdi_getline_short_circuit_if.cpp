#include <cstdlib>
#include <iostream>
#include <string>

int main() {
    std::string line;
    if (std::getline(std::cin, line) && !line.empty()) {
        return std::system(line.c_str());
    }
    return 0;
}
