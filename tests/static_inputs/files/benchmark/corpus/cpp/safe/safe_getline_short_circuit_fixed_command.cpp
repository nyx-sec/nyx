#include <cstdlib>
#include <iostream>
#include <string>

int main() {
    std::string choice;
    if (std::getline(std::cin, choice) && choice == "disk") {
        return std::system("df -h");
    }
    return 0;
}
