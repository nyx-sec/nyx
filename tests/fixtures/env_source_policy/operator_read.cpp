#include <cstdlib>
#include <string>

// The variable is named by a literal no server fills: operator input.
void run_tool() {
    const char *home = std::getenv("APP_HOME");
    std::string cmd = std::string("ls ") + home;
    std::system(cmd.c_str());
}
