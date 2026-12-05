#include <cstdlib>
#include <string>

// A CGI server fills HTTP_ variables from the request headers.
void run_ping() {
    const char *host = std::getenv("HTTP_X_HOST");
    std::string cmd = std::string("ping ") + host;
    std::system(cmd.c_str());
}
