#include <cstdio>
#include <cstdlib>
#include <cstring>

void load_doc() {
    char path[256] = "/var/data/";
    char doc_line[256]; const char *doc = fgets(doc_line, sizeof doc_line, stdin);
    std::strncat(path, doc, sizeof(path) - std::strlen(path) - 1);
    FILE *f = std::fopen(path, "r");
    if (f) std::fclose(f);
}
