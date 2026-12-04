#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>

void open_line_from_stdin(void) {
    char path[256] = "";
    if (fgets(path, sizeof(path), stdin) == NULL)
        return;
    FILE *f = fopen(path, "r");
    if (f)
        fclose(f);
}

void open_prefix_plus_socket_data(int sock) {
    char path[256] = "data/";
    char name[128];
    ssize_t n = recv(sock, name, sizeof(name) - 1, 0);
    if (n <= 0)
        return;
    name[n] = '\0';
    strcat(path, name);
    FILE *f = fopen(path, "r");
    if (f)
        fclose(f);
}

void open_after_partial_overwrite(void) {
    char path[256] = "";
    if (fgets(path, sizeof(path), stdin) == NULL)
        return;
    strcpy(path + 1, "x");
    FILE *f = fopen(path, "r");
    if (f)
        fclose(f);
}

void open_after_copy_of_input(void) {
    char line[256];
    char path[256] = "";
    if (fgets(line, sizeof(line), stdin) == NULL)
        return;
    strcpy(path, "/tmp/");
    snprintf(path, sizeof(path), "/srv/%s", line);
    FILE *f = fopen(path, "r");
    if (f)
        fclose(f);
}
