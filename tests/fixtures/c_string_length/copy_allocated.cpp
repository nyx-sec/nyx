#include <cstddef>
#include <cstring>

void copy_by_count() {
    char sample[] = "dawn";
    char *dest;
    dest = new char[3];
    size_t count;
    count = strlen(sample);
    memcpy(dest, sample, count + 1); /* VULN */
    delete[] dest;
}

void copy_with_room() {
    char sample[] = "oak";
    char *dest;
    dest = new char[4];
    strcpy(dest, sample);
    delete[] dest;
}

void copy_without_room() {
    char sample[] = "oak";
    char *dest;
    dest = new char[2];
    strcpy(dest, sample); /* KEEP */
    delete[] dest;
}
