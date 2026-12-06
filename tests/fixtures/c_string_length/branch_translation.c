#include <string.h>

void translated_capacity(void) {
    char copy[] = "??=a";
    char label[] = "south";
    if (1) label[3] = 0;
    strcpy(copy, label); /* KEEP */
}
