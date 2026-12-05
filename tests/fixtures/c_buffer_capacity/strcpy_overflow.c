#include <stdio.h>
#include <string.h>

void copy_label(const char *input)
{
    char label[64];
    char copy[16];
    strncpy(label, input, sizeof(label) - 1);
    label[sizeof(label) - 1] = '\0';
    strcpy(copy, label);
    puts(copy);
}
