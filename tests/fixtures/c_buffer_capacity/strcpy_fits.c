#include <stdio.h>
#include <string.h>

void copy_label(const char *input)
{
    char label[32];
    char copy[32];
    strncpy(label, input, sizeof(label) - 1);
    label[sizeof(label) - 1] = '\0';
    strcpy(copy, label);
    puts(copy);
}
