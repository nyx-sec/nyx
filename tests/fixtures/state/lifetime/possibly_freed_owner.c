#include <stdlib.h>

static void discard_either(char *left, char *right, int choose_right)
{
    char *selected = left;
    if (choose_right) selected = right;
    free(selected);
}

void choose_released(int flag)
{
    char *released = malloc(2);
    free(released);
    discard_either(released, NULL, flag);
}
