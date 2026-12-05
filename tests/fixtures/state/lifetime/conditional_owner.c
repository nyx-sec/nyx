#include <stdlib.h>

static void select_one(char *a, char *b, int flag) {
    char *choice = a;
    if (flag) choice = b;
    free(choice);
}

void alias_control(int flag) {
    char *a = malloc(1);
    char *b = malloc(1);
    select_one(a, b, flag);
    if (flag) free(a); else free(b);
}
