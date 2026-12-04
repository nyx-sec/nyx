#include <stdio.h>
#include <stdlib.h>

void run_scanned_word(void) {
    char word[32];
    unsigned cap = sizeof(word);
    if (scanf_s("%31s", word, cap) != 1)
        return;
    system(word);
}
