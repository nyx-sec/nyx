void adjust(int incoming) {
    int levels[4] = {0};
    levels[3] = 7;
    levels[4] = 9; /* VULN */
    int index = 6;
    if (index >= 1) {levels[index] = 2;} /* VULN */
    if (index < 4) {levels[index] = 3;}
    if (index >= 1 && index < 4) {levels[index] = 5;}
    if (0) {levels[7] = 6;}
    levels[incoming] = 7;
}

void out_of_range_return(void) {
    int cells[4] = {0};
    int slot = 9;
    if (slot >= 4) return;
    cells[slot] = 2;
}
void dead_after_exit(int toggle) {
    int cells[4] = {0};
    return;
    if (toggle) {cells[8] = 1;}
    cells[8] = 2;
}
void possible_after_exit(int toggle) {
    int cells[4] = {0};
    if (toggle) return;
    cells[8] = 1; /* VULN */
}
void narrowed_initializer(void) {
    int cells[4] = {0};
    unsigned char slot = (unsigned char)256;
    cells[slot] = 1;
}

void arithmetic_indices(void) {
    int cells[4] = {0};
    (cells[2 + 1] = 7);
    (cells[2 + 2] = 7); /* VULN */
    cells[3]++;
    cells[4]++; /* VULN */
}

void folded_exit(int toggle) {
    int cells[4];
    if (toggle || !0) return;
    cells[5] = 1;
}

void loop_exit(int toggle) {
    int cells[4];
    while (1) {
        if (toggle) break;
    }
    cells[4] = 1; /* VULN */
    while (1) { int ignored = 0; }
    cells[5] = 1;
}

void folded_extent(void) {
    int wide[10 - (_Bool)4], narrow[(_Bool)4];
    wide[8] = 1;
    narrow[1] = 1; /* VULN */
}

void conditional_declaration(void) {
    int cells[4];
    {
#if 1
        int cells[8];
#endif
        cells[6] = 1;
    }
    cells[6] = 1; /* VULN */
}
