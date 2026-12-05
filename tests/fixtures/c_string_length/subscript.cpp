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
    int wide[10 - (bool)4], narrow[(bool)4];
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

namespace readings { int cells[8]; }
struct Record { int values[8]; };
void inner_bindings() {
    int cells[4];
    { using readings::cells; cells[5] = 1; }
    { Record r{}; auto &[cells] = r; cells[5] = 1; }
    if (int cells[8]; true) { cells[5] = 1; }
    cells[5] = 1; /* VULN */
}

struct Reset {
    void operator<<(int &value) { value = 0; }
};
void overloaded_update() {
    int cells[4], slot = 6;
    Reset reset;
    reset << slot;
    cells[slot] = 1;
}

int clear_slot(int &value) { value = 0; return 1; }
void sequenced_update() {
    int cells[4], slot = 6;
    cells[slot] = clear_slot(slot);
}

struct SlotRef { int &value; };
void bound_reference() {
    int cells[4], slot = 6;
    SlotRef ref{slot};
    ref.value = 0;
    cells[slot] = 1;
}

void local_enumerator() {
    int cells[4], slot = 6;
    { enum {slot = 0}; cells[slot] = 1; }
    cells[slot] = 1; /* VULN */
}

void initialized_guard() {
    int cells[4];
    if (int stop = 2; stop) return;
    cells[5] = 1;
}

namespace other {
    int strlen(char *) { return 0; }
    void local_length() {
        char name[] = "north";
        int cells[3];
        int slot = strlen(name);
        cells[slot] = 1;
    }
}

void converted_indices() {
    int cells[3];
    cells[static_cast<bool>(9)] = 1;
    cells[static_cast<int>(3)] = 1; /* VULN */
    cells[int(4)] = 1; /* VULN */
}

struct Clear {};
void operator+=(int &target, Clear) { target = 0; }
void compound_overload() {
    int cells[4], slot = 6;
    Clear clear;
    slot += clear;
    cells[slot] = 1;
}

void builtin_assignment() {
    int cells[4], slot = 6;
    cells[0] = slot;
    cells[slot] = 1; /* VULN */
}

struct Entry { void operator=(int &v) { v = 0; } };
void element_overload() {
    Entry values[1];
    int cells[4], slot = 6;
    values[0] = slot;
    cells[slot] = 1;
}

namespace custom_sizes {
    struct size_t { void operator<<(int &value) { value = 0; } };
    void reset_slot() {
        int cells[4], slot = 6;
        size_t reset;
        reset << slot;
        cells[slot] = 1;
    }
}
