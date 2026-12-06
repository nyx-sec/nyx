#include <string.h>

void select_buffer() {
    char token[] = "oak";
    char roomy[6];
    char *slot = roomy;
    char short_slot[2];
    if (7 != 7)
        slot = short_slot;
    strcpy(slot, token);
}

void select_unknown(bool use_short) {
    char token[] = "oak";
    char roomy[6];
    char *slot = roomy;
    char short_slot[2];
    if (use_short)
        slot = short_slot;
    strcpy(slot, token); /* KEEP */
}

void select_small() {
    char token[] = "oak";
    char roomy[6];
    char short_slot[2];
    char *slot = roomy;
    if (0x10 == 020)
        slot = short_slot;
    strcpy(slot, token); /* KEEP */
}

void append_selected() {
    char space[6] = "i";
    char tag[] = "nk";
    char smaller[2] = "q";
    char *target = space;
    if (!true)
        target = smaller;
    strcat(target, tag);
}

void append_maybe_absent(bool connected) {
    char space[6] = "";
    char tag[4];
    char *target = nullptr;
    if (connected)
        target = space;
    if (true)
        memcpy(tag, "day", 4);
    strcat(target, tag); /* KEEP */
}

void copy_unconfirmed_source(const char *external, bool external_source) {
    char token[8];
    const char *source = token;
    char copy[8];
    if (external_source)
        source = external;
    if (true)
        memcpy(token, "tan", 4);
    strcpy(copy, source); /* KEEP */
}

void change_character(char &);

void referenced_terminator() {
    char label[] = "south";
    char copy[3];
    if (true) label[1] = 0;
    change_character(label[1]);
    strcpy(copy, label); /* KEEP */
}

void conditional_element(bool first) {
    char label[] = "south";
    char copy[3];
    if (true) label[1] = 0;
    (first ? label[1] : label[2]) = 'a';
    strcpy(copy, label); /* KEEP */
}

struct Token {};
bool operator==(char *, Token);
void operator+=(char &, Token);

void compared_buffer() {
    char label[] = "south";
    char copy[3];
    if (true) label[1] = 0;
    label == Token{};
    strcpy(copy, label); /* KEEP */
}

void overloaded_assignment() {
    char label[] = "south";
    char copy[3];
    if (true) label[1] = 0;
    label[3] += Token{};
    strcpy(copy, label); /* KEEP */
}
