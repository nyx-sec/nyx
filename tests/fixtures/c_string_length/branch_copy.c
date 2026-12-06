#ifdef _WIN32
#define _CRT_NON_CONFORMING_SWPRINTFS
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void copy_packet(void) {
    char token[9];
    char copy[6];
    if (0x20U) {
        memset(token, 'k', 5);
        token[5] = 0;
    }
    strcpy(copy, token);
}

void append_packet(void) {
    char token[] = "sun";
    char copy[5];
    if (12 != 014) {
        memset(copy, 'z', sizeof copy);
    } else {
        copy[0] = 0;
    }
    strcat(copy, token);
}

void copy_when_ready(int ready) {
    char token[9];
    char copy[6];
    if (ready)
        token[0] = 0;
    strcpy(copy, token); /* KEEP */
}

void invalidate_packet(int offset) {
    char token[9];
    char copy[6];
    if (2 == 2)
        token[3] = 0;
    token[offset] = 'q';
    strcpy(copy, token); /* KEEP */
}

void append_full(void) {
    char token[] = "sun";
    char copy[5];
    if (3)
        memcpy(copy, "abc", 4);
    strcat(copy, token); /* KEEP */
}

void copy_same_object(void) {
    char slot[9];
    if (1) memcpy(slot, "sun", 4);
    strcpy(slot, slot); /* KEEP */
}

void append_through_alias(void) {
    char slot[9];
    char *view = slot;
    if (2 == 2) memcpy(slot, "sun", 4);
    strcat(view, slot); /* KEEP */
}

void released_destination(void) {
    char *result = malloc(9);
    if (!result) return;
    char token[9];
    if (1) memcpy(token, "sun", 4);
    free(result);
    strcpy(result, token); /* KEEP */
}

void publish(char *);
void external_destination(void) {
    char *result = malloc(9);
    if (!result) return;
    char token[9];
    if (1) memcpy(token, "sun", 4);
    publish(result);
    strcpy(result, token); /* KEEP */
}

void converted_capacity(void) {
    char token[8];
    char output[(unsigned char)260];
    if (1) memcpy(token, "green", 6);
    strcpy(output, token); /* KEEP */
}

void multiplied_capacity(void) {
    char token[8];
    char output[65536U * 65536U + 4U];
    if (1) memcpy(token, "green", 6);
    strcpy(output, token); /* KEEP */
}

void count_output(void) {
    char label[] = "south";
    char copy[3];
    if (1) label[0] = 0;
    printf("x%hhn", (signed char *)label);
    strcpy(copy, label); /* KEEP */
}

void printed_string(void) {
    char label[] = "south";
    char copy[3];
    if (1) label[1] = 0;
    printf("%s", label);
    strcpy(copy, label);
}

void selected_byte_count(void) {
    char label[8];
    char *copy = malloc(sizeof(double) * 8192U);
    if (!copy) return;
    if (1) memcpy(label, "sun", 4);
    strcpy(copy, label); /* KEEP */
    free(copy);
}

void wider_alias(void) {
    typedef unsigned short byte;
    byte label[4] = { 16705, 16706, 0, 0 };
    char copy[2];
    if (1) label[1] = 0;
    strcpy(copy, (const char *)label); /* KEEP */
}

#ifdef _WIN32
void legacy_count_output(void) {
    wchar_t wide[4];
    char label[] = "south";
    char copy[3];
    if (1) label[0] = 0;
    swprintf(wide, L"x%hhn", (signed char *)label);
    strcpy(copy, label); /* KEEP */
}
#endif
