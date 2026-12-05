#include <stdio.h>
#include <string.h>

#define strlen(s) 1
void replacement_length(void)
{
    char label[24] = "twelve bytes";
    char dest[6];
    memcpy(dest, label, strlen(label) + 1);
    puts(dest);
}
#undef strlen

void restored_length(void)
{
    char label[24] = "twelve bytes";
    char dest[6];
    memcpy(dest, label, strlen(label) + 1); /* VULN */
    puts(dest);
}

#define memcpy(d,s,n) memmove((d), (s), 1)
void replacement_copy(void)
{
    char label[24] = "twelve bytes";
    char dest[6] = "";
    memcpy(dest, label, strlen(label) + 1);
    puts(dest);
}
#undef memcpy

#define strcpy(d,s) ((d)[0] = 0)
void replacement_writer(void)
{
    char label[24] = "twelve bytes";
    char dest[6];
    strcpy(label, "twelve bytes");
    memcpy(dest, label, strlen(label) + 1);
    puts(dest);
}
#undef strcpy

#if 0
#define strlen(s) 1
#endif
void disabled_replacement(void)
{
    char label[24] = "twelve bytes";
    char dest[6];
    memcpy(dest, label, strlen(label) + 1); /* VULN */
    puts(dest);
}

#include <wchar.h>

#ifdef ALTERNATE_CRT
#define SNPRINTF _snprintf
#else
#define SNPRINTF snprintf
#endif
void equivalent_narrow_bound(void)
{
    char label[24] = "twelve bytes";
    char dest[6];
    SNPRINTF(dest, strlen(label), "%s", label); /* VULN */
}
#undef SNPRINTF

#ifdef ALTERNATE_CRT
#define SNPRINTF _snwprintf
#else
#define SNPRINTF swprintf
#endif
void equivalent_wide_bound(void)
{
    wchar_t label[24] = L"twelve bytes";
    wchar_t dest[6];
    SNPRINTF(dest, wcslen(label), L"%ls", label); /* VULN */
}
#undef SNPRINTF

#define SNPRINTF(d,n,f,s) snprintf((d), 1, (f), (s))
void replaced_bound(void)
{
    char label[24] = "twelve bytes";
    char dest[6];
    SNPRINTF(dest, strlen(label), "%s", label);
}
