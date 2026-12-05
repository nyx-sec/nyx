#include <wchar.h>

void copy_label(void)
{
    wchar_t label[] = L"north";
    wchar_t short_name[5];
    wchar_t full_name[6];
    wcscpy(full_name, label);
    wcscpy(short_name, label); // VULN
}

void append_label(void)
{
    wchar_t narrow_label[5] = L"ab";
    wchar_t full_label[6] = L"ab";
    wcscat(full_label, L"cde");
    wcscat(narrow_label, L"cde"); // VULN
}

void copy_prefix(void)
{
    wchar_t result[3];
    wcscpy(result, L"ab\0suffix");
}

void copy_unknown(const wchar_t *label)
{
    wchar_t result[3];
    wcscpy(result, label);
}

void use_callback(void (*wcscpy)(wchar_t *, const wchar_t *))
{
    wchar_t result[3];
    wcscpy(result, L"alpha");
}

void inferred_capacity(void)
{
    wchar_t name[] = L"ab\0cd";
    wcscpy(name, L"12345");
    wcscpy(name, L"123456"); // VULN
}

#define wcscat wcscpy
void replaced_append(void)
{
    wchar_t name[4] = L"ab";
    wcscat(name, L"cd");
}
#undef wcscat

void restored_append(void)
{
    wchar_t name[4] = L"ab";
    wcscat(name, L"cd"); // VULN
}

#ifdef _WIN32
#define SWPRINTF _snwprintf
#else
#define SWPRINTF swprintf
#endif

void bounded_label(int repeat)
{
    wchar_t storage[3];
    wchar_t *label = storage;
    do {
        SWPRINTF(label, 4, L"%ls", L"abc"); // VULN
    } while (repeat);
}

void fitting_label(void)
{
    wchar_t storage[3];
    wchar_t *label = storage;
    SWPRINTF(label, 3, L"%ls", L"ab");
}

#define wmemcpy(dst, src, count) ((dst) = (src))
void changed_destination(void)
{
    wchar_t short_label[2], long_label[8];
    wchar_t *out = short_label;
    wcscpy(out, L"abc"); // VULN
    wmemcpy(out, long_label, 0);
    wcscpy(out, L"abc");
}
#undef wmemcpy
