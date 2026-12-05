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
