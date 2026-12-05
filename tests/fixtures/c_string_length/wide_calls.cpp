#include <cwchar>

namespace labels {
void wcscpy(wchar_t *, const wchar_t *);
}

void copy_caption()
{
    wchar_t short_caption[3];
    wchar_t long_caption[8];
    labels::wcscpy(short_caption, L"west");
    std::wcscpy(long_caption, L"west");
    std::wcscpy(short_caption, L"west"); // VULN
}
